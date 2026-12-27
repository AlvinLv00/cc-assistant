from contextlib import closing
from pathlib import Path
import json
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import domestic_direct as direct
import desktop_guard
import oneclick
import tunnel_guard


class DomesticDirectTests(unittest.TestCase):
    def test_split_audit_only_accepts_the_registered_domestic_relay(self):
        tag = f"{direct.NODE_ID}-proxy-{direct.NODE}"
        root = Path.cwd()
        state = {"root":str(root), "port":19088, "token":"a"*64}
        config = {"outbounds":[{"tag":tag, "protocol":"socks", "settings":{
            "address":"127.0.0.1", "port":19088, "user":direct.USER, "pass":state["token"]}}],
            "routing":{"rules":[{"outboundTag":tag, "network":"tcp", "port":"443"} for _ in direct.RULE_NAMES]}}
        d = direct.diagnostics
        matches = {host: "proxy" for host in d.sample_hosts(d.PUBLIC_SAMPLES)}
        matches.update({"portal.internal":"direct", "office.home.arpa":"direct", "route-check.example.cn":tag})
        with (patch.object(d, "public_split_loaded", return_value=True),
              patch.object(oneclick, "lan_entries", return_value=[]),
              patch.object(d, "simulate_routes", return_value=matches),
              patch.object(direct, "read_state", return_value=state)):
            self.assertFalse(d.verify_split(root, config))
            self.assertTrue(d.verify_split(root, config, allow_relay=True))
            state["port"] += 1
            self.assertFalse(d.verify_split(root, config, allow_relay=True))

    def test_cn_startup_retries_tun_probe_after_reload(self):
        pending = {"healthy": False, "reason": "等待核验"}
        timeout = {"healthy": False, "reason": "TUN HTTPS 未通过"}
        healthy = {"healthy": True}
        with (
            patch.object(direct, "relay_request", side_effect=[pending, timeout, healthy]) as relay,
            patch.object(direct, "monotonic", side_effect=[0, 3, 14]),
            patch.object(direct, "sleep"),
        ):
            direct.wait_after_reload({"port": 19088})
        self.assertEqual(relay.call_count, 3)

    def test_site_result_needs_https_and_matching_relay_path(self):
        host = direct.TEST_HOSTS[0]
        before = {"connected": 0, "samples": {host: {"direct": 4, "proxy": 2}}}
        proxy = {"connected": 9, "samples": {host: {"direct": 4, "proxy": 3}}}
        self.assertEqual(direct.sample_result(True, before, proxy, host), "固定代理通过")
        self.assertEqual(direct.sample_result(True, before, proxy, direct.TEST_HOSTS[1]), "未确认直连路径")
        after = {"samples": {host: {"direct": 5, "proxy": 2}}}
        self.assertEqual(direct.sample_result(False, before, after, host), "HTTPS 未通过")
        self.assertEqual(direct.sample_result(True, before, after, host), "直连通过")

    def test_ready_without_traffic_does_not_report_verified(self):
        with patch.object(direct, "read_state", return_value={"port": 19088}):
            with patch.object(direct, "relay_request", return_value={"healthy": True, "connected": 0}):
                self.assertEqual(direct.status()[0], "已启用 · 待实测")

    def test_persistent_helper_copies_outside_extraction_and_checks_existing_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            extraction = root / "_MEI"
            extraction.mkdir()
            source = extraction / "cc-wfp-guard.exe"
            source.write_bytes(b"fixture")
            program_files = root / "Program Files"
            program_files.mkdir()

            def known_directory(_, __, ___, ____, result):
                result.value = str(program_files)
                return 0

            with (
                patch.object(desktop_guard, "WFP_HELPER", source),
                patch.object(desktop_guard.ctypes.windll.shell32, "SHGetFolderPathW", side_effect=known_directory),
            ):
                worker = desktop_guard.installed_worker()
                self.assertTrue(worker.is_relative_to(program_files))
                self.assertEqual(worker.read_bytes(), b"fixture")
                self.assertEqual(desktop_guard.installed_worker(), worker)
                worker.write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    desktop_guard.installed_worker()

    def test_overlay_preserves_original_rules_and_fixed_priority(self):
        rules = oneclick.routing_rules()
        exception = {"Id": "fixture", "Remarks": "用户例外", "OutboundTag": "block", "Domain": ["full:fixture.cn"]}
        rules.insert(0, exception)
        updated = direct.domestic_overlay(rules)
        indices = [index for index, rule in enumerate(updated) if direct.owned_rule(rule)]
        self.assertEqual(len(indices), 3)
        self.assertEqual([r for r in updated if not direct.owned_rule(r)], rules)
        self.assertEqual(direct.domestic_overlay(updated), updated)
        for index in indices:
            self.assertEqual(updated[index]["network"], "tcp")
            self.assertEqual(updated[index]["port"], "443")
            self.assertEqual(updated[index - 1].get("outboundTag") == direct.NODE, False)
            self.assertIn(updated[index+1]["remarks"], direct.RULE_NAMES)
        for title in oneclick.SERVICE_RULES:
            self.assertGreater(indices[0], next(i for i, r in enumerate(updated) if r.get("remarks") == title))

    def test_reads_bundled_domestic_ranges(self):
        networks = direct.domestic_networks(oneclick.HERE / oneclick.ASSET)
        self.assertGreater(len(networks), 100)
        self.assertTrue(all(":" not in item and not item.endswith("/0") for item in networks))

    def test_restores_only_owned_rows(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            path = direct.database_path(root)
            path.parent.mkdir()
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, RuleSet TEXT, RuleNum INTEGER, IsActive INTEGER)")
                db.execute("CREATE TABLE ProfileItem (IndexId TEXT PRIMARY KEY, ConfigType INTEGER, CoreType INTEGER,"
                           " ConfigVersion INTEGER, Remarks TEXT, Address TEXT, Port INTEGER, Subid TEXT, IsSub INTEGER,"
                           " Username TEXT, Password TEXT, Network TEXT, StreamSecurity TEXT)")
                rules = oneclick.routing_rules()
                db.execute("INSERT INTO RoutingItem VALUES (?, ?, ?, 1)",
                           (oneclick.ROUTE_ID, json.dumps(rules), len(rules)))
                db.execute("INSERT INTO ProfileItem (IndexId, Remarks) VALUES ('fixture', 'user node')")
            state = {"port": 19088, "token": "a" * 64}
            backup = direct.configure_routes(root, state)
            self.assertTrue((backup / path.name).is_file())
            with closing(sqlite3.connect(path)) as db, db:
                current, _ = direct.route_rules(db)
                current.insert(0, {"Remarks": "用户新规则", "OutboundTag": "block"})
                direct.set_routes(db, current)
            self.assertTrue(direct.restore_routes(root, state))
            with closing(sqlite3.connect(path)) as db:
                actual, _ = direct.route_rules(db)
                self.assertEqual(actual, [{"Remarks": "用户新规则", "OutboundTag": "block"}, *rules])
                self.assertEqual(db.execute("SELECT IndexId FROM ProfileItem").fetchall(), [("fixture",)])

    def test_emergency_restore_can_clear_system_rules_after_database_error(self):
        with patch.object(direct, "disable", side_effect=PermissionError("fixture DB denied")):
            with patch.object(tunnel_guard, "_worker", return_value={"mode": "off"}) as worker:
                actual = tunnel_guard.change("tun-restore")
        self.assertEqual(actual["mode"], "off")
        self.assertEqual(actual["domesticRestoreWarning"], "fixture DB denied")
        worker.assert_called_once_with("global-restore")
