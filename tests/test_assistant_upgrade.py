import json
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import oneclick
import diagnostics
import domestic_direct
import residential
import tunnel_guard


def route_db(active_id, rules):
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.execute("""CREATE TABLE RoutingItem (
        Id TEXT PRIMARY KEY, Remarks TEXT, Url TEXT, RuleSet TEXT, RuleNum INTEGER,
        Enabled INTEGER, Locked INTEGER, DomainStrategy TEXT, Sort INTEGER, IsActive INTEGER
    )""")
    db.execute("INSERT INTO RoutingItem VALUES (?, 'User', '', ?, ?, 1, 0, 'AsIs', 1, 1)",
               (active_id, json.dumps(rules), len(rules)))
    return db


def package_rules():
    return json.loads((oneclick.HERE / "routing.json").read_bytes())


def active_rules(db):
    return json.loads(db.execute("SELECT RuleSet FROM RoutingItem WHERE IsActive = 1").fetchone()[0])


class ClientCompatibilityTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.exe = self.root / "v2rayN.exe"
        (self.root / "guiConfigs").mkdir()
        db_path = self.root / "guiConfigs" / "guiNDB.db"
        with closing(route_db("original", [])) as source, closing(sqlite3.connect(db_path)) as db:
            source.commit()
            source.backup(db)
            db.executescript("""
                CREATE TABLE ProfileItem (
                    IndexId PRIMARY KEY, ConfigType, CoreType, Remarks, Subid, ProtoExtra, IsSub, Address, Port
                );
                CREATE TABLE SubItem (Id PRIMARY KEY, PrevProfile, NextProfile);
            """)

    def test_other_or_unknown_versions_reach_normal_write_operations(self):
        receipt = self.root / "result.json"
        receipt.with_name("targets.json").write_text('{"address":"proxy.example"}', encoding="utf-8")
        for version in ("7.26.0.0", "未知"):
            with (
                self.subTest(version=version),
                patch.object(oneclick, "current_app", return_value=(self.exe, 1)),
                patch.object(oneclick, "client_version", return_value=version),
                patch.object(oneclick, "process_is_elevated", return_value=True),
                patch.object(domestic_direct, "read_state", return_value=None),
                patch.object(oneclick, "apply", return_value="route") as apply,
                patch.object(oneclick, "update_now", return_value="updated") as update,
                patch.object(residential, "add_to_v2rayn", return_value="added") as add,
            ):
                for mode in ("install", "restore"):
                    self.assertEqual(oneclick.run_action(mode, False), (True, "route"))
                    apply.assert_called_with(mode)
                self.assertEqual(oneclick.run_action("update", False), (True, "updated"))
                update.assert_called_once()
                self.assertEqual(oneclick.run_action("residential", False, receipt), (True, "added"))
                add.assert_called_once_with(self.exe, {"address": "proxy.example"})

    def test_diagnostics_uses_schema_and_core_to_enable_writing(self):
        db_path = self.root / "guiConfigs" / "guiNDB.db"
        runtime = self.root / "binConfigs"
        runtime.mkdir()
        (runtime / "config.json").write_text("{}", encoding="utf-8")
        executable = diagnostics.xray(self.root)
        executable.parent.mkdir(parents=True)
        executable.touch()
        with (
            patch.object(oneclick, "current_app", return_value=(self.exe, 1)),
            patch.object(oneclick, "client_version", return_value="9.0.0.0"),
            patch.object(diagnostics, "local_socket", return_value=("127.0.0.1", 10808, "socks")),
            patch.object(diagnostics.socket, "create_connection", return_value=MagicMock()),
            patch.object(diagnostics.network_checks, "windows_proxy"),
            patch.object(oneclick, "outbound_path", return_value=[("vmess", "proxy.example", 443)]),
        ):
            report, can_apply, _, _, can_update = diagnostics.inspect_base()
            self.assertTrue(can_apply, report["本地代理"])
            self.assertTrue(can_update)
            with closing(sqlite3.connect(db_path)) as db, db:
                db.execute("DROP TABLE SubItem")
            report, can_apply, _, _, can_update = diagnostics.inspect_base()
            self.assertFalse(can_apply)
            self.assertFalse(can_update)
            self.assertIn("配置库结构", report["本地代理"][1])
            with (
                patch.object(oneclick, "process_is_elevated", return_value=True),
                patch.object(oneclick, "apply") as apply,
            ):
                with self.assertRaisesRegex(ValueError, "配置库结构"):
                    oneclick.run_action("install", False)
                apply.assert_not_called()

    def test_domestic_direct_reaches_tun_checks_on_other_versions(self):
        with (
            patch.object(oneclick, "current_app", return_value=(self.exe, 1)),
            patch.object(oneclick, "client_version", return_value="7.26.0.0"),
            patch.object(domestic_direct, "read_state", return_value=None),
            patch.object(diagnostics, "active_runtime", return_value=(self.root, {})),
            patch.object(diagnostics, "active_rule_set", return_value=True),
            patch.object(tunnel_guard, "verified_interface", side_effect=ValueError("TUN fixture")) as verify,
        ):
            with self.assertRaisesRegex(ValueError, "TUN fixture"):
                domestic_direct.enable()
        verify.assert_called_once_with({}, root=self.root, sidecar_paths=[])


class RuleMergeTests(unittest.TestCase):
    def test_lan_entries_and_migration(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
                oneclick, "service_domains_file", return_value=Path(directory) / "extra.json"):
            oneclick.service_domains_file().write_text('{"claude":["full:ai.demo.cn"]}')
            for item in ("domain:demo.cn", "domain:claude.ai", "mail.google.com", "domain:com.cn",
                         "api.anthropic.com", "domain:cn", "*.foo.com", "10.2.3.4", "https://portal.foo.com"):
                with self.subTest(item=item), self.assertRaises(ValueError):
                    oneclick.save_lan_entries([item], [])
            self.assertEqual(oneclick.save_lan_entries(["WIKI.demo.net.", "wiki.demo.net", "domain:corp.demo.net"], []), 2)
            with self.assertRaises(ValueError):
                oneclick.save_lan_entries([], [])
            defaults = [{"Network": "tcp,udp"}, {"Ip": ["0.0.0.0/0"]}, {"Domain": ["regexp:.*"]}]
            original = [dict(d, OutboundTag="proxy", Remarks="Inherited") for d in defaults]
            original.insert(0, {"Remarks": oneclick.CLAUDE_RULE, "Domain": ["domain:demo.cn"], "OutboundTag": "direct"})
            with route_db("original", original) as db:
                self.addCleanup(db.close)
                for attempt in range(2):
                    oneclick.install_route(db, oneclick.routing_rules())
                    rules = active_rules(db)
                    titles = [r.get("remarks", r.get("Remarks")) for r in rules]
                    self.assertLess(titles.index("Perfect Rules · China domain"), titles.index("Inherited"))
                    self.assertLess(titles.index("LAN domain · direct"), titles.index("Inherited"))
                    self.assertTrue(all(titles.index(s) < titles.index("LAN domain · direct") for s in oneclick.SERVICE_RULES))
                    self.assertEqual(rules[titles.index(oneclick.CLAUDE_RULE)]["outboundTag"], oneclick.FIXED)
                    lan, = [r for r in rules if r.get("remarks") == "LAN domain · direct"]
                    self.assertEqual("full:wiki.demo.net" in lan["domain"], not attempt)
                    oneclick.save_lan_entries([], oneclick.lan_entries())

    def test_reapply_from_unified_profile_restores_domestic_direct_and_google_proxy(self):
        domestic_names = ("Perfect Rules · China domain", "Perfect Rules · China IP", "AgentRoute · CN IP")
        google_name = "Google services · current proxy"
        web_group = {google_name, "AgentRoute · direct", "AgentRoute · reject", "Microsoft Store · content"}
        custom = {"Id": "fixture", "Remarks": "Custom LAN", "Domain": ["full:internal.example"], "OutboundTag": "direct"}
        with route_db("original", []) as db:
            self.addCleanup(db.close)
            old = [rule for rule in package_rules() if rule.get("remarks") not in web_group]
            for rule in old:
                if rule.get("remarks") in domestic_names:
                    rule["enabled"] = False
            old.insert(0, custom)
            db.execute("UPDATE RoutingItem SET Id=?, RuleSet=? WHERE IsActive=1", (oneclick.ROUTE_ID, json.dumps(old)))
            oneclick.install_route(db, package_rules())
            updated = active_rules(db)
            self.assertIn(custom, updated)
            oneclick.install_route(db, package_rules())
            self.assertEqual([oneclick.route_signature(rule) for rule in updated],
                             [oneclick.route_signature(rule) for rule in active_rules(db)])
        with route_db("original", []) as db:
            self.addCleanup(db.close)
            oneclick.install_route(db, package_rules())
            installed = active_rules(db)
        for rules in (updated, installed):
            with self.subTest(count=len(rules)):
                names = [rule.get("remarks") for rule in rules]
                for name in web_group:
                    self.assertEqual(names.count(name), 1)
                fallback = rules[names.index("Default proxy · application traffic")]
                self.assertEqual(oneclick.route_signature(fallback), ("proxy", "", "tcp,udp", (), ()))
                google = rules[names.index(google_name)]
                self.assertEqual(google["outboundTag"], "proxy")
                self.assertTrue({"domain:google.com", "domain:gstatic.com", "domain:gmail.com"} <= set(google["domain"]))
                self.assertLess(names.index(oneclick.CLAUDE_RULE), names.index(google_name))
                self.assertLess(names.index(google_name), names.index("Perfect Rules · China domain"))
                self.assertEqual(rules[names.index("Perfect Rules · AI")]["outboundTag"], "proxy")
                for name in domestic_names:
                    self.assertIs(rules[names.index(name)]["enabled"], True)

    def test_local_domain_additions_and_recent_rejections(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            additions = root / "service-domains.json"
            access = root / "access.log"
            additions.write_text('{"gpt":["full:NEW.Login.example"],"claude":["domain:claude.ai"]}', encoding="utf-8")
            access.write_text(
                "from 127.0.0.1 accepted tcp:blocked.example:443 [socks2 -> block]\n"
                "from 127.0.0.1 accepted tcp:new.login.example:443 [socks2 -> block]\n"
                "from 127.0.0.1 accepted udp:rtc.example:443 [socks2 -> block]\n"
                "from 127.0.0.1 accepted tcp:valid.example:443 [socks -> proxy]\n", encoding="utf-8")
            config = {"log": {"access": str(access)}, "outbounds": [{"tag": "block", "protocol": "blackhole"}]}
            with (patch.object(oneclick, "service_domains_file", return_value=additions),
                  patch.object(diagnostics, "active_runtime", return_value=(root, config))):
                self.assertEqual(diagnostics.package_domains().count("domain:claude.ai"), 1)
                self.assertIn("full:new.login.example", diagnostics.package_domains(openai=True))
                self.assertEqual(diagnostics.recent_rejected_domains(desktop_only=True)[1], ("blocked.example",))
                additions.write_text('{"gpt":["domain:0.0.0.0"]}', encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "域名"):
                    diagnostics.package_domains()

    def test_first_install_preserves_private_exception_and_fixed_rules(self):
        exception = {"Id": "user", "Domain": ["full:internal.example", "domain:chatgpt.com"], "OutboundTag": "direct"}
        with route_db("original", [exception]) as db:
            self.addCleanup(db.close)
            self.assertEqual(oneclick.install_route(db, package_rules()), "original")
            rules = active_rules(db)
            self.assertIn(exception, rules)
            self.assertEqual(db.execute("SELECT RuleSet FROM RoutingItem WHERE Id='original'").fetchone()[0],
                             json.dumps([exception]))
        names = [rule.get("remarks") for rule in rules]
        claude_rule = rules[names.index(oneclick.CLAUDE_RULE)]
        self.assertEqual(claude_rule["outboundTag"], oneclick.FIXED)
        self.assertTrue({"full:http-intake.logs.us5.datadoghq.com",
                         "full:browser-intake-us5-datadoghq.com"} <= set(claude_rule["domain"]))
        openai_rule = rules[names.index(oneclick.OPENAI_RULE)]
        self.assertEqual(openai_rule["outboundTag"], oneclick.FIXED)
        self.assertTrue({"full:o207216.ingest.sentry.io", "full:o33249.ingest.sentry.io",
                         "full:rum.browser-intake-datadoghq.com"} <= set(openai_rule["domain"]))
        self.assertLess(names.index(oneclick.CLAUDE_RULE), rules.index(exception))
        self.assertLess(names.index(oneclick.OPENAI_RULE), rules.index(exception))
        self.assertLess(names.index("WebRTC Guard · STUN/TURN ports"), names.index(oneclick.CLAUDE_RULE))
        self.assertLess(names.index("Perfect Rules · China IP"), names.index("Default proxy · application traffic"))
        self.assertFalse(any("34.8.0.0/16" in rule.get("ip", []) for rule in rules))

    def test_reapply_upgrades_existing_profile_without_duplicates_or_losing_edits(self):
        new_groups = oneclick.SERVICE_RULES - {oneclick.CLAUDE_RULE, oneclick.OPENAI_RULE}
        old = [rule for rule in package_rules() if not rule.get("remarks", "").startswith("Perfect Rules · ")
               and rule.get("remarks") not in new_groups]
        exception = {"Id": "new", "Domain": ["full:lan.example"], "OutboundTag": "direct"}
        old.insert(2, exception)
        new_host = "full:http-intake.logs.us5.datadoghq.com"
        old_claude = next(rule for rule in old if rule.get("remarks") == oneclick.CLAUDE_RULE)
        old_claude["domain"].remove(new_host)
        default = next(rule for rule in old if rule.get("remarks") == "Existing preference · block UDP/443")
        default["enabled"] = False
        with route_db(oneclick.ROUTE_ID, old) as db:
            self.addCleanup(db.close)
            for _ in range(2):
                self.assertIsNone(oneclick.install_route(db, package_rules()))
            rules = active_rules(db)
        self.assertIn(exception, rules)
        self.assertIn(default, rules)
        for title in new_groups:
            added, = (rule for rule in rules if rule.get("remarks") == title)
            self.assertEqual(added["outboundTag"], oneclick.FIXED)
            self.assertLess(rules.index(added), rules.index(exception))
        claude, = (rule for rule in rules if rule.get("remarks") == oneclick.CLAUDE_RULE)
        self.assertEqual(claude["domain"].count(new_host), 1)
        self.assertEqual(claude["outboundTag"], oneclick.FIXED)
        perfect = [rule for rule in rules if rule.get("remarks", "").startswith("Perfect Rules · ")]
        self.assertEqual(len(perfect), 5)
        self.assertTrue(all(rule["enabled"] is True for rule in perfect))

    def test_reapply_from_global_keeps_saved_agentroute_exceptions(self):
        with route_db("global", []) as db:
            self.addCleanup(db.close)
            oneclick.install_route(db, package_rules())
            saved = active_rules(db)
            custom = {"Id": "custom", "Domain": ["full:personal.example"], "OutboundTag": "direct"}
            saved.insert(2, custom)
            db.execute("UPDATE RoutingItem SET RuleSet=? WHERE Id=?", (json.dumps(saved), oneclick.ROUTE_ID))
            db.execute("UPDATE RoutingItem SET IsActive=(Id='global')")
            self.assertEqual(oneclick.install_route(db, package_rules()), "global")
            self.assertIn(custom, active_rules(db))
            self.assertEqual(db.execute("SELECT RuleSet FROM RoutingItem WHERE Id='global'").fetchone()[0], "[]")

    def test_rollback_restores_original_active_route_and_stops_update_task(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("guiConfigs", "binConfigs", "agentroute"):
                (root / name).mkdir()
            (root / "guiConfigs" / "guiNConfig.json").write_text('{"IndexId": "chosen-node"}', encoding="utf-8")
            runtime = root / "binConfigs" / "config.json"
            runtime.write_text("{}", encoding="utf-8")
            (root / "agentroute" / "restore-route.txt").write_text("original", encoding="ascii")
            exception = {"Id": "user", "Domain": ["full:local.example"], "OutboundTag": "direct"}
            with route_db("original", [exception]) as db:
                self.addCleanup(db.close)
                oneclick.install_route(db, package_rules())
                with sqlite3.connect(root / "guiConfigs" / "guiNDB.db") as file:
                    db.commit()
                    db.backup(file)
                file.close()
            exe = root / "v2rayN.exe"
            with (patch.object(oneclick, "current_app", return_value=(exe, 1)),
                  patch.object(oneclick, "native_reload") as reload,
                  patch.object(oneclick, "wait_for_config") as validate,
                  patch.object(oneclick, "disable_rule_updates") as task):
                self.assertEqual(oneclick.apply("restore"), "")
                reload.assert_called_once_with(exe, 1)
                validate.assert_called_once_with(runtime, runtime.stat().st_mtime_ns, False, None)
                task.assert_called_once_with(root, root / "agentroute")
            with sqlite3.connect(root / "guiConfigs" / "guiNDB.db") as file:
                self.assertEqual(active_rules(file), [exception])
            file.close()
