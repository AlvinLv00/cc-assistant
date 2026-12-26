import hashlib
import io
import json
import tkinter as tk
from tkinter import ttk
import os
from pathlib import Path
from queue import Queue
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

import app_updates as updates
import assistant_dialogs
import diagnostics as d
import health_report as health
import local_records as records
import oneclick as o
import panel
import reset_assistant
import route_review
import tunnel_guard


class WindowsImprovements(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.enterContext(patch.object(o, "settings_directory", return_value=self.root))

    def test_saved_profiles_encrypted_add_select_and_delete(self):
        spec = dict(address="home.example", port=1337, user="test", password="fake-private-credential",
                    name="test", mode="subscription")
        records.store_profile("test", spec, "2020-01-01")
        records.store_profile("two", dict(spec, mode="chain"))
        self.assertEqual(records.expiring(), ["test"])
        self.assertEqual(records.profiles()["two"]["node"]["mode"], "chain")
        self.assertNotIn(b"fake-private", (self.root / "local-records.db").read_bytes())
        with self.assertRaises(ValueError):
            records.store_profile("test", spec, "2026-13-31")
        records.store_profile("test")
        self.assertEqual(list(records.profiles()), ["two"])

    def test_residential_worker_receives_encrypted_settings(self):
        spec = {"name":"demo", "password":"fake-private-credential"}
        def worker(args, **kw):
            receipt = Path(args[-1])
            self.assertFalse(receipt.with_name("targets.json").exists())
            encrypted = receipt.with_name("targets.dpapi").read_bytes()
            self.assertNotIn(b"fake-private", encrypted)
            self.assertEqual(json.loads(records.crypt(encrypted, True)), spec)
            receipt.write_text('{"ok":true,"message":"done"}',encoding="utf-8")
            return Mock(returncode=0)
        with patch.object(d.subprocess, "run", side_effect=worker):
            self.assertEqual(d.run_change("residential",spec),"done")

    def test_secondary_windows_and_stale_result(self):
        window = tk.Tk()
        self.addCleanup(window.destroy)
        app = panel.Panel(window, autostart=False)
        errors = []
        window.report_callback_exception = lambda *args: errors.append(args)
        def walk(widget):
            for child in widget.winfo_children():
                yield child
                yield from walk(child)
        def synchronous(kind, context, action):
            app.results.put((kind,(context,action()),None))
            app.consume()
        with (patch.object(app, "auxiliary", side_effect=synchronous),
              patch.object(health, "diagnose", return_value="fixture"),
              patch.object(route_review, "preview", return_value=("preview","token")),
              patch.object(updates, "releases", return_value=[updates.Release("1.0.1","notes","", "a"*64, 5)]),
              patch.object(app,"change") as change):
            for show, expected in ((assistant_dialogs.diagnostic,"导出脱敏报告"), (assistant_dialogs.history,"清空历史"),
                                   (assistant_dialogs.updates,"下载所选版本并校验"), (assistant_dialogs.preview,"确认下发")):
                show(app)
                window.update_idletasks()
                dialog = next(item for item in window.winfo_children() if isinstance(item,tk.Toplevel))
                button = next(item for item in walk(dialog) if isinstance(item,ttk.Button) and item["text"] == expected)
                if expected == "确认下发":
                    app.route_generation += 1
                    button.invoke()
                    change.assert_not_called()
                dialog.destroy()
            self.assertFalse(errors)

    def test_rollback_reloads_invalid_snapshot_then_reinstates_original(self):
        for name in ("guiConfigs","binConfigs"):
            (self.root/name).mkdir()
        path = self.root/"binConfigs/config.json"
        path.write_text("{}")
        db = sqlite3.connect(self.root/"guiConfigs/guiNDB.db")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE RoutingItem(Id,IsActive,RuleSet,RuleNum)")
        db.execute("INSERT INTO RoutingItem VALUES (?,1,'[]',0)",(o.ROUTE_ID,))
        db.commit()
        route_review.checkpoint(self.root,'[{}]','[]')
        def reload(*_):
            stamp = path.stat().st_mtime_ns + 1000000000
            os.utime(path,ns=(stamp, stamp))
        with (patch.object(d,"active_runtime",return_value=(self.root,{})),
              patch.object(d,"fixed_route",return_value="test"),
              patch.object(d,"route_identity",return_value=["fixed"]),
              patch.object(o,"native_reload",side_effect=reload) as restart,
              patch.object(o,"listener_ready",return_value=False)):
            _, token = route_review.review_snapshot()
            with self.assertRaisesRegex(RuntimeError,"快照"):
                route_review.restore(self.root/"client.exe",1,token)
            self.assertEqual(restart.call_count,2)
            self.assertEqual(route_review.active(db),(o.ROUTE_ID,'[]'))

    def test_mask_same_network_change_manual_expiry_and_clear(self):
        records.record({"当前":"1.1.1.10"}, now=time.time()-8*86400)
        self.assertEqual(records.history(), "")
        self.assertFalse(records.record({"当前":"1.1.1.11"}))
        self.assertEqual(records.record({"当前":"1.1.1.12"}), ["当前"])
        self.assertFalse(records.record({"当前":"1.1.1.13"}, True))
        self.assertFalse(records.record({"当前":"1.1.1.13"}))
        self.assertEqual(records.history().count("1.1.1.0/24"), 3)
        self.assertNotIn(b"1.1.1.12", (self.root/"local-records.db").read_bytes())
        self.assertEqual(records.history(True), "")

    def test_separate_family_no_false_match(self):
        rows = [("当前与 Claude 固定线路 · IPinfo · 1.1.1.1  (US)", "US", "", True)]
        context = {"浏览器公网 IP": ("已测得", "IPv6 2606:4700:4700::1111")}
        result = health.compare(rows, context, ([], []))
        self.assertIn("一致", result[0])
        self.assertIn("待核验", result[1])
        self.assertNotIn("一致", result[2])
        self.assertFalse(records.exit_ips([("当前线路 · 1.2.3.4", "", "", False)]))

    def test_health_summary_does_not_include_secret_or_path(self):
        secret = "not-for-export"
        summary = health.log_counts("DNS timeout "+secret+"\nTLS handshake timeout\nconnection reset\nabc timeout")
        self.assertNotIn(secret, summary)
        for tag in ["DNS", "TLS", "连接", "超时"]:
            self.assertIn(tag + " 1", summary)
        with patch.dict(os.environ, {"HTTPS_PROXY":"http://user:"+secret+"@example.org:3128"}):
            self.assertNotIn(secret, health.terminal("127.0.0.1", 10808))
        count, detail = health.series(Mock(side_effect=[(20,100), (40,180), RuntimeError(secret)]))
        self.assertEqual(count, 2)
        self.assertNotIn(secret, detail)
        self.assertIn("极差 80", detail)

    def test_unavailable_listener_does_not_fall_back(self):
        with (patch.object(o,"powershell",side_effect=RuntimeError("secret")),
              patch.object(tunnel_guard,"observe",side_effect=RuntimeError("secret")),
              patch.object(d,"active_runtime",return_value=(self.root, {})),
              patch.object(o,"local_socket",return_value=("127.0.0.1",10808,"socks")),
              patch.object(o,"listener_ready",return_value=False),
              patch.object(d,"active_rule_set",return_value=False),
              patch.object(health,"sample") as sample):
            text = health.diagnose()
        self.assertIn("跳过外部",text)
        self.assertNotIn("secret",text)
        sample.assert_not_called()

    def test_explicit_release_origin_digest_no_partial_and_no_overwrite(self):
        content = b"fixture"
        name = "CC.Assistant.1.5.58.exe"
        url = updates.BASE + "v1.5.58/" + name
        asset = dict(name=name, browser_download_url=url, digest="sha256:"+hashlib.sha256(content).hexdigest(),
                     size=len(content))
        release = dict(tag_name="v1.5.58",assets=[asset])
        item = updates.parse(release)
        for mutation in [dict(digest=""),dict(browser_download_url="http://bad.example/"),dict(size=0)]:
            self.assertIsNone(updates.parse(dict(release, assets=[dict(asset, **mutation)])))
        with patch.object(updates,"fetch",return_value=io.BytesIO(b"changed")), self.assertRaises(ValueError):
            updates.download(item)
        self.assertFalse(list(self.root.rglob("*.part")))
        with patch.object(updates,"fetch",return_value=io.BytesIO(content)):
            path = updates.download(item)
            self.assertEqual(updates.download(item),path)
            path.write_bytes(b"other")
            with self.assertRaises(ValueError):
                updates.download(item)
            self.assertEqual(path.read_bytes(), b"other")

    def test_diff_conflicts_and_removals(self):
        first = {"domain":["full:test.example"], "outboundTag":"proxy", "remarks":"First"}
        second = dict(first, outboundTag="missing", remarks="Second")
        diff = route_review.diff([dict(first,remarks="Old")],[first,second],{"proxy"})
        for label in ("新增","移除","冲突","重复","出站待核验"):
            self.assertIn(label,diff)

    def test_preview_ignores_generated_ids_but_invalidates_changed_rules(self):
        def digest(tag, ident):
            raw = json.dumps([{"Id":ident,"outboundTag":tag}])
            return route_review.preview_digest(self.root, {}, ("active","[]"), raw)
        self.assertEqual(digest("direct","a"), digest("direct","b"))
        self.assertNotEqual(digest("direct","a"), digest("proxy","a"))

    def test_scoped_snapshots_reject_client_or_rule_changes(self):
        old, new = '[{"domain":["local.test"]}]', '[]'
        route_review.checkpoint(self.root,old,new)
        self.assertIsNone(route_review.find_snapshot(self.root/"other",new))
        self.assertIsNone(route_review.find_snapshot(self.root,old))
        self.assertEqual(route_review.find_snapshot(self.root,new)["old"],old)
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE RoutingItem(Id,IsActive,RuleSet,RuleNum)")
        db.executemany("INSERT INTO RoutingItem VALUES (?,?,?,?)",[(o.ROUTE_ID,1,new,0),("user",0,"original",1)])
        db.commit()
        with db:
            route_review.swap(db,new,old)
        with self.assertRaises(ValueError), db:
            route_review.swap(db,new,old)
        self.assertEqual(db.execute("SELECT RuleSet FROM RoutingItem WHERE Id='user'").fetchone()[0],"original")

    def test_reset_reports_unknown_and_leftover_separately(self):
        with (patch.object(tunnel_guard,"policy_record",return_value={"mode":"off"}),
              patch.object(reset_assistant.desktop_guard,"status",side_effect=PermissionError()),
              patch.object(reset_assistant.domestic_direct,"read_state",return_value={"active":True}),
              patch.object(d,"active_runtime",side_effect=ValueError())):
            steps = reset_assistant.verify_restored()
        self.assertTrue(steps[0]["ok"])
        self.assertFalse(steps[1]["ok"])
        self.assertFalse(steps[2]["ok"])
        self.assertFalse(steps[3]["ok"])

    def test_resume_is_read_only_and_old_scans_are_invalidated(self):
        view = Mock(interface_changes=None, _last_tick=10, next_protection_check=999,
                    scan_id=5, route_generation=3, results=Queue(), browser=None)
        view.protection = Mock(working=False,polling=False,generation=1)
        view.invalidate_route.side_effect = lambda: panel.Panel.advance_route(view)
        with patch("panel.monotonic",return_value=100):
            panel.Panel.monitor_protection(view)
        view.protection.refresh.assert_called_once()
        view.protection.apply.assert_not_called()
        view.results.put(("scan-managed",(5,{"stale":True}),None))
        panel.Panel.consume(view)
        view.render_routes.assert_not_called()
        self.assertEqual((6,4,2),(view.scan_id,view.route_generation,view.protection.generation))

    def test_changed_runtime_cannot_publish_old_address(self):
        with (patch.object(d,"configured_exit_runtime",side_effect=[(self.root,{},False),None]),
              patch.object(o,"listener_ready",return_value=True),
              patch.object(d,"probe_route_ip",return_value=("当前线路", "1.1.1.1","US",""))):
            with self.assertRaisesRegex(ValueError,"丢弃"):
                d.probe_exits()
