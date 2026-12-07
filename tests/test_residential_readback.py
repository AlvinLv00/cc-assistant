from contextlib import closing, ExitStack
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import tkinter as tk
import unittest
from unittest.mock import patch

import diagnostics
import oneclick
import panel
import residential


TAG = "bound-proxy-" + oneclick.FIXED


def fixture(active_password, bound_password):
    def socks(tag, password):
        return {"protocol": "socks", "tag": tag, "settings": {"servers": [
            {"address": "home.example", "port": 1080, "users": [{"user": "hidden-user", "pass": password}]}]}}

    return {"outbounds": [socks("proxy", active_password), socks(TAG, bound_password)],
            "routing": {"rules": [{"domain": diagnostics.package_domains(openai=gpt), "outboundTag": TAG}
                                  for gpt in (False, True)] +
                                 [{"domain": [f"ext:{oneclick.ASSET}:test"], "outboundTag": "proxy"}]}}


class ResidentialReadbackTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch.object(oneclick, "settings_directory", return_value=self.root / "settings"))
        self.config = fixture("new-secret", "old-secret")

    def reading(self):
        active = diagnostics.route_identity(self.config, "proxy")
        return diagnostics.binding_reading(self.root, self.config, active, True)[1]

    def test_same_address_changed_credentials_pending_and_ordinary_proxy_preserves_binding(self):
        reading = self.reading()
        self.assertIn("SOCKS5 home.example:1080", reading.current)
        self.assertEqual(reading.current, reading.bound)
        self.assertIn("认证", reading.state)
        self.assertTrue(reading.token)
        for value in ("old-secret", "new-secret", "hidden-user"):
            self.assertNotIn(value, repr(reading))
        self.config["outbounds"][0]["protocol"] = "vless"
        reading = self.reading()
        self.assertIn("保留固定 SOCKS5", reading.state)
        self.assertEqual(reading.token, "")
        self.config["routing"]["rules"][1]["outboundTag"] = "proxy"
        self.assertEqual(self.reading().bound, "未共同绑定")

    def test_successful_fixed_probe_saves_only_actual_address_and_local_time(self):
        detail = "IPv4 未测得（超时）\nIPv6 2606:4700:4700::1111"
        with (patch.object(diagnostics, "probe_egress", return_value=("fixture", detail, "", "")) as existing,
              patch.object(diagnostics, "local_probe") as loopback):
            loopback.return_value.__enter__.return_value = (10808, "fixture")
            diagnostics.probe_route_ip(self.root, self.config, "proxy", "当前线路")
            self.assertEqual(self.reading().measured, "暂无记录")
            diagnostics.probe_route_ip(self.root, self.config, TAG, "固定线路")
            self.assertEqual(existing.call_count, 2)
        reading = self.reading()
        self.assertRegex(reading.measured, r"2606:4700:4700::1111 · \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$")
        self.config = fixture("new-secret", "new-secret")
        self.assertIn("此前绑定", self.reading().measured)
        self.assertNotIn(b"old-secret", (self.root / "settings/residential-egress.db").read_bytes())
        self.assertIsNone(residential.measured_address("IPv4 未测得（超时）\nIPv6 未测得"))
        self.assertIsNone(residential.measured_address("192.168.1.3"))

    def test_same_final_socks_different_front_is_pending(self):
        self.config = fixture("same", "same")
        for outbound, tag, front in zip(self.config["outbounds"][:], ("front", "saved-front"),
                                         ("first.example", "second.example"), strict=True):
            outbound["streamSettings"] = {"sockopt": {"dialerProxy": tag}}
            self.config["outbounds"].append({"tag": tag, "protocol": "vless",
                                            "settings": {"vnext": [{"address": front, "port": 443}]}})
        reading = self.reading()
        self.assertIn("home.example:1080", reading.current)
        self.assertIn("前置 VLESS second.example:443", reading.bound)
        self.assertIn("前置 VLESS first.example:443", reading.current)
        self.assertIn("待手动绑定", reading.state)
        self.assertTrue(reading.token)

    def test_exit_history_only_records_current_failure_and_recovery_without_addresses(self):
        window = tk.Tk()
        self.addCleanup(window.destroy)
        app = panel.Panel(window, autostart=False)
        ok = [("固定线路 · IPinfo · 1.1.1.1", "US", "", True)]
        bad = [("固定线路 · https://secret.example", "", "", False)]
        with (patch.object(app.protection, "event") as event, patch.object(app, "notify"),
              patch.object(app, "public_ip")):
            for generation, data in ((-1, bad), (0, ok), (0, bad), (0, bad), (0, ok), (0, ok)):
                app.results.put(("ip", (generation, data), None))
                app.consume()
        self.assertEqual(event.call_count, 2)
        first, second = event.call_args_list
        self.assertIn("本次出口未测得", first.args[0])
        self.assertIn("已恢复", second.args[0])
        for call in (first, second):
            self.assertEqual(call.kwargs, {"source": "出口诊断"})
            self.assertIn("只读", call.args[0])
            self.assertNotIn("1.1.1.1", call.args[0])
            self.assertNotIn("secret", call.args[0])

    def prepare_replacement(self, *, corrupt=(), edit_after_reload=False):
        gui = self.root / "guiConfigs"
        gui.mkdir()
        (gui / "guiNConfig.json").write_text('{"IndexId":"selected"}', encoding="utf-8")
        self.runtime = self.root / "binConfigs/config.json"
        self.runtime.parent.mkdir()
        self.runtime.write_text(json.dumps(self.config), encoding="utf-8")
        self.db = gui / "guiNDB.db"
        with closing(sqlite3.connect(self.db)) as db, db:
            db.executescript("CREATE TABLE RoutingItem(Id PRIMARY KEY, IsActive);"
                             "CREATE TABLE SubItem(Id PRIMARY KEY, PrevProfile, NextProfile);"
                             "CREATE TABLE ProfileItem(IndexId PRIMARY KEY, ConfigType, CoreType, Remarks, Subid, "
                             "IsSub, Address, Port, Password, ProtoExtra);")
            db.execute("INSERT INTO RoutingItem VALUES (?,1)", (oneclick.ROUTE_ID,))
            for key, label, secret in [("selected", "Home", "new-secret"), ("bound", oneclick.FIXED, "old-secret")]:
                db.execute("INSERT INTO ProfileItem VALUES (?,4,2,?,'',0,'home.example',1080,?,'')",
                           (key, label, secret))
        self.reloads = []

        def reload(exe, pid):
            self.reloads.append(pid)
            with closing(sqlite3.connect(self.db)) as db, db:
                if edit_after_reload and len(self.reloads) == 1:
                    db.execute("UPDATE ProfileItem SET Password='external-change' WHERE IndexId='bound'")
                value, = db.execute("SELECT Password FROM ProfileItem WHERE IndexId='bound'").fetchone()
            if len(self.reloads) in corrupt:
                value = "unexpected"
            previous = self.runtime.stat().st_mtime_ns
            self.runtime.write_text(json.dumps(fixture("new-secret", value)), encoding="utf-8")
            os.utime(self.runtime, ns=(previous + 1_000_000, previous + 1_000_000))

        self.stack.enter_context(patch.object(oneclick, "native_reload", side_effect=reload))
        self.stack.enter_context(patch.object(oneclick, "listener_ready", return_value=True))

    def replace(self):
        return oneclick.replace_socks(self.root / "v2rayN.exe", 42, self.reading().token)

    def test_explicit_replacement_requires_current_token_and_reads_generated_rules_and_auth(self):
        self.prepare_replacement()
        with self.assertRaisesRegex(ValueError, "已变化"):
            oneclick.replace_socks(self.root / "v2rayN.exe", 42, "stale")
        self.assertEqual(self.reloads, [])
        self.assertIn("运行配置已核验", self.replace())
        self.assertEqual(self.reloads, [42])
        self.config = diagnostics.read_json(self.runtime)
        self.assertIn("已核验", self.reading().state)
        self.assertFalse(self.reading().token)

    def test_failed_verification_restores_previous_credentials_and_verifies_them(self):
        self.prepare_replacement(corrupt={1})
        with self.assertRaisesRegex(RuntimeError, "已恢复并核验旧绑定"):
            self.replace()
        self.assertEqual(self.reloads, [42, 42])
        self.assertEqual(diagnostics.read_json(self.runtime), self.config)

    def test_failed_rollback_reload_reports_unconfirmed_runtime(self):
        self.prepare_replacement(corrupt={1, 2})
        with self.assertRaisesRegex(RuntimeError, "尚未确认运行配置恢复"):
            self.replace()

    def test_rollback_preserves_concurrent_fixed_profile_edit(self):
        self.prepare_replacement(edit_after_reload=True)
        with self.assertRaisesRegex(RuntimeError, "未能自动恢复"):
            self.replace()
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("SELECT Password FROM ProfileItem WHERE IndexId='bound'").fetchone()[0],
                             "external-change")

    def test_residential_card_action_sends_only_current_token(self):
        window = tk.Tk()
        self.addCleanup(window.destroy)
        app = panel.Panel(window, autostart=False)
        reading = self.reading()
        app.monitor_state = ("ok", "SOCKS", "待手动绑定", reading)
        app.render_binding(reading)
        self.assertEqual(app.residential_replace.winfo_parent(), app.residential_status.winfo_parent())
        self.assertEqual(app.residential_replace.winfo_manager(), "pack")
        for label in ("当前线路", "Claude / GPT 固定", "待手动绑定", "固定出口最近实测"):
            self.assertIn(label, app.residential_status.cget("text"))
        with patch.object(app, "change") as change:
            app.residential_replace.invoke()
            change.assert_called_once_with("replace-socks", reading.token)
        app.render_binding(diagnostics.BindingReading())
        self.assertFalse(app.residential_replace.winfo_manager())
