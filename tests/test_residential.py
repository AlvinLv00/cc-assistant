from base64 import urlsafe_b64decode
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import time
import tkinter as tk
from tkinter import ttk
import unittest
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

import diagnostics
import oneclick
import residential
import tools_ui


class ResidentialSetupTests(unittest.TestCase):
    def setUp(self):
        self.input = {"address": "1.1.1.1", "port": "1080", "user": "user", "password": "pass:@+",
                      "name": "测试家宽", "chain": False}

    def test_import_link_round_trips_credentials_and_ipv6(self):
        link = residential.share_link({**self.input, "address": "[2606:4700::1111]"})
        parts = urlsplit(link)
        self.assertEqual((parts.scheme, parts.hostname, parts.port), ("socks", "2606:4700::1111", 1080))
        self.assertEqual(urlsafe_b64decode(parts.username + "==="), b"user:pass:@+")
        anonymous = residential.share_link({**self.input, "user": "", "password": "", "chain": True})
        self.assertIsNone(urlsplit(anonymous).username)
        self.assertEqual(residential.share_link({**self.input, "chain": True}), residential.share_link(self.input))
        for changes in ({"port": "65536"}, {"address": "https://proxy.example"}, {"password": ""}):
            with self.assertRaises(ValueError):
                residential.validate({**self.input, **changes})

    def test_subscription_front_adds_one_node_and_reuses_its_group(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            gui = root / "guiConfigs"
            gui.mkdir()
            runtime = root / "binConfigs"
            runtime.mkdir()
            client = root / "v2rayN.exe"
            (gui / "guiNConfig.json").write_text('{"IndexId":"front"}', encoding="utf-8")
            (runtime / "config.json").write_text(json.dumps({"outbounds": [{
                "tag": "proxy", "protocol": "vmess",
                "settings": {"vnext": [{"address": "front.example", "port": 443}]},
            }]}), encoding="utf-8")
            with closing(sqlite3.connect(gui / "guiNDB.db", isolation_level=None)) as db:
                db.row_factory = sqlite3.Row
                db.execute("CREATE TABLE ProfileItem (IndexId TEXT PRIMARY KEY, ConfigType, CoreType, ConfigVersion, "
                           "Remarks, Address, Port, Subid, IsSub, Username, Password, Network, StreamSecurity, ProtoExtra)")
                db.execute("CREATE TABLE SubItem (Id TEXT PRIMARY KEY, Remarks, PrevProfile, NextProfile, "
                           "Url, MoreUrl, Enabled, Sort, Filter, AutoUpdateInterval, PreSocksPort, CustomCoreType)")
                db.execute("INSERT INTO SubItem (Id, Remarks, Url, Sort) VALUES ('keep','家宽 · Front','https://example.org/sub',2)")
                db.execute("INSERT INTO ProfileItem (IndexId, ConfigType, Remarks, Address, Port, Subid) "
                           "VALUES ('front',1,'Front','front.example',443,'keep')")
                spec = {**self.input, "mode": "subscription"}
                db.execute("INSERT INTO ProfileItem (IndexId, Remarks) VALUES ('duplicate','Front')")
                with patch.object(diagnostics, "probe_route_ip") as probe:
                    with self.assertRaisesRegex(ValueError, "别名"):
                        residential.add_to_v2rayn(client, spec)
                    probe.assert_not_called()
                db.execute("DELETE FROM ProfileItem WHERE IndexId='duplicate'")
                with patch.object(diagnostics, "probe_route_ip", side_effect=RuntimeError("连接超时")):
                    with self.assertRaisesRegex(RuntimeError, "预检未通过"):
                        residential.add_to_v2rayn(client, spec)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM SubItem").fetchone()[0], 1)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM ProfileItem").fetchone()[0], 1)
                with patch.object(diagnostics, "probe_route_ip") as probe:
                    message = residential.add_to_v2rayn(client, spec)
                    outbound = probe.call_args.args[1]["outbounds"][0]
                    self.assertEqual(outbound["streamSettings"]["sockopt"]["dialerProxy"], "proxy")
                    probe.reset_mock()
                    self.assertIn("已找到相同节点", residential.add_to_v2rayn(client, spec))
                    probe.assert_not_called()
                node, = db.execute("SELECT * FROM ProfileItem WHERE IndexId <> 'front'").fetchall()
                group = db.execute("SELECT * FROM SubItem WHERE Id=?", (node["Subid"],)).fetchone()
                self.assertEqual((node["ConfigType"], node["IsSub"], group["PrevProfile"], group["Url"], group["Enabled"]),
                                 (4, 0, "Front", "", 0))
                self.assertIn(group["Remarks"], message)
                self.assertIn("输入节点名后按回车", message)
                self.assertIn("点「确定」并关闭设置", message)
                self.assertEqual(db.execute("SELECT Url FROM SubItem WHERE Id='keep'").fetchone()[0],
                                 "https://example.org/sub")
                expected = (("vmess", "front.example", 443), ("socks", self.input["address"], 1080))
                self.assertEqual([hop["IndexId"] for hop in oneclick.resolve_hops(db, node["IndexId"], expected)],
                                 ["front", node["IndexId"]])
                with patch.object(diagnostics, "probe_route_ip"):
                    residential.add_to_v2rayn(client, {**spec, "address": "8.8.8.8"})
                self.assertEqual(db.execute("SELECT COUNT(*) FROM ProfileItem WHERE Subid=?", (group["Id"],)).fetchone()[0], 2)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM SubItem").fetchone()[0], 2)
                self.assertEqual((gui / "guiNConfig.json").read_text(encoding="utf-8"), '{"IndexId":"front"}')

    def test_preflight_and_database_backup_preserve_existing_route_and_nodes(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            gui = root / "guiConfigs"
            gui.mkdir()
            client = root / "v2rayN.exe"
            db_path = gui / "guiNDB.db"
            with closing(sqlite3.connect(db_path, isolation_level=None)) as db:
                db.execute("CREATE TABLE ProfileItem (IndexId TEXT PRIMARY KEY, ConfigType, CoreType, ConfigVersion, "
                           "Remarks, Address, Port, Subid, IsSub, Username, Password, Network, StreamSecurity, ProtoExtra)")
                db.execute("CREATE TABLE RoutingItem (Id TEXT PRIMARY KEY, IsActive INTEGER)")
                db.execute("CREATE TABLE SubItem (Id TEXT PRIMARY KEY, Remarks, PrevProfile, NextProfile)")
                db.execute("INSERT INTO RoutingItem VALUES ('existing', 1)")
                db.execute("INSERT INTO ProfileItem (IndexId, Remarks, Subid) VALUES ('existing', 'Old', 'keep')")
                with patch.object(diagnostics, "probe_route_ip") as probe:
                    with self.assertRaisesRegex(ValueError, "独立 SOCKS5"):
                        residential.add_to_v2rayn(client, {**self.input, "chain": True})
                    probe.assert_not_called()
                with patch.object(diagnostics, "probe_route_ip", side_effect=RuntimeError("连接超时（28）")):
                    with self.assertRaisesRegex(RuntimeError, "预检未通过.*独立 SOCKS5.*连接超时"):
                        residential.add_to_v2rayn(client, self.input)
                self.assertEqual(db.execute("SELECT Count(*) FROM ProfileItem").fetchone(), (1,))

                with patch.object(diagnostics, "probe_route_ip") as probe:
                    message = residential.add_to_v2rayn(client, self.input)
                    self.assertIn("已实测并添加", message)
                    outbound = probe.call_args.args[1]["outbounds"][0]
                    self.assertEqual(outbound["settings"]["servers"][0]["users"], [{"user": "user", "pass": "pass:@+"}])
                    self.assertNotIn("proxySettings", outbound)
                self.assertEqual(db.execute("SELECT Subid FROM ProfileItem WHERE IndexId='existing'").fetchone(), ("keep",))
                self.assertEqual(db.execute("SELECT Id FROM RoutingItem WHERE IsActive=1").fetchone(), ("existing",))
                saved, = (root / "agentroute").glob("backup-residential-*/guiNDB.db")
                with closing(sqlite3.connect(saved)) as snapshot:
                    self.assertEqual(snapshot.execute("SELECT Count(*) FROM ProfileItem").fetchone(), (1,))

                with patch.object(diagnostics, "probe_route_ip") as probe:
                    repeat = residential.add_to_v2rayn(client, self.input)
                    probe.assert_not_called()
                self.assertIn("未分组", repeat)
                self.assertIn("所有", repeat)
                self.assertIn("清空筛选", repeat)
                self.assertEqual(db.execute("SELECT Count(*) FROM ProfileItem").fetchone(), (2,))
                with patch.object(diagnostics, "probe_route_ip"):
                    renamed = residential.add_to_v2rayn(client, {**self.input, "address": "8.8.8.8"})
                self.assertIn("测试家宽 (2)", renamed)
                self.assertIn((self.input["name"],), db.execute("SELECT Remarks FROM ProfileItem").fetchall())

                db.execute("INSERT INTO SubItem VALUES ('manual', '个人分组', '', '')")
                db.execute("INSERT INTO SubItem VALUES ('with-front', '前置分组', 'Front', '')")
                for node_id, label, group in (("clipboard", "剪贴板副本", "manual"), ("in-chain", "链式出口", "with-front")):
                    db.execute("INSERT INTO ProfileItem (IndexId, ConfigType, Remarks, Address, Port, Subid, Username, Password) "
                               "VALUES (?,4,?,?,?,?,?,?)", (node_id, label, self.input["address"], 1080, group,
                                                           self.input["user"], self.input["password"]))
                self.assertEqual(residential.find_standalone(client, self.input),
                                 [(self.input["name"], "未分组"), ("剪贴板副本", "个人分组")])

                (root / "binConfigs").mkdir()
                (gui / "guiNConfig.json").write_text('{"IndexId":"existing"}', encoding="utf-8")
                (root / "binConfigs/config.json").write_text(json.dumps({"outbounds": [{"tag": "proxy"}]}), encoding="utf-8")
                db.row_factory = sqlite3.Row
                front = db.execute("SELECT * FROM ProfileItem WHERE IndexId='existing'").fetchone()
                with (patch.object(diagnostics, "probe_route_ip") as probe,
                      patch.object(oneclick, "outbound_path", return_value=(("vmess", "front.example", 443),)),
                      patch.object(oneclick, "resolve_hops", return_value=[front])):
                    residential.add_to_v2rayn(client, {**self.input, "name": "测试链路", "chain": True})
                    routes = probe.call_args.args[1]["outbounds"]
                    self.assertNotIn("proxySettings", routes[0])
                    self.assertEqual(routes[0]["streamSettings"]["sockopt"]["dialerProxy"], "proxy")
                chain = db.execute("SELECT ConfigType, ProtoExtra FROM ProfileItem WHERE Remarks='测试链路'").fetchone()
                self.assertEqual(chain[0], oneclick.CHAIN_TYPE)
                children = json.loads(chain[1])["ChildItems"].split(",")
                self.assertEqual(len(children), 2)
                self.assertNotIn("existing", children)
                self.assertEqual(len(residential.find_standalone(client, self.input)), 2)

    def test_copy_works_after_failed_chain_preflight_and_keeps_form(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)

        def descendants(widget):
            return [child for item in widget.winfo_children() for child in (item, *descendants(item))]

        def preflight(_spec, feedback):
            feedback.configure(text="模拟前置缺少配置")
            return True

        add = Mock(side_effect=preflight)
        tools_ui.residential_form(root, add)
        dialog = next(item for item in root.winfo_children() if isinstance(item, tk.Toplevel))
        controls = descendants(dialog)
        entries = [item for item in controls if isinstance(item, ttk.Entry)]
        for item, name in zip(entries, ("address", "port", "user", "password", "name"), strict=True):
            item.insert(0, self.input[name])
        buttons = {item.cget("text"): item for item in controls if isinstance(item, ttk.Button)}
        radios = {item.cget("text"): item for item in controls if isinstance(item, ttk.Radiobutton)}
        self.assertTrue(radios["独立 SOCKS5"].instate(["selected"]))
        radios["用当前 v2rayN 线路作前置"].invoke()
        buttons["检测并添加到 v2rayN"].invoke()
        self.assertTrue(add.call_args.args[0]["chain"])
        radios["订阅分组前置"].invoke()
        buttons["检测并添加到 v2rayN"].invoke()
        self.assertEqual(add.call_args.args[0]["mode"], "subscription")
        self.assertEqual(entries[3].get(), self.input["password"])
        with patch.object(dialog, "clipboard_clear"), patch.object(dialog, "clipboard_append") as copy:
            buttons["复制独立 SOCKS5 链接"].invoke()
            copy.assert_called_once_with(residential.share_link(self.input))

    def test_copy_checks_existing_profile_before_writing_clipboard(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        lookup = Mock(return_value=[("原有家宽", "未分组")])
        tools_ui.residential_form(root, Mock(), lookup)
        dialog = next(item for item in root.winfo_children() if isinstance(item, tk.Toplevel))

        def descendants(widget):
            return [child for item in widget.winfo_children() for child in (item, *descendants(item))]

        controls = descendants(dialog)
        fields = ("address", "port", "user", "password", "name")
        entries = [item for item in controls if isinstance(item, ttk.Entry)]
        for item, field in zip(entries, fields, strict=True):
            item.insert(0, self.input[field])
        button = next(item for item in controls if isinstance(item, ttk.Button)
                      and item.cget("text") == "复制独立 SOCKS5 链接")
        labels = [item for item in controls if isinstance(item, ttk.Label)]
        with patch.object(dialog, "clipboard_clear") as clear, patch.object(dialog, "clipboard_append") as copy:
            button.invoke()
            until = time.monotonic() + 2
            while button.instate(["disabled"]) and time.monotonic() < until:
                root.update()
                time.sleep(.02)
            clear.assert_not_called()
            copy.assert_not_called()
            lookup.assert_called_once()
            self.assertTrue(any("原有家宽" in label.cget("text") and "本次未复制" in label.cget("text") for label in labels))
