import json
from threading import Event
import time
import tkinter as tk
from tkinter import ttk
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import diagnostics
import oneclick
import panel


class EnvironmentPagesTests(unittest.TestCase):
    def test_windows_update_confirm_apply_restore_and_external_policy(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        update = panel.windows_update
        with (patch.object(update, "status", return_value=update.Status("未关闭", "", "blue", "disable")) as read,
              patch.object(panel.messagebox, "askyesno", return_value=False) as confirm,
              patch.object(diagnostics, "run_change") as run):
            app = panel.Panel(self.root, autostart=False)
            app.wu_button.invoke()
            run.assert_not_called()
            confirm.return_value = True
            def apply(mode):
                action = "restore" if mode == "windows-update-disable" else "disable"
                read.return_value = update.Status("回读完成", "", "quiet", action)
                return "ok"
            run.side_effect = apply
            app.wu_button.invoke()
            self.wait_for(lambda: app.wu_button.cget("text") == "恢复原设置")
            run.assert_called_once_with("windows-update-disable")
            app.wu_button.invoke()
            self.wait_for(lambda: app.wu_button.cget("text") == "关闭自动更新")
            run.assert_called_with("windows-update-restore")
            read.return_value = update.Status("外部策略", "", "quiet")
            app.read_windows_update()
            self.assertTrue(app.wu_button.instate(["disabled"]))

    def test_claude_review_and_lan_editor(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        app = panel.Panel(self.root, autostart=False)
        with (patch.object(panel.claude_protection, "inspect", return_value={"专用入口": ("已读取", "样本", "good")}),
              patch.object(oneclick, "lan_entries", return_value=[]),
              patch.object(oneclick, "save_lan_entries", return_value=1) as save):
            app.review_button.invoke()
            self.wait_for(lambda: not app.review_pending)
            self.assertEqual(self.badge(app.claude_rows["专用入口"][0], "text").strip()[-3:], "已读取")
            app.advance_route()
            self.assertIn("待核验", self.badge(app.claude_rows["专用入口"][0], "text"))
            app.edit_lan()
            dialog = next(w for w in self.root.winfo_children() if isinstance(w, tk.Toplevel)
                          and w.title() == "公司内网直连")
            def walk(widget):
                yield widget
                for child in widget.winfo_children():
                    yield from walk(child)
            next(w for w in walk(dialog) if isinstance(w, tk.Text)).insert("1.0", "wiki.example.net")
            next(w for w in walk(dialog) if isinstance(w, ttk.Button) and w.cget("text") == "保存清单").invoke()
            save.assert_called_once_with(["wiki.example.net"], [])
            self.assertIn("下发 AgentRoute", app.action_feedback.cget("text"))

    @staticmethod
    def badge(pill, option):
        return pill.itemcget(pill.find_all()[-1], option)

    @staticmethod
    def labels(widget):
        names = [widget.cget("text")] if "text" in widget.keys() else []
        for child in widget.winfo_children():
            names.extend(EnvironmentPagesTests.labels(child))
        return names

    def wait_for(self, predicate):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            self.root.update()
            if predicate():
                return
            time.sleep(.02)
        self.fail("Timed out waiting for the network result to appear")

    def test_store_repair_displays_verified_state_and_rechecks_after_change(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        app = panel.Panel(self.root, autostart=False)
        with (
            patch.object(panel.store_loopback, "status", side_effect=[False, True]),
            patch.object(panel.diagnostics, "run_change", return_value="已允许回环") as change,
            patch("store_repair_ui.messagebox.askyesno", return_value=True),
        ):
            app.open_store_repair()
            repair = app.store_repair
            self.wait_for(lambda: repair.enable.instate(["!disabled"]))
            self.assertTrue(repair.remove.instate(["disabled"]))
            repair.enable.invoke()
            self.wait_for(lambda: repair.remove.instate(["!disabled"]))
            self.assertTrue(repair.enable.instate(["disabled"]))
            self.assertEqual(repair.info.cget("text"), "已允许回环")
            change.assert_called_once_with("store-loopback-enable")

    def test_dedicated_desktop_port_is_managed_from_the_desktop_protection_window(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        app = panel.Panel(self.root, autostart=False)
        with (
            patch.object(app.protection, "refresh"),
            patch.object(app, "scan"),
            patch.object(panel.desktop_controls.DesktopControls, "refresh") as refresh,
            patch.object(diagnostics, "run_change", side_effect=["入口已配置", "入口已恢复"]) as change,
        ):
            app.show_page(panel.ROUTING)
            self.assertNotIn("桌面专用入口", diagnostics.ROWS)
            self.assertNotIn("桌面专用入口", app.rows)
            app.open_desktop_guard()
            desktop = app.desktop_panel
            for button, action, feedback in (
                (desktop.port_enable, "desktop-port-enable", "入口已配置"),
                (desktop.port_restore, "desktop-port-restore", "入口已恢复"),
            ):
                button.invoke()
                self.assertTrue(desktop.port_enable.instate(["disabled"]))
                self.wait_for(lambda: desktop.feedback.cget("text") == feedback)
                change.assert_called_with(action)
                self.assertTrue(desktop.port_enable.instate(["!disabled"]))
            self.assertEqual(refresh.call_count, 3)

    def test_domain_dialog_switches_between_templates_simulation_and_logs(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        app = panel.Panel(self.root, autostart=False)
        app.show_rules()
        self.root.update()
        dialog = next(w for w in self.root.winfo_children() if isinstance(w, tk.Toplevel)
                      and w.title() == "AgentRoute 规则")

        def walk(w):
            yield w
            for child in w.winfo_children():
                yield from walk(child)
        buttons = {w.cget("text"): w for w in walk(dialog) if isinstance(w, ttk.Button)}
        text = next(w for w in walk(dialog) if isinstance(w, tk.Text))
        with patch.object(diagnostics, "audit_claude_domains", return_value=("audit-result", ())), \
                patch.object(diagnostics, "recent_rejected_domains", return_value=("拒绝", ("example.org",))):
            for label, expected in (("核验专项域名", "audit-result"), ("查看近期拒绝", "example.org"),
                                    ("规则清单", "模板规则顺序")):
                buttons[label].invoke()
                self.wait_for(lambda: expected in text.get("1.0", "end"))
                self.assertTrue(buttons[label].instate(["!disabled"]))

    def test_routing_groups_maintenance_and_exposes_lock_recovery(self):
        self.root = tk.Tk()
        self.root.geometry("805x750")
        self.addCleanup(self.root.destroy)
        app = panel.Panel(self.root, autostart=False)
        with patch.object(app.protection, "refresh"):
            app.show_page(panel.ROUTING)
        self.root.update()
        self.assertFalse(app.route_maintenance.winfo_manager())
        toggle = next(widget for widget in app.route_maintenance.master.winfo_children()
                      if "text" in widget.keys() and widget.cget("text") == "规则维护与客户端")
        toggle.invoke()
        self.root.update()
        groups = app.route_maintenance.winfo_children()
        self.assertEqual([int(group.grid_info()["column"]) for group in groups], [0, 1])
        self.assertLessEqual(groups[-1].winfo_rootx() + groups[-1].winfo_width(),
                             app.route_maintenance.winfo_rootx() + app.route_maintenance.winfo_width())
        self.assertFalse(app.action_feedback.winfo_manager())
        app.show_route_feedback("已校验")
        self.assertTrue(app.action_feedback.winfo_manager())
        controls = app.protection
        controls.last = {"mode": "lock"}
        controls.render("全机规则", ("公网已锁定", "", "warn"))
        controls.set_controls()
        self.assertIn("全机锁定正在阻断公网", controls.block_notice.cget("text"))
        self.assertTrue(controls.recovery.winfo_manager())
        self.assertEqual(controls.recovery_button.cget("text"), "解除全机防护")
        with patch.object(controls, "apply") as apply:
            controls.recovery_button.invoke()
            apply.assert_called_once_with("tun-restore")

    def test_missing_app_can_install_while_environment_operation_is_pending(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        app = panel.Panel(self.root, autostart=False)
        pending = Event()
        self.addCleanup(pending.set)
        catalog = {"claude": (False, "", None, (), False), "codex": (True, "1.0", None, (), False)}

        def configure_environment():
            pending.wait(8)
            return "已设置"

        with (patch.object(panel.app_inventory, "detect", return_value=catalog),
              patch.object(panel.app_inventory, "install", side_effect=RuntimeError("模拟安装失败")) as install):
            app.submit("env-apply", configure_environment)
            app.show_page(panel.AGENT_ENV)
            self.wait_for(lambda: app.apps_checked)
            missing, installed = (app.app_rows[key][2] for key in ("claude", "codex"))
            self.assertTrue(app.busy)
            self.assertTrue(missing.instate(["!disabled"]))
            self.assertTrue(installed.instate(["disabled"]))
            missing.invoke()
            self.wait_for(lambda: app.app_status.cget("text") == "模拟安装失败")
            install.assert_called_once_with("claude")
            self.assertTrue(app.busy)
            self.assertTrue(missing.instate(["!disabled"]))
        pending.set()
        self.wait_for(lambda: not app.busy)

    def test_startup_without_v2rayn_and_tab_scope(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        reading = ("本机公网出口 · IPinfo", "测试出口 IP", "US", "America/Los_Angeles")
        with (
            patch.object(oneclick, "current_app", side_effect=oneclick.ClientNotRunning("v2rayN 未运行。")),
            patch.object(diagnostics, "task_result", return_value=("未启用", "", "quiet")),
            patch.object(diagnostics, "probe_windows_exit", return_value=reading) as egress,
            patch.object(panel.app_inventory, "detect", return_value={}),
            patch.object(panel.environment_check, "windows_environment", return_value={}),
            patch.object(panel.ipv6_settings, "read_adapters", return_value={}),
            patch.object(panel.browser_privacy, "background_dns_evidence", return_value=(("已测得", "后台 DNS 测试样本", "quiet"), [])),
            patch.object(panel.proxy_inventory, "running_clients", return_value=("已检测", "Clash Party", "good")),
            patch.object(panel.webbrowser, "open") as browser,
        ):
            app = panel.Panel(self.root)
            self.root.geometry("805x700")
            route = app.rows["本地代理"][0]
            if app.interface_changes:
                self.addCleanup(app.interface_changes.close)
            self.wait_for(lambda: "×" in self.badge(route, "text"))
            self.assertIsNone(app.dns_baseline[0])
            self.wait_for(lambda: "已暂停" in self.badge(app.public_state, "text"))
            egress.assert_not_called()
            with patch.object(panel.messagebox, "askyesno", return_value=False):
                app.public_button.invoke()
            egress.assert_not_called()
            with patch.object(panel.messagebox, "askyesno", return_value=True):
                app.public_button.invoke()
            self.wait_for(lambda: "测试出口 IP" in self.labels(app.public_details))
            self.assertEqual(app.current_page, "本机环境检测")
            self.assertEqual(list(app.navigation), ["本机环境检测", "路由出口", "Agent 环境", "常见工具"])
            self.assertTrue(app.public.winfo_viewable())
            self.assertIn("检测工具", self.labels(app.pages[panel.LOCAL_ENV]))
            self.assertIsNone(app.dns_baseline[0])
            self.wait_for(lambda: "Clash Party" in app.rows["代理客户端"][1].cget("text"))
            self.assertIn("claude-desktop", app.app_rows)
            self.assertIn("✓", self.badge(app.public_state, "text"))
            self.assertEqual(self.badge(route, "fill"), panel.theme.Pill.PALETTE["bad"][1])
            self.assertTrue(app.public_button.instate(["!disabled"]))

            for tab in (panel.AGENT_ENV, panel.ROUTING):
                app.show_page(tab)
                self.root.update()
                self.assertTrue(app.pages[tab].winfo_viewable())
                self.assertFalse(app.public.winfo_viewable())
                self.assertFalse(app.sidebar.winfo_viewable())
                self.assertNotIn("公网出口", self.labels(app.pages[tab]))
                self.assertNotIn("检测工具", self.labels(app.pages[tab]))

            app.show_page(panel.LOCAL_ENV)
            self.root.update()
            self.assertTrue(app.public.winfo_viewable())
            self.assertTrue(app.sidebar.winfo_viewable())
            browser.assert_not_called()
            egress.assert_called_with(families=True)

            egress.side_effect = RuntimeError("模拟检测请求失败")
            app.public_button.invoke()
            self.assertTrue(app.public_button.instate(["disabled"]))
            self.wait_for(lambda: "已暂停" in self.badge(app.public_state, "text"))
            egress.assert_called_once_with(families=True)
            with patch.object(panel.messagebox, "askyesno", return_value=True):
                app.public_button.invoke()
            self.wait_for(lambda: "模拟检测请求失败" in app.public.cget("text"))
            self.assertIn("×", self.badge(app.public_state, "text"))
            self.assertTrue(app.public_button.instate(["!disabled"]))

    def test_domestic_exit_is_red_on_card_and_header(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        app = panel.Panel(self.root, autostart=False)
        rows = [("本机公网出口 · IPinfo · 219.142.102.162  (CN)\nIP 估算位置 · Beijing", "CN", "", True)]
        with patch.object(app.live, "update_check") as header, patch.object(app, "notify") as notice:
            app.results.put(("ip", (app.route_generation, rows), None))
            app.consume()
        self.assertIn("中国大陆出口", self.badge(app.public_state, "text"))
        header.assert_any_call("globe", "中国大陆出口", "bad")
        self.assertTrue(any(call.args[:2] == ("domestic-exit", True) for call in notice.call_args_list))
        surface = app.public_details.winfo_children()[0]
        ip = next(label for label in surface.body.winfo_children() if "219.142.102.162" in label.cget("text"))
        self.assertEqual(ip.cget("fg"), panel.COLORS["bad"])

    def test_exit_badges_follow_each_route_and_live_environment(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        app = panel.Panel(self.root, autostart=False)
        app.paint_public([("当前线路 · IPinfo · 1.1.1.1  (US)\n出口类型 · 住宅代理（IPinfo 标记）",
                           "US", "America/Los_Angeles", True),
                          ("Claude 固定线路 · 查询失败", "", "", False)])
        first, second = [item[0] for item in app.exit_metrics]
        self.assertEqual(first.score_button["text"], "IP 匹配 100")
        self.assertEqual(second.score_button["text"], "IP 待评分")
        app.environment.update(region="US", systemZone="Pacific Standard Time", systemLanguage="en-US",
                               browserZone="America/Los_Angeles", browserLanguage="en-US",
                               systemLocation="关闭或禁止（设置）", browserLocation="denied")
        app.show_environment()
        self.assertEqual(first.progress_button["text"], "已优化 7/7")
        self.assertEqual(second.progress_button["text"], "已优化 0/7")
        app.environment.pop("browserZone")
        app.show_environment()
        self.assertEqual(first.progress_button["text"], "已优化 6/7")
        with patch("dashboard_theme.messagebox.showinfo") as dialog:
            first.progress_button.invoke()
            self.assertIn("网页时区　待核验", dialog.call_args.args[1])
        app.paint_public([])
        self.assertFalse(app.exit_metrics)

    def test_copy_reading_by_mouse_and_refresh_feedback(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        app = panel.Panel(self.root, autostart=False)
        app.paint_public([("当前线路 · IPinfo · 203.0.113.9  (US)\nIP 估算位置 · US", "US", "", True)])
        card = app.public_details.winfo_children()[0]
        address = next(item for item in card.body.winfo_children() if item.cget("text").startswith("203.0.113.9"))
        self.root.update()
        with patch.object(app.copy_menu.menu, "tk_popup"), patch.object(app.copy_menu, "copy") as copy:
            address.event_generate("<Button-3>", x=4, y=4)
            self.assertEqual(app.copy_menu.menu.entrycget(0, "label"), "复制")
            app.copy_menu.menu.invoke(0)
            copy.assert_called_once_with("203.0.113.9")
        with (patch.object(panel.environment_check, "windows_environment", return_value={"region": "US"}),
              patch.object(panel.ipv6_settings, "read_adapters", return_value={})):
            app.system_info(manual=True)
            self.assertIn("正在读取", app.windows_refresh_status.cget("text"))
            self.wait_for(lambda: "已刷新" in app.windows_refresh_status.cget("text"))
            self.assertTrue(app.windows_refresh_status.winfo_viewable())
        with (patch.object(panel.environment_check, "windows_environment", return_value={"region": "US"}),
              patch.object(panel.ipv6_settings, "read_adapters", side_effect=OSError("fixture"))):
            app.system_info(manual=True)
            self.wait_for(lambda: "读取失败（网卡 IPv6）" in app.windows_refresh_status.cget("text"))

    def test_browser_observation_is_scoped_and_updates_individual_readings(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        app = panel.Panel(self.root, autostart=False)
        with patch.object(app, "refresh_dns"):
            base = app.begin_browser()
        self.addCleanup(app.browser.close)

        def publish(payload, origin=None, endpoint="network-observation"):
            return urlopen(Request(base + endpoint, data=json.dumps(payload).encode(),
                                   headers={"Content-Type": "application/json", "Origin": origin or app.browser.origin}), timeout=4)

        with self.assertRaises(HTTPError) as error:
            publish({"kind": "ip"}, "https://browserleaks.com")
        self.assertEqual(error.exception.code, 403)
        error.exception.close()
        with publish({"kind": "ip", "browserIPv4": "8.8.8.8"}) as response:
            self.assertEqual(response.status, 200)
        self.wait_for(lambda: "8.8.8.8" in app.privacy_rows["浏览器公网 IP"][1].cget("text"))
        app.results.put(("ip", (app.route_generation, [("当前线路 · IPinfo · 1.1.1.1", "US", "", True)]), None))
        self.wait_for(lambda: "出口不同" in self.badge(app.privacy_rows["代理出口对照"][0], "text"))
        self.assertIn("检测中", self.badge(app.privacy_rows["WebRTC 实测"][0], "text"))
        with publish({"kind": "webrtc", "browserIPv4": "8.8.8.8", "ice": ["1.1.1.1"]}) as response:
            self.assertEqual(response.status, 200)
        self.wait_for(lambda: "有差异" in self.badge(app.privacy_rows["WebRTC 实测"][0], "text"))
        resolver = {"ip": "1.1.1.1", "operator": "Fixture", "country": "US"}
        app.dns_baseline = (("已测得", "", "quiet"), [resolver])
        with publish({"dns": [resolver]}, endpoint="dns-observation") as response:
            self.assertEqual(response.status, 200)
        self.wait_for(lambda: "样本一致" in self.badge(app.privacy_rows["DNS 实测"][0], "text"))
