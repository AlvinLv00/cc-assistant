from datetime import datetime
import json
import socket
from pathlib import Path
import subprocess
import tempfile
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

import tunnel_guard
import oneclick
import panel


class ProtectionStatusTests(unittest.TestCase):
    def test_no_https_probes_while_windows_has_revoked_upstream(self):
        record = {"mode": "tun", "strict": True, "upstream": False}
        with (patch.object(tunnel_guard, "probe_public_tunnel") as probe,
              patch.object(tunnel_guard.diagnostics, "active_runtime", side_effect=oneclick.ClientNotRunning("v2rayN 已退出"))):
            state = tunnel_guard.tunnel_reading(record, live=True)
        self.assertEqual(state[0], "v2rayN 未运行")
        probe.assert_not_called()

    def test_enabled_physical_ipv6_is_red(self):
        view = Mock()
        panel.Panel.render_ipv6(view, {"a": {"up": True, "enabled": True, "name": "Ethernet"}}, None)
        view.ipv6_pill.set.assert_called_once_with("已启用", "bad")

    def test_repeated_tun_refresh_uses_local_configuration_only(self):
        last = {"mode": "tun", "luid": 7, "checked": "2026-12-01T10:00:00",
                "strict": True, "watching": True, "upstream": True}
        with (
            patch.object(tunnel_guard, "policy_record", side_effect=[last, PermissionError(), last]),
            patch.object(tunnel_guard, "claude_reading", side_effect=[
                ("已读到规则", "", "blue"), ("已读到规则", "", "blue"), ("已下发未启用", "", "warn")]),
            patch("domestic_direct.status"),
            patch.object(tunnel_guard.diagnostics, "active_runtime", return_value=(Path("x"), {})),
            patch.object(tunnel_guard, "verified_interface", return_value=4),
            patch.object(tunnel_guard, "interface_luid", return_value=7),
            patch.object(tunnel_guard, "_worker", side_effect=AssertionError("unexpected worker invocation")),
        ):
            first, second, switched = [tunnel_guard.observe(last) for _ in range(3)]
        self.assertEqual(first.tunnel, second.tunnel)
        self.assertEqual(first.tunnel[0], "本机配置正常")
        self.assertIsNone(second.record)
        self.assertEqual(switched.tunnel[2], "warn")
        self.assertIn("已下发未启用", switched.tunnel[1])

    def test_system_rule_readback_does_not_probe_public_sites(self):
        record = {"mode": "tun", "strict": True, "upstream": True}
        with (
            patch.object(tunnel_guard, "policy_record", return_value=record),
            patch.object(tunnel_guard, "probe_public_tunnel") as probe,
        ):
            self.assertEqual(tunnel_guard.change("tun-report"), record)
        probe.assert_not_called()

    def test_rebind_action_stays_available_after_readback_requires_elevation_again(self):
        stopped = {"mode": "tun", "strict": True, "processBound": True, "upstream": False,
                   "luid": 49, "checked": "2026-12-03T10:00:00"}
        root = tk.Tk()
        self.addCleanup(root.destroy)
        with patch.object(tunnel_guard, "load_last_record", return_value=stopped):
            app = panel.Panel(root, autostart=False)
        controls = app.protection
        self.assertEqual(controls.states["全机规则"], "上次公网已熔断")
        self.assertTrue(controls.rebind_tun_button.winfo_manager())
        with patch.object(controls, "apply") as action:
            controls.rebind_tun_button.invoke()
        action.assert_called_once_with("tun-rebind")

    def test_rebind_requires_cutoff_and_already_verified_runtime(self):
        existing = {"mode": "tun", "strict": True, "processBound": True, "upstream": False,
                    "luid": 49, "checked": "2026-12-03T10:00:00"}
        updated = {"mode": "tun", "strict": True, "watching": True, "upstream": True,
                   "processBound": True, "interfaceLuid": 50}
        with (
            patch.object(tunnel_guard, "_worker", return_value={**existing, "interfaceLuid": 49}) as read,
            patch.object(tunnel_guard.diagnostics, "active_runtime", return_value=(Path("client"), {})),
            patch.object(tunnel_guard, "verified_interface", return_value=7),
            patch.object(tunnel_guard, "peers_for_routes", return_value=[{"address": "8.8.4.4", "port": 443}]),
            patch.object(tunnel_guard, "local_networks", return_value=[]),
            patch.object(tunnel_guard, "probe_public_tunnel") as probe,
            patch.object(tunnel_guard, "install_tun_monitor", return_value=updated) as install,
        ):
            self.assertEqual(tunnel_guard.change("tun-rebind")["luid"], 50)
            install.assert_called_once()
            self.assertEqual(install.call_args.kwargs, {"rebind": True})
            self.assertTrue(install.call_args.args[0]["strict"])
            probe.assert_not_called()
            read.return_value["upstream"] = True
            with self.assertRaisesRegex(ValueError, "已熔断"):
                tunnel_guard.change("tun-rebind")
            self.assertEqual(install.call_count, 1)

    def test_fixed_exit_probe_unavailable_is_separate_from_rule_mismatch(self):
        route = (Path("client"), {}, [], "fixed")
        with (
            patch.object(tunnel_guard, "claude_route", return_value=route),
            patch.object(tunnel_guard.diagnostics, "check_route_matches", side_effect=lambda _, __, samples, ___: len(samples)),
            patch.object(tunnel_guard.diagnostics, "probe_route_ip", side_effect=tunnel_guard.diagnostics.ExitProbeUnavailable("连接超时")),
        ):
            state, detail, tone = tunnel_guard.claude_exit()
        self.assertEqual((state, tone), ("暂未核验", "warn"))
        self.assertIn("连接超时", detail)

    def test_upstream_enrollment_uses_xray_static_address_on_ip_dial(self):
        upstream = {"tag": "proxy", "protocol": "vmess", "settings": {
            "vnext": [{"address": "proxy.example", "port": 443}]},
            "streamSettings": {"network": "ws", "sockopt": {"domainStrategy": "UseIPv4"}}}
        config = {"outbounds": [upstream], "dns": {"hosts": {"full:proxy.example": ["8.8.4.4", "2001:4860::8844"]}}}
        with (
            patch.object(tunnel_guard.diagnostics, "active_rule_set", return_value=False),
            patch.object(tunnel_guard.diagnostics, "xray") as xray,
            patch.object(socket, "getaddrinfo", return_value=[(None, None, None, None, ("9.9.9.9", 443))]),
        ):
            xray.return_value.resolve.return_value = Path("C:/proxy/xray.exe")
            self.assertEqual([peer["address"] for peer in tunnel_guard.peers_for_routes(Path("C:/proxy"), config)], ["8.8.4.4"])
            self.assertNotIn("hostname", tunnel_guard.peers_for_routes(Path("C:/proxy"), config)[0])
            upstream["streamSettings"]["sockopt"]["domainStrategy"] = "AsIs"
            self.assertEqual([peer["address"] for peer in tunnel_guard.peers_for_routes(Path("C:/proxy"), config)], ["9.9.9.9"])
            self.assertEqual(tunnel_guard.peers_for_routes(Path("C:/proxy"), config)[0].get("hostname"), "proxy.example")

    def test_fixed_exit_notification_requires_two_failures_on_same_route(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = panel.Panel(root, autostart=False)
        app.notice_pref.set(True)
        app.protection.last = None
        for generation, error, expected in (
            (0, "超时", 0), (0, "超时", 1), (0, "超时", 1),
            (0, None, 1), (0, "超时", 1), (1, "超时", 1), (1, "超时", 2),
        ):
            with self.subTest(generation=generation, error=error, expected=expected):
                app.route_generation = generation
                with patch.object(app, "show_notice"):
                    app.protection.result("claude", generation, ("实测通过", "通过", "good"), error)
                self.assertEqual(len(app.notice_queue), expected)

    def test_stale_kernel_readback_is_labeled_as_such(self):
        old = {"mode": "tun", "luid": 49, "checked": "2026-12-01T10:00:00", "strict": True, "upstream": True}
        with patch.object(tunnel_guard, "policy_record", side_effect=PermissionError("fixture")):
            with patch.object(tunnel_guard, "tunnel_reading", return_value=("待核验", "", "quiet")):
                reading = tunnel_guard.observe(old)
        self.assertIsNone(reading.record)
        self.assertEqual(reading.policy[0], "上次 TUN 防护已开启")
        self.assertEqual(reading.policy[2], "warn")
        self.assertIn("10:00:00", reading.policy[1])
        self.assertIn("上次核验", reading.policy[1])

    def test_live_tun_policy_explicitly_reports_enabled(self):
        record = {"mode": "tun", "luid": 49, "checked": "2026-12-01T10:00:00"}
        label, _, tone = tunnel_guard.policy_reading(record, live=True)
        self.assertEqual((label, tone), ("TUN 防护已开启", "good"))

    def test_tun_close_is_visible_and_restores_through_existing_action(self):
        checked = "2026-12-01T10:00:00"
        enabled = {"mode": "tun", "luid": 49, "checked": checked}
        disabled = {"mode": "off", "luid": 0, "checked": checked}
        root = tk.Tk()
        self.addCleanup(root.destroy)
        with (
            patch.object(tunnel_guard, "load_last_record", return_value=enabled),
            patch.object(tunnel_guard, "save_last_record"),
            patch.object(panel.ProtectionControls, "refresh"),
        ):
            app = panel.Panel(root, autostart=False)
            root.geometry("805x700")
            app.show_page(panel.ROUTING)
            root.update()
            protection = app.protection
            stop = protection.stop_tun_button
            self.assertEqual(stop.cget("text"), "关闭 TUN 防护")
            self.assertTrue(stop.winfo_viewable())
            self.assertLessEqual(stop.winfo_rootx() + stop.winfo_width(), root.winfo_rootx() + root.winfo_width())
            with patch.object(protection, "apply") as action:
                stop.invoke()
                action.assert_called_once_with("tun-restore")
            protection.result("tun-restore", False, None, "用户取消授权")
            self.assertTrue(stop.winfo_manager())
            protection.result("tun-restore", False, disabled, None)
            self.assertFalse(stop.winfo_manager())
            self.assertEqual(protection.info.cget("text"), "TUN 防护已关闭。")

    def test_changed_tun_interface_cannot_pass_health_check(self):
        with patch.object(tunnel_guard.diagnostics, "active_runtime", return_value=(Path("x"), {})):
            with patch.object(tunnel_guard, "verified_interface", return_value=12):
                with patch.object(tunnel_guard, "interface_luid", return_value=31):
                    with patch.object(tunnel_guard, "probe_public_tunnel") as probe:
                        status, _, tone = tunnel_guard.tunnel_reading({"mode": "tun", "luid": 30}, live=True)
        self.assertEqual((status, tone), ("网卡已变化", "bad"))
        probe.assert_not_called()

    def test_cache_round_trip_does_not_read_the_kernel(self):
        payload = {"mode": "lock", "luid": 0, "checked": datetime.now().isoformat(timespec="seconds")}
        with tempfile.TemporaryDirectory() as folder:
            with patch.object(tunnel_guard.oneclick, "settings_directory", return_value=Path(folder)):
                tunnel_guard.save_last_record(payload)
                self.assertEqual(tunnel_guard.load_last_record(), payload)

    def test_saved_off_readback_stays_informational_without_elevation(self):
        last = {"mode": "off", "luid": 0, "checked": "2026-12-01T10:00:00"}
        state, detail, tone = tunnel_guard.policy_reading(last, live=False, reason="当前需要授权")
        self.assertEqual((state, tone), ("上次未启用", "quiet"))
        self.assertIn("10:00:00", detail)
        self.assertNotIn("授权", detail)

    def test_tun_modes_explain_different_repairs(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "guiConfigs").mkdir()
            (root / "binConfigs").mkdir()
            gui = root / "guiConfigs/guiNConfig.json"
            (root / "binConfigs/configPre.json").write_text(
                json.dumps({"inbounds": [{"type": "tun", "interface_name": "singbox_tun"}]}), encoding="utf-8")
            with patch.object(tunnel_guard.diagnostics, "active_runtime", return_value=(root, {})):
                for enabled, legacy, expected in (
                    (False, True, "TUN 已关闭"),
                    (True, True, "sing-box TUN 未就绪"),
                    (True, False, "原生 TUN 未启动"),
                ):
                    with self.subTest(enabled=enabled, legacy=legacy):
                        gui.write_text(json.dumps({"TunModeItem": {"EnableTun": enabled, "EnableLegacyProtect": legacy}}),
                                       encoding="utf-8")
                        with patch.object(tunnel_guard, "adapter_evidence") as adapter:
                            self.assertEqual(tunnel_guard.tunnel_reading(None, live=False)[0], expected)
                            adapter.assert_not_called()

    def test_disabled_tun_overrides_stale_native_config(self):
        config = {"inbounds": [{"protocol": "tun", "settings": {"name": "xray_tun"}}]}
        with (
            patch.object(tunnel_guard.diagnostics, "read_json", return_value={"TunModeItem": {"EnableTun": False}}),
            patch.object(tunnel_guard, "adapter_evidence") as adapter,
        ):
            with self.assertRaises(tunnel_guard.ProtectionRequirement) as issue:
                tunnel_guard.verified_interface(config, root=Path("test"))
        self.assertEqual(issue.exception.reading[0], "TUN 已关闭")
        adapter.assert_not_called()

    def test_routing_page_refresh_never_schedules_fixed_exit_requests(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = panel.Panel(root, autostart=False)
        controls = app.protection
        app.current_page = "路由出口"
        observation = tunnel_guard.Observation(
            ("TUN 防护已开启", "", "good"), ("本机配置正常", "", "good"),
            None, ("已读到规则", "", "blue"), ("未启用", "", "quiet"))
        with patch.object(controls, "check_claude") as external:
            for _ in range(3):
                controls.show_observation(observation)
        external.assert_not_called()

    def test_singbox_sidecar_requires_the_active_xray_socks_inbound(self):
        xray = {"inbounds": [{"protocol": "mixed", "listen": "127.0.0.1", "tag": "socks", "port": 10808}]}
        sidecar = {"inbounds": [{"type": "tun", "interface_name": "singbox_tun"}],
                   "route": {"final": "proxy"},
                   "outbounds": [{"tag": "proxy", "type": "socks", "server": "127.0.0.1", "server_port": 10808}]}
        gui = {"TunModeItem": {"EnableTun": True, "EnableLegacyProtect": True}}
        with (
            patch.object(tunnel_guard.diagnostics, "read_json", side_effect=[gui, sidecar]),
            patch.object(oneclick, "powershell", return_value="1"),
            patch.object(tunnel_guard, "adapter_evidence", return_value=14) as adapter,
        ):
            self.assertEqual(tunnel_guard.verified_interface(xray, root=Path("client")), 14)
        adapter.assert_called_once_with("singbox_tun")
        with tempfile.TemporaryDirectory() as directory:
            client = Path(directory) / "client"
            exe = client / "bin/sing_box/sing-box.exe"
            exe.parent.mkdir(parents=True)
            exe.touch()
            outside = Path(directory) / "sing-box.exe"
            outside.touch()
            runtime = (client, xray)
            peers = [{"address": "8.8.4.4", "port": 443, "core": str(client / "bin/xray/xray.exe")}]
            with (
                patch.object(tunnel_guard.diagnostics, "active_runtime", return_value=runtime),
                patch.object(tunnel_guard.diagnostics, "read_json", side_effect=lambda p: gui if p.name=="guiNConfig.json" else sidecar),
                patch.object(oneclick, "powershell", return_value=str(exe)) as powershell,
                patch.object(tunnel_guard, "adapter_evidence", return_value=13),
                patch.object(tunnel_guard, "peers_for_routes", return_value=peers),
                patch.object(tunnel_guard, "probe_public_tunnel"),
                patch.object(tunnel_guard, "local_networks", return_value=[]),
                patch.object(tunnel_guard, "install_tun_monitor", return_value={"mode": "tun", "interfaceLuid": 99}) as install,
            ):
                tunnel_guard.change("tun-enable")
                self.assertEqual(install.call_args.args[0]["sidecar"], str(exe.resolve()))
                for paths in ([str(outside)], [str(exe), str(outside)], [""]):
                    install.reset_mock()
                    powershell.side_effect = paths
                    with self.assertRaises(tunnel_guard.ProtectionRequirement):
                        tunnel_guard.change("tun-enable")
                    install.assert_not_called()
        sidecar["outbounds"][0]["server_port"] = 10809
        with self.assertRaises(ValueError):
            tunnel_guard.singbox_tun_name(xray, sidecar)

    def test_strict_tun_reports_cutoff_and_restart_requirement(self):
        record = {"mode": "tun", "luid": 49, "strict": True, "upstream": False, "watching": True}
        state, detail, _ = tunnel_guard.policy_reading(record, live=True)
        self.assertEqual(state, "公网已熔断")
        self.assertIn("重开已登记的 TUN", detail)
        state, detail, _ = tunnel_guard.policy_reading({**record, "watching": False}, live=True)
        self.assertEqual(state, "公网已熔断")
        self.assertIn("后台监控未运行", detail)

    def test_enable_passes_verified_interface_to_strict_monitor(self):
        root, config = Path("client"), {"inbounds": []}
        peers = [{"address": "8.8.4.4", "port": 443, "core": r"C:\client\xray.exe"}]
        with (
            patch.object(tunnel_guard.diagnostics, "active_runtime", return_value=(root, config)),
            patch.object(tunnel_guard, "verified_interface", return_value=12),
            patch.object(tunnel_guard, "peers_for_routes", return_value=peers),
            patch.object(tunnel_guard, "probe_public_tunnel") as probe,
            patch.object(tunnel_guard, "local_networks", return_value=[]),
            patch.object(tunnel_guard, "install_tun_monitor",
                         return_value={"mode": "tun", "interfaceLuid": 10, "strict": True,
                                       "watching": True, "upstream": True}) as install,
        ):
            self.assertTrue(tunnel_guard.change("tun-enable")["strict"])
        probe.assert_not_called()
        install.assert_called_once_with({"mode": "tun", "interface": 12, "peers": peers, "strict": True, "local": [],
                                        "client": str((root / "v2rayN.exe").resolve())})

    def test_upgrade_replaces_old_rules_without_using_restore_action(self):
        with (
            patch.object(tunnel_guard.diagnostics, "active_runtime", return_value=(Path("client"), {})),
            patch.object(tunnel_guard, "verified_interface", return_value=12),
            patch.object(tunnel_guard, "peers_for_routes", return_value=[{"address": "8.8.4.4"}]),
            patch.object(tunnel_guard, "local_networks", return_value=[]),
            patch.object(tunnel_guard, "_worker") as worker,
            patch.object(tunnel_guard, "probe_public_tunnel") as probe,
            patch.object(tunnel_guard, "install_tun_monitor",
                         return_value={"mode": "tun", "interfaceLuid": 10, "strict": True,
                                       "watching": True, "upstream": True}) as install,
        ):
            self.assertTrue(tunnel_guard.change("tun-upgrade")["strict"])
        probe.assert_not_called()
        worker.assert_not_called()
        self.assertTrue(install.call_args.kwargs["upgrade"])

    def test_upgrade_button_waits_for_tun_and_disappears_after_upgrade(self):
        old = {"mode": "tun", "luid": 49, "checked": "2026-12-01T10:00:00", "strict": False}
        root = tk.Tk()
        self.addCleanup(root.destroy)
        with (
            patch.object(tunnel_guard, "load_last_record", return_value=old),
            patch.object(tunnel_guard, "save_last_record"),
            patch.object(panel.ProtectionControls, "refresh"),
        ):
            app = panel.Panel(root, autostart=False)
            app.show_page(panel.ROUTING)
            root.update()
            controls = app.protection
            self.assertTrue(controls.upgrade_tun_button.winfo_viewable())
            with patch.object(controls, "show_tun_setup") as setup, patch.object(controls, "apply") as action:
                controls.upgrade_tun_button.invoke()
                setup.assert_called_once()
                action.assert_not_called()
                controls.states["TUN 本机状态"] = "网卡已变化"
                controls.upgrade_tun_button.invoke()
                action.assert_called_once_with("tun-upgrade")
            controls.result("tun-upgrade", False, {**old, "strict": True, "watching": True, "upstream": True}, None)
            self.assertFalse(controls.upgrade_tun_button.winfo_manager())

    def test_native_tun_requires_adapter_and_routed_public_samples(self):
        runtime = {"inbounds": [{"protocol": "tun", "settings": {"name": "xray_tun"}}]}
        with patch.object(tunnel_guard.diagnostics, "active_runtime", return_value=(Path("test"), runtime)):
            for indices, routes, expected in (
                ([], [2, 2], "TUN 网卡未启动"),
                ([14], [14, 2], "公网路由未接管"),
                ([14], [14, 14], "路由就绪"),
            ):
                with self.subTest(indices=indices, routes=routes):
                    evidence = {"topology": {"indices": indices, "routes": routes}}
                    with patch.object(tunnel_guard, "_worker", return_value=evidence) as worker:
                        self.assertEqual(tunnel_guard.tunnel_reading(None, live=False)[0], expected)
                        worker.assert_called_once_with("tun-topology", {"name": "xray_tun"}, timeout=5)

    def test_tun_topology_retries_timeout_and_reports_stage(self):
        timeout = subprocess.TimeoutExpired(["internal-worker"], 5)
        evidence = {"topology": {"indices": [14], "routes": [14, 14]}}
        with patch.object(tunnel_guard, "_worker", side_effect=[timeout, evidence]) as worker:
            self.assertEqual(tunnel_guard.adapter_evidence("xray_tun"), 14)
            self.assertEqual(worker.call_count, 2)
        with patch.object(tunnel_guard, "_worker", side_effect=timeout) as worker:
            with self.assertRaises(tunnel_guard.ProtectionRequirement) as issue:
                tunnel_guard.adapter_evidence("xray_tun")
            self.assertEqual(issue.exception.reading[0], "TUN 核验超时")
            self.assertNotIn("internal-worker", str(issue.exception))
            self.assertEqual(worker.call_count, 2)

    def test_claude_reports_inactive_profile_with_next_step(self):
        result = ("已下发未启用", "在客户端选 AgentRoute - Xray。", "warn")
        with (
            patch.object(tunnel_guard.diagnostics, "active_runtime", return_value=(Path("test"), {})),
            patch.object(tunnel_guard.diagnostics, "rule_installation", return_value=result),
            patch.object(oneclick, "listener_ready", return_value=True),
        ):
            self.assertEqual(tunnel_guard.claude_reading(), result)

    def test_runtime_accepts_user_added_claude_domains(self):
        rules = oneclick.routing_rules()
        domains = next(rule["domain"] for rule in rules if rule["remarks"] == oneclick.CLAUDE_RULE)
        domains.append("full:fixture.example")
        tag = f"test-proxy-{oneclick.FIXED}"
        config = {
            "routing": {"rules": [{"domain": domains, "outboundTag": tag},
                                   {"domain": [f"ext:{oneclick.ASSET}:direct"]}]},
            "outbounds": [{"tag": tag}],
        }
        with tempfile.TemporaryDirectory() as folder:
            runtime = Path(folder) / "config.json"
            runtime.write_text(json.dumps(config), encoding="utf-8")
            with (
                patch.object(oneclick, "routing_rules", return_value=rules),
                patch.object(oneclick, "outbound_path", return_value="fixture"),
                patch.object(oneclick, "listener_ready", return_value=True),
                patch.object(oneclick.time, "sleep") as sleep,
            ):
                oneclick.wait_for_config(runtime, -1, True, "fixture")
                sleep.assert_not_called()
