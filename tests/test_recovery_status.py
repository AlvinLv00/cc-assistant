import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

import claude_sources
import claude_protection
import tunnel_guard as guard
import panel
from windows_network_events import InterfaceChanges


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.record = dict(mode="tun", strict=True, watching=True, upstream=False,
                           processBound=True, luid=41, checked="2026-12-03T10:00:00")
        self.pulse = dict(state="waiting", detail="等待原 TUN 网卡恢复", time=100, luid=41, pid=1001)

    def test_fresh_guard_heartbeat_requires_matching_process_and_time(self):
        import winreg
        with patch.object(winreg, "OpenKey"), patch.object(winreg, "QueryValueEx") as query, \
                patch("windows_processes.session_processes", return_value=[(1001, "cc-wfp-guard.exe")]), \
                patch.object(guard.time, "time", return_value=105):
            query.return_value = (json.dumps(self.pulse), winreg.REG_SZ)
            self.assertEqual(guard.recovery_snapshot(self.record), self.pulse)
            for changes in ({"pid": 1}, {"time": 90}, {"time": 107}, {"state": "other"}, {"luid": 0}):
                query.return_value = (json.dumps({**self.pulse, **changes}), winreg.REG_SZ)
                self.assertIsNone(guard.recovery_snapshot(self.record))
            query.return_value = ("bad", winreg.REG_SZ)
            self.assertIsNone(guard.recovery_snapshot(self.record))

    def test_readback_wins_over_older_recovery(self):
        policy = guard.policy_reading(self.record, live=True)
        for change in (dict(state="ready"), dict(luid=43)):
            self.assertEqual(guard.recovery_reading(self.record, policy, {**self.pulse, **change}, live=True), policy)
        self.assertEqual(guard.recovery_reading(self.record, policy, self.pulse, live=True)[0], "公网已熔断")
        self.assertEqual(guard.recovery_reading(self.record, policy, self.pulse, live=False)[0], "等待恢复")

    def test_no_elevation_guard_recovery_is_advisory(self):
        with patch.object(guard, "policy_record", side_effect=PermissionError()), \
                patch.object(guard, "tunnel_reading", return_value=("路由就绪", "", "blue")) as read, \
                patch.object(guard, "recovery_snapshot", return_value={**self.pulse, "state": "ready", "luid": 44}), \
                patch.object(guard, "claude_reading"), patch("domestic_direct.status"), \
                patch.object(guard, "probe_public_tunnel") as probe, patch.object(guard, "change") as change:
            result = guard.observe(self.record)
            self.assertEqual(result.policy[0], "守护已放行")
            self.assertEqual(result.policy[2], "blue")
            self.assertIsNone(result.record)
            self.assertEqual(read.call_args.args[0]["luid"], 44)
            self.assertEqual(self.record["luid"], 41)
            probe.assert_not_called()
            change.assert_not_called()

    def test_guard_update_preflights_and_never_calls_restore(self):
        observed = dict(self.record, upstream=True)
        report = dict(observed, interfaceLuid=41)
        with patch.object(guard, "policy_record", side_effect=[observed, observed, observed, self.record]), \
                patch.object(guard.diagnostics, "active_runtime", return_value=(Path("client"), {})), \
                patch.object(guard, "verified_interface", return_value=3), \
                patch.object(guard, "interface_luid", side_effect=[41, 99]), \
                patch.object(guard, "peers_for_routes", return_value=[{}]), \
                patch.object(guard, "local_networks", return_value=[]), \
                patch.object(guard, "_worker") as worker, \
                patch.object(guard, "install_tun_monitor", return_value=report) as install:
            self.assertEqual(guard.change("tun-refresh"), observed)
            self.assertTrue(install.call_args.kwargs["refresh"])
            with self.assertRaisesRegex(ValueError, "登记网卡"):
                guard.change("tun-refresh")
            with self.assertRaisesRegex(ValueError, "已运行"):
                guard.change("tun-refresh")
            install.assert_called_once()
            worker.assert_not_called()

    def test_wake_and_interface_event_coalesce(self):
        listener = InterfaceChanges()
        with patch("windows_network_events.monotonic", return_value=1):
            listener.power_event(None, 18, None)
            listener.changed()
            listener.power_event(None, 7, None)
        protect = Mock(working=False, polling=False, states={})
        dashboard = Mock(interface_changes=listener, protection=protect, next_protection_check=100)
        with patch("panel.monotonic", side_effect=[1.2, 3.2, 4, 7.3]):
            for _ in range(4):
                panel.Panel.monitor_protection(dashboard)
        dashboard.invalidate_route.assert_called_once()
        self.assertIn("唤醒", protect.event.call_args.args[0])
        self.assertEqual(protect.refresh.call_count, 2)
        protect.apply.assert_not_called()

    def test_cli_precedence_mcp_and_udp_are_read_only(self):
        self.assertEqual(claude_sources.proxy_order({"http_proxy": "a", "HTTPS_PROXY": "b", "https_proxy": "c"}),
                         ["https_proxy", "HTTPS_PROXY", "http_proxy"])
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / ".mcp.json"
            file.write_text(json.dumps({"mcpServers": {"demo": {"command": "private", "env": {"HTTP_PROXY": "private"}}}}))
            rows = "".join(claude_sources.file_rows(file))
            self.assertIn("1 个服务单独声明", rows)
            self.assertNotIn("private", rows)
        desktop, udp = claude_protection.background_readings(dict(desktop=3, background=3, udp=1))
        self.assertEqual(desktop[0], "后台运行")
        self.assertIn("不能据此", udp[1])
        self.assertNotEqual(udp[2], "good")
