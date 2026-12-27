import unittest
from unittest.mock import patch

import diagnostics
import oneclick


class ExitSelectionTests(unittest.TestCase):
    @patch.object(diagnostics, "probe_windows_exit")
    @patch.object(diagnostics, "active_runtime")
    def test_windows_exit_is_detected_without_running_v2rayn(self, runtime, windows):
        runtime.side_effect = oneclick.ClientNotRunning("未运行")
        windows.return_value = ("本机公网出口 · IPinfo", "1.1.1.1", "US", "America/New_York")
        self.assertIsNone(diagnostics.probe_exits())
        with self.assertRaises(ValueError):
            diagnostics.probe_public_ip()
        windows.assert_not_called()
        self.assertEqual(diagnostics.probe_exits(allow_system=True), [
            ("本机公网出口 · IPinfo · 1.1.1.1", "US", "America/New_York", True),
        ])
        windows.assert_called_once_with(families=True)

    @patch.object(diagnostics, "probe_windows_exit")
    @patch.object(diagnostics, "active_runtime", side_effect=RuntimeError("客户端状态读取失败"))
    def test_unknown_client_state_does_not_trigger_unrelated_exit(self, runtime, windows):
        with self.assertRaisesRegex(RuntimeError, "状态读取失败"):
            diagnostics.probe_exits()
        windows.assert_not_called()

    @patch.object(diagnostics, "probe_windows_exit")
    @patch.object(oneclick, "listener_ready", return_value=False)
    @patch.object(diagnostics, "active_rule_set", return_value=False)
    @patch.object(diagnostics, "active_runtime", return_value=(None, {"outbounds": [{"tag": "proxy", "protocol": "vless"}]}))
    def test_configured_but_closed_listener_never_uses_windows(self, runtime, managed, listener, windows):
        result = diagnostics.probe_exits()
        self.assertEqual(len(result), 1)
        self.assertIn("未监听", result[0][0])
        self.assertFalse(result[0][3])
        windows.assert_not_called()

    @patch.object(diagnostics, "probe_windows_exit")
    @patch.object(diagnostics, "active_rule_set", return_value=False)
    @patch.object(diagnostics, "active_runtime", return_value=(None, {"outbounds": [{"tag": "direct", "protocol": "freedom"}]}))
    def test_v2rayn_without_proxy_outbound_can_detect_windows_exit(self, runtime, managed, windows):
        windows.return_value = ("本机公网出口 · IPinfo", "1.1.1.1", "", "")
        self.assertIsNone(diagnostics.probe_exits())
        windows.assert_not_called()
        self.assertEqual(diagnostics.probe_exits(allow_system=True)[0][0], "本机公网出口 · IPinfo · 1.1.1.1")

    @patch.object(diagnostics, "probe_windows_exit")
    @patch.object(diagnostics, "probe_route_ip", side_effect=RuntimeError("代理超时"))
    @patch.object(oneclick, "listener_ready", return_value=True)
    @patch.object(diagnostics, "active_rule_set", return_value=False)
    @patch.object(diagnostics, "active_runtime", return_value=(None, {"outbounds": [{"tag": "proxy", "protocol": "socks"}]}))
    def test_configured_proxy_failure_is_reported_without_direct_fallback(self, runtime, managed, listener, probe, windows):
        self.assertEqual(diagnostics.probe_exits(), [("当前线路 · 代理超时", "", "", False)])
        windows.assert_not_called()
