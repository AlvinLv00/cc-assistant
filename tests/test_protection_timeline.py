from collections import deque
from datetime import datetime
import unittest
from unittest.mock import Mock, patch

from protection_ui import ProtectionControls
import tunnel_guard


class TimelineTests(unittest.TestCase):
    def setUp(self):
        self.controls = object.__new__(ProtectionControls)
        self.controls.events = deque(maxlen=100)
        self.controls.guard_events = {}
        self.controls.history = None
        self.controls.history_entries = None
        self.controls.last = None
        self.controls.last_live_policy = None
        self.controls.observed_readings = {}

    def test_one_timeline_orders_actions_guard_and_diagnostics_across_midnight(self):
        control = self.controls
        guard = tunnel_guard.monitor_events([
            "2026-12-04 23:59:59.020  上游放行已建立 · 登记网卡 9",
            "2026-12-04 23:59:59.990  上游放行已收回 · 登记的客户端或代理内核进程已结束",
            "2026-12-05 00:00:00.901  上游放行已建立 · 登记网卡 9 与两条公网路由均通过核验",
        ])
        control.event("请求启用 TUN 防护", when="2026-12-04T23:59:59.010", source="用户操作")
        control.event("IPinfo 超时，出口暂未测得", when="2026-12-05T00:00:00.900", source="出口诊断")
        control.history = Mock()
        control.history.yview.return_value = (0, 1)
        with patch.object(tunnel_guard, "monitor_history", side_effect=[guard, guard, []]):
            for _ in range(3):
                control.collect_guard_events()
            control.render_history()
            control.render_history()
        control.history.insert.assert_called_once()
        lines = control.history.insert.call_args.args[1].splitlines()
        for line, expected in zip(lines, ("请求启用", "放行已建立", "放行已收回", "【出口诊断】", "放行已恢复"), strict=True):
            self.assertIn(expected, line)
        self.assertIn("进程已结束", lines[2])
        self.assertIn("00:00:00.901", lines[-1])

    def test_only_changed_live_readback_is_logged_as_wfp_evidence(self):
        policy = {"mode": "tun", "luid": 9, "strict": True, "watching": True,
                  "upstream": False, "checked": "2026-12-04T23:59:59"}
        with patch.object(tunnel_guard, "save_last_record") as saved:
            self.controls.remember(policy)
            self.controls.remember({**policy, "checked": "2026-12-05T00:00:02"})
            self.controls.remember({**policy, "checked": "2026-12-05T00:00:03", "upstream": True})
        self.assertEqual(saved.call_count, 2)
        self.assertEqual(len(self.controls.events), 2)
        self.assertIn("未读到上游放行", self.controls.events[0][2])
        stamp, source, message = self.controls.events[1]
        self.assertEqual(stamp, datetime(2026, 12, 5, 0, 0, 3))
        self.assertEqual(source, "WFP 规则读回")
        self.assertIn("上游放行已恢复", message)

    def test_ipinfo_timeout_never_creates_a_rule_transition(self):
        control = self.controls
        control.panel = Mock(route_generation=4)
        control.set_controls = Mock()
        control.render = Mock()
        control.claude_sample = None
        control.last = {"mode": "tun", "upstream": True}
        reading = ("暂未核验", "出口暂未测得，IPinfo 超时", "warn")
        control.result("claude", 4, reading, None)
        self.assertEqual(len(control.events), 1)
        self.assertEqual(control.events[0][1], "出口诊断")
        self.assertIn("超时", control.events[0][2])
        self.assertEqual(control.last, {"mode": "tun", "upstream": True})

    def test_local_observations_report_transitions_once(self):
        observe = self.controls.observe_reading
        ready = ("路由就绪", "网卡和 IPv4 路由已就绪。", "blue")
        for reading in (ready, ready, ("公网路由未接管", "网卡已启动。", "warn"), ready):
            observe("TUN 本机状态", reading)
        self.assertEqual(len(self.controls.events), 3)
        self.assertTrue(all(source == "本机检查" for _, source, _ in self.controls.events))
        self.assertIn("路由就绪", self.controls.events[-1][2])
