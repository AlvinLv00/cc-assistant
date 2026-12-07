import unittest
from queue import Queue
from unittest.mock import Mock, patch

import panel
from windows_network_events import InterfaceChanges


class InterfaceEventTests(unittest.TestCase):
    def test_automatic_config_check_reads_local_state_only(self):
        view = Mock(busy=False)
        panel.Panel.verify_network(view)
        view.system_info.assert_called_once()
        view.scan.assert_called_once()
        view.protection.refresh.assert_called_once()
        view.public_ip.assert_not_called()
        view.refresh_dns.assert_not_called()

    def test_route_change_during_or_after_sampling_checks_latest_route_once(self):
        reading = ("监听正常", "SOCKS", "已核验", panel.diagnostics.BindingReading())
        view = Mock(results=Queue(), browser=None, busy=False, probing_ip=True, route_generation=2,
                    monitor_state=reading, ip_request_generation=1)
        view.public_ip.side_effect = lambda: panel.Panel.public_ip(view)
        def monitor():
            view.results.put(("monitor", reading, None))
            panel.Panel.consume(view)

        monitor()
        view.auxiliary.assert_not_called()
        view.results.put(("ip", (1, [("旧出口", "US", "", True)]), None))
        panel.Panel.consume(view)
        view.paint_public.assert_not_called()
        monitor()
        monitor()
        view.auxiliary.assert_called_once_with("ip", 2, panel.diagnostics.probe_exits)
        view.protection.apply.assert_not_called()

    def test_burst_has_one_readback_after_settling(self):
        changes = InterfaceChanges()
        with patch("windows_network_events.monotonic", side_effect=[10, 10.8, 11.1]):
            for _ in range(3):
                changes.changed()
        protect = Mock(working=False, polling=False)
        view = Mock(protection=protect, interface_changes=changes,
                               next_protection_check=20, app=Mock())
        with patch("panel.monotonic", side_effect=[12, 14, 15, 29]):
            for _ in range(4):
                panel.Panel.monitor_protection(view)
        self.assertEqual(2, protect.refresh.call_count)
        self.assertEqual(1, protect.event.call_count)
        view.invalidate_route.assert_called_once()
        self.assertFalse(changes.ready(30))

    def test_busy_read_preserves_notification(self):
        watcher = InterfaceChanges()
        with patch("windows_network_events.monotonic", return_value=1):
            watcher.changed()
        protect = Mock(polling=True, working=False)
        view = Mock(protection=protect, interface_changes=watcher, next_protection_check=100, app=Mock())
        with patch("panel.monotonic", return_value=4):
            panel.Panel.monitor_protection(view)
            protect.polling = False
            panel.Panel.monitor_protection(view)
        protect.refresh.assert_called_once()

