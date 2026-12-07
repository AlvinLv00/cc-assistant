from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ipv6_settings


class IPv6SettingsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.backup = Path(folder.name) / "ipv6-backup.json"
        path = patch("ipv6_settings.backup_path", return_value=self.backup)
        path.start()
        self.addCleanup(path.stop)
        self.adapters = {
            "00000000-0000-0000-0000-000000000001": dict(name="Ethernet", up=True, enabled=True),
            "00000000-0000-0000-0000-000000000002": dict(name="Wi-Fi", up=False, enabled=True),
            "00000000-0000-0000-0000-000000000003": dict(name="USB", up=True, enabled=False),
        }

    def set_bindings(self, targets, enabled):
        for adapter in targets & self.adapters.keys():
            self.adapters[adapter]["enabled"] = enabled

    @patch("ipv6_settings.set_bindings")
    @patch("ipv6_settings.read_adapters")
    def test_disable_backs_up_only_enabled_connected_adapters_and_restores_by_id(self, read, write):
        read.return_value = self.adapters
        write.side_effect = self.set_bindings
        ethernet, wifi, usb = self.adapters
        self.assertIn("1", ipv6_settings.disable())
        self.assertTrue(self.backup.is_file())
        self.assertFalse(self.adapters[ethernet]["enabled"])
        self.assertTrue(self.adapters[wifi]["enabled"])
        self.assertFalse(self.adapters[usb]["enabled"])
        ipv6_settings.disable()
        self.adapters[ethernet].update(name="Renamed", up=False)
        ipv6_settings.restore()
        self.assertTrue(self.adapters[ethernet]["enabled"])
        self.assertFalse(self.adapters[usb]["enabled"])
        self.assertFalse(self.backup.exists())

    @patch("ipv6_settings.set_bindings")
    @patch("ipv6_settings.read_adapters")
    def test_partial_failure_rolls_back_the_changed_binding(self, read, write):
        read.return_value = self.adapters
        ethernet, wifi, _ = self.adapters
        self.adapters[wifi]["up"] = True

        def partial(targets, enabled):
            if not enabled:
                self.adapters[ethernet]["enabled"] = False
                raise RuntimeError("simulated adapter change failure")
            self.set_bindings(targets, enabled)

        write.side_effect = partial
        with self.assertRaisesRegex(RuntimeError, "已恢复"):
            ipv6_settings.disable()
        self.assertTrue(self.adapters[ethernet]["enabled"])
        self.assertTrue(self.adapters[wifi]["enabled"])
        self.assertFalse(self.backup.exists())

    @patch("ipv6_settings.set_bindings")
    @patch("ipv6_settings.read_adapters")
    def test_restore_retains_backup_for_an_unplugged_adapter(self, read, write):
        read.return_value = self.adapters
        write.side_effect = self.set_bindings
        ethernet = next(iter(self.adapters))
        ipv6_settings.disable()
        absent = self.adapters.pop(ethernet)
        with self.assertRaisesRegex(RuntimeError, "重新连接"):
            ipv6_settings.restore()
        self.assertTrue(self.backup.exists())
        self.adapters[ethernet] = absent
        ipv6_settings.restore()
        self.assertTrue(absent["enabled"])
