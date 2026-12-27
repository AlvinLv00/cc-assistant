import io
import unittest
from unittest.mock import patch
import uuid
import winreg

import diagnostics
import oneclick
import windows_update as wu


class WindowsUpdateTests(unittest.TestCase):
    def setUp(self):
        # Never exercise real Windows Update keys, even if tests run as administrator.
        self.base = r"Software\CCAssistantTest-" + uuid.uuid4().hex
        self.keys = {name: self.base + "\\" + name for name in ("AU", "WU", "VERSION", "MDM", "BACKUP")}
        self.enterContext(patch.multiple(wu, ROOT=winreg.HKEY_CURRENT_USER, **self.keys))
        self.addCleanup(self.remove_fixture)
        wu.write(wu.VERSION, "EditionID", ("Enterprise", winreg.REG_SZ))

    def remove_fixture(self):
        for path in [*self.keys.values(), self.base]:
            try:
                winreg.DeleteKeyEx(winreg.HKEY_CURRENT_USER, path, winreg.KEY_WOW64_64KEY)
            except FileNotFoundError:
                pass

    def test_disable_readback_and_restore_only_the_created_value(self):
        wu.write(wu.AU, "Unrelated", (7, winreg.REG_DWORD))
        self.assertEqual(wu.status().action, "disable")
        wu.change(True)
        self.assertEqual(wu.read(wu.AU, wu.POLICY), wu.DISABLED)
        self.assertEqual(wu.status().action, "restore")
        wu.change(True)
        wu.change(False)
        self.assertFalse(wu.recorded())
        self.assertIsNone(wu.read(wu.AU, wu.POLICY))
        self.assertEqual(wu.read(wu.AU, "Unrelated"), (7, winreg.REG_DWORD))
        self.assertEqual(wu.status().action, "disable")

    def test_original_policy_remains_unowned(self):
        for value in (wu.DISABLED, (0, winreg.REG_DWORD), ("1", winreg.REG_SZ)):
            wu.write(wu.AU, wu.POLICY, value)
            self.assertFalse(wu.status().action)
            if value == wu.DISABLED:
                wu.change(True)
            else:
                with self.assertRaises(RuntimeError):
                    wu.change(True)
            wu.change(False)
            self.assertEqual(wu.read(wu.AU, wu.POLICY), value)
            self.assertFalse(wu.recorded())

    def test_managed_home_or_unreadable_does_not_offer_disable(self):
        for key, field in ((wu.AU,"AUOptions"), (wu.WU,"WUServer"), (wu.MDM,"AllowAutoUpdate_ProviderSet")):
            wu.write(key, field, wu.DISABLED)
            with self.assertRaises(RuntimeError):
                wu.change(True)
            self.assertIsNone(wu.read(wu.AU, wu.POLICY))
            wu.write(key, field, None)
        wu.write(wu.VERSION, "EditionID", ("Core", winreg.REG_SZ))
        self.assertFalse(wu.status().action)
        with patch.object(wu, "read", side_effect=PermissionError):
            self.assertFalse(wu.status().action)

    def test_external_change_not_overwritten(self):
        wu.change(True)
        wu.write(wu.AU, wu.POLICY, (0,winreg.REG_DWORD))
        with self.assertRaises(RuntimeError):
            wu.change(False)
        self.assertEqual(wu.read(wu.AU, wu.POLICY)[0], 0)
        wu.write(wu.AU, wu.POLICY, None)
        wu.change(False)
        self.assertFalse(wu.recorded())

    def test_cannot_record_rolls_back(self):
        original = wu.write
        def fail_backup(path, key, value):
            if path == wu.BACKUP:
                raise PermissionError
            original(path, key, value)
        with patch.object(wu, "write", side_effect=fail_backup), self.assertRaises(PermissionError):
            wu.change(True)
        self.assertIsNone(wu.read(wu.AU, wu.POLICY))

    def test_commands_delegate_and_wait_for_result(self):
        for disable, mode in zip((True, False), oneclick.WINDOWS_UPDATE_ACTIONS):
            with patch.object(diagnostics, "run_change", return_value="ok") as run, patch("sys.stdout", io.StringIO()):
                self.assertEqual(oneclick.action_main(mode), 0)
                run.assert_called_once_with(mode)
            with (patch.object(oneclick, "process_is_elevated", return_value=True),
                  patch.object(wu, "change", return_value="ok") as change):
                self.assertEqual(oneclick.run_action(mode, True), (True, "ok"))
                change.assert_called_once_with(disable)
