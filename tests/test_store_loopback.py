import unittest
from unittest.mock import call, patch

import oneclick
import store_loopback


class StoreLoopbackTests(unittest.TestCase):
    def test_read_requires_exact_package_family(self):
        package = store_loopback.PACKAGE.encode("ascii")
        with patch.object(store_loopback, "command", side_effect=[
            b"  " + package + b".old\r\n",
            ("  " + store_loopback.PACKAGE.upper() + "\r\n").encode("utf-16-le"),
        ]):
            self.assertFalse(store_loopback.is_exempt())
            self.assertTrue(store_loopback.is_exempt())

    def test_enable_and_remove_address_only_microsoft_store(self):
        with (
            patch.object(store_loopback, "installed", return_value=True),
            patch.object(store_loopback, "is_exempt", side_effect=[False, True, True, False]),
            patch.object(store_loopback, "command") as command,
        ):
            store_loopback.change(True)
            store_loopback.change(False)
        self.assertEqual(command.call_args_list, [
            call("-a", f"-n={store_loopback.PACKAGE}"),
            call("-d", f"-n={store_loopback.PACKAGE}"),
        ])

    def test_already_exempt_changes_nothing(self):
        with (
            patch.object(store_loopback, "installed", return_value=True),
            patch.object(store_loopback, "is_exempt", return_value=True),
            patch.object(store_loopback, "command") as command,
        ):
            store_loopback.change(True)
        command.assert_not_called()

    def test_store_repair_uses_existing_elevation_workflow(self):
        with (
            patch.object(oneclick, "process_is_elevated", return_value=False),
            patch.object(oneclick, "launch_elevated") as elevate,
            patch.object(store_loopback, "change") as change,
        ):
            self.assertEqual(oneclick.run_action("store-loopback-enable", False, "receipt"), (False, ""))
        elevate.assert_called_once_with("store-loopback-enable", "receipt")
        change.assert_not_called()
