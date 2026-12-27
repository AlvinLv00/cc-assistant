from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import desktop_guard
import desktop_port
import domestic_direct
import environment_settings
import ipv6_settings
import oneclick
import reset_assistant
import tunnel_guard


class ResetAssistantTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(reset_assistant.windows_update, "recorded", return_value=False))

    def test_reset_restores_only_recorded_client_and_environment_settings(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            app = root / "v2rayN.exe"
            data = root / "agentroute"
            data.mkdir()
            (data / "restore-route.txt").write_text("original", encoding="ascii")
            (data / "desktop-port-backup.json").touch()
            (root / "environment-backup.json").touch()
            with (
                patch.object(tunnel_guard, "change", return_value={"mode": "off"}) as global_restore,
                patch.object(domestic_direct, "read_state", return_value=None),
                patch.object(desktop_guard, "restore", return_value="已恢复") as desktop_restore,
                patch.object(oneclick, "current_app", return_value=(app, 123)),
                patch.object(oneclick, "require_profile_schema") as schema,
                patch.object(oneclick, "apply", return_value="") as route,
                patch.object(desktop_port, "change", return_value="入口已恢复") as port,
                patch.object(ipv6_settings, "backup_path", return_value=root / "ipv6-backup.json"),
                patch.object(ipv6_settings, "restore") as ipv6,
                patch.object(environment_settings, "backup_path", return_value=root / "environment-backup.json"),
                patch.object(environment_settings, "restore", return_value="环境已恢复") as env,
            ):
                with patch.object(reset_assistant, "verify_restored", return_value=[]) as verify:
                    result = reset_assistant.run()
                    verify.assert_called_once()
            self.assertTrue(result["complete"], result)
            global_restore.assert_called_once_with("tun-restore")
            desktop_restore.assert_called_once_with()
            schema.assert_called_once_with(root)
            route.assert_called_once_with("restore")
            port.assert_called_once_with(app, 123, restore=True)
            env.assert_called_once_with()
            ipv6.assert_not_called()

    def test_proxy_failure_does_not_prevent_other_recovery(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            backup = root / "ipv6"
            backup.touch()
            with (
                patch.object(tunnel_guard, "change", return_value={"mode": "off"}),
                patch.object(desktop_guard, "restore", return_value="已恢复") as desktop,
                patch.object(oneclick, "current_app", side_effect=oneclick.ClientNotRunning("请启动 v2rayN")),
                patch.object(ipv6_settings, "backup_path", return_value=backup),
                patch.object(ipv6_settings, "restore", return_value="IPv6 已恢复") as ipv6,
                patch.object(environment_settings, "backup_path", return_value=root / "absent"),
            ):
                with patch.object(reset_assistant, "verify_restored", return_value=[]):
                    result = reset_assistant.run()
            self.assertFalse(result["complete"])
            self.assertTrue(any(not step["ok"] and "v2rayN" in step["detail"] for step in result["steps"]))
            desktop.assert_called_once_with()
            ipv6.assert_called_once_with()
