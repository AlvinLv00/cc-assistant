from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tkinter as tk
import unittest
from unittest.mock import patch

import app_inventory
import diagnostics
import oneclick
import panel


class DesktopRegistrationTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        stack.enter_context(patch.dict(os.environ, {"LOCALAPPDATA": str(self.folder), "APPDATA": str(self.folder)}))
        self.registration = {"desktop": [{"name": "Claude", "version": "4.29.0.0"}], "store": []}
        stack.enter_context(patch.object(oneclick, "powershell", side_effect=lambda *a, **kw: json.dumps(self.registration)))

    def test_registration_only_can_reinstall_in_panel(self):
        data = app_inventory.detect()
        self.assertFalse(data["claude-desktop"][0])
        root = tk.Tk()
        self.addCleanup(root.destroy)
        app = panel.Panel(root, autostart=False)
        app.render_apps(data)
        app.refresh_controls()
        _, detail, install, _ = app.app_rows["claude-desktop"]
        self.assertIn("未找到可启动程序", detail.cget("text"))
        self.assertEqual(install.cget("text"), "重新安装")
        self.assertTrue(install.instate(["!disabled"]))
        with patch.object(app, "auxiliary", side_effect=lambda _, key, fn: fn()), patch.object(app_inventory, "install") as run:
            install.invoke()
            run.assert_called_once_with("claude-desktop", reinstall=True)

    def test_traces_and_broken_store_registration_are_not_installs(self):
        (self.folder / "Claude").mkdir()
        self.registration["store"] = [{"family": app_inventory.CLAUDE_FAMILY, "version": "1.0", "launchable": False}]
        self.assertFalse(app_inventory.detect()["claude-desktop"][0])
        self.registration["store"][0]["launchable"] = True
        self.assertTrue(app_inventory.detect()["claude-desktop"][0])

    def test_valid_custom_install_detected(self):
        exe = self.folder / "custom" / "Claude.exe"
        exe.parent.mkdir()
        exe.touch()
        self.registration["desktop"][0]["location"] = str(exe.parent)
        self.assertEqual(app_inventory.detect()["claude-desktop"][:3], (True, "4.29.0.0", exe))

    def test_force_reinstall_rechecks_files_even_if_winget_reports_no_upgrade(self):
        winget = self.folder / "Microsoft/WindowsApps/winget.exe"
        winget.parent.mkdir(parents=True)
        winget.touch()
        with patch.object(app_inventory.subprocess, "run", return_value=subprocess.CompletedProcess([], 0x8A15002B)) as run, patch.object(app_inventory.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "仍未检测到"):
                app_inventory.install("claude-desktop", reinstall=True)
            self.assertIn("--id Anthropic.Claude --source winget --force", run.call_args.args[0][-1])


class BindingSelectionTests(unittest.TestCase):
    def test_changed_credentials_make_pending_and_invalidate_previous_action(self):
        tag = "sample-proxy-" + oneclick.FIXED
        def outbound(key, password):
            return {"tag": key, "protocol": "socks", "settings": {"servers": [
                {"address": "home.example", "port": 1080, "users": [{"user": "u", "pass": password}]}]}}
        cfg = {"outbounds": [outbound("proxy", "new"), outbound(tag, "old")]}
        self.assertTrue(diagnostics.socks_binding_pending(cfg))
        def token():
            return oneclick.binding_token([diagnostics.route_identity(cfg, t) for t in ("proxy", tag)])
        before = token()
        cfg["outbounds"][1] = outbound(tag, "new")
        self.assertNotEqual(token(), before)
        self.assertFalse(diagnostics.socks_binding_pending(cfg))
