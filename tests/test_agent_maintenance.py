import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import agent_maintenance as m


class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        for change in (patch.object(Path, "home", return_value=self.root),
                       patch.dict(os.environ, {"APPDATA": str(self.root / "app"), "LOCALAPPDATA": str(self.root / "local"),
                                               "CLAUDE_CONFIG_DIR": ""})):
            change.start()
            self.addCleanup(change.stop)

    def make(self, sub):
        p = self.root / sub
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("fixture", encoding="utf-8")
        return p

    def test_default_cache_keeps_user_data(self):
        debug = self.make(".claude/debug/sample.log")
        protected = [self.make(".claude/" + name) for name in
                     ("projects/session.jsonl", "settings.json", ".credentials.json", "skills/example", "history.jsonl")]
        items = m.inventory()
        self.assertEqual(m.clean([i for i in items if i.group == m.CACHE]), (1, []))
        self.assertFalse(debug.exists())
        self.assertTrue(all(p.is_file() for p in protected))

    def test_custom_config_never_removes_project_folder(self):
        self.make("projects/code")
        with patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(self.root)}):
            self.assertFalse(m.inventory())

    def test_profile_boundaries_and_launch(self):
        p = m.Profile("Chrome", self.root / "chrome", self.root / "A", self.root / "A", "Default", True)
        deleted = self.make("A/Default/Cache/entry")
        protected = [self.make(path) for path in ("A/Default/Network/Cookies", "A/Default/Login Data",
                     "A/Default/Bookmarks", "A/Default/Service Worker/db", "B/Default/Cache/entry")]
        self.assertEqual(m.clean([i for i in m.inventory(p) if i.group == m.BROWSER]), (1, []))
        self.assertFalse(deleted.exists())
        self.assertTrue(all(x.exists() for x in protected))
        with patch.object(m.subprocess, "Popen") as launch:
            p.launch("http://127.0.0.1/example")
            args = launch.call_args.args[0]
            self.assertIn("--user-data-dir=" + str(p.root), args)
            self.assertIn("--profile-directory=Default", args)

    def test_traversal_refused(self):
        file = self.make("external")
        removed, errors = m.clean([m.Item(m.CACHE, self.root / "profile", Path("../external"))])
        self.assertEqual(removed, 0)
        self.assertTrue(errors)
        self.assertTrue(file.exists())

    def test_redirected_cache_refused(self):
        external = self.make("outside/keep")
        link = self.root / "Cache"
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(external.parent), str(link))
        else:
            link.symlink_to(external.parent, target_is_directory=True)
        removed, errors = m.clean([m.Item(m.CACHE, self.root, Path("Cache"))])
        self.assertEqual(removed, 0)
        self.assertTrue(errors)
        self.assertTrue(external.exists())

    def test_uninstall_rechecks_ownership(self):
        with patch.object(m, "installations", return_value=([], [])), patch.object(m, "run") as run:
            with self.assertRaises(ValueError):
                m.uninstall(m.Install("npm", ("npm", "uninstall", "-g", m.CLI_PACKAGE)))
            run.assert_not_called()

    def test_real_npm_uninstall_temp_prefix(self):
        exe = m.shutil.which("npm.cmd" if os.name == "nt" else "npm")
        if not exe:
            self.skipTest("npm unavailable")
        with patch.dict(os.environ, {"npm_config_prefix": str(self.root), "npm_config_cache": str(self.root / "npm-cache"),
                                     "npm_config_offline": "true"}), patch.object(m.shutil, "which",
                side_effect=lambda name: exe if name in ("npm.cmd", "npm") else None):
            modules = Path(m.run([exe, "root", "-g"]).stdout.strip())
            self.assertTrue(modules.is_relative_to(self.root))
            package = modules / m.CLI_PACKAGE
            package.mkdir(parents=True)
            (package / "package.json").write_text(json.dumps({"name": m.CLI_PACKAGE, "version": "0.0.1"}))
            installs, issues = m.installations()
            self.assertFalse(issues)
            self.assertEqual(len(installs), 1)
            self.assertIn("已卸载", m.uninstall(installs[0]))
            self.assertFalse(package.exists())


    def test_native_uninstall_preserves_cli_configuration(self):
        keep = self.make(".claude/settings.json")
        version = self.make(".local/share/claude/versions/1.0.0")
        launcher = self.root / ".local/bin" / ("claude.exe" if os.name == "nt" else "claude")
        launcher.parent.mkdir(parents=True)
        if os.name == "nt":
            launcher.write_bytes(version.read_bytes())
        else:
            launcher.symlink_to(version)
        with patch.object(m.shutil, "which", return_value=None):
            installs, issues = m.installations()
            self.assertEqual(len(installs), 1)
            self.assertFalse(issues)
            self.assertIn("已卸载", m.uninstall(installs[0]))
            self.assertEqual(m.installations(), ([], []))
        self.assertTrue(keep.exists())
        self.assertFalse(version.exists())
        self.assertFalse(os.path.lexists(launcher))

    def test_reject_unrelated_env_name(self):
        with self.assertRaises(ValueError):
            m.reset_environment(["PATH"])
