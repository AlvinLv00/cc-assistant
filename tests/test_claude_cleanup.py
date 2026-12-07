import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if sys.platform == "win32":
    import claude_cleanup as c


@unittest.skipUnless(sys.platform == "win32", "Windows installation inventory")
class ClaudeCleanupTests(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.roaming = self.home / "roaming"
        self.local = self.home / "local"
        self.enterContext(patch.dict(os.environ, {
            "APPDATA": str(self.roaming), "LOCALAPPDATA": str(self.local),
            "ProgramFiles": str(self.home / "programs"),
        }))
        self.enterContext(patch.object(Path, "home", return_value=self.home))
        self.custom = self.enterContext(patch.object(c, "custom_dirs", return_value=set()))

    def put(self, p, data="sample"):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data, encoding="utf-8")
        return p

    def scan_files(self):
        snapshot = c.Audit()
        c.file_inventory(snapshot)
        return snapshot

    def test_removes_desktop_cli_and_user_files_and_preserves_other_apps(self):
        for p in (self.home / ".claude/projects/record.json", self.home / ".claude.json",
                  self.home / ".claude.json.backup.123", self.roaming / "Claude/Cookies",
                  self.local / "Packages" / c.app_inventory.CLAUDE_FAMILY / "LocalState/state",
                  self.roaming / "npm/claude.cmd"):
            self.put(p, "@anthropic-ai/claude-code")
        keep = self.put(self.home / ".codex/config.toml")
        other_shim = self.put(self.roaming / "npm/claude.ps1", "unrelated")
        with patch.object(c, "audit", side_effect=self.scan_files):
            plan = c.audit()
            self.assertEqual(len(plan.files), 6)
            result, errors = c.execute(plan)
            self.assertEqual((result.entries(), result.issues, errors), ([], [], []))
            self.assertEqual(c.execute(result)[1], [])
        self.assertTrue(keep.exists())
        self.assertTrue(other_shim.exists())

    def test_custom_folder_under_known_root_is_preserved(self):
        custom = self.roaming / "Claude/shared-work"
        file = self.put(custom / "source")
        self.custom.return_value = {custom}
        a = c.Audit(variables=["CLAUDE_CONFIG_DIR"])
        c.file_inventory(a)
        self.assertEqual(a.files, [])
        self.assertEqual(a.variables, [])
        self.assertTrue(any(str(custom) in s for s in a.issues))
        self.assertTrue(file.exists())

    def test_newly_discovered_files_require_new_preview(self):
        self.put(self.home / ".claude.json")
        plan = self.scan_files()
        late = self.put(self.roaming / "Claude/state")
        with patch.object(c, "audit", side_effect=self.scan_files):
            result, _ = c.execute(plan)
        self.assertTrue(late.exists())
        self.assertEqual(len(result.files), 1)

    def test_running_process_or_unknown_process_state_stops_cleanup(self):
        for snapshot in (c.Audit(processes=["Claude"]), c.Audit(issues=["进程核验未完成：超时"])):
            with patch.object(c, "audit", return_value=snapshot), patch.object(c.m, "clean") as clean:
                self.assertTrue(c.execute(c.Audit())[1])
                clean.assert_not_called()

    def test_desktop_appx_requires_verified_uninstall(self):
        file = self.put(self.home / ".claude.json")
        plan = self.scan_files()
        plan.installs.append(c.m.Install(c.APPX))
        with patch.object(c, "audit", side_effect=[plan, plan]), patch.object(c.oneclick, "powershell") as remove:
            _, errors = c.execute(plan)
        self.assertTrue(errors)
        self.assertTrue(file.exists())
        remove.assert_called_once_with(c.REMOVE_APPX, timeout=180)
        self.assertIn(c.app_inventory.CLAUDE_FAMILY, c.REMOVE_APPX)

    def test_manager_timeout_is_unverified(self):
        with patch.object(c.m, "installations", return_value=([], ["TimeoutExpired"])), \
             patch.object(c.oneclick, "powershell", side_effect=lambda s, **kw: "[]" if s == c.PROCESSES else
                          json.dumps({"desktop": [], "store": []})), \
             patch.object(c, "environment_names", return_value=[]), patch.object(c, "credential_names", return_value=[]):
            self.assertIn("安装渠道核验未完成：TimeoutExpired", c.audit().report())

    def test_orphan_only_owned_by_current_user_and_uninstaller_absent(self):
        missing = self.home / "Claude/Update.exe"
        key = c.ARP + "\\Claude"
        record = dict(key="HKEY_CURRENT_USER\\" + key, publisher="Anthropic, PBC",
                      uninstaller=f'"{missing}" --uninstall')
        self.assertEqual(c.orphan_registration(record), key)
        self.assertIsNone(c.orphan_registration(dict(record, publisher="Unknown")))
        self.assertIsNone(c.orphan_registration(dict(record, key="HKEY_LOCAL_MACHINE\\" + key)))
        self.put(missing)
        self.assertIsNone(c.orphan_registration(record))


    def test_desktop_package_only_no_cache_can_be_removed(self):
        state = {"registered": True}
        def shell(script, **kw):
            if script == c.PROCESSES:
                return "[]"
            if script == c.REMOVE_APPX:
                state["registered"] = False
                return ""
            row = {"family": c.app_inventory.CLAUDE_FAMILY, "version": "4.29.0.0", "launchable": False}
            return json.dumps({"desktop": [], "store": [row] if state["registered"] else []})
        with patch.object(c.oneclick, "powershell", side_effect=shell), \
             patch.object(c.m, "installations", return_value=([], [])), \
             patch.object(c, "environment_names", return_value=[]), \
             patch.object(c, "credential_names", return_value=[]), patch.object(c.shutil, "which", return_value=None):
            plan = c.audit()
            self.assertEqual(plan.installs, [c.m.Install(c.APPX)])
            self.assertFalse(plan.files)
            result, failures = c.execute(plan)
        self.assertEqual(result.entries(), [])
        self.assertFalse(failures)

    def test_ambiguous_credential_is_reported_for_review(self):
        with patch.object(c, "credential_names", return_value=["Claude Desktop", "shared/anthropic/app"]), \
             patch.object(c.m, "installations", return_value=([], [])), \
             patch.object(c, "environment_names", return_value=[]), \
             patch.object(c.oneclick, "powershell", side_effect=lambda s, **kw: "[]" if s == c.PROCESSES else
                          json.dumps({"desktop": [], "store": []})):
            a = c.audit()
        self.assertEqual(a.credentials, ["Claude Desktop"])
        self.assertTrue(any("shared/anthropic/app" in msg for msg in a.issues))
