import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import agent_maintenance as m
import claude_sources as sources
import diagnostics
import domain_audit


class ReviewTests(unittest.TestCase):
    def test_conflicts_are_named_not_disclosed(self):
        sources_list = [("助手进程", {"https_proxy": "private-1", "TZ": "Asia/Tokyo"}),
                        ("Windows 用户变量", {"HTTPS_PROXY": "private-2", "TZ": "Asia/Tokyo"})]
        rows = "\n".join(sources.conflict_rows(sources_list, {"browserZone": "Asia/Kuala_Lumpur"}))
        self.assertIn("HTTPS_PROXY", rows)
        self.assertIn("Windows 用户变量", rows)
        self.assertNotIn("private-", rows)
        self.assertIn("浏览器时区名称不同", rows)
        self.assertNotIn("TZ 在不同来源", rows)

    def test_mac_timezone_and_tool_presence_only(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve()
            (home / ".ccacc-shell").mkdir()
            (home / ".claude/accounts").mkdir(parents=True)
            (home / ".claude/accounts/private").write_text("private-data")
            with (patch.object(sources.sys, "platform", "darwin"), patch.object(Path, "home", return_value=home),
                  patch.object(sources, "registered_sources", return_value=[]),
                  patch.dict(os.environ, {"PATH": "", "TZ": "Asia/Tokyo"}, clear=True),
                  patch.object(sources.os, "readlink", return_value="/var/db/timezone/zoneinfo/Asia/Tokyo")):
                report = sources.report()
                self.assertIn("macOS 管理设置", report)
                self.assertIn("系统时区 Asia/Tokyo", report)
                self.assertIn(".ccacc-shell", report)
                self.assertIn(".claude/accounts", report)
                self.assertNotIn("private", report)

    def test_probe_failure_invalidates_success_even_if_an_older_probe_returns_late(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(diagnostics.residential, "remember_measurement"):
            root = Path(tmp)
            now = time.monotonic()
            diagnostics.fixed_sample(root, "a", now - 3, "1.1.1.1")
            self.assertEqual(diagnostics.sample_badge(root, "a")[1], "good")
            self.assertNotEqual(diagnostics.sample_badge(root, "b")[1], "good")
            diagnostics.fixed_sample(root, "a", now - 1, None)
            diagnostics.fixed_sample(root, "a", now - 2, "1.1.1.1")
            self.assertIn("未通过", diagnostics.sample_badge(root, "a")[0])
            with patch.object(time, "monotonic", return_value=now+301):
                self.assertIn("待实测", diagnostics.sample_badge(root, "a")[0])
            self.assertEqual(diagnostics.BindingReading(), diagnostics.BindingReading(badge=("changed", "bad")))

    def test_shared_review_does_not_assert_ownership(self):
        self.assertEqual(len(set(domain_audit.REVIEW_HOSTS)), 42)
        report = domain_audit.report({}, None, {}, "socks")
        self.assertIn("未核验　stripe.dev", report)
        self.assertIn("未核验　modelcontextprotocol.io", report)
        self.assertIn("未核验　2607:6bc0::1", report)

    def test_single_cleanup_checks_running_processes(self):
        with patch.object(m, "running_claude", return_value=["Claude"]), patch.object(m, "clean") as clean:
            with self.assertRaises(RuntimeError):
                m.clean_selected([m.Item(m.SETTINGS, Path.home(), Path("settings.json"))])
            clean.assert_not_called()


@unittest.skipUnless(os.name == "nt", "Windows user-scoped preferences and app rules")
class WindowsRecoveryTests(unittest.TestCase):
    def setUp(self):
        import claude_recovery
        self.r = claude_recovery
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.enterContext(patch.object(Path, "home", return_value=self.home))
        self.enterContext(patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": "", "APPDATA": str(self.home / "App"),
                                                 "LOCALAPPDATA": str(self.home / "Local")}))
        self.enterContext(patch.object(m, "running_claude", return_value=[]))
        self.file = self.home / ".claude/settings.json"
        self.file.parent.mkdir()
        self.file.write_text(json.dumps({"theme":"dark", "hooks":["private"], "permissions":{"allow":["Bash"]},
                                         "env":{"ANTHROPIC_API_KEY":"private", "DISABLE_TELEMETRY":"1"}}))

    def test_restore_allowlist_dpapi_and_no_overwrite(self):
        self.assertEqual(m.clean_selected(m.inventory(), True), (1, []))
        self.assertFalse(self.file.exists())
        self.assertTrue(self.r.summary()[1])
        with self.r.local_records.database() as db:
            data = self.r.local_records.read(db, self.r.SNAPSHOT)
            self.assertNotIn("private", str(data))
            self.assertNotIn("permissions", str(data))
            self.assertNotIn(b"DISABLE_TELEMETRY", db.execute(
                "SELECT payload FROM vault WHERE name=?", (self.r.SNAPSHOT,)).fetchone()[0])
        self.file.write_text('{"theme":"light"}')
        with self.assertRaises(ValueError):
            self.r.restore()
        self.assertEqual(json.loads(self.file.read_bytes()), {"theme":"light"})
        with self.assertRaises(ValueError):
            m.clean_selected(m.inventory(), True)
        self.assertTrue(self.file.exists())
        self.file.unlink()
        self.r.restore()
        self.assertEqual(json.loads(self.file.read_bytes()), {"theme":"dark", "env":{"DISABLE_TELEMETRY":"1"}})
        self.file.write_text('{"other":1}')
        self.r.restore()
        self.assertEqual(json.loads(self.file.read_bytes())["other"], 1)
        self.r.discard()
        self.assertFalse(self.r.summary()[1])

    def test_interrupted_operation_is_visible(self):
        with patch.object(m, "clean", side_effect=OSError), self.assertRaises(OSError):
            m.clean_selected(m.inventory(), True)
        self.assertIn("未完成", self.r.summary()[0])
        self.assertTrue(self.r.pending())
        self.assertTrue(self.file.exists())

    def test_preserve_independent_archives(self):
        import claude_cleanup
        (self.file.parent / "accounts").mkdir()
        plan = claude_cleanup.Audit()
        with patch.object(claude_cleanup, "custom_dirs", return_value=set()):
            claude_cleanup.file_inventory(plan)
        self.assertNotIn(self.file.parent, [i.path for i in plan.files])
        self.assertIn("accounts", plan.report())

    def test_helpers_scoped_to_installation_and_real_rules(self):
        import desktop_guard as guard
        import claude_protection
        helper = self.home / "AnthropicClaude/app-1/cowork-svc.exe"
        helper.parent.mkdir(parents=True)
        helper.write_bytes(b"fixture")
        self.assertTrue(guard.validate_paths([helper]))
        shared = self.home / "github-mcp-server.exe"
        shared.write_bytes(b"fixture")
        with self.assertRaises(ValueError):
            guard.validate_paths([shared])
        state = dict(paths=[], ready=True, healthy=True, errors=[])
        self.assertEqual(claude_protection.application_results([helper], state, [])["桌面辅助程序"][2], "warn")
        state["paths"].append(helper)
        self.assertEqual(claude_protection.application_results([helper], state, [])["桌面辅助程序"][2], "good")
        root = str(helper.parent / "Claude.exe")
        rows = [dict(program=root, pid=1, parent=0, birth=1, name="Claude.exe"),
                dict(program=str(helper), pid=2, parent=1, birth=2, name=helper.name)]
        self.assertEqual(guard.unprotected_children([root, helper], rows, covered=[root]), [helper.name])
        self.assertEqual(guard.unprotected_children([root], rows, covered=[root, helper]), [])
