import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import claude_sources


class ClaudeSourcesTests(unittest.TestCase):
    def test_provenance_redaction_and_unreadable_settings(self):
        with TemporaryDirectory() as folder:
            user = Path(folder) / "user"
            project = Path(folder) / "work"
            user.mkdir()
            (project / ".claude").mkdir(parents=True)
            (user / "settings.json").write_text(json.dumps({
                "env": {"HTTPS_PROXY": "http://user:secret-x@127.0.0.1:1999/secret-y",
                        "ANTHROPIC_API_KEY": "secret-z", "OTHER_SECRET": "secret-w"},
                "apiKeyHelper": "echo secret-q"}), encoding="utf-8-sig")
            (project / ".claude/settings.json").write_text('{"secret-a":', encoding="utf-8")
            (project / ".claude/settings.local.json").write_text('{"env":{"HTTP_PROXY":""}}', encoding="utf-8")
            with patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(user), "PATH": "",
                                         "ANTHROPIC_BASE_URL": "https://user:secret-b@example.test/secret-c",
                                         "https_proxy": "http://localhost:10808"}, clear=True):
                output = claude_sources.report(project)
            for expected in ("10808", "1999", "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "apiKeyHelper",
                             "解析失败", "项目个人设置", "设置为空", "CLAUDE_CONFIG_DIR"):
                self.assertIn(expected, output)
            self.assertNotIn("secret-", output)
            self.assertNotIn("example.test", output)
            self.assertNotIn("OTHER_SECRET", output)

    def test_path_precedence_without_running_launchers(self):
        with TemporaryDirectory() as directory:
            paths = [Path(directory) / part for part in ("one", "two")]
            files = []
            for folder in paths:
                folder.mkdir()
                executable = folder / ("claude.exe" if os.name == "nt" else "claude")
                executable.write_text("fixture", encoding="utf-8")
                executable.chmod(0o700)
                files.append(executable)
            env = {"PATH": os.pathsep.join(str(p) for p in [paths[1], paths[0], paths[1]])}
            self.assertEqual(claude_sources.path_launchers(env), files[::-1])

    def test_invalid_url_and_oversize_file_hide_values(self):
        self.assertEqual(claude_sources.describe_value("HTTP_PROXY", "http://[secret"),
                         "已指定地址（已隐藏）")
        with TemporaryDirectory() as folder:
            path = Path(folder) / "settings.json"
            path.write_bytes(b"x" * (1024 * 1024 + 1))
            self.assertIn("超过", claude_sources.file_rows(path)[0])

