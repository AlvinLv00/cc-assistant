from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

import claude_protection as c
import claude_sources
import desktop_controls
import diagnostics


PROXY = "http://127.0.0.1:16543"
DOMAINS = ["full:events.example.org", "domain:anthropic.com"]


class ClaudeProtectionTests(unittest.TestCase):
    def test_bypass_scope_and_redaction(self):
        for entry in ["*", "*.anthropic.com", "example.org", "events.example.org:443",
                      "127.0.0.1 .api.anthropic.com"]:
            state = c.cli_result([{"https_proxy": PROXY}, {"no_proxy": entry}], PROXY, DOMAINS)
            self.assertEqual(state[2], "bad")
            self.assertNotIn("example.org", str(state))
        self.assertFalse(claude_sources.bypasses_domains("notanthropic.com,unrelated.example.org", DOMAINS))
        self.assertEqual(c.cli_result([{"HTTPS_PROXY": PROXY, "NO_PROXY": "localhost,::1",
                        "DISABLE_TELEMETRY":"1", "DISABLE_ERROR_REPORTING":"1"}], PROXY, DOMAINS)[2], "blue")
        for key in ("HTTPS_PROXY", "ANTHROPIC_BASE_URL", "ALL_PROXY"):
            result = c.cli_result([{"HTTPS_PROXY": PROXY}, {key: "http://secret:pass@domain.test"}], PROXY, DOMAINS)
            self.assertNotIn("secret", str(result))
            self.assertIn(result[2], ("bad", "warn"))

    def test_only_current_native_paths_count(self):
        old = "AnthropicClaude/app-1/Claude.exe"
        new = "AnthropicClaude/app-2/Claude.exe"
        cli = ".local/bin/claude.exe"
        state = dict(paths=[old, cli], healthy=True, ready=True, errors=[])
        result = c.application_results([new, cli], state, [])
        self.assertEqual(result["Claude 桌面版"][2], "bad")
        self.assertEqual(result["Claude Code CLI"][2], "good")
        self.assertEqual(c.application_results([cli], state, [Path("claude.cmd")])["Claude Code CLI"][2], "warn")
        state["errors"] = ["error"]
        self.assertEqual(c.application_results([cli], state, [])["Claude Code CLI"][2], "warn")

    def test_connection_readback_cannot_assert_exit_or_ignore_other_ports(self):
        rows = [{"host":"::ffff:127.0.0.1", "port":16543}]
        self.assertEqual(c.connection_result([], PROXY)[2], "quiet")
        self.assertEqual(c.connection_result(rows, PROXY)[2], "good")
        self.assertEqual(c.connection_result(rows, None)[2], "warn")
        rows.append({"host":"::1", "port":16543})
        self.assertEqual(c.connection_result(rows, PROXY)[2], "warn")
        rows.append({"host":"2001:db8::15", "port":443})
        result = c.connection_result(rows, PROXY)
        self.assertEqual(result[2], "bad")
        self.assertNotIn("2001:", str(result))

    def test_reject_partial_routes_and_wrong_final_outbound(self):
        with (patch.object(diagnostics, "active_runtime", return_value=(None, {})),
              patch.object(diagnostics, "active_rule_set", return_value=True),
              patch.object(diagnostics, "shared_fixed_route", side_effect=[None, "fixed"]),
              patch.object(diagnostics, "service_groups", return_value={}),
              patch.object(desktop_controls.oneclick, "outbound_path", return_value=[("vmess", "x", 443)]),
              patch.object(diagnostics, "strict_proxy_address") as connect):
            for _ in range(2):
                with self.assertRaises(ValueError):
                    desktop_controls.local_http_proxy()
            connect.assert_not_called()

    def test_timeout_redacts_and_does_not_change_policy(self):
        timeout = subprocess.TimeoutExpired("secret-command", 9)
        with (patch.object(c.desktop_guard, "powershell", side_effect=timeout),
              patch.object(c.desktop_guard, "install") as install, patch.object(c.desktop_guard, "restore") as restore,
              patch.object(c.desktop_controls, "local_http_proxy", side_effect=timeout),
              patch.object(c.claude_sources, "read_config", side_effect=ValueError)):
            result = c.inspect()
        self.assertEqual(set(result), set(c.CHECKS))
        self.assertNotIn("secret-command", str(result))
        self.assertNotIn("good", str(result))
        install.assert_not_called()
        restore.assert_not_called()
