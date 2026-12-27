import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import app_inventory
import browser_privacy
import desktop_preferences
import environment_check


class BrowserPrivacyTests(unittest.TestCase):
    def test_no_public_candidates_is_unverified_even_with_http_ip(self):
        result = browser_privacy.readings({"browserIPv4": "1.1.1.1", "ice": ["192.168.1.4", "track.local"]})
        self.assertEqual(result["浏览器公网 IP"][0], "已测得")
        self.assertEqual(result["WebRTC 实测"][0], "未验证")
        self.assertEqual(result["DNS 实测"][0], "未验证")

    def test_reports_only_observed_same_family_difference(self):
        base = {"browserIPv4": "1.1.1.1", "browserIPv6": "2606:4700::1111"}
        self.assertEqual(browser_privacy.readings({**base, "ice": ["8.8.8.8"]})["WebRTC 实测"][0], "有差异")
        self.assertEqual(browser_privacy.readings({**base, "ice": ["1.1.1.1"]})["WebRTC 实测"][0], "样本一致")
        self.assertEqual(browser_privacy.readings({"browserIPv4": "1.1.1.1", "ice": ["2606:4700::1111"]})["WebRTC 实测"][0], "待核对")

    def test_proxy_dns_sample_is_distinguished_from_browser_resolvers(self):
        items = [{"ip": "8.8.8.8", "operator": "Google"}, {"ip": "1.1.1.1", "operator": "Cloudflare"}]
        self.assertEqual(browser_privacy.readings({"proxyDNS": items})["DNS 实测"][0], "未验证")
        self.assertEqual(browser_privacy.readings({"dns": items})["DNS 实测"][0], "多组待核对")

    @patch.object(browser_privacy.DnsTests, "request")
    def test_dns_only_allows_service_hostnames_and_current_session_tokens(self, request):
        test = browser_privacy.DnsTests()
        request.return_value = {"testId": "abcDEF0123", "hostnames": ["a.t.dnsleak.dev", "https://other.example/"]}
        with self.assertRaises(ValueError):
            test.start()
        with self.assertRaises(ValueError):
            test.result("abcDEF0123")
        request.return_value = {"testId": "abcDEF0123", "hostnames": ["a.t.dnsleak.dev"]}
        self.assertEqual(test.start()["id"], "abcDEF0123")
        request.return_value = {"resolvers": [
            {"ip": "8.8.8.8", "role": "resolver", "operator": "Google", "country": "US"},
            {"ip": "1.1.1.1", "role": "observer"}, {"ip": "127.0.0.1", "role": "resolver"},
        ]}
        self.assertEqual(test.result("abcDEF0123"), [{"ip": "8.8.8.8", "operator": "Google", "country": "US"}])
        self.assertEqual(request.call_args.args[-1], "/result/abcDEF0123")

    def test_browser_post_origin_is_scoped(self):
        from urllib.error import HTTPError
        from urllib.request import Request, build_opener, ProxyHandler

        browser = environment_check.BrowserSession()
        form = {"browserLanguage": "en-US", "browserIPv4": "1.1.1.1", "ice": ["8.8.8.8"]}
        opener = build_opener(ProxyHandler({}))
        try:
            def send(origin, path="result", payload=form):
                return opener.open(Request(browser.url + path, data=json.dumps(payload).encode(),
                                           headers={"Origin": origin, "Content-Type": "application/json"}), timeout=3)
            with self.assertRaises(HTTPError) as rejected:
                send("https://example.com")
            self.assertEqual(rejected.exception.code, 403)
            rejected.exception.close()
            with send(browser.origin) as accepted:
                self.assertEqual(accepted.status, 200)
            facts, result = browser.results.get(timeout=3)
            self.assertEqual(facts, {"browserLanguage": "en-US"})
            self.assertEqual(result["WebRTC 实测"][0], "有差异")
            with send(browser.origin, "dns-observation", {"dns": [{"ip": "8.8.8.8", "operator": "Google"}]}) as accepted:
                self.assertEqual(accepted.status, 200)
            report, resolvers = browser.dns_results.get(timeout=3)
            self.assertIn("8.8.8.8 Google", report[1])
            self.assertEqual(resolvers[0]["operator"], "Google")
        finally:
            browser.close()


class DesktopFeaturesTests(unittest.TestCase):
    def test_notice_repeats_only_after_recovery(self):
        gate = desktop_preferences.NotificationGate()
        self.assertFalse(gate.update("proxy", True, threshold=2))
        self.assertTrue(gate.update("proxy", True, threshold=2))
        self.assertFalse(gate.update("proxy", True, threshold=2))
        self.assertFalse(gate.update("proxy", False, threshold=2))
        self.assertFalse(gate.update("proxy", True, threshold=2))
        self.assertTrue(gate.update("proxy", True, threshold=2))

    def test_startup_does_not_fall_back_to_an_unrelated_executable(self):
        with tempfile.TemporaryDirectory() as directory:
            staged = Path(directory) / "CC Assistant 1.3.0.exe"
            stable = staged.with_name("CC Assistant.exe")
            staged.write_bytes(b"abc")
            stable.write_bytes(b"xyz")
            with (patch.object(desktop_preferences.oneclick, "FROZEN", True),
                  patch.object(desktop_preferences.sys, "executable", str(staged))):
                self.assertIn(staged.name, desktop_preferences.startup_command())
                timestamp = stable.stat().st_mtime_ns
                stable.write_bytes(staged.read_bytes())
                os.utime(stable, ns=(timestamp, timestamp))
                self.assertIn(stable.name, desktop_preferences.startup_command())
                self.assertTrue(desktop_preferences.startup_command().endswith(" --startup"))
                stable.write_bytes(b"xyz")
                os.utime(stable, ns=(timestamp, timestamp))
                self.assertIn(staged.name, desktop_preferences.startup_command())

    def test_install_has_fixed_powershell_target(self):
        with tempfile.TemporaryDirectory() as directory:
            alias = Path(directory) / "Microsoft/WindowsApps/winget.exe"
            alias.parent.mkdir(parents=True)
            alias.touch()
            with (patch.dict(os.environ, {"LOCALAPPDATA": directory}),
                  patch.object(app_inventory.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run):
                app_inventory.install("codex")
                command = run.call_args.args[0]
                self.assertTrue(command[0].endswith("powershell.exe"))
                self.assertIn("--id OpenAI.Codex --source winget", command[-1])
                self.assertNotIn("iex", command[-1])
                with self.assertRaises(KeyError):
                    app_inventory.install("anything arbitrary")
