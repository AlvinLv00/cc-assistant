import unittest
from unittest.mock import patch

import browser_privacy as privacy
import diagnostics
import network_checks


class NetworkPrivacyTests(unittest.TestCase):
    def compare(self, summary, ipv4="", ipv6=""):
        report = privacy.readings({"browserIPv4": ipv4, "browserIPv6": ipv6, "ice": [ipv4, ipv6]})
        return privacy.route_comparison(
            [(summary, "", "", True), ("Claude 固定线路 · IPinfo · 8.8.8.8", "", "", True)], report)

    def test_matching_rtc_and_browser_can_still_differ_from_proxy(self):
        current = "当前线路 · IPinfo · 1.1.1.1  (US)"
        self.assertEqual("出口不同", self.compare(current, "8.8.8.8")[0])
        self.assertEqual("样本一致", self.compare(current, "1.1.1.1")[0])
        self.assertEqual("待核验", self.compare("本机公网出口 · IPinfo · 1.1.1.1", "1.1.1.1")[0])
        self.assertEqual("待核验", self.compare("Claude 固定线路 · IPinfo · 1.1.1.1", "1.1.1.1")[0])

    def test_comparison_separates_families_and_changing_samples(self):
        current = "当前与 Claude 固定线路 · IPinfo · 1.1.1.1  (US)"
        dual = current + "\nIPv4 1.1.1.1 · IPv6 2606:4700:4700::1111"
        self.assertEqual("对照不足", self.compare(current, "1.1.1.1", "2606:4700::1111")[0])
        self.assertEqual("出口不同", self.compare(dual, "1.1.1.1", "2606:4700::1111")[0])
        self.assertEqual("样本一致", self.compare(dual, "1.1.1.1", "2606:4700:4700::1111")[0])
        self.assertEqual("对照不足", self.compare(current + "\nIPv4 8.8.8.8", "1.1.1.1")[0])
        missing_geo = "当前线路 · IPinfo · IPv4 1.1.1.1\nIPv6 未测得\n出口类型 · 未识别"
        self.assertEqual("样本一致", self.compare(missing_geo, "1.1.1.1")[0])

    def test_unavailable_proxy_stops_dns_without_system_fallback(self):
        with (patch.object(privacy.sys, "platform", "win32"),
              patch.object(diagnostics, "configured_exit_runtime") as runtime,
              patch.object(privacy.oneclick, "listener_ready", return_value=False),
              patch.object(network_checks, "system_https", side_effect=AssertionError),
              patch.object(privacy, "dns_request", side_effect=AssertionError)):
            for runtime.return_value in (None, ("root", {}, True)):
                self.assertFalse(privacy.browser_probe_ready())
                with self.assertRaises(ValueError):
                    privacy.DnsTests().network_sample()

    def test_proxy_exceptions_only_report_counts(self):
        hosts = ["api.anthropic.com", "claude.ai", "chatgpt.com"]
        bypass = "<local>;127.*;*.PRIVATE.example;*.Anthropic.COM;https://claude.ai:443"
        self.assertEqual(network_checks.proxy_exceptions(bypass, hosts), set(hosts[:2]))
        self.assertFalse(network_checks.proxy_exceptions("*.evilclaude.ai;localhost;192.168.*", hosts))
        self.assertEqual(network_checks.proxy_exceptions("*", hosts), set(hosts))
        reading = network_checks.describe_system_proxy({}, "127.0.0.1:10808", False, False, bypass, hosts)
        self.assertEqual(reading[0], "代理例外")
        self.assertNotIn("PRIVATE", reading[1])
        self.assertNotIn("anthropic", reading[1])
