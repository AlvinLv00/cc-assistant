from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import claude_sources
import diagnostics as d
import domain_audit as audit
import oneclick
import proxy_profiles


class DomainAuditTests(unittest.TestCase):
    def test_core_coverage_and_boundaries(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(
                oneclick, "service_domains_file", return_value=Path(folder) / "empty.json"):
            rules = d.package_domains()
        self.assertEqual(len(audit.CORE_HOSTS), 23)
        self.assertEqual(len(audit.SHARED_HOSTS), 17)
        self.assertEqual(len(d.sample_hosts(rules + d.CLAUDE_SAMPLES)), 44)
        for h in audit.CORE_HOSTS:
            self.assertTrue(audit.covered(h, rules), h)
        for h in (*audit.SHARED_HOSTS, "notanthropic.com", "claude.ai.example", "sub.us.sentry.io"):
            self.assertFalse(audit.covered(h, rules), h)

    def test_custom_additions_in_all_profile_formats(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(
                oneclick, "service_domains_file", return_value=Path(directory)/"extra.json"):
            oneclick.service_domains_file().write_text(
                '{"antigravity":["full:dev.example"],"gemini":["domain:gem.example"],'
                '"muse":["full:muse.example","domain:muse.ai"]}', encoding="utf8")
            domains = d.all_service_domains()
            self.assertEqual(domains.count("domain:muse.ai"), 1)
            self.assertTrue({"full:dev.example", "domain:gem.example", "full:muse.example"} <= set(domains))
            clash = proxy_profiles.build_rules("Clash / Mihomo", "home")
            xray, = proxy_profiles.build_rules("Xray", "home")
            exact, suffix = proxy_profiles.build_rules("sing-box", "home")
            self.assertEqual(xray["outboundTag"], "home")
            self.assertEqual(xray["domain"], domains)
            self.assertEqual({exact["outbound"], suffix["outbound"]}, {"home"})
            for entry in domains:
                kind, host = entry.split(":")
                if kind == "domain":
                    self.assertIn(host, suffix["domain_suffix"])
                    self.assertIn(f"DOMAIN-SUFFIX,{host},home", clash)
                else:
                    self.assertIn(host, exact["domain"])
                    self.assertIn(f"DOMAIN,{host},home", clash)
            for unrelated in ("www.facebook.com", "mail.google.com", "notmuse.ai", "gemini.google.com.test",
                              "other.ingest.us.sentry.io", "other.datadoghq.com", "www.meta.com"):
                self.assertFalse(audit.covered(unrelated, domains))

    def test_host_only_log_formats(self):
        for destination in ("tcp:Example.COM:443", "example.com:80", "//example.com:443",
                            "udp:example.com.:443", "https://example.com/path?q=hidden",
                            "http://user:password@example.com/private", "http://example.com:80/"):
            with self.subTest(destination=destination):
                entry = audit.access_entry(f"from local accepted {destination} [socks -> block] email: name")
                self.assertEqual(entry[0], "example.com")
                self.assertEqual(entry[2:], ("socks", "block"))
        for bad in ("127.0.0.1:443", "tcp:[::1]:80", "//example.org:123456", "noport.test",
                    "domain..test:443", "//[bad:443", "broken:port", "http://host.invalid%20data/"):
            self.assertIsNone(audit.access_entry(f"accepted {bad} [socks -> block]"))

    def test_recent_rejections_keep_known_hosts_without_disclosing_urls(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log = root / "access.log"
            log.write_text("accepted //api.anthropic.com:443 [socks -> sink]\n"
                           "accepted http://login:secret@other.test/a?private [http >> sink]\n"
                           "accepted tcp:api.anthropic.com:443 [socks -> sink]\n"
                           "accepted tcp:allowed.test:443 [socks -> proxy]\n"
                           "accepted http://cdn.example.org/path [socks2 -> sink]\n"
                           "accepted udp:rtc.example.org:3478 [socks2 -> sink]\n", encoding="utf-8")
            config = {"log": {"access": str(log)}, "outbounds": [{"tag": "sink", "protocol": "blackhole"}]}
            with patch.object(d, "active_runtime", return_value=(root, config)):
                result = "\n".join(d.recent_rejected_domains()[1])
                self.assertIn("api.anthropic.com　2 次", result)
                self.assertIn("other.test", result)
                for text in ("allowed.test", "secret", "private", "login", "/path"):
                    self.assertNotIn(text, result)
                self.assertEqual(d.recent_rejected_domains(desktop_only=True)[1], ("cdn.example.org",))
                log.unlink()
                self.assertIn("无法读取", d.recent_rejected_domains()[0])

    def test_isolated_report_and_stale_results(self):
        tag = "bound-proxy-" + oneclick.FIXED
        config = {"inbounds": [{"tag": "socks", "port": 10808, "protocol": "mixed"}],
                  "outbounds": [{"tag": tag, "protocol": "socks"}, {"tag": "sink", "protocol": "blackhole"},
                                {"tag": "proxy", "protocol": "vmess"}],
                  "routing": {"rules": [{"domain": entries, "outboundTag": tag}
                                        for entries in d.service_groups().values()]}}
        matches = dict.fromkeys(d.sample_hosts(d.service_samples(d.service_groups())), tag)
        matches.update(dict.fromkeys(audit.SHARED_HOSTS, "proxy"))
        matches.update({"assets.claude.ai": "sink", "cdn.jsdelivr.net": "sink", "api.meta.ai": "proxy"})
        with patch.object(d, "active_runtime", return_value=("test", config)) as current, \
                patch.object(d, "simulate_routes", return_value=matches), \
                patch.object(d, "request_probe", side_effect=AssertionError):
            result = d.audit_claude_domains()[0]
            self.assertIn("专项样本需核对　assets.claude.ai", result)
            self.assertIn("共享依赖受阻　cdn.jsdelivr.net", result)
            self.assertIn("Meta Muse    5/6", result)
            self.assertIn("未命中    api.meta.ai", result)
            self.assertIn("遥测与错误上报", result)
            self.assertIn("固定出口　o1158394.ingest.us.sentry.io", result)
            self.assertNotIn(tag, result)
            current.side_effect = [("test", config), ("test", {})]
            with self.assertRaisesRegex(ValueError, "发生变化"):
                d.audit_claude_domains()

    def test_duplicate_inputs_keep_original_counts(self):
        with patch.object(d, "simulate_routes", return_value={"example.org": "ok"}) as probe:
            self.assertEqual(d.check_route_matches(None, {}, ["domain:example.org", "full:example.org"], "ok"), 2)
            probe.assert_called_once_with(None, {}, ["example.org"])

    def test_cli_proxy_warnings_are_redacted(self):
        describe = claude_sources.describe_value
        self.assertIn("不支持 SOCKS", describe("HTTPS_PROXY", "socks5://secret@example.com"))
        for bypass in ("*", "localhost .anthropic.com", "127.0.0.1,platform.claude.com:443"):
            self.assertIn("跳过", describe("NO_PROXY", bypass))
        self.assertNotIn("跳过", describe("NO_PROXY", "notanthropic.com"))
        self.assertNotIn("secret", describe("NO_PROXY", "secret.org,api.anthropic.com"))
