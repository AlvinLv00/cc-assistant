import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import diagnostics
import environment_guidance
import environment_settings
import network_checks
import oneclick


class NetworkReadingsTests(unittest.TestCase):
    def test_fixed_exit_connectivity_uses_small_ip_response_and_own_timeout(self):
        with (
            patch.object(diagnostics, "route_outbounds", return_value=[{"tag": "fixed"}]),
            patch.object(diagnostics, "local_probe") as isolate,
            patch.object(diagnostics, "request_probe", return_value=b"8.8.4.4\n") as request,
        ):
            isolate.return_value.__enter__.return_value = (10808, "fixture")
            self.assertEqual(
                diagnostics.probe_route_ip(Path("client"), {}, "fixed", "固定出口", connectivity_only=True),
                ipaddress.ip_address("8.8.4.4"),
            )
            request.assert_called_once_with(10808, "fixture", "https://ipinfo.io/ip", limit=18, connect_timeout=12)
            request.return_value = b"<html>address missing</html>"
            with self.assertRaisesRegex(ValueError, "有效的 IP 地址"):
                diagnostics.probe_route_ip(Path("client"), {}, "fixed", "固定出口", connectivity_only=True)

    def test_system_proxy_matches_only_local_http_entry(self):
        config = {"inbounds": [
            {"tag": "socks", "protocol": "mixed", "listen": "127.0.0.1", "port": 10808},
            {"tag": "socks2", "protocol": "mixed", "listen": "::1", "port": 10809},
        ]}
        self.assertEqual(network_checks.describe_system_proxy(config, "127.0.0.1:10808", False, False)[0], "v2rayN")
        self.assertEqual(network_checks.describe_system_proxy(config, "127.0.0.2:10808", False, False)[0], "其他代理")
        self.assertEqual(network_checks.describe_system_proxy(config, "[::1]:10809", False, False)[0], "专用入口")
        options = "http=localhost:10808;https=corp.internal:443"
        self.assertEqual(network_checks.describe_system_proxy(config, options, False, False)[0], "分协议")
        self.assertEqual(network_checks.describe_system_proxy(config, "localhost:10808", True, False)[0], "PAC / 自动")
        self.assertEqual(network_checks.describe_system_proxy(config, "", False, False)[0], "未设置")

    def test_dns_summary_distinguishes_routed_doh_from_local_and_omits_tokens(self):
        config = {"dns": {"servers": [
            "localhost", {"address": "https://dns.example/dns-query?key=hidden"}, "https+local://dns.example",
        ]}}
        state, detail, tone = network_checks.describe_dns(config)
        self.assertEqual(state, "已读取")
        self.assertIn("经路由 DoH", detail)
        self.assertIn("本机直连 DoH", detail)
        self.assertIn("系统 DNS", detail)
        self.assertIn("路径待验证", detail)
        self.assertNotIn("hidden", detail)
        self.assertEqual(network_checks.describe_dns({})[0], "未声明")

    def test_public_ip_parser_rejects_wrong_family_and_nonpublic(self):
        self.assertEqual(diagnostics.public_address(b'{"ip":"2606:4700::1111"}', version=6),
                         ipaddress.ip_address("2606:4700::1111"))
        for value in (b'{"ip":"1.1.1.1"}', b'{"ip":"::1"}', b'{"ip":"::ffff:192.168.1.1"}'):
            with self.assertRaises(ValueError):
                diagnostics.public_address(value, version=6)

    @patch.object(diagnostics, "request_probe")
    def test_family_probe_distinguishes_no_ipv6_from_unverified_geolocation(self, request):
        request.side_effect = [b'{"ip":"1.1.1.1"}', RuntimeError("连接超时")]
        result = diagnostics.probe_families(request)
        self.assertEqual(result, ["IPv4 1.1.1.1", "IPv6 未测得（连接超时）"])
        self.assertIn("v6.ipinfo.io", request.call_args.args[-1])

    def test_scheduled_task_can_be_enabled_and_still_have_failed(self):
        failed = diagnostics.describe_update_task({"state": "Ready", "last": "2026-11-29 15:30", "code": 1})
        self.assertEqual(failed[0], "上次失败")
        self.assertIn("2026-11-29 15:30", failed[1])
        self.assertEqual(diagnostics.describe_update_task({"state": "Ready", "last": "", "code": 267011})[0], "待首跑")
        self.assertEqual(diagnostics.describe_update_task({"state": "Ready", "last": "2026-11-29 15:30", "code": 0})[0],
                         "更新成功")


class ApplyPreflightTests(unittest.TestCase):
    def test_binding_prefers_active_socks_and_preserves_saved_socks_on_ordinary_switch(self):
        fixed = f"test-proxy-{oneclick.FIXED}"
        socks = {"protocol": "socks", "settings": {"servers": [{"address": "home.example", "port": 1080}]}}
        other = {"protocol": "socks", "settings": {"servers": [{"address": "other.example", "port": 1080}]}}
        vmess = {"protocol": "vmess", "settings": {"vnext": [{"address": "front.example", "port": 443}]}}
        def config(active, pinned):
            return {"outbounds": [{**active, "tag": "proxy"}, {**pinned, "tag": fixed}],
                    "routing": {"rules": [{"domain": diagnostics.package_domains(), "outboundTag": fixed}]}}
        self.assertEqual(diagnostics.binding_outbound(config(vmess, socks))[0], fixed)
        self.assertEqual(diagnostics.binding_outbound(config(other, socks))[0], fixed)
        self.assertEqual(diagnostics.binding_outbound(config(socks, vmess))[0], "proxy")
        with self.assertRaisesRegex(ValueError, "SOCKS5"):
            diagnostics.binding_outbound(config(vmess, vmess))
        self.assertTrue(diagnostics.socks_binding_pending(config(socks, vmess)))
        self.assertFalse(diagnostics.socks_binding_pending(config(vmess, socks)))
        self.assertFalse(diagnostics.socks_binding_pending(config(socks, socks)))
        self.assertTrue(diagnostics.socks_binding_pending(config(other, socks)))
        edited = config(vmess, socks)
        edited["routing"]["rules"][0]["domain"] = ["domain:claude.ai"]
        self.assertEqual(diagnostics.binding_outbound(edited)[0], fixed)

    def test_first_apply_rejects_ordinary_proxy_without_changing_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ("guiConfigs", "binConfigs"):
                (root / name).mkdir()
            gui = root / "guiConfigs/guiNConfig.json"
            runtime = root / "binConfigs/config.json"
            gui.write_text('{"IndexId":"source"}', encoding="utf-8")
            runtime.write_text("{}", encoding="utf-8")
            files = {path: path.read_bytes() for path in (gui, runtime)}
            with (patch.object(oneclick, "current_app", return_value=(root / "v2rayN.exe", 1)),
                  patch.object(oneclick, "outbound_path", return_value=[("vless", "example.test", 443)]),
                  patch.object(diagnostics, "probe_route_ip", side_effect=RuntimeError("连接超时")) as probe):
                with self.assertRaisesRegex(ValueError, "SOCKS5"):
                    oneclick.apply("install")
                probe.assert_not_called()
            self.assertFalse((root / "agentroute").exists())
            self.assertEqual({path: path.read_bytes() for path in files}, files)

    def test_offline_socks_binding_reaches_config_validation_without_an_exit_probe(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ("guiConfigs", "binConfigs", "bin"):
                (root / name).mkdir()
            (root / "guiConfigs/guiNConfig.json").write_text('{"IndexId":"residential"}', encoding="utf-8")
            (root / "binConfigs/config.json").write_text(json.dumps({"outbounds": [
                {"tag": "proxy", "protocol": "socks", "settings": {"servers": [{"address": "home.example", "port": 1080}]}},
                {"tag": f"test-proxy-{oneclick.FIXED}", "protocol": "vmess",
                 "settings": {"vnext": [{"address": "front.example", "port": 443}]}},
            ]}), encoding="utf-8")
            for name in ("geoip.dat", "geosite.dat"):
                (root / "bin" / name).touch()
            with (patch.object(oneclick, "current_app", return_value=(root / "v2rayN.exe", 1)),
                  patch.object(diagnostics, "active_rule_set", return_value=True),
                  patch.object(diagnostics, "probe_route_ip", side_effect=RuntimeError("住宅掉线")) as probe,
                  patch.object(oneclick, "check_core", side_effect=ValueError("stop at config validation")) as validate):
                with self.assertRaisesRegex(ValueError, "stop at config validation"):
                    oneclick.apply("install")
                probe.assert_not_called()
                validate.assert_called_once()

    def test_manual_apply_disables_legacy_rule_updates(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(oneclick, "powershell") as powershell:
            root = Path(folder)
            oneclick.finish_task(root, root / "agentroute", True)
            command = powershell.call_args.args[0]
            self.assertIn("Disable-ScheduledTask", command)
            self.assertNotIn("Register-ScheduledTask", command)

    @patch.object(environment_settings, "apply")
    def test_environment_autoconfig_requires_matching_country_and_timezone(self, apply):
        for country, zone in (("US", ""), ("CA", "America/Los_Angeles"), ("US", "America/Phoenix")):
            with self.assertRaisesRegex(ValueError, "没有匹配"):
                environment_settings.apply_for_exit(lambda: ("line", "address", country, zone))
        apply.assert_not_called()
        apply.return_value = "已设置"
        details = environment_settings.apply_for_exit(lambda: ("line", "address", "US", "America/New_York"))
        self.assertEqual(details, ("美国东部", "US", "America/New_York", "已设置"))
        apply.assert_called_once_with("美国东部")

    @patch.object(environment_settings, "apply", return_value="已设置")
    def test_malaysia_exit_selects_malaysia_and_compares_shared_windows_zone(self, apply):
        probe = lambda: ("线路", "示例 IP", "MY", "Asia/Kuala_Lumpur")
        self.assertEqual(environment_settings.apply_for_exit(probe),
                         ("马来西亚", "MY", "Asia/Kuala_Lumpur", "已设置"))
        apply.assert_called_once_with("马来西亚")
        target = environment_settings.PRESETS["马来西亚"]
        self.assertEqual((target.geo, target.language, target.windows_zone), (167, "en-MY", "Singapore Standard Time"))
        self.assertEqual(environment_settings.preset_for_exit("SG", "Asia/Singapore").name, "新加坡")
        self.assertIsNone(environment_settings.preset_for_exit("MY", "Asia/Shanghai"))
        for zone in ("Asia/Kuala_Lumpur", "Asia/Kuching", "Asia/Singapore"):
            with self.subTest(zone=zone):
                self.assertEqual(environment_settings.preset_for_exit("MY", zone), target)
                for key in ("exitZone", "browserZone"):
                    self.assertEqual(environment_guidance.reading(key, {key: zone}, target).status, "match")
        facts = {"exitCountry": "MY", "systemZone": "Singapore Standard Time", "region": "MY",
                 "browserLanguage": "en-US", "systemLanguage": "en-US"}
        for key in ("exitCountry", "systemZone"):
            self.assertEqual(environment_guidance.reading(key, facts, target).status, "match")
        for key in ("systemLanguage", "region"):
            self.assertEqual(environment_guidance.reading(key, facts, target, {"culture": "en-US"}).status, "mismatch")
        self.assertEqual(environment_guidance.reading("region", facts, target, {"culture": "en-MY"}).status, "match")

        for language, status in (("en", "match"), ("en-MY", "match"), ("en-US", "match"), ("en-GB", "match"),
                                 ("ms-MY", "mismatch"), ("", "unverified")):
            with self.subTest(language=language):
                reading = environment_guidance.reading("browserLanguage", {"browserLanguage": language}, target)
                self.assertEqual(reading.status, status)
