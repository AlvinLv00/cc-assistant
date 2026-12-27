import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import yaml

import browser_privacy
import proxy_profiles


class DNSAssessmentTests(unittest.TestCase):
    def test_confirmation_requires_two_comparable_samples(self):
        cloudflare = {"ip": "1.1.1.1", "operator": "Cloudflare"}
        alternate = {"ip": "1.0.0.1", "operator": "cloudflare"}
        google = {"ip": "8.8.8.8", "operator": "Google"}
        unresolved = {"ip": "1.1.1.2", "operator": ""}
        assess = browser_privacy.assess_dns
        self.assertEqual(assess([], [cloudflare])[0], "待浏览器核验")
        self.assertEqual(assess([cloudflare], [])[0], "基线不足")
        self.assertEqual(assess([alternate], [cloudflare])[0], "地址待核对")
        self.assertEqual(assess([cloudflare], [cloudflare])[0], "样本一致")
        self.assertEqual(assess([cloudflare, google], [cloudflare])[0], "发现偏差")
        self.assertEqual(assess([google], [unresolved])[0], "证据不足")


class ProxyProfileTests(unittest.TestCase):
    def test_detects_stale_receipt_missing_target_and_global_mode(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "clash.yaml"
            kind = "Clash / Mihomo"
            path.write_text('proxies: [{name: home, type: socks5}]\nmode: rule\nrules: []\n', encoding="utf-8")
            proxy_profiles.apply(path, kind, "home")
            text = path.read_text(encoding="utf-8")
            for key, value, reason in (("mode: rule", "mode: global", "规则模式"),
                                       ("name: home", "name: gone", "节点已缺失")):
                path.write_text(text.replace(key, value), encoding="utf-8")
                self.assertIn(reason, proxy_profiles.verify(path, kind))
            path.write_text(text, encoding="utf-8")
            with patch.object(proxy_profiles, "build_rules", return_value=["changed"]):
                self.assertIn("清单已变化", proxy_profiles.verify(path, kind))

    def test_clash_local_backup_restore_and_preservation(self):
        original = ("# keep note\nproxies:\n  - {name: home, type: socks5, server: 1.1.1.1, port: 1080}\n"
                    "rules:\n  # keep exception\n  - DOMAIN,custom.example,DIRECT\n  - MATCH,DIRECT\nmode: rule\n")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "clash.yaml"
            path.write_bytes(original.encode())
            proxy_profiles.apply(path, "Clash / Mihomo", "home")
            text = path.read_text(encoding="utf-8")
            rules = yaml.safe_load(text)["rules"]
            self.assertIn("# keep exception", text)
            self.assertEqual(rules[0], "DOMAIN-SUFFIX,claude.ai,home")
            self.assertIn("DOMAIN-SUFFIX,chatgpt.com,home", rules[:-2])
            self.assertEqual(rules[-2:], ["DOMAIN,custom.example,DIRECT", "MATCH,DIRECT"])
            self.assertEqual(proxy_profiles.apply(path, "Clash / Mihomo", "home").startswith("规则已写入"), True)
            self.assertIn("已写入", proxy_profiles.verify(path, "Clash / Mihomo"))
            self.assertIn("已恢复", proxy_profiles.rollback(path))
            self.assertEqual(path.read_bytes(), original.encode())

    def test_flow_yaml_and_json_targets_do_not_select_direct_or_autoswitch(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            path = base / "clash.yaml"
            path.write_text('proxies: [{name: home, type: socks5}]\nrules: ["MATCH,DIRECT"]\n', encoding="utf-8")
            proxy_profiles.apply(path, "Clash / Mihomo", "home")
            self.assertEqual(yaml.safe_load(path.read_text(encoding="utf-8"))["rules"][-1], "MATCH,DIRECT")
            for kind, type_key, route, key in (("sing-box", "type", "route", "outbound"), ("Xray", "protocol", "routing", "outboundTag")):
                path = base / (kind + ".json")
                original = {"outbounds": [{"tag": "residential", type_key: "socks"}, {"tag": "direct", type_key: "direct"},
                                          {"tag": "auto", type_key: "urltest"}], route: {"rules": [{key: "direct"}]}}
                path.write_text(json.dumps(original), encoding="utf-8")
                self.assertEqual(proxy_profiles.fixed_targets(original, kind), ["residential"])
                proxy_profiles.apply(path, kind, "residential")
                document = json.loads(path.read_text(encoding="utf-8"))
                self.assertEqual(document[route]["rules"][0][key], "residential")
                self.assertEqual(document[route]["rules"][-1][key], "direct")
                document["extra"] = True
                path.write_text(json.dumps(document), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "自定义改动"):
                    proxy_profiles.rollback(path)
                self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["extra"], True)
