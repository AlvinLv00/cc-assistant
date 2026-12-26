import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

import diagnostics
import ipinfo_result
import oneclick
import proxy_inventory


class IPinfoTests(unittest.TestCase):
    def test_website_type_distinguishes_isp_hosting_and_residential_proxy(self):
        page = b'''<h1>1.1.1.1</h1><section id="summary"><table>
        <tr><td>AS Type</td><td>ISP</td></tr><tr><td>ASN</td><td>AS13335</td></tr>
        </table></section><section id="geolocation"><table>
        <tr><td>Country</td><td><a href="/countries/US">United States</a></td></tr>
        <tr><td>State</td><td>California</td></tr><tr><td>Timezone</td><td>America/Los_Angeles</td></tr>
        </table></section><section id="anonymization"><ul>
        <li><span>Residential Proxy</span><span>Not detected</span></li></ul></section>'''
        data = ipinfo_result.parse(page)
        address = diagnostics.public_address(data)
        detail, country, zone = diagnostics.format_public_ip(data, address)
        self.assertEqual((country, zone), ("US", "America/Los_Angeles"))
        self.assertIn("ISP 网络（是否家庭宽带未确认）", detail)
        self.assertIn("California", detail)
        residential = ipinfo_result.parse(page.replace(b"Not detected", b"Detected"))
        self.assertIn("住宅代理", ipinfo_result.connection_type(residential))
        self.assertIn("机房", ipinfo_result.connection_type({"as type": "Hosting"}))
        self.assertEqual(ipinfo_result.connection_type({"org": "AS13335 Cloudflare"}), "未识别")


class RoutingReadbackTests(unittest.TestCase):
    def test_rule_write_activation_runtime_and_listener_are_distinct(self):
        groups = diagnostics.service_groups()
        tag = f"root-proxy-{oneclick.FIXED}"
        config = {"outbounds": [{"tag": tag}],
                  "routing": {"rules": [{"outboundTag": tag, "domain": items} for items in groups.values()]}}
        rules = [{"OutboundTag": oneclick.FIXED, "Domain": items, "Enabled": True} for items in groups.values()]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "guiConfigs").mkdir()
            with sqlite3.connect(root / "guiConfigs/guiNDB.db", isolation_level=None) as db:
                db.execute("CREATE TABLE RoutingItem (Id TEXT, IsActive INTEGER, RuleSet TEXT)")
                read = diagnostics.rule_installation
                self.assertEqual(read(root, config, listening=True)[0], "未下发")
                db.execute("INSERT INTO RoutingItem VALUES (?, 0, ?)", (oneclick.ROUTE_ID, json.dumps(rules[:2])))
                self.assertIn("Gemini", read(root, config, listening=True)[1])
                db.execute("UPDATE RoutingItem SET RuleSet = ?", (json.dumps(rules),))
                self.assertEqual(read(root, config, listening=True)[0], "已下发未启用")
                db.execute("UPDATE RoutingItem SET IsActive = 1")
                self.assertEqual(read(root, {}, listening=True)[0], "已写入待载入")
                self.assertEqual(read(root, config, listening=False)[0], "已生成未运行")
                self.assertEqual(read(root, config, listening=True)[0], "已下发并载入")
                config["routing"]["rules"][-1]["outboundTag"] = "proxy"
                self.assertEqual(read(root, config, listening=True)[0], "已写入待载入")
                rules[0]["Enabled"] = False
                db.execute("UPDATE RoutingItem SET RuleSet = ?", (json.dumps(rules),))
                self.assertEqual(read(root, config, listening=True)[0], "不完整")
            db.close()

    def test_recognizes_windows_clients_without_conflating_other_processes(self):
        self.assertEqual(proxy_inventory.identify(["V2rayN.exe", "clash-party", "Mihomo Party.exe", "FlClash",
                                                  "verge-mihomo.exe", "my-mihomo", "Quantumult X"]),
                         ["v2rayN", "Clash Party / Mihomo Party", "FlClash", "Clash / Mihomo 内核"])
