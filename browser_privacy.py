"""Local comparison of browser network measurements and a scoped DNS test client."""

from collections import deque
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from threading import Lock
from time import sleep

import diagnostics
import network_checks
import oneclick


DNS_API = "https://dnsleak.dev/api"
DNS_ID = re.compile(r"[a-zA-Z0-9_-]{8,32}", re.ASCII)
DNS_HOST = re.compile(r"[a-z0-9-]{1,63}\.t\.dnsleak\.dev", re.ASCII)


def public_ip(value, version=None):
    if not isinstance(value, str) or len(value) > 64 or "%" in value:
        return None
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return None
    if (not parsed.is_global or parsed.is_multicast or getattr(parsed, "ipv4_mapped", None)
            or (version and parsed.version != version)):
        return None
    return parsed


def dns_observations(payload):
    values = payload.get("resolvers") if isinstance(payload, dict) else None
    if not isinstance(values, list):
        return []
    found = {}
    for item in values[:40]:
        if not isinstance(item, dict) or item.get("role") != "resolver":
            continue
        address = public_ip(item.get("ip"))
        if address is None:
            continue
        operator = item.get("operator")
        label = " ".join(operator.split())[:48] if isinstance(operator, str) else ""
        country = item.get("countryCode", item.get("country"))
        country = country if isinstance(country, str) and re.fullmatch(r"[A-Z]{2}", country) else ""
        found[str(address)] = {"ip": str(address), "operator": label, "country": country}
        if len(found) >= 5:
            break
    return list(found.values())


def browser_resolvers(items):
    if not isinstance(items, list):
        return []
    return dns_observations({"resolvers": [
        {**item, "role": "resolver"} for item in items[:5] if isinstance(item, dict)
    ]})


def describe_resolvers(items):
    detail = "、".join(" ".join(filter(None, (item["ip"], item["operator"], item["country"]))) for item in items)
    multiple = len({item["operator"].casefold() for item in items if item["operator"]}) > 1
    return ("多组待核对" if multiple else "已测得", f"{detail}。请与预期解析器核对。",
            "warn" if multiple else "quiet")


def browser_dns(items):
    dns = browser_resolvers(items)
    if dns:
        return describe_resolvers(dns)
    return "未验证", "浏览器未返回解析器。可在同一配置档重新检测或用 BrowserLeaks 复核。", "quiet"


def assess_dns(browser, baseline):
    if not browser:
        return "待浏览器核验", "请通过「浏览器实测并同步」用常用配置档检测。", "quiet"
    if not baseline:
        return "基线不足", "已收到浏览器样本，当前线路的对照样本还未测得。", "quiet"
    def networks(items):
        return {item["operator"].casefold(): item["operator"] for item in items if item["operator"]}
    expected = networks(baseline)
    current = networks(browser)
    ips = {item["ip"] for item in baseline}
    if expected and all(item["operator"] for item in baseline) and (difference := current.keys() - expected.keys()):
        labels = "、".join(current[key] for key in sorted(difference))
        return "发现偏差", f"浏览器出现线路样本中没有的解析网络：{labels}。", "warn"
    if all(item["ip"] in ips for item in browser):
        return "样本一致", "浏览器观测到的解析器地址均在当前线路样本中。", "good"
    if all(item["ip"] in ips or item["operator"].casefold() in expected for item in browser):
        return "地址待核对", "运营商相同但解析器 IP 不完全相同。可能是负载均衡，请查看详情。", "warn"
    return "证据不足", "部分解析器缺少可比的运营商或地址信息。", "quiet"


def route_comparison(rows, report):
    """Compare each family with the active proxy, never the dedicated AI exit."""
    if not rows or not rows[0][3] or not rows[0][0].startswith(("当前线路 · ", "当前与 Claude 固定线路 · ")):
        return "待核验", "尚无当前代理出口样本。不会用固定线路或系统网络代替。", "quiet"
    summary = rows[0][0]
    expected = {4: set(), 6: set()}
    primary = public_ip(summary.splitlines()[0].rsplit(" · ", 1)[-1].strip().partition(" ")[0])
    if primary:
        expected[primary.version].add(primary)
    details = summary.partition(" · IPinfo · ")[2]
    for version, value in re.findall(r"(?:^| · )IPv([46]) ([\da-fA-F:.]+)", details, flags=re.MULTILINE):
        if address := public_ip(value, int(version)):
            expected[address.version].add(address)
    observed = report.get("浏览器公网 IP", ("", ""))[1]
    checks = []
    for version, value in re.findall(r"IPv([46]) ([\da-fA-F:.]+)", observed):
        addr = public_ip(value, int(version))
        if addr is None:
            continue
        samples = expected[addr.version]
        state = ("缺少代理样本" if not samples else "代理样本变化" if len(samples) > 1
                 else "一致" if addr in samples else "不同")
        checks.append((version, state))
    if not checks:
        return "待核验", "请用「浏览器实测并同步」核对浏览器与当前代理出口。", "quiet"
    detail = "、".join(f"IPv{v} {state}" for v, state in checks)
    if any(state == "不同" for _, state in checks):
        return "出口不同", detail + "。请核对系统代理例外、浏览器代理和 TUN 路由。", "bad"
    if any(state != "一致" for _, state in checks):
        return "对照不足", detail + "。未确认的地址族可能走其他出口，请复测。", "warn"
    return "样本一致", detail + "。仅代表已测得的地址族。", "good"


def readings(payload):
    addresses = {4: public_ip(payload.get("browserIPv4"), 4), 6: public_ip(payload.get("browserIPv6"), 6)}
    http = " · ".join(f"IPv{version} {ip or '未测得'}" for version, ip in addresses.items())
    result = {"浏览器公网 IP": ("已测得" if any(addresses.values()) else "未验证", http,
                              "good" if any(addresses.values()) else "quiet")}
    result["DNS 实测"] = browser_dns(payload.get("dns"))

    raw_ice = payload.get("ice")
    ice = {ip for value in raw_ice[:24] if (ip := public_ip(value))} if isinstance(raw_ice, list) else set()
    mismatch = sorted(str(ip) for ip in ice if addresses[ip.version] is not None and ip != addresses[ip.version])
    if mismatch:
        result["WebRTC 实测"] = ("有差异", "候选地址与浏览器同族 HTTPS 出口不同：" + "、".join(mismatch), "bad")
    elif ice and all(ip == addresses[ip.version] for ip in ice):
        result["WebRTC 实测"] = ("样本一致", "候选与浏览器同族 HTTPS 一致。代理出口需单独对照。", "good")
    elif ice:
        missing = sorted({f"IPv{ip.version}" for ip in ice if addresses[ip.version] is None})
        result["WebRTC 实测"] = ("待核对", "、".join(missing) + " 出现公网候选，但浏览器同族 HTTPS 未测得，请核对 UDP 路径。", "warn")
    else:
        result["WebRTC 实测"] = ("未验证", "本次没有观察到公网候选。STUN 受限或超时也可能出现此结果。", "quiet")
    return result


def proxy_curl(config):
    address, port, _ = diagnostics.local_socket(config)
    if not ipaddress.ip_address(address).is_loopback:
        raise ValueError("DNS 测试需要回环代理。")
    host = f"[{address}]" if ":" in address else address
    curl = Path(os.environ["SystemRoot"]) / "System32" / "curl.exe"
    return [str(curl), "-q", "--silent", "--noproxy", "", "--proxy", f"socks5h://{host}:{port}", "--proto", "=https"]


def browser_probe_ready():
    if sys.platform != "win32":
        return True
    try:
        runtime = diagnostics.configured_exit_runtime()
        return bool(runtime and oneclick.listener_ready(runtime[1]))
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError):
        return False


def dns_request(command, endpoint):
    response = subprocess.run(
        [*command, "--fail", "--header", "Accept: application/json", "--header", "Cache-Control: no-cache",
         "--max-time", "6", "--max-filesize", "65536", DNS_API + endpoint],
        capture_output=True, timeout=8, creationflags=oneclick.NO_WINDOW,
    )
    if response.returncode or len(response.stdout) > 65536:
        raise RuntimeError("DNS 测试服务未返回数据。")
    return json.loads(response.stdout)


class DnsTests:
    def __init__(self):
        self.tokens = deque(maxlen=4)
        self.lock = Lock()
        self.command = None
        self.source = ""

    def request(self, endpoint):
        with self.lock:
            if not self.source:
                runtime = diagnostics.configured_exit_runtime() if sys.platform == "win32" else None
                if runtime is None and sys.platform == "win32":
                    raise ValueError("未确认 v2rayN 代理，已跳过 DNS 测试，未切换到系统网络。")
                if runtime is None:
                    self.source = "系统当前网络"
                else:
                    if not oneclick.listener_ready(runtime[1]):
                        raise ValueError("本地代理未就绪，已暂停 DNS 测试。")
                    self.command = proxy_curl(runtime[1])
                    self.source = "v2rayN 本地入站"
        if self.command is None:
            return json.loads(network_checks.system_https(DNS_API + endpoint, limit=5, accept="application/json"))
        return dns_request(self.command, endpoint)

    def start(self):
        data = self.request("/new")
        if not isinstance(data, dict):
            raise ValueError("DNS 测试返回了未知格式。")
        token, hosts = data.get("testId"), data.get("hostnames")
        if (not isinstance(token, str) or not DNS_ID.fullmatch(token) or not isinstance(hosts, list)
                or not 1 <= len(hosts) <= 24
                or not all(isinstance(host, str) and DNS_HOST.fullmatch(host) for host in hosts)):
            raise ValueError("DNS 测试返回了未知格式。")
        with self.lock:
            self.tokens.append(token)
        return {"id": token, "hosts": hosts}

    def result(self, token):
        with self.lock:
            if not isinstance(token, str) or token not in self.tokens:
                raise ValueError("DNS 测试已过期。")
        return dns_observations(self.request(f"/result/{token}"))

    def network_sample(self):
        test = self.start()
        if self.command is None:
            def sample(host):
                try:
                    network_checks.system_https(f"https://{host}/", limit=3)
                except (OSError, RuntimeError, ValueError):
                    pass  # DNS may have completed even if HTTPS failed.

            with ThreadPoolExecutor(max_workers=12) as workers:
                list(workers.map(sample, test["hosts"]))
        else:
            self.trigger_proxy_sample(test["hosts"])
        result = self.result(test["id"])
        if not result:
            sleep(.65)
            result = self.result(test["id"])
        return self.source, result

    def trigger_proxy_sample(self, hosts):
        command = [*self.command, "--parallel", "--parallel-max", "12", "--head", "--max-time", "4"]
        try:
            subprocess.run([*command, *(f"https://{host}/" for host in hosts)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=9, creationflags=oneclick.NO_WINDOW)
        except subprocess.TimeoutExpired:
            pass  # The DNS lookups can still reach the authoritative server.


def background_dns_evidence():
    source, items = DnsTests().network_sample()
    if not items:
        return ("未验证", f"{source} 的探测未收到解析器。", "quiet"), []
    state, detail, tone = describe_resolvers(items)
    return (state, f"{source} · {detail}", tone), items


def background_dns():
    return background_dns_evidence()[0]
