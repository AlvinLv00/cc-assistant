"""Read-only, bounded network diagnostics. No policy operations or raw log export."""
from collections import Counter
from datetime import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import sqlite3
import statistics
import subprocess
from urllib.parse import urlsplit

import browser_privacy
import dashboard_theme
import diagnostics as d
import local_records
import oneclick
import tunnel_guard

ERRORS = (KeyError, TypeError, ValueError, RuntimeError, OSError, sqlite3.Error, subprocess.SubprocessError)
LOCAL = r"""
$routes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
$data = @{routes=$routes.Count;gateway=@($routes | Where-Object {$_.NextHop -ne '0.0.0.0'}).Count}
foreach($name in 'v2rayN','xray','sing-box'){
    $proc = Get-Process -Name $name -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($proc) {$data[$name]='running'; try {$data[$name]=$proc.FileVersion} catch {}}
}
try {$data.dns=@(Resolve-DnsName ipinfo.io -Type A -DnsOnly -QuickTimeout -ErrorAction Stop | Where-Object {$_.IPAddress}).Count} catch {$data.dns=0}
$data | ConvertTo-Json -Compress
"""


def version(value):
    found = re.search(r"\b\d{1,4}(?:\.\d{1,5}){1,3}\b", str(value or ""))
    return found[0] if found else "版本未读到"


def file_time(path):
    try:
        return datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    except OSError:
        return "未读到"


def rule_version(root):
    path = root / "bin" / oneclick.ASSET
    if not path.is_file():
        return "无已安装的规则库"
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()[:12]
    return f"规则库 {digest}   文件时间 {file_time(path)}"


def log_counts(text):
    counts = Counter()
    for line in text.splitlines():
        for label, pattern in (("DNS", r"dns.*(fail|timeout|error)|no such host"),
                               ("TLS", "tls.*(fail|timeout|error)|handshake failure"),
                               ("超时", "timed? ?out|deadline exceeded"),
                               ("连接", "connection (refused|reset|closed)|failed to connect|closed pipe")):
            if re.search(pattern, line, re.I):
                counts[label] += 1
                break
    return "   ".join(f"{key} {counts[key]}" for key in ("DNS", "TLS", "超时", "连接"))


def log_summary(root, config):
    value = (config.get("log") or {}).get("error")
    if isinstance(value, str) and value and not value.startswith(("\\", "//")):
        path = (root / "binConfigs" / value).resolve()
        if path.is_relative_to(root.resolve()) and path.is_file() and path.suffix.lower() in (".log", ".txt"):
            with path.open("rb") as stream:
                stream.seek(max(0, os.fstat(stream.fileno()).st_size - 65536))
                return "错误日志末尾 64 KB   " + log_counts(stream.read().decode(errors="replace"))
    return "未读取到客户端目录内的错误日志"


def terminal(host, port):
    labels = set()
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        if value := os.getenv(key):
            try:
                parsed = urlsplit(value if "://" in value else "http://" + value)
                labels.add("本地入口" if parsed.hostname in (host, "localhost") and parsed.port == port else "其他配置")
            except ValueError:
                labels.add("格式异常")
    return "、".join(sorted(labels)) or "未设置"


def compare(rows, privacy, dns):
    ips = local_records.exit_ips(rows)
    browser = privacy.get("浏览器公网 IP", ("", ""))[1]
    def compare_ip(ip, other):
        if ip and other and ipaddress.ip_address(ip).version == ipaddress.ip_address(other).version:
            return "一致" if ipaddress.ip_address(ip) == ipaddress.ip_address(other) else "不同"
        return "待核验"
    current = ips.get("当前")
    peer = None
    if current:
        family = ipaddress.ip_address(current).version
        match = re.search(fr"IPv{family} ([\da-fA-F:.]+)", browser)
        if match:
            peer = browser_privacy.public_ip(match[1], family)
    rtc = privacy.get("WebRTC 实测", ("",))[0]
    rtc = rtc if rtc in ("有差异", "样本一致") else "待核验"
    lines = [f"当前与固定出口    {compare_ip(current, ips.get('固定'))}",
            f"浏览器与当前出口（同地址族）    {compare_ip(current, peer)}",
            f"浏览器 DNS 对照    {browser_privacy.assess_dns(*dns)[0]}    WebRTC    {rtc}"]
    for i, (summary, country, _, ok) in enumerate(rows):
        family = []
        for n in (4, 6):
            ip = re.search(fr"IPv{n} ([\da-fA-F:.]+)", summary) if ok else None
            family.append(f"IPv{n} " + ("已测得" if ip and browser_privacy.public_ip(ip[1], n) else "未测得"))
        lines.append(("固定" if i else "当前") + "线路    " + "    ".join(family))
    return lines


def sample(host, port, password=None):
    address = f"[{host}]" if ":" in host else host
    args = [str(Path(os.environ["SystemRoot"]) / "System32/curl.exe"), "-q", "-s", "--max-time", "15",
            "--connect-timeout", "12", "--max-filesize", "512", "--noproxy", "",
            "--proxy", f"socks5h://{address}:{port}", "-w", "\n%{http_code} %{time_appconnect} %{time_starttransfer}"]
    if password:
        args += ["--proxy-user", "probe:" + password]
    result = subprocess.run(args + ["https://ipinfo.io/ip"], capture_output=True, timeout=18,
                            creationflags=oneclick.NO_WINDOW)
    if result.returncode:
        raise RuntimeError({28: "超时", 35: "TLS", 60: "证书", 97: "代理握手", 7: "连接"}.get(result.returncode, "请求失败"))
    body, _, metrics = result.stdout.rpartition(b"\n")
    code, tls, first = metrics.split()
    if code != b"200":
        raise RuntimeError("HTTP 异常")
    d.public_address({"ip": body.decode("ascii").strip()})
    return round(float(tls)*1000), round(float(first)*1000)


def series(probe, n=3):
    tls, times, failures = [], [], Counter()
    for _ in range(n):
        try:
            handshake, first = probe()
            tls.append(handshake)
            times.append(first)
        except ERRORS as exc:
            reason = str(exc)
            failures[reason if reason in {"超时", "TLS", "证书", "代理握手", "连接", "HTTP 异常"} else "未测得"] += 1
    detail = f"{len(times)}/{n} 成功"
    if times:
        detail += f"   TLS {int(statistics.median(tls))} ms   首字节 {int(statistics.median(times))} ms"
        if len(times) > 1:
            detail += f"   首字节极差 {max(times)-min(times)} ms"
    return len(times), detail + "".join(f"   {key} ×{value}" for key, value in failures.items())


def isolated(root, hops):
    spec = {"log": {"loglevel": "warning"}, "outbounds": hops,
            "routing": {"rules": [{"type": "field", "inboundTag": ["panel-probe"], "outboundTag": hops[0]["tag"]}]}}
    with d.local_probe(root, spec, auth=True) as (port, password):
        return series(lambda: sample("127.0.0.1", port, password), 1)


def diagnose(context=()):
    lines = [f"CC Assistant {dashboard_theme.APP_VERSION}    {datetime.now():%Y-%m-%d %H:%M:%S}", "本机网络"]
    try:
        data = json.loads(oneclick.powershell(LOCAL, timeout=12))
        lines.append(f"IPv4 默认路由 {int(data['routes'])}    含网关 {int(data['gateway'])}    系统 DNS " +
                     ("已解析" if data["dns"] else "未解析"))
        lines.append("    ".join(k + " " + (version(data[k]) if k in data else "未发现")
                                 for k in ("v2rayN", "xray", "sing-box")))
    except ERRORS:
        lines.append("网关、系统 DNS 和进程版本暂未核验")
    try:
        obs = tunnel_guard.observe(None)
        lines.append(f"TUN    {obs.tunnel[0]}    Windows 防护    {obs.policy[0]}")
    except ERRORS:
        lines.append("TUN 和防护待核验")
    try:
        root, config = d.active_runtime()
        if d.xray(root).is_file():
            try:
                info = subprocess.run([str(d.xray(root)), "version"], capture_output=True, timeout=4,
                                      creationflags=oneclick.NO_WINDOW)
                if info.returncode == 0 and info.stdout.startswith(b"Xray "):
                    lines.append("客户端目录 Xray    " + version(info.stdout[:80].decode(errors="replace")))
            except ERRORS:
                pass
        host, port, _ = oneclick.local_socket(config)
        ready = oneclick.listener_ready(config)
        lines.append("本地入口    " + ("正在监听" if ready else "未监听"))
        lines.append("终端代理变量（助手继承值）    " + terminal(host, port))
        if context:
            lines.extend(compare(*context))
        lines += ["", "路由与配置", rule_version(root), "运行配置时间    " + file_time(root / "binConfigs/config.json"),
                  log_summary(root, config)]
        managed = d.active_rule_set(root)
        groups = d.service_groups() if managed else {}
        fixed = d.shared_fixed_route(config, groups)
        complete = fixed and any(item.get("tag") == fixed for item in config.get("outbounds", []))
        lines.append("AgentRoute    " + ("未启用" if not managed else "固定规则已载入" if complete else "固定规则不完整"))
        if complete:
            try:
                samples = d.service_samples(groups)
                matched = d.check_route_matches(root, config, samples, fixed)
                lines.append(f"离线固定规则命中    {matched}/{len(samples)}")
            except ERRORS:
                lines.append("固定规则离线实测未完成")
        if not ready:
            return "\n".join(lines + ["入口未就绪，已跳过外部采样。"])
        hops = d.route_outbounds(config, "proxy")
        lines += ["", "线路质量    IPinfo HTTPS · 耗时取中位数"]
        success, detail = series(lambda: sample(host, port))
        lines.append("运行中的代理    " + detail)
        if len(hops) > 1:
            front, detail = isolated(root, hops[-1:])
            lines.append("独立前置    " + detail)
            chain, detail = isolated(root, hops)
            lines.append("前置 → SOCKS    " + detail)
            if front and not chain:
                lines.append("本轮前置通过，完整链未通过。请核对后段 SOCKS 服务。")
            if chain and not success:
                lines.append("隔离链通过，运行入口未通过。请核对当前客户端分流与入口。")
        if d.active_runtime() != (root, config):
            return "线路已变化，本次样本已丢弃。"
    except ERRORS:
        lines.append("部分诊断未完成，请核对客户端运行状态和配置。")
    return "\n".join(lines)
