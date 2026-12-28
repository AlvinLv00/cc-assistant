"""Read-only Windows Claude checks. No service requests or firewall changes."""
import ipaddress
import json
import os
import sqlite3
from pathlib import Path
import subprocess
from urllib.parse import urlsplit

import claude_sources
import desktop_controls
import desktop_guard
import diagnostics


CHECKS = ("专用入口", "Claude 桌面版", "Claude Code CLI", "CLI 代理与隐私", "运行中连接", "子进程", "桌面辅助程序", "桌面端后台", "UDP / HTTP3")
UNREAD = ("待核验", "本次未能读取，稍后可重新核验。", "warn")
ERRORS = (OSError, RuntimeError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError)

# Only return connection addresses for the current session's Claude processes.
_TCP = r"""
$sid = (Get-Process -Id $PID).SessionId
$ids = @(Get-Process -Name claude,claude-code,claude-desktop,claudedesktop -ErrorAction SilentlyContinue |
    Where-Object { $_.SessionId -eq $sid } | ForEach-Object { $_.Id })
$desktop = @(Get-Process -Name claude,claude-desktop,claudedesktop -ErrorAction SilentlyContinue |
    Where-Object { $_.SessionId -eq $sid -and $_.Path -and $_.Path -match '\\(Claude|AnthropicClaude|WindowsApps)\\' })
$background = @($desktop | Where-Object { $_.MainWindowHandle -eq 0 }).Count
$rows = @()
$udp = $null
if ($ids.Count) {
    try {
        $udp = @(Get-NetUDPEndpoint -ErrorAction Stop | Where-Object { $_.OwningProcess -in $ids }).Count
    } catch { $udp = $null }
    $rows = @(Get-NetTCPConnection -ErrorAction Stop |
        Where-Object { $_.OwningProcess -in $ids -and $_.State -eq 'Established' } |
        ForEach-Object { @{host=[string]$_.RemoteAddress; port=[int]$_.RemotePort} })
}
ConvertTo-Json -Depth 4 -Compress -InputObject @{tcp=$rows; udp=$udp; desktop=$desktop.Count; background=$background}
"""


def background_readings(sample):
    count, hidden, udp = sample.get("desktop"), sample.get("background"), sample.get("udp")
    desktop = UNREAD
    if type(count) is int and type(hidden) is int and 0 <= hidden <= count:
        if count == 0:
            desktop = ("未发现", "未见可识别的桌面端进程。", "quiet")
        elif count == hidden:
            desktop = ("后台运行", f"有 {count} 个桌面进程，未见主窗口。退出前请确认已保存工作。", "blue")
        else:
            desktop = ("运行中", f"检测到 {count} 个桌面进程，含可见窗口。", "blue")
    transport = UNREAD
    if type(udp) is int and udp >= 0:
        transport = ("有本地端口" if udp else "无样本", f"本机 UDP 端点 {udp} 个。不能据此判断 HTTP/3 或实际出口。",
                     "blue" if udp else "quiet")
    return desktop, transport


def connection_result(rows, gateway):
    target = urlsplit(gateway) if gateway else None
    other = external = 0
    for row in rows:
        ip = ipaddress.ip_address(row["host"])
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if not ip.is_loopback:
            external += 1
        elif not target or ip != ipaddress.ip_address(target.hostname) or row["port"] != target.port:
            other += 1
    if external:
        return "非回环连接", f"发现 {external} 条非回环 TCP 连接。可能经过 TUN，无法据此确认出口。", "bad"
    if other:
        return "待区分", f"{other} 条本机连接未匹配专用入口，可能是进程间通信。", "warn"
    if not rows:
        return "无样本", "未见已建立的 Claude TCP 连接。可在使用应用时复查。", "quiet"
    return "入口匹配", f"当前 {len(rows)} 条 TCP 连接命中专用入口。未核验 UDP 和最终公网 IP。", "good"


def cli_result(sources, gateway, domains):
    proxies, disabled = set(), set()
    selected = []
    warnings = []
    for env in sources:
        order = claude_sources.proxy_order(dict(env))
        if order:
            selected.append(order[0])
        for key, value in env.items():
            key = key.upper()
            if key not in claude_sources.NETWORK_KEYS or value == "":
                continue
            if not isinstance(value, str):
                return UNREAD
            if key == "NO_PROXY" and claude_sources.bypasses_domains(value, domains):
                warnings.append("NO_PROXY 可能绕过专项代理")
            if key == "NODE_TLS_REJECT_UNAUTHORIZED" and value == "0":
                warnings.append("Node 证书校验已关闭")
            if key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
                proxies.add((key, value.strip().rstrip("/")))
            if key in ("DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING"):
                disabled.add(key)
            if key == "ANTHROPIC_BASE_URL" and value.rstrip("/") != "https://api.anthropic.com":
                warnings.append("API 地址已覆盖")
            if key.startswith("CLAUDE_CODE_USE_") and value.lower() in ("1", "true"):
                warnings.append("使用其他服务端")
    if warnings:
        return "需核对", "、".join(dict.fromkeys(warnings)) + "。请核对配置来源。", "bad"
    if not gateway or not proxies or not any(k != "ALL_PROXY" for k, _ in proxies):
        return "待核验", "未确认 CLI 的 HTTP 代理。可在「应用熔断」复制专用终端命令。", "warn"
    if any(v != gateway for _, v in proxies):
        keys = "、".join(dict.fromkeys(selected))
        return "入口不同", f"本机来源首选变量 {keys}，存在不一致配置。请在「CLI 配置来源」检查覆盖项。", "warn"
    return ("配置匹配", f"助手环境和用户设置中已发现匹配代理。遥测及错误上报停用项 {len(disabled)}/2，终端和项目另核。", "blue")


def application_results(paths, state, launchers):
    groups = {"desktop": set(), "cli": set(), "unknown": set()}
    known_cli = {os.path.normcase(str(p.resolve())) for p in launchers if p.suffix.lower() == ".exe"}
    for raw in paths:
        path = Path(raw)
        name = path.name.lower()
        if not name.startswith("claude") or desktop_guard.claude_helper(path):
            continue
        key = os.path.normcase(str(path))
        parts = {part.lower() for part in path.parts}
        if name == "claude-code.exe" or parts & {".local", "winget", ".claude"}:
            group = "cli"
        elif name in ("claude-desktop.exe", "claudedesktop.exe") or parts & {"anthropicclaude", "windowsapps", "claude"}:
            group = "desktop"
        else:
            group = "cli" if key in known_cli else "unknown"
        groups[group].add(key)
    guarded = {os.path.normcase(str(p)) for p in state["paths"]}
    scripts = any(p.suffix.lower() != ".exe" for p in launchers)
    result = {}
    for key, title in zip(("desktop", "cli"), CHECKS[1:3]):
        found = groups[key]
        gap = found - guarded
        if key == "cli" and scripts:
            row = ("脚本启动", "发现脚本入口。共享 Node 等进程不在原生 EXE 熔断范围内。", "warn")
        elif not found:
            row = ("未确认", "未识别到原生程序。可手动选择 EXE 核对。", "quiet")
        elif not state["ready"] or state.get("errors"):
            row = ("待核验", "防护规则读取不完整，打开应用熔断复查。", "warn")
        elif gap:
            row = ("覆盖不全", f"{len(gap)}/{len(found)} 个路径未见双栈规则，更新后请重新选择程序。", "bad")
        elif state["healthy"]:
            row = ("双栈已读回", f"已核对 {len(found)} 个原生 EXE 的 IPv4 和 IPv6 规则，仅限这些路径。", "good")
        else:
            row = UNREAD
        if groups["unknown"] and row[2] in {"good", "quiet"}:
            row = ("路径待认领", "发现无法区分桌面版和 CLI 的 Claude 程序，请核对路径。", "warn")
        result[title] = row
    helpers = {os.path.normcase(str(p)) for p in paths if desktop_guard.claude_helper(p)}
    if not helpers:
        row = ("未发现", "当前扫描范围内未发现独立辅助程序，运行后可复查。", "quiet")
    elif not state["ready"] or state.get("errors"):
        row = UNREAD
    elif helpers - guarded:
        names = sorted({Path(p).name for p in helpers - guarded})
        row = ("覆盖不全", f"有 {len(helpers - guarded)} 个路径未覆盖，如 {'、'.join(names[:3])}。请在应用熔断中核对。", "warn")
    elif state["healthy"]:
        row = ("已读回", f"已核对 {len(helpers)} 个辅助程序路径。共享运行时另查。", "good")
    else:
        row = UNREAD
    result["桌面辅助程序"] = row
    return result


def inspect():
    result = dict.fromkeys(CHECKS, UNREAD)
    gateway = None
    try:
        gateway = desktop_controls.local_http_proxy()
        result[CHECKS[0]] = ("配置就绪", "五组专项规则共用固定 SOCKS，专用入口 TCP 固定、UDP 阻断。", "good")
    except ERRORS:
        result[CHECKS[0]] = ("未确认", "请核对 AgentRoute、固定 SOCKS 和第二本地端口。", "warn")
    try:
        try:
            settings, _ = claude_sources.read_config(claude_sources.user_settings())
        except FileNotFoundError:
            settings = {}
        result[CHECKS[3]] = cli_result((os.environ, settings.get("env", {})), gateway,
                                       diagnostics.all_service_domains())
    except ERRORS:
        pass
    try:
        paths = [p for p in desktop_guard.discover()
                 if Path(p).name.lower().startswith("claude") or desktop_guard.claude_helper(p)]
        state = desktop_guard.status()
        result.update(application_results(paths, state, claude_sources.path_launchers(os.environ)))
        children = desktop_guard.unprotected_children(paths, covered=state["paths"])
        if children:
            result["子进程"] = ("需核对", f"发现 {len(children)} 类其他子进程，主程序规则不会自动覆盖它们。", "warn")
        else:
            result["子进程"] = ("无样本", "此次未发现其他可见的子进程。共享程序不会自动加入熔断。", "quiet")
    except ERRORS:
        result["子进程"] = UNREAD
    try:
        sample = json.loads(desktop_guard.powershell(_TCP, timeout=18))
        if isinstance(sample, dict):
            result["桌面端后台"], result["UDP / HTTP3"] = background_readings(sample)
            result[CHECKS[4]] = connection_result(sample["tcp"], gateway)
    except ERRORS:
        pass
    return result
