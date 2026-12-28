"""Read-only checks and isolated Xray probes for the local v2rayN panel."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from copy import deepcopy
from dataclasses import dataclass, field, replace
from functools import partial
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import time
from threading import Lock

import domain_audit
import ipinfo_result
import network_checks
import oneclick
import residential
from oneclick import local_socket


IP_FAMILY_URLS = ipinfo_result.FAMILIES
PROBE_ERRORS = {7: "无法连接本地检测入站", 22: "检测服务返回 HTTP 错误", 28: "连接超时",
                35: "TLS 握手失败", 52: "连接无响应", 56: "连接被中断", 60: "TLS 证书校验失败",
                97: "SOCKS 连接被拒绝或出口无法建立连接"}
CLAUDE_SAMPLES = ["full:" + host for host in domain_audit.CORE_HOSTS]
OPENAI_SAMPLES = ["full:api.openai.com", "full:auth.openai.com", "full:desktop.chat.openai.com",
                  "full:ws.chatgpt.com", "full:files.oaiusercontent.com", "full:cdn.oaistatic.com"]
GROUP_SAMPLES = {"claude": CLAUDE_SAMPLES, "gpt": OPENAI_SAMPLES,
                 "antigravity": ["full:antigravity.google", "full:cloudcode-pa.googleapis.com"],
                 "gemini": ["full:gemini.google.com", "full:generativelanguage.googleapis.com"],
                 "muse": ["full:www.muse.ai", "full:api.meta.ai", "full:dev.meta.ai"]}
SERVICE_SAMPLES = [sample for group in GROUP_SAMPLES.values() for sample in group]
PUBLIC_SAMPLES = ["full:www.gstatic.com", "full:fonts.gstatic.com", "full:accounts.google.com",
                  "full:myaccount.google.com", "full:mail.google.com", "full:lh3.googleusercontent.com"]
ROWS = ("代理客户端", "本地代理", "当前线路", "Windows 系统代理", "Xray DNS 配置",
        "规则下发状态", "规则文件", "Claude 固定路由", "规则更新", "浏览器检测")
EMPTY = ("待检查", "", "quiet")
NON_PROXY_PROTOCOLS = {"blackhole", "block", "direct", "dns", "freedom"}


class RuntimeNotConfigured(ValueError):
    pass


def read_json(path):
    return json.loads(path.read_bytes())


def active_runtime():
    app, _ = oneclick.current_app()
    root = app.parent
    runtime = root / "binConfigs" / "config.json"
    if not runtime.is_file():
        raise RuntimeNotConfigured("已找到 v2rayN，但没有找到运行配置。请在客户端启用一个节点并重启服务。")
    return root, read_json(runtime)


def package_domains(*, openai=False):
    title = oneclick.OPENAI_RULE if openai else oneclick.CLAUDE_RULE
    return next(rule["domain"] for rule in oneclick.routing_rules() if rule["remarks"] == title)


def service_groups():
    rules = {rule["remarks"]: rule["domain"] for rule in oneclick.routing_rules()
             if rule["remarks"] in oneclick.SERVICE_RULES and rule.get("enabled") and rule.get("domain")}
    return {key: rules[title] for key, title in oneclick.SERVICE_KEYS.items()}


def all_service_domains():
    return list(dict.fromkeys(entry for group in service_groups().values() for entry in group))


def service_samples(groups):
    return ["full:" + host for host in sample_hosts(
        [entry for group in groups.values() for entry in group] + SERVICE_SAMPLES)]


def shared_fixed_route(config, groups):
    tags = {fixed_route(config, entries) for entries in groups.values()}
    return tags.pop() if len(tags) == 1 else None


def recent_rejected_domains(*, desktop_only=False):
    root, config = active_runtime()
    access = (config.get("log") or {}).get("access")
    if not isinstance(access, str) or access.lower() in {"", "none", "console", "stdout"}:
        return "Xray 当前没有配置可读取的访问日志。可在客户端启用访问日志后复查。", ()
    path = Path(access)
    if str(path).startswith("\\\\"):
        return "只读取本机 Xray 访问日志。", ()
    if not path.is_absolute():
        path = root / "bin" / "xray" / path
    try:
        with path.open("rb") as file:
            file.seek(max(0, path.stat().st_size - 65536))
            data = file.read(65536).decode("utf-8", errors="replace")
    except OSError:
        return "无法读取 Xray 访问日志，请核对文件位置和权限。", ()
    blocked = {row.get("tag") for row in config.get("outbounds", []) if row.get("protocol") in {"blackhole", "block"}}
    protected = all_service_domains()
    seen = {}
    for line in reversed(data.splitlines()):
        entry = domain_audit.access_entry(line)
        if not entry:
            continue
        host, transport, inbound, outbound = entry
        if outbound not in blocked or (desktop_only and (transport == "udp" or inbound != "socks2")):
            continue
        seen[host] = seen.get(host, 0) + 1
    # Keep the existing desktop notification limited to new, unlisted hosts.
    known, other = [], []
    for host in seen:
        (known if domain_audit.covered(host, protected) else other).append(host)
    if desktop_only:
        return "专用入口未列入清单的拒绝域名", tuple(other[:20])
    if not seen:
        return "日志末尾 64 KiB 未发现明确命中阻断出站的域名。无法据此排除超时或系统拦截。", ()
    rows = []
    for title, hosts in (("当前专项清单内的历史阻断", known), ("其他阻断，所属应用待确认", other)):
        if hosts:
            rows.append(f"\n{title}（{len(hosts)} 个域名，最多展示 20 个）")
            rows.extend(f"{h}　{seen[h]} 次" for h in hosts[:20])
    return "Xray 日志末尾 64 KiB · 按最后出现时间排序，含历史记录", tuple(rows)


def fixed_route(config, domains):
    rules = config.get("routing", {}).get("rules", [])
    domain_matches = [
        rule for rule in rules if set(rule.get("domain") or []) == set(domains)
    ]
    if len(domain_matches) == 1:
        tag = domain_matches[0].get("outboundTag") or ""
        if tag.endswith(f"-proxy-{oneclick.FIXED}"):
            return tag
    return None


def binding_fixed_tag(config):
    suffix = f"-proxy-{oneclick.FIXED}"
    tags = [item["tag"] for item in config.get("outbounds", []) if item.get("tag", "").endswith(suffix)]
    if len(tags) > 1:
        raise ValueError("固定出口标签重复，请核对 v2rayN 运行配置。")
    return tags[0] if tags else None


def binding_outbound(config):
    current = oneclick.outbound_path(config)
    fixed = binding_fixed_tag(config)
    if fixed:
        saved = oneclick.outbound_path(config, fixed)
        if saved[-1][0] == "socks":
            return fixed, saved
    if current[-1][0] != "socks":
        raise ValueError("请先在 v2rayN 激活住宅 SOCKS5，再手动下发 AgentRoute。")
    return "proxy", current


def socks_binding_pending(config):
    fixed = binding_fixed_tag(config)
    return bool(fixed and oneclick.outbound_path(config)[-1][0] == "socks"
                and route_identity(config, fixed) != route_identity(config, "proxy"))


def public_split_loaded(config):
    rules = config.get("routing", {}).get("rules", [])
    signatures = {oneclick.route_signature(rule) for rule in rules}
    for row in oneclick.routing_rules():
        if row["remarks"] in {"LAN domain · direct", "LAN IP · direct", "Perfect Rules · China domain",
                              "Perfect Rules · China IP"} and oneclick.route_signature(row) not in signatures:
            return False
    google = ("proxy", "", "", (), (
        "domain:google.com", "domain:gmail.com", "domain:gstatic.com",
        "domain:googleapis.com", "domain:googleusercontent.com",
    ))
    return google in signatures and any(
        oneclick.route_signature(rule) == ("proxy", "", "tcp,udp", (), ())
        and set(rule.get("inboundTag", [])) == {"socks", "http", "tun"} for rule in rules
    )


def verify_split(root, config, *, allow_relay=False):
    if not public_split_loaded(config):
        return False
    overseas = sample_hosts(PUBLIC_SAMPLES)
    china = "route-check.example.cn"
    local = ["portal.internal", "office.home.arpa"]
    local.extend(sample_hosts(oneclick.checked_lan(oneclick.lan_entries(), oneclick.routing_rules(lan_values=[]))))
    matches = simulate_routes(root, config, overseas + local + [china])
    domestic = "direct"
    if allow_relay and matches.get(china) != domestic:
        import domestic_direct
        state = domestic_direct.read_state()
        if not state or Path(state["root"]) != root or not domestic_direct.matches_runtime(config, state):
            return False
        domestic = f"{domestic_direct.NODE_ID}-proxy-{domestic_direct.NODE}"
    return (all(matches.get(host) == "proxy" for host in overseas)
            and matches.get(china) == domestic
            and all(matches.get(host) == "direct" for host in local))


def strict_desktop_route(config, tag):
    if not tag:
        return False
    core_names = {"self", "xray", "sing-box", "mihomo", "clash", "hysteria", "tuic", "naive", "v2ray"}
    networks = iter((("tcp", tag), ("udp", "block")))
    expected = next(networks)
    for rule in config.get("routing", {}).get("rules", []):
        inbounds = rule.get("inboundTag") or []
        if inbounds and "socks2" not in inbounds:
            continue
        if not inbounds:
            if rule.get("outboundTag") == "block":
                continue
            # v2rayN prepends exclusions for its own core processes when TUN is enabled.
            processes = rule.get("process") or []
            if processes and all(Path(name.rstrip("/\\")).stem.casefold() in core_names for name in processes):
                continue
        if (inbounds != ["socks2"] or (rule.get("network"), rule.get("outboundTag")) != expected
                or any(value for key, value in rule.items() if key not in {"type", "inboundTag", "network", "outboundTag"})):
            return False
        expected = next(networks, None)
        if expected is None:
            return True
    return False


def strict_proxy_address(config, fixed):
    if not strict_desktop_route(config, fixed):
        raise ValueError("专用入口的固定 TCP 和 UDP 拦截规则尚未生效。")
    for inbound in config.get("inbounds") or []:
        if inbound.get("tag") != "socks2" or inbound.get("protocol") not in ("mixed", "http"):
            continue
        address = inbound.get("listen") or "0.0.0.0"
        address = "127.0.0.1" if address == "localhost" else address
        if ipaddress.ip_address(address).is_loopback:
            host = f"[{address}]" if ":" in address else address
            port = int(inbound["port"])
            with socket.create_connection((address, port), timeout=0.8):
                pass
            return f"http://{host}:{port}"
    raise ValueError("未找到仅监听回环地址的第二 HTTP 入口。请在 v2rayN 参数设置检查第二本地端口。")


def path_description(path):
    names = {"vmess": "VMess", "vless": "VLESS", "socks": "SOCKS", "http": "HTTP"}
    return " → ".join(names.get(protocol, protocol) for protocol, _, _ in path)


def describe_front(path):
    protocol, address, port = path[0]
    endpoint = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
    return f"{path_description(path)} · {'前置' if len(path) > 1 else '节点'} {endpoint}"


def active_rule_set(root):
    db_path = root / "guiConfigs" / "guiNDB.db"
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
        item = db.execute("SELECT Id FROM RoutingItem WHERE IsActive = 1").fetchone()
        return item is not None and item[0] == oneclick.ROUTE_ID


def rule_installation(root, config, *, listening):
    db_path = root / "guiConfigs" / "guiNDB.db"
    try:
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
            item = db.execute("SELECT IsActive, RuleSet FROM RoutingItem WHERE Id = ?", (oneclick.ROUTE_ID,)).fetchone()
        rules = json.loads(item[1]) if item else []
    except (OSError, sqlite3.Error, TypeError, ValueError):
        return "未验证", "无法读取 v2rayN 路由记录。", "quiet"
    if not item:
        return "未下发", "v2rayN 尚无 AgentRoute 路由配置。", "bad"
    groups = service_groups()
    installed = [frozenset(signature[4]) for rule in rules if isinstance(rule, dict)
                 and rule.get("Enabled", rule.get("enabled")) is not False
                 for signature in (oneclick.route_signature(rule),) if signature[0] == oneclick.FIXED
                 ] if isinstance(rules, list) else []
    missing = [oneclick.SERVICE_KEYS[key].split(" · ")[0] for key, entries in groups.items()
               if installed.count(frozenset(entries)) != 1]
    if missing:
        return "不完整", "请重新下发 AgentRoute，需更新或核对固定规则的服务有 " + "、".join(missing) + "。", "bad"
    if not item[0]:
        return "已下发未启用", "规则已写入。在 v2rayN 主界面的路由下拉框选 AgentRoute - Xray 后重新检查。", "warn"
    tag = shared_fixed_route(config, groups)
    if not tag or not any(outbound.get("tag") == tag for outbound in config.get("outbounds", [])):
        return "已写入待载入", "v2rayN 已选中 AgentRoute，Xray 运行配置尚缺固定路由或专用出站。", "bad"
    if not listening:
        return "已生成未运行", "Xray 运行配置已生成固定路由，本地入站尚未监听。", "bad"
    return "已下发并载入", "Claude、GPT、Antigravity、Gemini 和 Meta Muse 已载入同一固定出站。", "good"


def xray(root):
    return root / "bin" / "xray" / "xray.exe"


def xray_env(root):
    return {**os.environ, "XRAY_LOCATION_ASSET": str(root / "bin")}


def validate_runtime(root, config):
    with (root / "bin" / oneclick.ASSET).open("rb"):
        pass
    # Validation must not try to open the running client's log files for writing.
    with tempfile.TemporaryDirectory(prefix="agentroute-config-check-") as folder:
        candidate = Path(folder) / "config.json"
        candidate.write_text(json.dumps({**config, "log": {"loglevel": "warning"}}, ensure_ascii=True), encoding="utf-8")
        process = subprocess.run(
            [str(xray(root)), "run", "-test", "-c", str(candidate)], cwd=root,
            env=xray_env(root), capture_output=True, timeout=15, creationflags=oneclick.NO_WINDOW,
        )
    if process.returncode:
        output = (process.stdout + process.stderr).lower()
        if b"access is denied" in output or b"permission denied" in output:
            raise PermissionError("Xray 无法读取校验所需的文件。")
        raise ValueError(f"Xray 拒绝加载运行配置（退出码 {process.returncode}）。")


def task_result():
    try:
        app, _ = oneclick.current_app()
        data = oneclick.powershell(
            "$task = Get-ScheduledTask -TaskName $env:AR_TASK -ErrorAction SilentlyContinue; "
            "if (!$task) { $task = Get-ScheduledTask -TaskName $env:AR_LEGACY -ErrorAction SilentlyContinue | "
            "Where-Object { @($_.Actions).Count -eq 1 -and $_.Actions[0].WorkingDirectory -eq $env:AR_DATA } }; "
            "if (!$task) { '{\"state\":\"Missing\"}'; exit 0 }; "
            "$info = $task | Get-ScheduledTaskInfo; "
            "$last = if ($info.LastRunTime.Year -ge 2000) { $info.LastRunTime.ToString('yyyy-MM-dd HH:mm') } else { '' }; "
            "@{state=$task.State.ToString(); last=$last; code=$info.LastTaskResult} | ConvertTo-Json -Compress",
            timeout=12,
            AR_TASK=oneclick.task_name(app.parent), AR_LEGACY=oneclick.TASK,
            AR_DATA=str(app.parent / "agentroute"),
        )
        return describe_update_task(json.loads(data))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        return "未验证", "Windows 计划任务状态无法读取。", "warn"


def describe_update_task(data):
    state = data.get("state")
    if state == "Disabled":
        return "已停用", "使用「更新规则库」手动下载。", "quiet"
    if state == "Missing" or not state:
        return "手动更新", "使用「更新规则库」下载并核验。", "quiet"
    if state == "Running":
        return "正在运行", "规则同步任务正在执行。", "quiet"
    last = data.get("last")
    if not last:
        return "待首跑", "每日任务已启用，尚无运行记录。", "quiet"
    code = data.get("code")
    if code == 0:
        return "更新成功", f"{last}。若文件有更新，服务重启时载入。", "good"
    return "上次失败", f"{last}，退出码 {code}。可手动更新或查看 agentroute/update.log。", "warn"


def system_proxy_reading(config):
    hosts = sample_hosts(SERVICE_SAMPLES + PUBLIC_SAMPLES)
    hosts.extend(("claude.ai", "chatgpt.com", "ipinfo.io", "v6.ipinfo.io", "dnsleak.dev"))
    return network_checks.windows_proxy(config, hosts)


def inspect_base():
    report = dict.fromkeys(ROWS[1:], EMPTY)
    report["浏览器检测"] = ("待验证", "在实际使用的配置档运行 IP、DNS 和 WebRTC 检测。", "quiet")
    try:
        app, _ = oneclick.current_app()
        version = oneclick.client_version(app)
        root = app.parent
    except oneclick.ClientNotRunning as error:
        report["Windows 系统代理"] = system_proxy_reading({})
        report["本地代理"] = ("未运行", str(error), "bad")
        report["当前线路"] = ("未配置", "当前没有正在运行的 v2rayN 线路。", "bad")
        report["Claude 固定路由"] = ("待应用", "启动 v2rayN 并应用规则后可核验。", "bad")
        report["规则下发状态"] = ("未验证", "启动 v2rayN 后可读取下发和载入状态。", "quiet")
        return report, False, False, None, False
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        detail = str(error).splitlines()[0] if str(error) else "客户端信息不可读。"
        report["本地代理"] = ("待确认", detail, "warn")
        return report, False, False, None, False

    scope = ""
    try:
        oneclick.require_profile_schema(root)
    except ValueError as error:
        scope = f" · {error}"
    except (OSError, sqlite3.Error):
        scope = " · 无法读取 v2rayN 配置库，暂不能写入。"
    else:
        if not xray(root).is_file():
            scope = " · 未找到 Xray 内核，暂不能写入。"
    writable = not scope
    try:
        config = read_json(root / "binConfigs" / "config.json")
    except FileNotFoundError:
        report["Windows 系统代理"] = system_proxy_reading({})
        report["本地代理"] = ("未配置", f"尚无运行配置。请在 v2rayN 激活节点并重启服务。{scope}", "bad")
        report["当前线路"] = ("未配置", "v2rayN 尚未生成线路配置。", "bad")
        report["规则下发状态"] = rule_installation(root, {}, listening=False)
        return report, False, False, None, writable

    report["Windows 系统代理"] = system_proxy_reading(config)
    report["Xray DNS 配置"] = network_checks.describe_dns(config)
    try:
        host, port, _ = local_socket(config)
        with socket.create_connection((host, port), timeout=1):
            pass
        report["本地代理"] = ("运行中", f"v2rayN {version} · 本地入站 {host}:{port}{scope}", "good")
    except (OSError, ValueError, KeyError):
        report["本地代理"] = ("未监听", f"v2rayN {version} · 本地 SOCKS 服务尚不可连接。{scope}", "bad")

    can_apply = False
    try:
        path = oneclick.outbound_path(config)
        mode = "单节点" if len(path) == 1 else "链式代理"
        report["当前线路"] = (mode, describe_front(path), "good")
        can_apply = writable and report["本地代理"][2] == "good"
    except (KeyError, ValueError):
        report["当前线路"] = ("线路待确认", "请选择 Xray 单节点或以 SOCKS 为出口的链路。", "bad")

    report["规则更新"] = ("检查中", "正在读取 Windows 计划任务。", "quiet")
    report["规则下发状态"] = rule_installation(root, config, listening=report["本地代理"][0] == "运行中")
    try:
        can_restore = writable and (root / "agentroute" / "restore-route.txt").is_file()
        managed = active_rule_set(root)
    except (OSError, sqlite3.Error):
        report["Claude 固定路由"] = ("未验证", "无法读取活动路由配置。", "warn")
        return report, can_apply, False, None, False

    if not managed:
        if oneclick.pending_asset(root).is_file():
            report["规则文件"] = ("已下载", "点击「下发 AgentRoute」启用已校验的规则。", "good")
        else:
            report["规则文件"] = ("待应用", "可以在「规则维护与客户端」点「更新规则库」下载规则。", "quiet")
        report["Claude 固定路由"] = ("待应用", "Claude、GPT、Antigravity、Gemini 和 Meta Muse 将共用固定出口。", "warn")
        return report, can_apply, can_restore, None, writable

    report["规则文件"] = ("检查中", "正在检查 AgentRoute 数据。", "quiet")
    report["Claude 固定路由"] = ("检查中", "正在核对固定路由。", "quiet")
    return report, can_apply, can_restore, (root, config), writable


def inspect_managed(root, config):
    report = {}
    try:
        validate_runtime(root, config)
    except FileNotFoundError as error:
        name = Path(error.filename).name if error.filename else "规则或内核文件"
        report["规则文件"] = ("文件缺失", f"找不到 {name}。", "warn")
    except PermissionError as error:
        if error.filename and Path(error.filename).name == oneclick.ASSET:
            detail = f"无法读取 {oneclick.ASSET}。在「规则维护与客户端」点「更新规则库」可恢复文件的继承权限。"
        else:
            detail = "Xray 校验遇到权限限制。请使用与 v2rayN 相同的权限重新检测。"
        report["规则文件"] = ("权限不足", detail, "warn")
    except subprocess.TimeoutExpired:
        report["规则文件"] = ("校验超时", "Xray 未在限定时间内完成校验。", "warn")
    except ValueError as error:
        report["规则文件"] = ("校验失败", str(error), "warn")
    except (OSError, subprocess.SubprocessError):
        report["规则文件"] = ("未验证", "无法启动 Xray 执行规则校验。", "warn")
    else:
        try:
            public_ok = verify_split(root, config, allow_relay=True)
            report["规则文件"] = (
                ("通过", "内网和国内样本命中直连，Google 服务样本命中当前代理。", "good") if public_ok else
                ("待升级", "国内直连或 Google 代理规则尚未核验，可重新下发 AgentRoute。", "warn")
            )
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
            report["规则文件"] = ("待升级", "Xray 可加载规则。普通公网样本尚未完成核验。", "warn")
    valid = report["规则文件"][0] in {"通过", "待升级"}
    groups = service_groups()
    domains = groups["claude"]
    tag = fixed_route(config, domains)
    if not tag:
        report["Claude 固定路由"] = ("异常", f"未找到匹配当前 {len(domains)} 条 Claude 规则的固定出站。请核对运行配置。", "warn")
        return report
    try:
        path = oneclick.outbound_path(config, tag)
        hosts = {key: sample_hosts(entries + GROUP_SAMPLES[key]) for key, entries in groups.items()}
        claude_hosts = hosts["claude"]
        matches = simulate_routes(root, config, sample_hosts(service_samples(groups))) if valid else {}
        hits = sum(matches[h] == tag for h in claude_hosts) if valid else None
        total = len(claude_hosts)
        detail = describe_front(path)
        if hits == total:
            detail = f"本地模拟 Claude {hits}/{total} · {detail}"
            for key, entries in groups.items():
                if key == "claude":
                    continue
                name = oneclick.SERVICE_KEYS[key].split(" · ")[0]
                if fixed_route(config, entries) != tag:
                    report["Claude 固定路由"] = ("待升级", f"{name} 未绑定同一出口，请重新下发 AgentRoute。", "warn")
                    return report
                wrong = [h for h in hosts[key] if matches.get(h) != tag]
                if wrong:
                    report["Claude 固定路由"] = ("有差异", f"{name} 的 {wrong[0]} 未命中固定出口，请核对例外。", "warn")
                    return report
                detail += f" · {name} {len(hosts[key])}/{len(hosts[key])}"
            if route_identity(config, tag) == route_identity(config, "proxy"):
                report["Claude 固定路由"] = ("匹配通过", detail, "good")
            elif socks_binding_pending(config):
                report["Claude 固定路由"] = ("待手动绑定", f"仍使用旧固定出口。{detail}。在「路由出口 → 家宽出口设置」点「替换为当前住宅出口」。", "warn")
            elif path[-1][0] == "socks":
                report["Claude 固定路由"] = ("已保留 SOCKS5", detail, "good")
            else:
                report["Claude 固定路由"] = ("线路不同", f"{detail}。点「下发 AgentRoute」选择 v2rayN 后可重新绑定。", "warn")
        elif hits is not None:
            first = next(h for h in claude_hosts if matches[h] != tag)
            report["Claude 固定路由"] = ("有差异", f"Claude {hits}/{total} 个样本命中。{first} 未命中。请点「查看 AgentRoute 规则」核验。", "warn")
        else:
            report["Claude 固定路由"] = ("已读到", f"命中未验证 · {detail}", "warn")
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        report["Claude 固定路由"] = ("未验证", "规则存在，隔离命中检测未能完成。", "warn")
    return report


def inspect():
    report, can_apply, can_restore, managed, _ = inspect_base()
    if report["规则更新"][0] == "检查中":
        report["规则更新"] = task_result()
    if managed:
        report.update(inspect_managed(*managed))
    return report, can_apply, can_restore


@dataclass(frozen=True)
class BindingReading:
    current: str = "待读取"
    bound: str = "待读取"
    state: str = "待核验"
    token: str = ""
    signature: str = ""
    measured: str = field(default="暂无记录", compare=False)
    badge: tuple = field(default=("公网待实测", "warn"), compare=False)


# Only a recent sample from this process and this exact binding can turn the badge green.
# Changes to sampling state must never trigger a route reload or another probe.
_SAMPLE_LOCK = Lock()
_samples = {}


def fixed_sample(root, fingerprint, started, address):
    with _SAMPLE_LOCK:
        if root in _samples and _samples[root][0] > started:
            return
        _samples[root] = (started, fingerprint, address)
        if address:
            try:
                residential.remember_measurement(root, fingerprint, address)
            except (OSError, KeyError, sqlite3.Error):
                pass


def sample_badge(root, fingerprint):
    with _SAMPLE_LOCK:
        sample = _samples.get(root)
    if sample and sample[1] == fingerprint and 0 <= time.monotonic() - sample[0] < 300:
        if sample[2]:
            return "固定线路实测通过", "good"
        return "最近实测未通过", "warn"
    return "固定线路待实测", "warn"


def binding_endpoint(identity):
    if not identity:
        return "未识别"
    labels = []
    for hop in identity:
        protocol, address, port = oneclick.endpoint(hop)
        if not re.fullmatch(r"[\w.:-]+", address, re.ASCII):
            address = "地址未识别"
        endpoint = f"[{address}]:{port}" if ":" in address else f"{address}:{port}"
        kind = "SOCKS5" if protocol == "socks" else protocol.upper()
        labels.append(f"{kind} {endpoint}")
    if len(labels) > 1:
        return f"{labels[0]} · 前置 {' → '.join(reversed(labels[1:]))}"
    return labels[0]


def binding_reading(root, config, path, managed):
    tag = shared_fixed_route(config, service_groups()) if managed else None
    fixed = route_identity(config, tag) if tag else ()
    shared = bool(tag)
    current = binding_endpoint(path)
    bound = binding_endpoint(fixed) if shared else ("未共同绑定" if managed else "未启用")
    signature = oneclick.binding_token((path, fixed))
    pending = bool(shared and path and path[0]["protocol"] == "socks" and path != fixed)
    routing = "AgentRoute 活动" if managed else "原路由活动"
    if not shared:
        state = "固定规则待核验" if managed else "未启用 AgentRoute"
    elif pending:
        state = "待手动绑定" if current != bound else "待手动绑定 · 认证或链路参数有变化"
        routing += " · 待手动绑定"
    elif fixed[0]["protocol"] != "socks":
        state = "固定出口为普通代理"
        routing += " · 固定出口为普通代理"
    elif not path:
        state = "固定配置已读回，当前线路待核验"
    elif path != fixed:
        state = "已核验 · 保留固定 SOCKS5"
        routing += " · 保留 SOCKS5"
    else:
        state = "已核验 · 当前与固定配置一致"
    fingerprint = oneclick.binding_token(fixed) if shared else ""
    measured = residential.last_measurement(root, fingerprint)
    if not managed:
        badge = ("未启用 AgentRoute", "quiet")
    elif not shared or fixed[0]["protocol"] != "socks":
        badge = ("住宅绑定异常", "bad")
    elif pending:
        badge = ("新旧住宅配置不同", "bad")
    elif not path:
        badge = ("配置待核验", "warn")
    else:
        badge = sample_badge(root, fingerprint)
    return routing, BindingReading(current, bound, state, signature if pending else "", signature, measured, badge)


def live_state():
    try:
        root, config = active_runtime()
    except oneclick.ClientLookupError:
        # An unreadable snapshot is not evidence of a route change.
        return None
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError):
        return "代理未就绪", "线路待确认", "路由未验证", BindingReading()
    try:
        host, port, _ = local_socket(config)
        with socket.create_connection((host, port), timeout=0.8):
            pass
        listening = True
    except (OSError, ValueError, KeyError):
        listening = False
    try:
        path_label = path_description(oneclick.outbound_path(config))
        path = route_identity(config, "proxy")
    except (ValueError, KeyError, TypeError, AttributeError):
        path = ()
        path_label = "线路待确认"
    try:
        managed = active_rule_set(root)
        routing, reading = binding_reading(root, config, path, managed)
    except (OSError, KeyError, ValueError, TypeError, sqlite3.Error):
        routing = "路由未验证"
        reading = BindingReading(current=binding_endpoint(path), signature=oneclick.binding_token(path))
    if not listening:
        return "代理未就绪", path_label, "路由未验证", replace(reading, state="本地代理未监听，等待重载核验", token="", badge=("未监听", "bad"))
    return f"监听正常  {host}:{port}", path_label, routing, reading


@contextmanager
def local_probe(root, spec, auth=False, inbound_tag="panel-probe"):
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    password = secrets.token_urlsafe(18) if auth else None
    settings = {"auth": "password", "accounts": [{"user": "probe", "pass": password}]} if auth else {}
    inbound = {"listen": "127.0.0.1", "port": port, "tag": inbound_tag, "protocol": "socks", "settings": settings}
    config = {**spec, "inbounds": [inbound]}
    proc = subprocess.Popen(
        [str(xray(root)), "run", "-c", "stdin:", "-format", "json"], env=xray_env(root),
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        creationflags=oneclick.NO_WINDOW,
    )
    try:
        proc.stdin.write(json.dumps(config, ensure_ascii=True).encode("utf-8"))
        proc.stdin.close()
        # A cold core may still be loading geodata. Use a wall-clock budget
        # rather than counting platform-dependent loopback connect attempts.
        deadline = time.monotonic() + 35
        while (remaining := deadline - time.monotonic()) > 0:
            if proc.poll() is not None:
                raise RuntimeError("隔离的 Xray 检测进程提前退出，请核对规则库与内核配置。")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=min(0.5, remaining)):
                    pass
            except OSError:
                time.sleep(0.08)
                continue
            if proc.poll() is None:
                yield port, password
                return
        raise RuntimeError("隔离的 Xray 本机检测端口在 35 秒内未就绪，请稍后重新检测。")
    finally:
        if proc.poll() is None:
            proc.terminate()
        proc.wait(timeout=5)


def send_domain_probe(port, domain, password):
    try:
        ip = ipaddress.ip_address(domain)
    except ValueError:
        name = domain.encode("idna")
        target = b"\x03" + bytes([len(name)]) + name
    else:
        target = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
    with socket.create_connection(("127.0.0.1", port), timeout=2) as conn, conn.makefile("rb") as reader:
        conn.sendall(b"\x05\x01\x02")
        secret = password.encode("ascii")
        if reader.read(2) != b"\x05\x02":
            raise RuntimeError("隔离 SOCKS 握手失败")
        conn.sendall(b"\x01\x05probe" + bytes([len(secret)]) + secret)
        if reader.read(2) != b"\x01\x00":
            raise RuntimeError("隔离 SOCKS 认证失败")
        conn.sendall(b"\x05\x01\x00" + target + b"\x01\xbb")
        reader.read(1)


def sample_hosts(domains):
    return list(dict.fromkeys(rule.split(":", 1)[1] for rule in domains))


def check_route_matches(root, config, domains, expected_tag):
    matches = simulate_routes(root, config, sample_hosts(domains))
    return sum(matches[rule.split(":", 1)[1]] == expected_tag for rule in domains)


def audit_claude_domains():
    root, config = active_runtime()
    groups = service_groups()
    domains = groups["claude"]
    fixed = fixed_route(config, domains)
    extra = [h for h in sample_hosts(domains) if h not in domain_audit.CORE_HOSTS]
    hosts = sample_hosts(service_samples(groups)) + list(domain_audit.SHARED_HOSTS)
    hosts.extend((*domain_audit.REVIEW_HOSTS, *domain_audit.PAYMENTS, *domain_audit.INBOUND_SAMPLES))
    matches = simulate_routes(root, config, hosts)
    if active_runtime() != (root, config) or service_groups() != groups:
        raise ValueError("核验期间代理配置发生变化，请重新核验。")
    protocols = {item["tag"]: item["protocol"] for item in config["outbounds"]}
    if protocols.get(fixed, "") in NON_PROXY_PROTOCOLS or fixed not in protocols:
        fixed = None
    summary = ["五项服务 · 本机 Xray 路由模拟"]
    for key, entries in groups.items():
        name = oneclick.SERVICE_KEYS[key].split(" · ")[0]
        samples = sample_hosts(entries + GROUP_SAMPLES[key])
        wrong = [host for host in samples if not fixed or matches.get(host) != fixed]
        if not fixed or fixed_route(config, entries) != fixed:
            summary.append(f"{name}    固定规则未匹配，请重新下发 AgentRoute")
        else:
            summary.append(f"{name}    {len(samples) - len(wrong)}/{len(samples)} 命中固定出口")
            if wrong:
                summary.append("未命中    " + "、".join(wrong))
    summary.extend(["", "Claude 域名与共享依赖",
                    domain_audit.report(matches, fixed, protocols, local_socket(config)[2], extra)])
    return "\n".join(summary), ()


def simulate_routes(root, config, hosts):
    """Resolve local routing decisions with no real outbound credentials or upstreams."""
    if config["routing"].get("domainStrategy", "AsIs") != "AsIs":
        raise ValueError("隔离样本检测要求 AsIs")
    _, _, inbound_tag = local_socket(config)
    hosts = list(dict.fromkeys(hosts))
    pattern = r"accepted tcp:(\[[0-9a-fA-F:]+\]|[^ :]+):443 \[" + re.escape(inbound_tag) + r" (?:->|>>) ([^\]\r\n]+)\]"
    with tempfile.TemporaryDirectory(prefix="agentroute-routing-") as folder:
        log = Path(folder) / "access.log"
        spec = {
            "log": {"access": str(log), "loglevel": "warning"},
            "outbounds": [{"protocol": "blackhole", "tag": item["tag"]} for item in config["outbounds"]],
            "routing": config["routing"],
        }
        with local_probe(root, spec, auth=True, inbound_tag=inbound_tag) as (port, password):
            for host in hosts:
                send_domain_probe(port, host, password)
            matches = {}
            for _ in range(15):
                text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else ""
                matches = {host.strip("[]"): tag for host, tag in re.findall(pattern, text)}
                if all(host in matches for host in hosts):
                    return matches
                time.sleep(0.08)
            raise RuntimeError("隔离样本日志不完整")


def route_outbounds(config, tag):
    oneclick.outbound_path(config, tag)
    mapped = {item["tag"]: item for item in config["outbounds"]}
    items = []
    while tag:
        entry = mapped[tag]
        items.append(entry)
        sockopt = ((entry.get("streamSettings") or {}).get("sockopt") or {})
        tag = sockopt.get("dialerProxy") or (entry.get("proxySettings") or {}).get("tag")
    return items


def route_identity(config, tag):
    hops = deepcopy(route_outbounds(config, tag))
    for hop in hops:
        hop.pop("tag", None)
        sockopt = (hop.get("streamSettings") or {}).get("sockopt") or {}
        if "dialerProxy" in sockopt:
            sockopt.pop("dialerProxy")
            if not sockopt:
                hop["streamSettings"].pop("sockopt")
        proxy = hop.get("proxySettings") or {}
        if "tag" in proxy:
            proxy.pop("tag")
            if not proxy:
                hop.pop("proxySettings")
    return hops


def configured_exit_runtime():
    try:
        root, config = active_runtime()
    except (oneclick.ClientNotRunning, RuntimeNotConfigured):
        return None
    managed = active_rule_set(root)
    outbounds = config.get("outbounds")
    if not managed and isinstance(outbounds, list) and all(
        (item.get("protocol") or item.get("type")) in NON_PROXY_PROTOCOLS for item in outbounds
    ):
        return None
    return root, config, managed


def probe_windows_exit(*, families=False):
    proxy_state, _, _ = network_checks.windows_proxy({})
    label = "本机公网出口" if proxy_state == "未设置" else "Windows 当前公网出口"
    return probe_egress(network_checks.windows_https, label, families=families)


def probe_public_ip():
    runtime = configured_exit_runtime()
    if runtime is None:
        raise ValueError("未确认代理出口，已暂停按出口设置地区。请先启动代理或手动选择地区。")
    root, config, managed = runtime
    if not oneclick.listener_ready(config):
        raise ValueError("已配置 v2rayN，但本地代理未监听。请检查服务状态。")
    tag = fixed_route(config, package_domains()) if managed else "proxy"
    if not tag:
        raise ValueError("请先恢复正常的 Claude 固定路由。")
    result = probe_route_ip(root, config, tag, "Claude 固定线路" if managed else "当前活动线路")
    current_root, current = active_runtime()
    if current_root != root or active_rule_set(root) != managed:
        raise ValueError("探测期间活动路由发生变化，请重新核验出口。")
    current_tag = fixed_route(current, package_domains()) if managed else "proxy"
    if not current_tag or route_identity(current, current_tag) != route_identity(config, tag):
        raise ValueError("探测期间出口线路发生变化，请重新核验出口。")
    return result


def probe_exits(*, allow_system=False):
    runtime = configured_exit_runtime()
    if runtime is None:
        if not allow_system:
            return None  # No automatic request via an unverified system connection.
        service, address, country, zone = probe_windows_exit(families=True)
        if configured_exit_runtime() is not None:
            raise ValueError("检测期间已切换到代理，已丢弃旧出口样本。")
        return [(f"{service} · {address}", country, zone, True)]
    root, config, managed = runtime
    if not oneclick.listener_ready(config):
        return [("v2rayN 已配置，但本地代理未监听。", "", "", False)]
    paths = [("proxy", "当前线路")]
    if managed:
        tag = fixed_route(config, package_domains())
        if tag and route_identity(config, tag) == route_identity(config, "proxy"):
            paths = [(tag, "当前与 Claude 固定线路")]
        else:
            paths.append((tag, "Claude 固定线路"))

    def check(path):
        tag, label = path
        if not tag:
            return f"{label} · 运行配置未加载固定出站", "", "", False
        try:
            service, address, country, zone = probe_route_ip(root, config, tag, label, families=True)
        except subprocess.TimeoutExpired:
            return f"{label} · 出口检测超时，请稍后重新检测。", "", "", False
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
            return f"{label} · {error}", "", "", False
        return f"{service} · {address}", country, zone, True

    if len(paths) == 1:
        rows = [check(paths[0])]
    else:
        with ThreadPoolExecutor(max_workers=2) as workers:
            rows = list(workers.map(check, paths))
    if configured_exit_runtime() != runtime:
        raise ValueError("检测期间线路发生变化，已丢弃旧出口样本。")
    return rows


def geo_text(data, *keys):
    for key in keys:
        raw = data.get(key)
        if isinstance(raw, str):
            value = " ".join(raw.split())[:100]
            if value.casefold() not in {"", "-", "n/a", "unknown"}:
                return value
    return ""


def format_public_ip(data, address):
    country = geo_text(data, "countryCode", "country_code", "country").upper()
    if not re.fullmatch(r"[A-Z]{2}", country):
        country = ""
    first_line = f"{address}  ({country})" if country else str(address)
    fields = (
        ("国家/地区", geo_text(data, "country") or country),
        ("州/省", geo_text(data, "state", "region", "regionCode", "region_code")),
        ("城市", geo_text(data, "city")),
        ("邮编", geo_text(data, "postal", "postalCode", "postal_code")),
    )
    location = " · ".join(f"{label} {value}" for label, value in fields if value)
    connection = ipinfo_result.connection_type(data)
    operator = geo_text(data, "asn", "org")
    network = f"出口类型 · {connection}" + (f" · {operator}" if operator else "")
    detail = f"{first_line}\nIP 估算位置 · {location or 'IPinfo 未提供'}\n{network}"
    return detail, country, geo_text(data, "timezone")[:80]


def request_probe(port, password, url, *, limit=11, connect_timeout=7):
    curl = Path(os.environ["SystemRoot"]) / "System32" / "curl.exe"
    try:
        result = subprocess.run(
            [str(curl), "-q", "--fail", "--silent", "--connect-timeout", str(min(connect_timeout, limit)),
             "--max-time", str(limit), "--max-filesize", str(network_checks.MAX_EXIT_RESPONSE),
             "--user-agent", "CC-Assistant/2.0", "--proto", "=https",
             "--noproxy", "", "--proxy", f"socks5h://127.0.0.1:{port}", "--proxy-user", f"probe:{password}", url],
            capture_output=True, timeout=limit + 2, creationflags=oneclick.NO_WINDOW,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("连接超时") from error
    except OSError as error:
        raise RuntimeError("无法启动 Windows curl.exe") from error
    if result.returncode:
        reason = PROBE_ERRORS.get(result.returncode, "请求失败")
        raise RuntimeError(f"{reason}（{result.returncode}）")
    return result.stdout


def public_address(payload, *, version=None):
    data = payload if isinstance(payload, dict) else json.loads(payload)
    try:
        value = data["ip"]
        if not isinstance(value, str):
            raise ValueError
        address = ipaddress.ip_address(value)
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError("检测服务未返回有效的 IP 地址") from error
    if (not address.is_global or address.is_multicast or getattr(address, "ipv4_mapped", None)
            or (version and address.version != version)):
        raise ValueError(f"未返回有效公网 IPv{version}" if version else "未返回有效公网 IP")
    return address


def probe_families(request):
    results = []
    for version, url in IP_FAMILY_URLS.items():
        try:
            out = request(url, limit=5)
            address = public_address(out, version=version)
        except (ValueError, RuntimeError) as error:
            results.append(f"IPv{version} 未测得（{error}）")
        else:
            results.append(f"IPv{version} {address}")
    return results


def probe_geolocation(request, source):
    try:
        data = ipinfo_result.parse(request(ipinfo_result.PAGE))
        address = public_address(data)
        if not geo_text(data, "country_code", "timezone", "as type"):
            raise ValueError("公开查询页未返回可识别的详情。")
    except (ValueError, RuntimeError) as page_error:
        try:
            data = json.loads(request(IP_FAMILY_URLS[4]))
            address = public_address(data)
        except (ValueError, RuntimeError) as error:
            raise RuntimeError(f"IPinfo 查询失败（{page_error}；{error}）。公网位置未验证。") from error
    detail, country, zone = format_public_ip(data, address)
    return f"{source} · IPinfo", detail, country, zone


class ExitProbeUnavailable(RuntimeError):
    """The fixed route matched, but the exit probe could not connect."""


class ExitProbeInvalidResponse(ValueError):
    """The exit probe responded without a valid public IP."""


def probe_route_ip(root, config, tag, source, *, families=False, connectivity_only=False):
    started = time.monotonic()
    items = route_outbounds(config, tag)
    fixed = tag.endswith(f"-proxy-{oneclick.FIXED}") and items[0].get("protocol") == "socks"
    address = None
    try:
        result = _probe_route_ip(root, items, tag, source, families, connectivity_only)
        if fixed:
            address = residential.measured_address(str(result) if connectivity_only else result[1])
        return result
    finally:
        if fixed:
            fixed_sample(root, oneclick.binding_token(route_identity(config, tag)), started, address)


def _probe_route_ip(root, items, tag, source, families, connectivity_only):
    spec = {
        "log": {"loglevel": "warning"},
        "outbounds": items,
        "routing": {"rules": [{"type": "field", "inboundTag": ["panel-probe"], "outboundTag": tag}]},
    }
    with local_probe(root, spec, auth=True) as (port, password):
        if connectivity_only:
            try:
                body = request_probe(port, password, "https://ipinfo.io/ip", limit=18, connect_timeout=12)
            except RuntimeError as error:
                raise ExitProbeUnavailable(str(error)) from error
            try:
                result = public_address({"ip": body.strip().decode("ascii", errors="replace")})
            except ValueError as error:
                raise ExitProbeInvalidResponse(str(error)) from error
        else:
            result = probe_egress(partial(request_probe, port, password), source, families=families)
    return result


def probe_egress(request, source, *, families=False):
    if not families:
        return probe_geolocation(request, source)
    with ThreadPoolExecutor(max_workers=1) as worker:
        family_probe = worker.submit(probe_families, request)
        try:
            service, detail, country, zone = probe_geolocation(request, source)
        except RuntimeError as error:
            results = family_probe.result()
            if all("未测得" in value for value in results):
                raise RuntimeError(f"{error}\n" + " · ".join(results)) from error
            return f"{source} · IPinfo", "\n".join([*results, "出口类型 · 未识别", str(error)]), "", ""
        return service, "\n".join([detail, " · ".join(family_probe.result())]), country, zone


def run_change(mode, targets=None):
    with tempfile.TemporaryDirectory(prefix="agentroute-action-") as folder:
        receipt = Path(folder) / "result.json"
        receipt.touch(exist_ok=False)
        if mode == "residential" and targets is not None:
            import local_records
            receipt.with_name("targets.dpapi").write_bytes(local_records.crypt(json.dumps(targets).encode()))
        elif targets is not None:
            receipt.with_name("targets.json").write_text(json.dumps(targets), encoding="utf-8")
        env = os.environ.copy()
        if oneclick.FROZEN:
            env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
        timeout = {"update": 420, "ipv6-disable": 300, "ipv6-restore": 180, "cn-enable": 150,
                   "reset-assistant": 480}.get(mode, 110)
        deadline = time.monotonic() + timeout
        try:
            result = subprocess.run(
                oneclick.action_command(mode, receipt), env=env,
                capture_output=True, timeout=timeout, creationflags=oneclick.NO_WINDOW,
            )
        except subprocess.TimeoutExpired as error:
            raise RuntimeError("操作超时。请检查网络和客户端状态后重试。") from error
        if result.returncode:
            deadline = min(deadline, time.monotonic() + 2)
        denied = False
        while True:
            try:
                data = read_json(receipt)
            except PermissionError:
                denied = True
            except (FileNotFoundError, json.JSONDecodeError):
                pass
            else:
                if not data["ok"]:
                    raise RuntimeError(data.get("message") or "操作未完成")
                return data.get("message", "")
            if time.monotonic() >= deadline:
                break
            time.sleep(0.5)
        if denied:
            raise RuntimeError("Windows 拒绝读取操作回执。请查看重新检测后的路由状态。")
        if result.returncode:
            raise RuntimeError("操作没有完成。请重新检测 v2rayN 状态后重试。")
        raise RuntimeError("未收到操作结果。检查管理员确认窗口后重新检测。")
