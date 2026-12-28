"""Launch the separate WFP Internet policy and examine the current tunnel."""

import ctypes
from dataclasses import dataclass
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
from queue import Empty, Queue
import socket
import sqlite3
import subprocess
import tempfile
import time
from threading import Thread

import desktop_guard
import diagnostics
import oneclick


_SINGBOX_PROCESSES = r"""
$root = [IO.Path]::GetFullPath($env:CC_CLIENT_ROOT)
$bin = [IO.Path]::Combine($root, 'bin') + [IO.Path]::DirectorySeparatorChar
$session = (Get-Process -Id $PID).SessionId
$core = @(Get-Process -Name 'sing-box', 'sing-box-client' -ErrorAction SilentlyContinue | Where-Object {
    $_.SessionId -eq $session -and (-not $_.Path -or $_.Path.StartsWith($bin, [StringComparison]::OrdinalIgnoreCase))
})
"""
SINGBOX_RUNNING = _SINGBOX_PROCESSES + "$core.Count"
SINGBOX_PATH = _SINGBOX_PROCESSES + "if ($core.Count -eq 1) { $core[0].Path }"

LAN_ADDRESSES = r"""
$adapters = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
$addresses = @(foreach ($adapter in $adapters) {
    Get-NetIPAddress -InterfaceIndex $adapter.InterfaceIndex -ErrorAction SilentlyContinue |
        Where-Object { $_.AddressState -in 'Preferred', 'Deprecated' } |
        ForEach-Object { @{address=$_.IPAddress; prefixLength=[int]$_.PrefixLength; interface=[int]$_.InterfaceIndex} }
})
ConvertTo-Json -InputObject $addresses -Compress
"""

MODES = {"off": "未启用", "lock": "公网已锁定", "tun": "TUN 防护已开启", "incomplete": "规则不完整"}
READ_ERRORS = (OSError, ValueError, RuntimeError, KeyError, sqlite3.Error, subprocess.SubprocessError)


class ProtectionRequirement(ValueError):
    def __init__(self, state, detail, tone="warn"):
        super().__init__(detail)
        self.reading = state, detail, tone


@dataclass
class Observation:
    policy: tuple
    tunnel: tuple
    record: dict | None
    claude: tuple
    domestic: tuple = ("未启用", "", "quiet")


def interface_luid(index):
    luid = ctypes.c_uint64()
    convert = ctypes.windll.iphlpapi.ConvertInterfaceIndexToLuid
    result = convert(index, ctypes.byref(luid))
    if result or not luid.value:
        raise OSError("无法识别当前 TUN 网卡。")
    return luid.value


def validate_record(record):
    if (not isinstance(record, dict) or record.get("mode") not in MODES
            or type(record.get("luid")) is not int or record["luid"] < 0
            or (record["mode"] == "tun" and not record["luid"])):
        raise ValueError("系统未返回可核验的防护状态。")
    datetime.fromisoformat(record["checked"])
    sample = record.get("tunnelProbe")
    if sample is not None and (
        not isinstance(sample, (list, tuple)) or len(sample) != 3
        or not all(isinstance(item, str) for item in sample) or sample[2] not in ("quiet", "blue", "warn", "bad", "good")
    ):
        raise ValueError("上次 TUN 核验记录无法识别。")
    return record


def load_last_record():
    try:
        return validate_record(json.loads((oneclick.settings_directory() / "tunnel-status.json").read_bytes()))
    except (OSError, ValueError, KeyError, TypeError):
        return None


def save_last_record(record):
    directory = oneclick.settings_directory()
    directory.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=directory, delete=False, mode="w", encoding="utf-8") as stream:
            temporary = Path(stream.name)
            json.dump(record, stream)
        temporary.replace(directory / "tunnel-status.json")
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def local_networks():
    addresses = json.loads(oneclick.powershell(LAN_ADDRESSES, timeout=12))
    routes = {}
    for item in addresses:
        address = item["address"].split("%", 1)[0]
        prefix = ipaddress.ip_network(f"{address}/{item['prefixLength']}", strict=False)
        if not prefix.prefixlen:
            raise ValueError("物理网卡报告的本地网段包含默认路由。")
        index = item["interface"]
        routes[str(prefix), index] = {"prefix": str(prefix), "interface": index}
    return list(routes.values())


def tun_devices(config, *, sing_box=False):
    return [(inbound.get("interface_name") if sing_box else (inbound.get("settings") or {}).get("name"))
            for inbound in config.get("inbounds", []) if inbound.get("type" if sing_box else "protocol") == "tun"]


def adapter_evidence(device):
    for attempt in range(2):
        try:
            evidence = _worker("tun-topology", {"name": device}, timeout=5)["topology"]
            break
        except subprocess.TimeoutExpired as error:
            if attempt:
                raise ProtectionRequirement("TUN 核验超时", "Windows 读取 TUN 网卡和 IPv4 路由两次超时。可点击「重试 TUN 检查」。") from error
    indices, routes = evidence["indices"], evidence["routes"]
    if len(indices) != 1:
        raise ProtectionRequirement("TUN 网卡未启动", "已读到 TUN 配置。请在 v2rayN 重开 Enable Tun，核对核心日志后重新检查。")
    if routes != indices * 2:
        raise ProtectionRequirement("公网路由未接管", "TUN 网卡已启动。请检查 v2rayN 的 Auto route、路由排除设置和其他 VPN 占用。")
    return indices[0]


def verified_interface(config, *, root, sidecar_paths=None):
    try:
        settings = diagnostics.read_json(root / "guiConfigs" / "guiNConfig.json").get("TunModeItem") or {}
    except READ_ERRORS:
        settings = {}
    switched_on = settings.get("EnableTun")
    if switched_on is False:
        raise ProtectionRequirement("TUN 已关闭", "在 v2rayN 开启 Enable Tun 后重新检查。", "quiet")
    devices = tun_devices(config)
    if devices:
        if len(devices) != 1 or not isinstance(devices[0], str) or not devices[0]:
            raise ProtectionRequirement("原生 TUN 配置异常", "请检查运行配置，当前功能需要一张具名的原生 Xray TUN 网卡。")
        return adapter_evidence(devices[0])

    if tun_devices(config, sing_box=True):
        raise ProtectionRequirement("sing-box 主核心未支持",
                                    "可使用 sing-box 提供 TUN、Xray 提供代理出站的组合。请将当前节点核心设为 Xray。")
    if switched_on is True and settings.get("EnableLegacyProtect") is True:
        try:
            sidecar = diagnostics.read_json(root / "binConfigs" / "configPre.json")
            name = singbox_tun_name(config, sidecar)
        except READ_ERRORS:
            raise ProtectionRequirement("sing-box TUN 未就绪",
                                        "未找到转发到当前 Xray 入站的 sing-box TUN。请在 v2rayN 重新开启 Enable Tun。") from None
        try:
            if sidecar_paths is None:
                processes = int(oneclick.powershell(SINGBOX_RUNNING, timeout=8, CC_CLIENT_ROOT=str(root)))
            else:
                path = Path(oneclick.powershell(SINGBOX_PATH, timeout=8, CC_CLIENT_ROOT=str(root)))
                if not path.is_absolute() or not path.is_file():
                    raise ProtectionRequirement("TUN 核心未核实", "无法读取当前 v2rayN 的 sing-box 路径，请用管理员权限重新检查。")
                path = path.resolve(strict=True)
                if (not path.is_relative_to((root / "bin").resolve(strict=True))
                        or path.name.casefold() not in {"sing-box.exe", "sing-box-client.exe"}):
                    raise ProtectionRequirement("TUN 核心未核实", "正在运行的 sing-box 尚未与当前 v2rayN 安装目录对应。")
                sidecar_paths.append(str(path))
                processes = 1
        except subprocess.TimeoutExpired as error:
            raise ProtectionRequirement("TUN 核验超时", "Windows 读取 sing-box 进程超时。可点击「重试 TUN 检查」。") from error
        if processes != 1:
            raise ProtectionRequirement("sing-box TUN 未启动",
                                        "未确认当前 v2rayN 的 sing-box 核心。请检查 v2rayN 的 TUN 启动日志后重试。")
        return adapter_evidence(name)
    if switched_on is True:
        raise ProtectionRequirement("原生 TUN 未启动", "v2rayN 开关已开启，运行配置尚未生成原生 TUN。请检查 Xray 内核启动日志后重试。")
    raise ProtectionRequirement("TUN 状态待确认", "请确认 v2rayN 已运行并打开 Enable Tun，然后重新检查。")


def singbox_tun_name(xray, sidecar):
    host, port, _ = oneclick.local_socket(xray)
    devices = tun_devices(sidecar, sing_box=True)
    outbounds = sidecar.get("outbounds", [])
    default = (sidecar.get("route") or {}).get("final")
    default = default or (outbounds[0].get("tag") if outbounds else None)
    exits = [item for item in outbounds if item.get("tag") == default]
    if (len(devices) != 1 or not isinstance(devices[0], str) or not devices[0] or not default or len(exits) != 1
            or exits[0].get("type") != "socks" or exits[0].get("detour")
            or exits[0].get("server") != host or exits[0].get("server_port") != port):
        raise ValueError("sing-box TUN 未转发至当前 Xray 入站。")
    return devices[0]


def first_hop_ips(config, front, address, port):
    try:
        return [ipaddress.ip_address(address)], None
    except ValueError:
        pass
    strategy = (((front.get("streamSettings") or {}).get("sockopt") or {}).get("domainStrategy") or "AsIs").casefold()
    if strategy.startswith(("useip", "forceip")):
        hosts = (config.get("dns") or {}).get("hosts") or {}
        for name in (f"full:{address}", address):
            static = hosts.get(name)
            if static:
                try:
                    ips = [ipaddress.ip_address(value) for value in ([static] if isinstance(static, str) else static)]
                except (ValueError, TypeError):
                    break  # Alias and rule-based lookups still require live verification.
                if strategy in ("useipv4", "forceipv4"):
                    ips = [ip for ip in ips if ip.version == 4]
                elif strategy in ("useipv6", "forceipv6"):
                    ips = [ip for ip in ips if ip.version == 6]
                if ips:
                    return ips, None
                break
    return [ipaddress.ip_address(entry[4][0])
            for entry in socket.getaddrinfo(address, port, socket.AF_UNSPEC, socket.SOCK_STREAM)], address


def peers_for_routes(root, config):
    tags = ["proxy"]
    if diagnostics.active_rule_set(root):
        fixed = diagnostics.fixed_route(config, diagnostics.package_domains())
        if not fixed:
            raise ValueError("固定出站尚未通过核对。")
        tags.append(fixed)
    core = str(diagnostics.xray(root).resolve(strict=True))
    peers = {}
    for tag in tags:
        front = diagnostics.route_outbounds(config, tag)[-1]
        transport = (front.get("streamSettings") or {}).get("network") or "tcp"
        if transport not in {"tcp", "raw", "ws", "grpc", "httpupgrade", "xhttp", "splithttp", "http", "h2"}:
            raise ValueError(f"全机试用版尚未验证 {transport} 前置传输。")
        _, address, port = oneclick.outbound_path(config, tag)[0]
        ips, hostname = first_hop_ips(config, front, address, port)
        for ip in ips:
            if not ip.is_global or ip.is_multicast:
                raise ValueError("TUN 熔断需要代理第一跳使用公网地址。")
            peer = {"address": str(ip), "port": port, "core": core}
            if hostname:
                peer["hostname"] = hostname
            peers[str(ip), port, hostname] = peer
    if not 1 <= len(peers) <= 24:
        raise ValueError("当前上游地址的数量超出可核对范围。")
    return list(peers.values())


def probe_public_tunnel(index):
    _worker("tun-probe", {"interface": index})


def decode_report(raw):
    try:
        report = json.loads(raw)
    except ValueError as error:
        raise RuntimeError("WFP 未返回可核验状态。") from error
    if report.get("denied"):
        raise PermissionError("Windows 需要管理员权限才能读取全机规则。")
    if report.get("error"):
        raise RuntimeError(str(report["error"]))
    return report


def _worker(action, plan=None, *, timeout=35):
    helper = desktop_guard.WFP_HELPER
    if not helper.is_file():
        raise ValueError("请使用含 WFP 组件的 Windows 发行包。")
    result = subprocess.run([str(helper), action], input=json.dumps(plan).encode("utf-8"), capture_output=True,
                            timeout=timeout, creationflags=oneclick.NO_WINDOW)
    report = decode_report(result.stdout)
    if result.returncode:
        raise RuntimeError(f"WFP 操作未完成（{result.returncode}）。")
    return report


def install_tun_monitor(plan, *, upgrade=False, rebind=False, refresh=False):
    helper = desktop_guard.installed_worker()
    action = "global-watch-rebind" if rebind else "global-watch-upgrade" if upgrade else "global-watch-install"
    if refresh:
        action = "global-watch-refresh"
    process = subprocess.Popen([str(helper), action], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=oneclick.NO_WINDOW)
    ready = Queue(maxsize=1)

    def read_report():
        with process.stdout as stream:
            ready.put(stream.readline(16384))

    try:
        with process.stdin as stream:
            stream.write(json.dumps(plan).encode("utf-8"))
        Thread(target=read_report, daemon=True).start()
        report = decode_report(ready.get(timeout=75))
        if report.get("mode") != "tun" or not report.get("strict") or not report.get("watching"):
            raise RuntimeError("后台监控回执未通过核对。请重新核验系统规则。")
        return report
    except Empty:
        # The helper may already have installed blocking filters. Do not silently bypass them.
        process.terminate()
        process.wait(timeout=5)
        raise RuntimeError("未收到后台监控的安装回执。请点「核验系统规则」，必要时离线解除全机防护。") from None


def policy_record(report=None):
    report = _worker("global-status") if report is None else report
    return validate_record({"mode": report["mode"], "luid": report.get("interfaceLuid", 0),
                            "strict": report.get("strict") is True, "upstream": report.get("upstream") is True,
                            "processBound": report.get("processBound") is True,
                            "watching": report.get("watching") is True,
                            "checked": datetime.now().isoformat(timespec="milliseconds")})


def policy_reading(record, *, live, reason=""):
    if not live:
        if record is None:
            return "待核验", reason or "使用「核验系统规则」读取 Windows 防护状态。", "quiet"
        labels = {"off": "上次未启用", "lock": "上次为公网锁定", "tun": MODES["tun"], "incomplete": "上次规则不完整"}
        when = record["checked"].replace("T", " ")
        if record["mode"] == "tun":
            if record.get("strict") and not record.get("upstream"):
                return "上次公网已熔断", f"上次核验 {when}。点「核验系统规则」读取当前状态。", "warn"
            if not record.get("strict"):
                return "上次为旧版 TUN 防护", f"上次核验 {when}。先开启 v2rayN 的 TUN，再点「升级熔断」。", "warn"
            return "上次 TUN 防护已开启", f"上次核验 {when}。可点「核验系统规则」读取当前状态。", "warn"
        return (labels[record["mode"]],
                f"上次核验 {when}。可重新读取当前规则。",
                "quiet" if record["mode"] == "off" else "warn")
    mode = record["mode"]
    detail, tone = {
        "off": ("系统未发现助手的全机规则。", "quiet"),
        "lock": ("已读回公网锁定规则。规则保留局域网例外。需要上网时可解除防护。", "warn"),
        "tun": ("已读回 TUN 防护规则。隧道故障时规则阻止物理网卡公网直连。", "good"),
        "incomplete": ("系统规则不完整。先解除全机防护，再按需重新开启。", "bad"),
    }[mode]
    if mode == "tun" and record.get("strict"):
        if record.get("watching") and record.get("upstream"):
            detail = ("TUN 防护已生效。退出 v2rayN、代理内核停止或 TUN 断开都会撤销公网放行。局域网仍可用。"
                      if record.get("processBound") else
                      "现有防护监测 TUN 网卡与路由。要启用客户端退出熔断，请关闭助手防护后用新版重新启用。")
        elif record.get("watching"):
            if record.get("processBound"):
                return "公网已熔断", "原网卡和代理恢复后自动放行。网卡重建后，点「重新登记 TUN」。", "warn"
            return "公网已熔断", "代理上游已收回。重开已登记的 TUN 后可恢复，也可点「关闭 TUN 防护」解除。", "warn"
        elif record.get("upstream"):
            return "防护状态异常", "后台监控和上游规则不一致。请关闭 TUN 防护后重新启用。", "bad"
        else:
            repair = ("开启 v2rayN 的 TUN 后，点「重新登记 TUN」。" if record.get("processBound")
                      else "请在 TUN 就绪后，关闭 TUN 防护并重新启用。")
            return "公网已熔断", f"后台监控未运行。{repair}", "warn"
    elif mode == "tun" and "strict" in record:
        return "旧版 TUN 防护", "关闭 TUN 后代理仍可能出网。开启 v2rayN 的 TUN 后点「升级熔断」。", "warn"
    return MODES[mode], detail, tone


def monitor_events(lines):
    events = []
    revoked = False
    for line in lines[-40:]:
        timestamp, separator, detail = line[:512].partition("  ")
        if not separator or not detail:
            continue
        try:
            when = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S.%f")
        except ValueError:
            continue
        state, _, reason = detail.partition(" · ")
        if state == "上游放行已收回":
            revoked = True
        elif state == "上游放行已建立":
            if revoked:
                detail = f"上游放行已恢复 · {reason}"
            revoked = False
        events.append((when, "Windows 守护", detail))
    return events


def monitor_history():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\CC Assistant\TunMonitor",
                            0, winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY) as key:
            lines, kind = winreg.QueryValueEx(key, "Transitions")
        if kind == winreg.REG_MULTI_SZ:
            return monitor_events(lines)
    except (ImportError, OSError):
        pass
    return []


def tunnel_reading(record, *, live, agentroute=None):
    mode = record["mode"] if record else None
    try:
        root, config = diagnostics.active_runtime()
        index = verified_interface(config, root=root)
        if mode == "tun" and interface_luid(index) != record["luid"]:
            reference = "登记网卡" if live else "上次读到的登记网卡"
            return "网卡已变化", f"当前 TUN 与{reference}不同。请核验系统规则后重新登记。", "bad"
    except ProtectionRequirement as error:
        state, detail, tone = error.reading
        return state, detail, "bad" if mode == "tun" else tone
    except oneclick.ClientNotRunning as error:
        return "v2rayN 未运行", str(error), "bad" if mode == "tun" else "quiet"
    except READ_ERRORS as error:
        return ("隧道未就绪", str(error), "bad") if mode == "tun" else ("未就绪", str(error), "quiet")

    backend = "Xray" if tun_devices(config) else "sing-box → Xray"
    detail = f"v2rayN 正在运行，{backend} 的 TUN 网卡和 IPv4 路由已就绪。"
    if agentroute and agentroute[0] == "已读到规则":
        return "本机配置正常", detail + "AgentRoute 已载入。", "good"
    if agentroute:
        return "路由就绪", detail + f"AgentRoute {agentroute[0]}。", "warn"
    return "路由就绪", detail, "blue"


def claude_route():
    root, config = diagnostics.active_runtime()
    state, detail, _ = diagnostics.rule_installation(root, config, listening=oneclick.listener_ready(config))
    if state != "已下发并载入":
        guidance = {
            "未下发": "到「代理规则」下发 AgentRoute。",
            "已下发未启用": "",
            "已写入待载入": "在 v2rayN 点 Reload 后重新检查。",
        }.get(state, "在「代理规则」查看当前配置。")
        raise ProtectionRequirement(state, " ".join(part for part in (detail, guidance) if part),
                                    "quiet" if state == "未下发" else "warn")
    domains = diagnostics.package_domains()
    fixed = diagnostics.fixed_route(config, domains)
    if not fixed:
        raise ValueError("Claude 固定路由未载入。")
    return root, config, domains, fixed


def claude_reading():
    try:
        claude_route()
    except ProtectionRequirement as error:
        return error.reading
    except READ_ERRORS as error:
        return "待核验", str(error).splitlines()[0], "quiet"
    return "已读到规则", "可点击「复测 Claude」核对域名命中及固定线路连通性。", "blue"


def recovery_snapshot(record):
    """Short-lived guard telemetry. Never persist it as an elevated policy read."""
    if not record or record.get("mode") != "tun" or not record.get("processBound"):
        return None
    try:
        import winreg
        import windows_processes
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\CC Assistant\TunMonitor",
                            0, winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY) as key:
            raw, kind = winreg.QueryValueEx(key, "Recovery")
        if kind != winreg.REG_SZ or len(raw) > 2048:
            return None
        data = json.loads(raw)
        if (data["state"] not in ("ready", "waiting", "retry") or not isinstance(data["detail"], str)
                or type(data["time"]) is not int or not 0 <= time.time() - data["time"] <= 12
                or type(data["luid"]) is not int or data["luid"] <= 0
                or not any(pid == data["pid"] for pid, _ in windows_processes.session_processes(["cc-wfp-guard.exe"]))):
            return None
        return data
    except (ImportError, KeyError, TypeError, OSError, ValueError):
        return None


def recovery_reading(record, policy, pulse, *, live):
    if not pulse:
        return policy
    if live and (not record.get("watching") or record["luid"] != pulse["luid"]
                 or record.get("upstream") != (pulse["state"] == "ready") and pulse["state"] != "retry"):
        return policy
    stamp = datetime.fromtimestamp(pulse["time"]).strftime("%H:%M:%S")
    cause = pulse["detail"].splitlines()[0][:92] if pulse["detail"] else "等待本机状态更新"
    if pulse["state"] == "waiting":
        return ("公网已熔断" if live else "等待恢复", f"{stamp} 守护报告 · {cause}。保留阻断，正在自动复查。", "warn")
    if pulse["state"] == "retry":
        return "正在重试", f"{stamp} 放行核验未完成 · {cause}。5 秒后自动重试。", "warn"
    if live:
        return policy
    return "守护已放行", f"{stamp} 守护已核对动态规则。公网可用性未实测，可点「核验系统规则」读回完整策略。", "blue"


def observe(last):
    import domestic_direct

    domestic = domestic_direct.status()
    agentroute = claude_reading()
    try:
        record = policy_record()
    except READ_ERRORS as error:
        reason = ("点「核验系统规则」，按 Windows 提示授权后读取。"
                  if isinstance(error, PermissionError) else str(error).splitlines()[0])
        pulse = recovery_snapshot(last)
        policy = recovery_reading(last, policy_reading(last, live=False, reason=reason), pulse, live=False)
        reference = dict(last, luid=pulse["luid"]) if pulse and pulse["state"] == "ready" else last
        return Observation(policy, tunnel_reading(reference, live=False, agentroute=agentroute),
                           None, agentroute, domestic)
    policy = recovery_reading(record, policy_reading(record, live=True), recovery_snapshot(record), live=True)
    return Observation(policy, tunnel_reading(record, live=True, agentroute=agentroute), record, agentroute, domestic)


def current_drop_evidence():
    core = ""
    try:
        root, _ = diagnostics.active_runtime()
        core = str(diagnostics.xray(root).resolve())
    except READ_ERRORS:
        pass
    try:
        return _worker("global-evidence", {"core": core}, timeout=8)["dropEvidence"]
    except READ_ERRORS:
        return "Windows 拦截记录暂时无法读取。"


def change(mode):
    if mode == "tun-report":
        record = policy_record()
        if record["mode"] == "tun" and record.get("strict") and not record.get("upstream"):
            record["dropEvidence"] = current_drop_evidence()
        return record
    if mode == "tun-restore":
        import domestic_direct

        warning = ""
        try:
            domestic_direct.disable()
        except READ_ERRORS as error:
            warning = str(error)
        result = policy_record(_worker("global-restore"))
        if result["mode"] != "off":
            raise RuntimeError("无法确认全机规则已解除。")
        if warning:
            result["domesticRestoreWarning"] = warning
        return result
    if mode == "tun-lock":
        import domestic_direct

        if policy_record()["mode"] != "off":
            raise ValueError("已安装全机规则。请先解除全机防护再切换锁定。")
        domestic_direct.disable()
        plan = {"mode": "lock", "interface": 0, "peers": []}
    else:
        if mode == "tun-refresh":
            record = policy_record()
            if (record["mode"] != "tun" or not record.get("strict") or not record.get("processBound")
                    or not record.get("upstream") or not record.get("watching")):
                raise ValueError("需要已运行的 TUN 守护。若已熔断，请先核验系统规则并重新登记 TUN。")
        if mode == "tun-rebind":
            record = policy_record()
            if record["mode"] != "tun" or not record.get("strict") or not record.get("processBound") or record.get("upstream"):
                raise ValueError("只有已熔断的全机 TUN 防护可以重新登记。请核验当前系统规则。")
        root, config = diagnostics.active_runtime()
        sidecar_paths = []
        index = verified_interface(config, root=root, sidecar_paths=sidecar_paths)
        if mode == "tun-refresh" and interface_luid(index) != record["luid"]:
            raise ValueError("登记网卡已变化，未替换守护。请核验系统规则。")
        peers = peers_for_routes(root, config)
        checked_paths = []
        if (verified_interface(config, root=root, sidecar_paths=checked_paths) != index or checked_paths != sidecar_paths
                or diagnostics.active_runtime() != (root, config)):
            raise RuntimeError("预检期间线路或 TUN 网卡发生变化。")
        plan = {"mode": "tun", "interface": index, "peers": peers, "strict": True,
                "client": str((root / "v2rayN.exe").resolve())}
        if sidecar_paths:
            plan["sidecar"] = sidecar_paths[0]
    plan["local"] = local_networks()
    if mode == "tun-refresh":
        result = policy_record(install_tun_monitor(plan, refresh=True))
    elif mode == "tun-rebind":
        result = policy_record(install_tun_monitor(plan, rebind=True))
    elif mode == "tun-upgrade":
        result = policy_record(install_tun_monitor(plan, upgrade=True))
    elif plan.get("strict"):
        result = policy_record(install_tun_monitor(plan))
    else:
        result = policy_record(_worker("global-install", plan))
    if result["mode"] != plan["mode"]:
        raise RuntimeError("全机规则的读回状态与选择不一致。")
    return result


def claude_exit():
    root, config, domains, fixed = claude_route()
    samples = domains + diagnostics.CLAUDE_SAMPLES
    if diagnostics.check_route_matches(root, config, samples, fixed) != len(samples):
        raise RuntimeError("Claude 固定路由样本未全部命中。")
    try:
        diagnostics.probe_route_ip(root, config, fixed, "Claude 固定出口", connectivity_only=True)
    except (diagnostics.ExitProbeUnavailable, diagnostics.ExitProbeInvalidResponse) as error:
        if claude_route() != (root, config, domains, fixed):
            raise ValueError("检测期间 AgentRoute 或出站已变化。请使用当前配置重新复测。") from error
        return "暂未核验", f"已核对固定出站规则。出口暂未测得，IPinfo 未返回有效结果。{error}", "warn"
    if claude_route() != (root, config, domains, fixed):
        raise ValueError("检测期间 AgentRoute 或出站已变化。请使用当前配置重新复测。")
    return "实测通过", "本地模拟命中固定出站，IPinfo 出口可达。未访问 Claude。", "good"
