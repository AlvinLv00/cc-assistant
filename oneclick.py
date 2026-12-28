"""Discover v2rayN and manage AgentRoute for compatible Windows clients."""

import argparse
import ctypes
from ctypes import wintypes
from contextlib import closing
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

import update_agentroute
import windows_processes
from update_agentroute import ASSET, check_core, replace_asset


HERE = Path(__file__).resolve().parent
FIXED = "AgentRoute-Claude-Fixed"
CLAUDE_RULE = "Claude · fixed node · domains"
OPENAI_RULE = "OpenAI · fixed node · domains"
DESKTOP_RULES = {"Desktop listener · fixed TCP", "Desktop listener · block UDP"}
WEBRTC_RULES = {"WebRTC Guard · STUN/TURN ports", "WebRTC Guard · domain keywords",
                "Existing preference · block UDP/443"}
SERVICE_KEYS = {"claude": CLAUDE_RULE, "gpt": OPENAI_RULE,
                "antigravity": "Antigravity · fixed node · domains",
                "gemini": "Gemini · fixed node · domains", "muse": "Meta Muse · fixed node · domains"}
SERVICE_RULES = set(SERVICE_KEYS.values())
CLAUDE_IP_RULES = {"Claude · inbound IPv4", "Claude · inbound IPv6"}
DOMESTIC_RULES = {"Perfect Rules · China domain", "Perfect Rules · China IP", "AgentRoute · CN IP"}
MANAGED_PUBLIC_RULES = DOMESTIC_RULES | {
    "LAN IP · direct", "LAN domain · direct",
    "Perfect Rules · AI", "Perfect Rules · ads", "Perfect Rules · YouTube", "Microsoft Store · content",
    "Google services · current proxy", "AgentRoute · private", "AgentRoute · reject", "AgentRoute · proxy",
    "AgentRoute · direct", "Default proxy · application traffic",
}
CHAIN_TYPE = 102
# Plain v2rayN node types that can be used as a hop by Xray.
HOP_PROTOCOLS = {1: "vmess", 3: "shadowsocks", 4: "socks", 5: "vless",
                 6: "trojan", 7: "hysteria", 9: "wireguard", 10: "http",
                 12: "naive", 14: "masque"}
ROUTE_ID = "d4f53f1fc228473e9cb33c44cc54e3aa"
ROUTE_NAME = "AgentRoute - Xray"
TASK = "v2rayN AgentRoute Rules"
DESKTOP_PORT_ACTIONS = ("desktop-port-enable", "desktop-port-restore")
STORE_ACTIONS = ("store-loopback-enable", "store-loopback-remove")
WINDOWS_UPDATE_ACTIONS = ("windows-update-disable", "windows-update-restore")
TUN_GUARD_ACTIONS = ("tun-enable", "tun-upgrade", "tun-rebind", "tun-refresh", "tun-lock", "tun-restore", "tun-report")
DOMESTIC_ACTIONS = ("cn-enable", "cn-disable")
ACTIONS = ("replace-socks", "install", "restore", "update", "guard-install", "guard-restore", "ipv6-disable", "ipv6-restore", "residential",
           "reset-assistant", "restore-snapshot", *DESKTOP_PORT_ACTIONS, *TUN_GUARD_ACTIONS, *DOMESTIC_ACTIONS,
           *STORE_ACTIONS, *WINDOWS_UPDATE_ACTIONS)
STOCK = {
    ("block", "443", "udp", (), ()),
    ("direct", "", "", ("geoip:private",), ()),
    ("direct", "", "", (), ("geosite:private",)),
    ("proxy", "0-65535", "", (), ()),
}
PRESET_RULES = {
    "(Global)": STOCK,
    "(Whitelist)": STOCK | {
        ("proxy", "", "", (), ("geosite:google",)),
        ("direct", "", "", ("geoip:cn",), ()),
        ("direct", "", "", (), ("geosite:cn",)),
    },
    "(Blacklist)": STOCK | {
        ("direct", "0-65535", "", (), ()),
        ("proxy", "", "", (), ("geosite:google",)),
        ("proxy", "", "", (), ("geosite:gfw", "geosite:greatfire")),
        ("proxy", "", "", ("geoip:facebook", "geoip:fastly", "geoip:google", "geoip:netflix", "geoip:telegram", "geoip:twitter"), ()),
    },
}
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
FROZEN = bool(getattr(sys, "frozen", False))


class AssetPermissionError(PermissionError):
    pass


class ClientNotRunning(ValueError):
    pass


class ClientLookupError(RuntimeError):
    """Client state unknown. Never treat a failed lookup as an absent proxy."""


def settings_directory():
    return Path(os.environ["LOCALAPPDATA"]) / "V2rayNRouteAssistant"


def powershell(command, *, timeout=35, **values):
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
         "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; " + command],
        env={**os.environ, **values}, capture_output=True, encoding="utf-8",
        errors="replace", timeout=timeout, creationflags=NO_WINDOW,
    )
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "Windows command failed.")
    return result.stdout.strip()


def selected_client():
    setting = settings_directory() / "client.txt"
    if setting.is_file():
        return Path(setting.read_text(encoding="utf-8").strip())
    return None


def select_client(executable):
    path = Path(executable).resolve()
    if path.name.casefold() != "v2rayn.exe" or not path.is_file():
        raise ValueError("请选择 Windows v2rayN 客户端的 v2rayN.exe。")
    directory = settings_directory()
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "client.txt").write_text(str(path), encoding="utf-8")


def _client_snapshot():
    records = []
    for pid, _ in windows_processes.session_processes({"v2rayN.exe"}):
        try:
            path = process_path(pid)
        except PermissionError:
            path = None
        if path is not None and path.name.casefold() != "v2rayn.exe":
            raise OSError("进程已更换")
        records.append((path, pid))
    return records


def running_client():
    try:
        records = _client_snapshot()
    except OSError:
        # A process may exit between the snapshot and the path lookup.
        time.sleep(0.15)
        try:
            records = _client_snapshot()
        except OSError as error:
            raise ClientLookupError("Windows 暂时无法读取 v2rayN 进程，请稍后重新检测。") from error
        if not records:
            raise ClientLookupError("v2rayN 进程状态正在变化，请稍后重新检测。")
    preferred = selected_client()
    if not records:
        suffix = "。已记录你选择的客户端路径" if preferred else ""
        raise ClientNotRunning(f"当前 Windows 会话未发现 v2rayN.exe 进程{suffix}。请启动桌面客户端。")
    if len(records) > 1:
        records = [item for item in records if preferred and item[0] == preferred]
        if len(records) != 1:
            raise ValueError("检测到多个 v2rayN 实例。请在面板中选择要操作的客户端。")
    executable, pid = records[0]
    if executable is None:
        raise PermissionError("发现 v2rayN 进程，但 Windows 拒绝读取路径。请以管理员身份启动助手后重试。")
    if preferred and executable != preferred:
        raise ValueError("已选择的客户端尚未运行。请启动它，或重新选择当前运行的 v2rayN.exe。")
    return executable, pid


def client_version(executable):
    library = ctypes.WinDLL("version", use_last_error=True)
    library.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
    library.GetFileVersionInfoSizeW.restype = wintypes.DWORD
    library.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID]
    library.VerQueryValueW.argtypes = [
        wintypes.LPCVOID, wintypes.LPCWSTR, ctypes.POINTER(wintypes.LPVOID), ctypes.POINTER(wintypes.UINT),
    ]
    size = library.GetFileVersionInfoSizeW(str(executable), None)
    if not size:
        return "未知"
    data = ctypes.create_string_buffer(size)
    if not library.GetFileVersionInfoW(str(executable), 0, size, data):
        return "未知"
    pointer = wintypes.LPVOID()
    length = wintypes.UINT()
    if not library.VerQueryValueW(data, "\\", ctypes.byref(pointer), ctypes.byref(length)) or length.value < 16:
        return "未知"
    version = ctypes.cast(pointer, ctypes.POINTER(wintypes.DWORD))
    if version[0] != 0xFEEF04BD:
        return "未知"
    hi, lo = version[2], version[3]
    return f"{hi >> 16}.{hi & 0xFFFF}.{lo >> 16}.{lo & 0xFFFF}"


def require_profile_schema(root):
    database = root / "guiConfigs" / "guiNDB.db"
    required = {
        "ProfileItem": {"IndexId", "ConfigType", "CoreType", "Remarks", "Subid", "ProtoExtra", "IsSub", "Address", "Port"},
        "RoutingItem": {"Id", "Remarks", "Url", "RuleSet", "RuleNum", "Enabled", "Locked", "DomainStrategy", "Sort", "IsActive"},
        "SubItem": {"Id", "PrevProfile", "NextProfile"},
    }
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
        if any(not expected <= {row[1] for row in db.execute(f"PRAGMA table_info({table})")}
               for table, expected in required.items()):
            raise ValueError("v2rayN 的配置库结构与当前程序不兼容，已停用自动写入。")


def current_app():
    return running_client()


def process_path(pid):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD),
    ]
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        buffer = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buffer))
        if not kernel.QueryFullProcessImageNameW(handle, 0, buffer, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        return Path(buffer.value)
    finally:
        kernel.CloseHandle(handle)


def process_is_elevated(pid):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    security = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    security.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
    ]
    security.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]

    process = kernel.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not process:
        raise ctypes.WinError(ctypes.get_last_error())
    token = wintypes.HANDLE()
    try:
        if not security.OpenProcessToken(process, 0x0008, ctypes.byref(token)):  # TOKEN_QUERY
            raise ctypes.WinError(ctypes.get_last_error())
        elevation = wintypes.DWORD()
        size = wintypes.DWORD()
        if not security.GetTokenInformation(
            token, 20, ctypes.byref(elevation), ctypes.sizeof(elevation), ctypes.byref(size)
        ):  # TokenElevation
            raise ctypes.WinError(ctypes.get_last_error())
        return bool(elevation.value)
    finally:
        if token.value:
            kernel.CloseHandle(token)
        kernel.CloseHandle(process)


def action_command(mode, receipt=None, elevated=False):
    executable = Path(sys.executable)
    if FROZEN:
        command = [str(executable), "--operation", mode]
    else:
        command = [str(executable.with_name("python.exe")), "-B", str(HERE / "oneclick.py"), mode]
    if elevated:
        command.append("--elevated")
    if receipt:
        command.extend(("--receipt", str(receipt)))
    return command


def launch_elevated(mode, receipt=None):
    shell = ctypes.WinDLL("shell32", use_last_error=True)
    shell.ShellExecuteW.argtypes = [
        wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
        wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_int,
    ]
    shell.ShellExecuteW.restype = wintypes.HINSTANCE
    command = action_command(mode, receipt, elevated=True)
    args = subprocess.list2cmdline(command[1:])
    directory = Path(command[0]).parent if FROZEN else HERE
    previous = os.environ.get("PYINSTALLER_RESET_ENVIRONMENT")
    if FROZEN:
        os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    try:
        result = shell.ShellExecuteW(None, "runas", command[0], args, str(directory), 1)
        error_code = ctypes.get_last_error()
    finally:
        if FROZEN:
            if previous is None:
                os.environ.pop("PYINSTALLER_RESET_ENVIRONMENT", None)
            else:
                os.environ["PYINSTALLER_RESET_ENVIRONMENT"] = previous
    if not result or result <= 32:
        if error_code == 1223:
            raise RuntimeError("已取消 Windows 管理员权限确认。")
        raise RuntimeError("Windows 未启动管理员操作。请以管理员身份打开 CC Assistant 后重试。")
    print("Continue in the administrator window.")


def run_action(mode, elevated_child, receipt=None):
    if mode in ("guard-install", "guard-restore", "ipv6-disable", "ipv6-restore",
                "reset-assistant", *TUN_GUARD_ACTIONS, *DOMESTIC_ACTIONS, *STORE_ACTIONS, *WINDOWS_UPDATE_ACTIONS):
        if not process_is_elevated(os.getpid()):
            if elevated_child:
                raise RuntimeError("Windows 未授予管理员权限。")
            launch_elevated(mode, receipt)
            return False, ""
        if mode == "reset-assistant":
            import reset_assistant

            return True, reset_assistant.run()
        if mode in WINDOWS_UPDATE_ACTIONS:
            import windows_update

            return True, windows_update.change(mode == WINDOWS_UPDATE_ACTIONS[0])
        if mode in STORE_ACTIONS:
            import store_loopback

            return True, store_loopback.change(mode == STORE_ACTIONS[0])
        if mode in TUN_GUARD_ACTIONS:
            import tunnel_guard

            return True, tunnel_guard.change(mode)
        if mode in DOMESTIC_ACTIONS:
            import domestic_direct
            import tunnel_guard

            sample = ""
            if mode == "cn-enable":
                sample = domestic_direct.enable()
            else:
                domestic_direct.disable()
            record = tunnel_guard.policy_record()
            if sample:
                record["domesticSample"] = sample
            return True, record
        if mode.startswith("ipv6-"):
            import ipv6_settings

            return True, ipv6_settings.disable() if mode == "ipv6-disable" else ipv6_settings.restore()
        import desktop_guard

        if mode == "guard-restore":
            return True, desktop_guard.restore()
        if receipt is None:
            raise ValueError("请从 CC Assistant 选择要保护的程序。")
        targets = json.loads(receipt.with_name("targets.json").read_bytes())
        return True, desktop_guard.install(targets)
    if mode not in ("replace-socks", "install", "restore", "restore-snapshot", "update", "residential", *DESKTOP_PORT_ACTIONS):
        raise ValueError("Choose an operation in the application window.")
    if not process_is_elevated(os.getpid()):
        if elevated_child:
            raise RuntimeError("Windows did not grant administrator access.")
        try:
            _, target_pid = running_client()
        except PermissionError:
            launch_elevated(mode, receipt)
            return False, ""
        try:
            target_is_elevated = process_is_elevated(target_pid)
        except PermissionError:
            target_is_elevated = True
        if target_is_elevated:
            launch_elevated(mode, receipt)
            return False, ""
    exe, pid = current_app()
    require_profile_schema(exe.parent)
    try:
        if mode in ("install", "restore", "restore-snapshot"):
            import domestic_direct

            if domestic_direct.read_state() is not None:
                raise ValueError("请先在「公网防护」关闭国内直连，再重新下发或回滚 AgentRoute。")
        if mode == "restore-snapshot":
            import route_review
            if receipt is None:
                raise ValueError("请从规则维护中选择快照。")
            return True, route_review.restore(exe, pid, json.loads(receipt.with_name("targets.json").read_bytes()))
        if mode == "install" and receipt is not None:
            preview_file = receipt.with_name("targets.json")
            if preview_file.is_file():
                token = json.loads(preview_file.read_bytes())
                if isinstance(token, str):
                    return True, apply(mode, preview_token=token) or ""
        if mode in DESKTOP_PORT_ACTIONS:
            import desktop_port

            return True, desktop_port.change(exe, pid, restore=mode == "desktop-port-restore")
        if mode == "update":
            return True, update_now()
        if mode == "replace-socks":
            if receipt is None:
                raise ValueError("请从家宽出口设置选择要替换的住宅线路。")
            token = json.loads(receipt.with_name("targets.json").read_bytes())
            return True, replace_socks(exe, pid, token)
        if mode == "residential":
            import residential

            if receipt is None:
                raise ValueError("请在「路由出口」的「家宽出口设置」中填写住宅出口。")
            import local_records
            protected = receipt.with_name("targets.dpapi")
            specification = json.loads(local_records.crypt(protected.read_bytes(), True)
                                       if protected.is_file() else receipt.with_name("targets.json").read_bytes())
            return True, residential.add_to_v2rayn(exe, specification)
        return True, apply(mode) or ""
    except AssetPermissionError:
        if elevated_child or process_is_elevated(os.getpid()):
            raise
        launch_elevated(mode, receipt)
        return False, ""


def route_signature(rule):
    return (rule.get("OutboundTag", rule.get("outboundTag")),
            rule.get("Port", rule.get("port")) or "",
            rule.get("Network", rule.get("network")) or "",
            tuple(rule.get("Ip", rule.get("ip")) or []),
            tuple(rule.get("Domain", rule.get("domain")) or []))


def preserve_exceptions(previous, package_rules):
    old = json.loads(previous["RuleSet"])
    title = previous["Remarks"] or ""
    defaults = next((rules for suffix, rules in PRESET_RULES.items() if title.endswith(suffix)), STOCK)
    keep = []
    for rule in old:
        signature = route_signature(rule)
        outbound, port, network, addresses, domains = signature
        scoped = any(rule.get(key) or rule.get(key[0].lower() + key[1:])
                     for key in ("InboundTag", "Protocol", "Process", "RuleType"))
        if not scoped and signature in defaults:
            if rule.get("Enabled", rule.get("enabled")) is False and signature in STOCK:
                for candidate in package_rules:
                    if route_signature(candidate) == signature:
                        candidate["enabled"] = False
            continue
        # An unscoped all-port outbound is the old default. AgentRoute supplies its own.
        if not scoped and not addresses and not domains and not network and port in ("", "0-65535", "1-65535"):
            if not outbound or outbound in ("direct", "proxy", "block"):
                continue
            if rule.get("Enabled", rule.get("enabled", True)):
                raise ValueError("原路由的默认规则指向自定义出口。请先为这条规则限定匹配范围，再应用。")
        if outbound:
            keep.append(rule)
    return keep


def endpoint(outbound):
    settings = outbound.get("settings") or {}
    for key in ("servers", "vnext"):
        if settings.get(key):
            if len(settings[key]) != 1:
                raise ValueError("A hop has more than one endpoint.")
            settings = settings[key][0]
            break
    address, port = settings.get("address"), settings.get("port")
    if not address or not port:
        raise ValueError("The endpoint of an Xray hop could not be identified.")
    return outbound["protocol"], address.casefold(), int(port)


def outbound_path(config, egress="proxy"):
    outbounds = {outbound["tag"]: outbound for outbound in config["outbounds"]}
    if egress not in outbounds:
        raise ValueError("Select one Xray node or a static chain with a SOCKS exit.")
    hops = []
    visited = set()
    tag = egress
    while tag:
        if tag in visited or tag not in outbounds:
            raise ValueError("The Xray outbound chain contains a cycle or missing hop.")
        visited.add(tag)
        outbound = outbounds[tag]
        if outbound["protocol"] not in HOP_PROTOCOLS.values():
            raise ValueError("The active Xray path includes an unsupported outbound.")
        hops.append(endpoint(outbound))
        sockopt = ((outbound.get("streamSettings") or {}).get("sockopt") or {})
        proxy = ((outbound.get("proxySettings") or {}).get("tag"))
        if proxy and sockopt.get("dialerProxy") and proxy != sockopt["dialerProxy"]:
            raise ValueError("The outbound config contains conflicting previous-hop tags.")
        tag = sockopt.get("dialerProxy") or proxy
    if len(hops) > 1 and hops[0][0] != "socks":
        raise ValueError("Select a single node or a chain whose final outbound is SOCKS.")
    return tuple(reversed(hops))


def local_socket(config):
    for entry in config.get("inbounds", []):
        if entry.get("protocol") not in ("mixed", "socks"):
            continue
        listen = entry.get("listen") or "127.0.0.1"
        if listen in ("0.0.0.0", "localhost"):
            listen = "127.0.0.1"
        elif listen == "::":
            listen = "::1"
        if ipaddress.ip_address(listen).is_loopback:
            return listen, int(entry["port"]), entry["tag"]
    raise ValueError("没有找到可检测的本机 SOCKS 入站")


def listener_ready(config):
    try:
        host, port, _ = local_socket(config)
        with socket.create_connection((host, port), timeout=0.4):
            return True
    except (OSError, ValueError, KeyError):
        return False


def resolve_hops(db, selected, expected):
    def by_id(index):
        data = db.execute("SELECT * FROM ProfileItem WHERE IndexId = ?", (index,)).fetchone()
        if not data:
            raise ValueError("A hop referenced by the selected v2rayN chain was not found.")
        return data

    def by_name(name):
        nodes = list(db.execute("SELECT * FROM ProfileItem WHERE Remarks = ?", (name,)))
        if len(nodes) != 1:
            raise ValueError("A subscription hop name is missing or ambiguous.")
        return nodes[0]

    def flatten(profile, ancestors=frozenset()):
        if profile["ConfigType"] != CHAIN_TYPE:
            return [profile]
        index = profile["IndexId"]
        if index in ancestors:
            raise ValueError("The v2rayN chain includes itself.")
        extra = {key.lower(): value for key, value in json.loads(profile["ProtoExtra"] or "{}").items()}
        if extra.get("subchilditems") or extra.get("filter") or not extra.get("childitems"):
            raise ValueError("Select a chain with explicitly selected hops.")
        children = (by_id(value.strip()) for value in extra["childitems"].split(",") if value.strip())
        return [hop for child in children for hop in flatten(child, ancestors | {index})]

    node = by_id(selected)
    sub = db.execute("SELECT PrevProfile, NextProfile FROM SubItem WHERE Id = ?", (node["Subid"],)).fetchone()
    profiles = []
    if sub and sub["PrevProfile"]:
        profiles.extend(flatten(by_name(sub["PrevProfile"])))
    profiles.extend(flatten(node))
    if sub and sub["NextProfile"]:
        profiles.extend(flatten(by_name(sub["NextProfile"])))
    summary = tuple(
        (HOP_PROTOCOLS.get(profile["ConfigType"]), (profile["Address"] or "").casefold(), profile["Port"])
        for profile in profiles
    )
    if summary != expected:
        raise ValueError("v2rayN 当前运行线路与选中的配置不同。请在 v2rayN 重启服务后再应用。")
    return profiles


def write_profile(db, record):
    columns = ", ".join(f'"{col}"' for col in record)
    values = ", ".join("?" for _ in record)
    db.execute(f"INSERT OR REPLACE INTO ProfileItem ({columns}) VALUES ({values})", tuple(record.values()))


def comparable_profile(profile):
    fields = dict(profile)
    for key in ("IndexId", "Remarks", "Subid", "IsSub"):
        fields.pop(key, None)
    if fields["CoreType"] is None:
        fields["CoreType"] = 2
    return fields


def save_fixed(db, profiles, expected):
    existing = list(db.execute("SELECT * FROM ProfileItem WHERE Remarks = ?", (FIXED,)))
    if len(existing) > 1 or (existing and existing[0]["Subid"]):
        raise ValueError("The fixed-node name is ambiguous or belongs to a subscription.")
    prior = dict(existing[0]) if existing else None
    managed = db.execute("SELECT 1 FROM RoutingItem WHERE Id = ?", (ROUTE_ID,)).fetchone()
    if prior:
        try:
            previous_profiles = resolve_hops(db, prior["IndexId"], expected)
        except ValueError:
            previous_profiles = []
        if list(map(comparable_profile, previous_profiles)) == list(map(comparable_profile, profiles)):
            return None, []
        if not managed:
            raise ValueError("The fixed-node name is already in use by another profile.")

    fixed_id = prior["IndexId"] if prior else uuid.uuid4().hex
    created = [] if prior else [fixed_id]
    if len(profiles) == 1:
        clone = dict(profiles[0])
        clone.update(IndexId=fixed_id, CoreType=2, Remarks=FIXED, Subid="", IsSub=0)
        write_profile(db, clone)
        return prior, created

    child_ids = []
    for index, profile in enumerate(profiles, 1):
        clone = dict(profile)
        node_id = uuid.uuid4().hex
        child_ids.append(node_id)
        clone.update(IndexId=node_id, Remarks=f"{FIXED} hop {index} ({node_id[:8]})", Subid="", IsSub=0)
        write_profile(db, clone)
    extra = {"GroupType": "ProxyChain", "ChildItems": ",".join(child_ids)}
    write_profile(db, dict(IndexId=fixed_id, ConfigType=CHAIN_TYPE, CoreType=2, Remarks=FIXED,
                           Address="", Port=0, Subid="", IsSub=0, ProtoExtra=json.dumps(extra)))
    return prior, created + child_ids


def generic_proxy(rule):
    outbound, _, _, ips, domains = route_signature(rule)
    if outbound != "proxy" or any(rule.get(k) or rule.get(k.lower()) for k in ("Process", "Protocol", "Source", "User")):
        return False
    return (not ips or bool(set(ips) & {"0.0.0.0/0", "::/0"})) and (
        not domains or bool(set(domains) & {"regexp:.*", "regexp:^.*$", "regexp:.+", "regexp:^.+$"}))


def merge_routes(exceptions, package):
    # Only packaged rules can become guards, irrespective of a user rule's label.
    guards = DESKTOP_RULES | WEBRTC_RULES | SERVICE_RULES | CLAUDE_IP_RULES
    strict = [r for r in package if r["remarks"] in guards]
    split = [r for r in package if r["remarks"] not in guards]
    specific, defaults = [], []
    for row in exceptions:
        (defaults if generic_proxy(row) else specific).append(row)
    # An inherited all-traffic proxy must not shadow the LAN/CN decisions.
    fallback = "Default proxy · application traffic"
    return (strict + specific + [r for r in split if r["remarks"] != fallback]
            + defaults + [r for r in split if r["remarks"] == fallback])


def service_domains_file():
    location = settings_directory() if sys.platform == "win32" else Path.home() / ".config" / "cc-assistant"
    return location / "service-domains.json"


def lan_entries():
    try:
        with service_domains_file().with_name("lan-domains.json").open("rb") as file:
            raw = file.read(16385)
    except FileNotFoundError:
        return []
    if len(raw) > 16384:
        raise ValueError("内网清单超过 16 KB。")
    values = json.loads(raw)
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ValueError("内网清单需要域名列表。")
    return values


def checked_lan(values, rules):
    if len(values) > 128:
        raise ValueError("最多添加 128 项内网域名。")
    reserved = {item.split(":", 1)[1] for rule in rules
                if rule["remarks"] in SERVICE_RULES | {"Google services · current proxy"}
                for item in rule["domain"] if item.startswith(("domain:", "full:"))}
    result = []
    for i, value in enumerate(values, 1):
        raw = value.strip().lower().rstrip(".")
        kind, host = raw.split(":", 1) if ":" in raw else ("full", raw)
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError(f"第 {i} 行域名格式无效。") from None
        parts = host.split(".")
        if (kind not in ("full", "domain") or len(host) > 253 or len(parts) < 2
                or not re.search("[a-z]", parts[-1])
                or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p) for p in parts)
                or (kind == "domain" and len(parts) == 2 and len(parts[-1]) == 2
                    and parts[0] in {"co", "com", "net", "org", "gov", "edu", "ac"})):
            raise ValueError(f"第 {i} 行请填完整主机名或公司域名，不能使用 IP、网址、通配符或公共后缀。")
        if any(host == h or host.endswith("." + h) or h.endswith("." + host) for h in reserved):
            raise ValueError(f"第 {i} 行与专项或 Google 代理域名重叠，不能直连。")
        result.append(kind + ":" + host)
    return list(dict.fromkeys(result))


def routing_rules(lan_values=None):
    rules = json.loads((HERE / "routing.json").read_bytes())
    try:
        with service_domains_file().open("rb") as file:
            raw = file.read(16385)
    except FileNotFoundError:
        raw = b"{}"
    if len(raw) > 16384:
        raise ValueError("专项域名清单超过 16 KB。")
    try:
        additions = json.loads(raw)
    except (UnicodeError, ValueError) as error:
        raise ValueError("专项域名清单不是有效 JSON。") from error
    if not isinstance(additions, dict) or set(additions) - SERVICE_KEYS.keys():
        raise ValueError("专项域名清单支持 " + "、".join(SERVICE_KEYS) + "。")
    for key, title in SERVICE_KEYS.items():
        values = additions.get(key, [])
        if not isinstance(values, list) or len(values) > 128:
            raise ValueError(f"{key} 项必须是最多 128 条域名的列表。")
        checked = []
        for value in values:
            if not isinstance(value, str):
                raise ValueError(f"{key} 项包含无效域名。")
            kind, _, host = value.strip().lower().partition(":")
            parts = host.split(".")
            if (kind not in {"domain", "full"} or len(host) > 253 or len(parts) < 2
                    or not any(c.isalpha() for c in parts[-1])
                    or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in parts)):
                raise ValueError(f"{key} 项只接受 domain:域名或 full:域名。")
            checked.append(f"{kind}:{host}")
        rule = next(rule for rule in rules if rule["remarks"] == title)
        rule["domain"] = list(dict.fromkeys(rule["domain"] + checked))
    lan = next(rule for rule in rules if rule["remarks"] == "LAN domain · direct")
    lan["domain"] += checked_lan(lan_entries() if lan_values is None else lan_values, rules)
    return rules


def save_lan_entries(values, original):
    path = service_domains_file().with_name("lan-domains.json")
    checked = checked_lan(values, routing_rules(lan_values=[]))
    data = (json.dumps(checked, indent=2) + "\n").encode()
    if len(data) > 16384:
        raise ValueError("内网清单超过 16 KB。")
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix("." + uuid.uuid4().hex + ".tmp")
    try:
        temp.write_bytes(data)
        if lan_entries() != original:
            raise ValueError("内网清单已被其他窗口修改，请关闭后重新打开。")
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)
    return len(checked)


def install_route(db, rules):
    active = list(db.execute("SELECT * FROM RoutingItem WHERE IsActive = 1"))
    if len(active) != 1:
        raise ValueError("Exactly one active v2rayN routing profile is required.")
    previous, = active
    managed = db.execute("SELECT RuleSet FROM RoutingItem WHERE Id=?", (ROUTE_ID,)).fetchone()
    if managed:
        stored = json.loads(managed["RuleSet"])
        managed_names = DESKTOP_RULES | WEBRTC_RULES | SERVICE_RULES | CLAUDE_IP_RULES | MANAGED_PUBLIC_RULES
        reserved = managed_names | {"Google sign-in · static content"}
        if not any(route_signature(rule)[0] == FIXED and "domain:claude.ai" in route_signature(rule)[4]
                   for rule in stored):
            raise ValueError("已有路由缺少 Claude 固定规则。请回滚后重新应用。")
        existing = [rule for rule in stored if rule.get("Remarks", rule.get("remarks")) not in reserved]
        preference = "Existing preference · block UDP/443"
        prior = next((r for r in stored if r.get("Remarks", r.get("remarks")) == preference), None)
        inserted = [rule.copy() for rule in rules if rule.get("remarks") in managed_names]
        for rule in inserted:
            if rule["remarks"] == preference and prior and route_signature(prior) == route_signature(rule):
                rule.clear()
                rule.update(prior, remarks=preference)
                continue
            rule["Id"] = uuid.uuid4().hex
        existing = merge_routes(existing, inserted)
        db.execute("UPDATE RoutingItem SET RuleSet=?, RuleNum=? WHERE Id=?",
                   (json.dumps(existing, ensure_ascii=False), len(existing), ROUTE_ID))
        if previous["Id"] == ROUTE_ID:
            return None
        db.execute("UPDATE RoutingItem SET IsActive = (Id = ?)", (ROUTE_ID,))
        return previous["Id"]
    merged = merge_routes(preserve_exceptions(previous, rules), rules)
    for rule in merged:
        if not rule.get("Id"):
            rule["Id"] = uuid.uuid4().hex
    db.execute(
        "INSERT INTO RoutingItem (Id, Remarks, Url, RuleSet, RuleNum, Enabled, Locked, "
        "DomainStrategy, Sort, IsActive) "
        "VALUES (?, ?, '', ?, ?, 1, 0, 'AsIs', (SELECT COALESCE(MAX(Sort), 0) + 1 FROM RoutingItem), 0) "
        "ON CONFLICT(Id) DO UPDATE SET RuleSet=excluded.RuleSet, RuleNum=excluded.RuleNum",
        (ROUTE_ID, ROUTE_NAME, json.dumps(merged, ensure_ascii=False), len(merged)),
    )
    db.execute("UPDATE RoutingItem SET IsActive = (Id = ?)", (ROUTE_ID,))
    return previous["Id"]


def native_reload(exe, pid):
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [callback_type, wintypes.LPARAM]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    found = []

    @callback_type
    def window_callback(window, _):
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(window, ctypes.byref(owner))
        if owner.value == pid and user32.IsWindowVisible(window):
            title = ctypes.create_unicode_buffer(512)
            user32.GetWindowTextW(window, title, len(title))
            if title.value.lower().startswith("v2rayn"):
                found.append(window)
        return True

    user32.EnumWindows(window_callback, 0)
    if not found:
        # The second launch signals the existing Windows instance to show its main window.
        subprocess.Popen([str(exe)], cwd=exe.parent, creationflags=NO_WINDOW)
    for _ in range(40):
        if found:
            key_f5 = 0x74
            if not user32.PostMessageW(found[0], 0x0100, key_f5, 0x003F0001):
                raise RuntimeError("无法向 v2rayN 发送重载指令，请检查客户端窗口和管理员权限。")
            user32.PostMessageW(found[0], 0x0101, key_f5, 0xC03F0001)
            return
        time.sleep(0.25)
        user32.EnumWindows(window_callback, 0)
    raise RuntimeError("找不到可重载的 v2rayN 窗口。请打开客户端主窗口后重试。")


def wait_for_config(runtime, modified, installing, expected=None):
    domains = next(rule["domain"] for rule in routing_rules() if rule["remarks"] == CLAUDE_RULE) if installing else ()
    for _ in range(80):
        try:
            if runtime.stat().st_mtime_ns == modified:
                time.sleep(0.25)
                continue
            config = json.loads(runtime.read_bytes())
            if not installing and "routing" not in config and "route" in config:
                return
            generated = config["routing"]["rules"]
            managed = any(
                any(value.startswith(f"ext:{ASSET}:") for value in rule.get("domain", []))
                for rule in generated
            )
            if not installing and not managed and listener_ready(config):
                return
            tags = {node.get("tag") for node in config["outbounds"]}
            for rule in generated:
                if (set(rule.get("domain", [])) == set(domains)
                        and rule.get("outboundTag", "").endswith(f"-proxy-{FIXED}")
                        and rule["outboundTag"] in tags and managed):
                    if (installing and outbound_path(config, rule["outboundTag"]) == expected
                            and listener_ready(config)):
                        return
        except (OSError, ValueError, KeyError, TypeError):
            pass
        time.sleep(0.25)
    raise RuntimeError("v2rayN 重载后未生成预期路由，或本地代理未恢复监听。")


def pending_asset(root):
    return root / "agentroute" / "staged-rules" / ASSET


def repair_asset_permissions(asset):
    if not asset.is_file():
        return
    # Only restore inheritance on the public rule asset owned by this application.
    icacls = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
    result = subprocess.run([str(icacls), str(asset), "/reset", "/L", "/Q"],
                            capture_output=True, timeout=10, creationflags=NO_WINDOW)
    if result.returncode:
        try:
            with asset.open("rb"):
                pass
        except PermissionError as error:
            raise AssetPermissionError("无法恢复 AgentRoute 规则文件的继承权限。请以管理员身份运行 CC Assistant 后重试。") from error


def update_from_root(root, output=None):
    data_dir = root / "agentroute"
    if not (root / "v2rayN.exe").is_file() or not data_dir.is_dir():
        raise ValueError("请先在程序中应用 AgentRoute 配置。")
    log = data_dir / "update.log"
    args = ["--root", str(root), "--log", str(log)]
    if output is not None:
        args.extend(("--output", str(output)))
    if update_agentroute.main(args):
        raise RuntimeError(f"规则更新未完成。可在本机查看 {log}")


def update_now():
    from diagnostics import active_rule_set, fixed_route, package_domains

    exe, pid = current_app()
    root = exe.parent
    task_warning = legacy_task_warning(root, root / "agentroute")
    if not active_rule_set(root):
        folder = pending_asset(root).parent
        folder.mkdir(parents=True, exist_ok=True)
        repair_asset_permissions(pending_asset(root))
        update_from_root(root, output=folder)
        return "已下载并校验规则。点「下发 AgentRoute」并选择 v2rayN 即可启用。" + task_warning
    resource = root / "bin" / ASSET
    repair_asset_permissions(resource)
    runtime = root / "binConfigs" / "config.json"
    cfg = json.loads(runtime.read_bytes())
    fixed = fixed_route(cfg, package_domains())
    if not fixed:
        raise ValueError("已下发的路由未正常加载。请重新下发到 v2rayN 后更新。")
    expected = outbound_path(cfg, fixed)
    previous_time = resource.stat().st_mtime_ns if resource.is_file() else None
    update_from_root(root)
    if resource.stat().st_mtime_ns == previous_time:
        return "规则已是最新版本，已重新检测规则权限。" + task_warning
    modified = runtime.stat().st_mtime_ns
    try:
        native_reload(exe, pid)
        wait_for_config(runtime, modified, True, expected)
    except Exception:
        backup = resource.with_suffix(".dat.bak")
        if previous_time is not None and backup.exists():
            replace_asset(backup, resource)
            native_reload(exe, pid)
        raise
    return "规则已更新，v2rayN 已重新加载。" + task_warning


def task_name(root):
    key = os.path.normcase(str(root.resolve())).encode("utf-8")
    return f"{TASK} {hashlib.sha256(key).hexdigest()[:12]}"


def disable_rule_updates(root, data_dir):
    powershell(
        "$task = Get-ScheduledTask -TaskName $env:AR_TASK -ErrorAction SilentlyContinue; "
        "if ($task) { $task | Disable-ScheduledTask | Out-Null }; "
        "$legacy = Get-ScheduledTask -TaskName $env:AR_LEGACY -ErrorAction SilentlyContinue | Where-Object { "
        "@($_.Actions).Count -eq 1 -and $_.Actions[0].WorkingDirectory -eq $env:AR_DATA "
        "}; if ($legacy) { $legacy | Disable-ScheduledTask | Out-Null }; exit 0",
        AR_TASK=task_name(root), AR_LEGACY=TASK, AR_DATA=str(data_dir),
    )


def apply(mode, *, preview_token=None):
    exe, pid = current_app()
    root = exe.parent
    bin_dir = root / "bin"
    data_dir = root / "agentroute"
    state = data_dir / "restore-route.txt"
    saved_state = state.read_bytes() if state.is_file() else None
    runtime = root / "binConfigs" / "config.json"
    gui_config = root / "guiConfigs" / "guiNConfig.json"
    db_path = root / "guiConfigs" / "guiNDB.db"
    selected = json.loads(gui_config.read_bytes())["IndexId"]
    modified = runtime.stat().st_mtime_ns
    current = json.loads(runtime.read_bytes())
    installing = mode == "install"
    expected = None
    dest = bin_dir / ASSET
    asset_changed = False
    old_asset = None
    if installing:
        import diagnostics

        source_tag, expected = diagnostics.binding_outbound(current)
        if (runtime.stat().st_mtime_ns != modified
                or json.loads(gui_config.read_bytes())["IndexId"] != selected):
            raise ValueError("预检期间 v2rayN 线路发生变化，请确认当前线路后重试。")
        data_dir.mkdir(exist_ok=True)
        pending = pending_asset(root)
        candidate = dest if dest.is_file() else HERE / ASSET
        if pending.is_file() and (not dest.is_file() or pending.stat().st_mtime_ns > dest.stat().st_mtime_ns):
            candidate = pending
        if candidate == dest:
            repair_asset_permissions(dest)
        with tempfile.TemporaryDirectory(prefix="validate-", dir=data_dir) as temp:
            stage = Path(temp)
            for name in ("geoip.dat", "geosite.dat"):
                shutil.copyfile(bin_dir / name, stage / name)
            shutil.copyfile(candidate, stage / ASSET)
            check_core(bin_dir / "xray" / "xray.exe", stage)
    elif not state.is_file():
        raise ValueError("没有找到可恢复的路由备份。")

    with closing(sqlite3.connect(db_path.as_uri() + "?mode=rw", uri=True, timeout=8)) as db, db:
        db.row_factory = sqlite3.Row
        old = db.execute("SELECT Id FROM RoutingItem WHERE IsActive = 1").fetchone()
        if not old:
            raise ValueError("v2rayN 里没有活动路由，请先选择一个路由配置。")
        if installing:
            if source_tag != "proxy" and old["Id"] != ROUTE_ID:
                raise ValueError("AgentRoute 的活动状态已改变，请重新检测。")
            backup = data_dir / ("backup-" + time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:4])
            backup.mkdir()
            with closing(sqlite3.connect(backup / db_path.name)) as backup_db:
                db.backup(backup_db)
            shutil.copyfile(gui_config, backup / gui_config.name)
            shutil.copyfile(runtime, backup / runtime.name)
            print(f"Backup saved to {backup}", flush=True)
            rules = routing_rules()
            db.execute("BEGIN IMMEDIATE")
            if (runtime.stat().st_mtime_ns != modified
                    or json.loads(gui_config.read_bytes())["IndexId"] != selected
                    or db.execute("SELECT Id FROM RoutingItem WHERE IsActive = 1").fetchone() != old):
                raise ValueError("写入前 v2rayN 状态已变化，请重新检测。")
            prior_rules = db.execute("SELECT RuleSet, RuleNum FROM RoutingItem WHERE Id=?", (ROUTE_ID,)).fetchone()
            import route_review
            original = route_review.active(db)
            prior_fixed, created_nodes = None, []
            if source_tag == "proxy":
                profiles = resolve_hops(db, selected, expected)
                prior_fixed, created_nodes = save_fixed(db, profiles, expected)
            previous = install_route(db, rules)
            merged = route_review.active(db)[1]
            if preview_token is not None and route_review.preview_digest(root, current, original, merged) != preview_token:
                raise ValueError("当前配置已与预览不同，已取消写入。请重新预览。")
            if prior_rules and old["Id"] == ROUTE_ID:
                route_review.checkpoint(root, prior_rules[0], merged)
            if not FROZEN:
                for name in ("routing.json", "update_agentroute.py"):
                    shutil.copyfile(HERE / name, data_dir / name)
            if previous:
                state.write_text(previous, encoding="ascii")
            if candidate != dest:
                if dest.is_file():
                    old_asset = backup / ASSET
                    shutil.copy2(dest, old_asset)
                replace_asset(candidate, dest)
                asset_changed = True
        else:
            previous = state.read_text(encoding="ascii").strip()
            if old["Id"] == ROUTE_ID:
                if not db.execute("SELECT 1 FROM RoutingItem WHERE Id = ?", (previous,)).fetchone():
                    raise ValueError("原路由已被移除，请使用客户端 agentroute 目录中的备份恢复。")
                db.execute("UPDATE RoutingItem SET IsActive = (Id = ?)", (previous,))
            else:
                return finish_task(root, data_dir, False)

    try:
        native_reload(exe, pid)
        wait_for_config(runtime, modified, installing, expected)
        if installing:
            config = json.loads(runtime.read_bytes())
            groups = diagnostics.service_groups()
            tag = diagnostics.shared_fixed_route(config, groups)
            samples = diagnostics.service_samples(groups)
            if (not tag
                    or not diagnostics.strict_desktop_route(config, tag)
                    or diagnostics.check_route_matches(root, config, samples, tag) != len(samples)):
                raise RuntimeError("固定域名或专用入口校验未通过。已恢复原路由，请核对自定义例外。")
            if not diagnostics.verify_split(root, config):
                raise RuntimeError("国内直连或海外代理规则未完整加载。已恢复应用前的路由配置。")
    except Exception:
        with closing(sqlite3.connect(db_path)) as db, db:
            expected = ROUTE_ID if installing else previous
            actual = db.execute("SELECT Id FROM RoutingItem WHERE IsActive = 1").fetchone()
            if actual and actual[0] == expected:
                db.execute("UPDATE RoutingItem SET IsActive = (Id = ?)", (old["Id"],))
                if installing:
                    if prior_rules:
                        db.execute("UPDATE RoutingItem SET RuleSet=?, RuleNum=? WHERE Id=?", (*prior_rules, ROUTE_ID))
                    else:
                        db.execute("DELETE FROM RoutingItem WHERE Id=? AND IsActive=0", (ROUTE_ID,))
                    db.executemany("DELETE FROM ProfileItem WHERE IndexId = ?", ((key,) for key in created_nodes))
                    if prior_fixed:
                        write_profile(db, prior_fixed)
        if installing:
            if saved_state is None:
                state.unlink(missing_ok=True)
            else:
                state.write_bytes(saved_state)
            if asset_changed:
                if old_asset is not None:
                    replace_asset(old_asset, dest)
                else:
                    dest.unlink(missing_ok=True)
        try:
            native_reload(exe, pid)
        except Exception:
            pass
        raise

    print("Verified that v2rayN generated the expected runtime rules.", flush=True)
    return finish_task(root, data_dir, installing)


def binding_token(pair):
    payload = json.dumps(pair, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def replace_socks(exe, pid, token):
    import diagnostics

    root = exe.parent
    runtime = root / "binConfigs" / "config.json"
    gui = root / "guiConfigs" / "guiNConfig.json"
    db_path = gui.with_name("guiNDB.db")
    modified = runtime.stat().st_mtime_ns
    config = json.loads(runtime.read_bytes())
    selected = json.loads(gui.read_bytes())["IndexId"]
    groups = diagnostics.service_groups()
    tag = diagnostics.shared_fixed_route(config, groups)
    if not tag:
        raise ValueError("请先重新下发 AgentRoute，确保五项服务共用固定出口。")
    expected = outbound_path(config)
    if expected[-1][0] != "socks":
        raise ValueError("请选择要绑定的住宅 SOCKS5 节点。")
    target = diagnostics.route_identity(config, "proxy")
    saved = diagnostics.route_identity(config, tag)
    if binding_token((target, saved)) != token:
        raise ValueError("活动线路或固定出口已变化，请重新检测后再替换。")
    if target == saved:
        return "五项服务已绑定当前住宅线路。"

    def verify_loaded(identity, *, check_current):
        loaded = json.loads(runtime.read_bytes())
        if (diagnostics.shared_fixed_route(loaded, groups) != tag
                or diagnostics.route_identity(loaded, tag) != identity):
            raise RuntimeError("重载后固定规则、节点、认证或前置配置与预期不同。")
        if check_current and (json.loads(gui.read_bytes())["IndexId"] != selected
                              or diagnostics.route_identity(loaded, "proxy") != identity):
            raise RuntimeError("替换期间当前线路已变化。")

    with closing(sqlite3.connect(db_path.as_uri() + "?mode=rw", uri=True, timeout=8)) as db:
        db.row_factory = sqlite3.Row
        with db:
            db.execute("BEGIN IMMEDIATE")
            if (json.loads(gui.read_bytes())["IndexId"] != selected or runtime.stat().st_mtime_ns != modified
                    or not db.execute("SELECT 1 FROM RoutingItem WHERE Id=? AND IsActive=1", (ROUTE_ID,)).fetchone()):
                raise ValueError("v2rayN 活动配置已变化，请重新检测。")
            fixed_id = tag.removesuffix(f"-proxy-{FIXED}")
            prior = db.execute("SELECT * FROM ProfileItem WHERE IndexId=? AND Remarks=?", (fixed_id, FIXED)).fetchone()
            if not prior or selected == fixed_id:
                raise ValueError("无法确认原固定节点，请检查 v2rayN 当前线路。")
            profiles = resolve_hops(db, selected, expected)
            _, created = save_fixed(db, profiles, expected)
            written = {key: db.execute("SELECT * FROM ProfileItem WHERE IndexId=?", (key,)).fetchone()
                       for key in (fixed_id, *created)}
        try:
            native_reload(exe, pid)
            wait_for_config(runtime, modified, True, expected)
            verify_loaded(target, check_current=True)
        except Exception as failure:
            try:
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    if any(db.execute("SELECT * FROM ProfileItem WHERE IndexId=?", (key,)).fetchone() != row
                           for key, row in written.items()):
                        raise ValueError("固定节点或链路成员已被其他操作修改。")
                    write_profile(db, dict(prior))
                    db.executemany("DELETE FROM ProfileItem WHERE IndexId=?", ((i,) for i in created))
            except (ValueError, sqlite3.Error) as rollback:
                raise RuntimeError("替换未通过重载核验，原配置未能自动恢复。请在 v2rayN 核对固定节点及其链路成员，重启服务后检查当前配置。") from rollback
            try:
                before_reload = runtime.stat().st_mtime_ns if runtime.is_file() else -1
                native_reload(exe, pid)
                wait_for_config(runtime, before_reload, True, outbound_path(config, tag))
                verify_loaded(saved, check_current=False)
            except Exception as rollback:
                raise RuntimeError("替换未通过核验。已写回旧固定节点，尚未确认运行配置恢复。请在 v2rayN 重启服务，再检查家宽出口设置。") from rollback
            raise RuntimeError("替换未通过重载核验。已恢复并核验旧绑定。请在 v2rayN 核对当前住宅节点、认证及前置，重启服务后重试。") from failure
    return "已替换五项服务的固定出口，v2rayN 运行配置已核验。"


def finish_task(root, data_dir, installing):
    warning = legacy_task_warning(root, data_dir)
    if warning:
        state = "配置已应用并重载。" if installing else "原路由已恢复。"
        return state + warning
    return ""


def legacy_task_warning(root, data_dir):
    try:
        disable_rule_updates(root, data_dir)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        detail = str(error).split("\n", 1)[0]
        return f"旧版定时任务停用失败。{detail[:220]}"
    return ""


def action_main(mode, elevated=False, receipt=None):
    status = 0
    completed = True
    message = ""
    try:
        if mode in WINDOWS_UPDATE_ACTIONS and not elevated and not receipt:
            import diagnostics
            message = diagnostics.run_change(mode)
            print(message)
        else:
            completed, message = run_action(mode, elevated, receipt)
    except (OSError, ValueError, KeyError, IndexError, sqlite3.Error, RuntimeError, subprocess.SubprocessError) as error:
        print(f"AgentRoute: {error}", file=sys.stderr)
        message = str(error).splitlines()[0] if str(error) else "操作未完成。"
        status = 1
    if receipt and completed:
        # The GUI creates this file before any elevation. Keep its original Windows ACL.
        receipt.write_text(json.dumps({"ok": status == 0, "message": message}), encoding="utf-8")
    if elevated and not receipt and not FROZEN:
        try:
            input("Press Enter to close this window.")
        except EOFError:
            pass
    return status


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=ACTIONS)
    parser.add_argument("--elevated", action="store_true")
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    sys.exit(action_main(args.mode, args.elevated, args.receipt))
