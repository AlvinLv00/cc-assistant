"""Manage the opt-in v2rayN outbound and the temporary domestic direct relay."""

from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import sqlite3
import subprocess
from time import monotonic, sleep
import uuid

import desktop_guard
import diagnostics
import oneclick


NODE = "CC-Assistant-CN-Direct"
NODE_ID = "4d15b8e482fa4d11a34e392756b88860"
RULE_NAMES = ("Perfect Rules · China domain", "Perfect Rules · China IP", "AgentRoute · CN IP")
RULE_ID = {name: uuid.uuid5(uuid.UUID(NODE_ID), name).hex for name in RULE_NAMES}
USER = "cc-domestic"
TEST_HOSTS = ("www.baidu.com", "www.qq.com")

PHYSICAL = r"""
$physical = @(Get-NetAdapter -Physical -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' })
$candidates = @(foreach ($nic in $physical) {
    $index = $nic.InterfaceIndex
    $iface = Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $index -ErrorAction SilentlyContinue
    $default = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $index -ErrorAction SilentlyContinue |
        Where-Object { $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric | Select-Object -First 1
    $address = Get-NetIPAddress -AddressFamily IPv4 -InterfaceIndex $index -ErrorAction SilentlyContinue |
        Where-Object { $_.AddressState -eq 'Preferred' -and -not $_.SkipAsSource } | Select-Object -ExpandProperty IPAddress -First 1
    if ($iface -and $default -and $address) {
        @{index=[int]$index; address=$address; metric=[int]$default.RouteMetric + [int]$iface.InterfaceMetric}
    }
})
ConvertTo-Json -InputObject $candidates -Compress
"""


def state_path():
    return oneclick.settings_directory() / "domestic-direct.json"


def read_state():
    try:
        value = json.loads(state_path().read_bytes())
    except FileNotFoundError:
        return None
    if (not isinstance(value, dict) or not isinstance(value.get("token"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["token"])
            or not isinstance(value.get("root"), str) or not Path(value["root"]).is_absolute()
            or type(value.get("port")) is not int or not 1024 <= value["port"] <= 65535):
        raise ValueError("国内直连记录无法识别。")
    return value


def write_state(value):
    path = state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".domestic-{uuid.uuid4().hex}.json")
    try:
        temporary.write_text(json.dumps(value), encoding="utf-8")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def read_varint(data, cursor):
    value = 0
    for shift in range(0, 64, 7):
        if cursor >= len(data):
            break
        byte = data[cursor]
        cursor += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, cursor
    raise ValueError("国内 IP 数据格式无效。")


def fields(data):
    cursor = 0
    while cursor < len(data):
        tag, cursor = read_varint(data, cursor)
        value, cursor = read_varint(data, cursor)
        if tag & 7 == 2:
            end = cursor + value
            if end > len(data):
                raise ValueError("国内 IP 数据不完整。")
            yield tag >> 3, data[cursor:end]
            cursor = end
        elif tag & 7 == 0:
            yield tag >> 3, value
        else:
            raise ValueError("国内 IP 数据字段无法识别。")


def domestic_networks(asset):
    with asset.open("rb") as stream:
        data = stream.read(32_000_001)
    if len(data) > 32_000_000:
        raise ValueError("国内 IP 数据超过预期大小。")
    networks = []
    for tag, body in fields(data):
        if tag != 1 or not isinstance(body, bytes):
            continue
        group = fields(body)
        if next(group, None) != (1, b"CN-IP"):
            continue
        for number, entry in group:
            if number == 3 and entry:
                raise ValueError("国内 IP 数据含反向匹配。")
            if number != 2 or not isinstance(entry, bytes):
                continue
            cidr = dict(fields(entry))
            ip = ipaddress.ip_address(cidr[1])
            if ip.version == 4:
                prefix = ipaddress.ip_network((ip, cidr[2]))
                if not ip.is_global or not 8 <= prefix.prefixlen <= 32:
                    raise ValueError("国内数据含异常 IPv4 网段。")
                networks.append(prefix)
    if not networks:
        raise ValueError("AgentRoute 数据缺少 CN-IP。请更新规则后重试。")
    return [str(network) for network in ipaddress.collapse_addresses(networks)]


def choose_physical():
    choices = sorted(json.loads(oneclick.powershell(PHYSICAL, timeout=15)), key=lambda row: row["metric"])
    if not choices or (len(choices) > 1 and choices[0]["metric"] == choices[1]["metric"]):
        raise ValueError("无法确定唯一的 IPv4 本地宽带出口。请核对实际联网网卡后重试。")
    return choices[0]["index"], choices[0]["address"]


def owned_rule(rule):
    identifier = rule.get("Id", rule.get("id"))
    outbound = rule.get("OutboundTag", rule.get("outboundTag"))
    return identifier in RULE_ID.values() and outbound == NODE


def domestic_overlay(rules):
    protected_seen = set()
    added = set()
    merged = []
    for row in rules:
        if owned_rule(row):
            continue
        title = row.get("Remarks", row.get("remarks"))
        if title in oneclick.SERVICE_RULES:
            protected_seen.add(title)
        if title in RULE_ID and protected_seen == set(oneclick.SERVICE_RULES):
            outbound, port, network, ips, domains = oneclick.route_signature(row)
            desired = row.get("Enabled", row.get("enabled"))
            if outbound == "direct" and not port and not network and (ips or domains) and desired is True:
                overlay = {"Id": RULE_ID[title], "remarks": f"CC Assistant · {title}", "enabled": True,
                           "outboundTag": NODE, "network": "tcp", "port": "443",
                           "inboundTag": ["tun", "socks", "http"]}
                if ips:
                    overlay["ip"] = list(ips)
                if domains:
                    overlay["domain"] = list(domains)
                merged.append(overlay)
                added.add(title)
        merged.append(row)
    if added != set(RULE_ID):
        raise ValueError("活动配置缺少预期的 AgentRoute 固定规则或国内规则。请先重新下发 AgentRoute。")
    return merged


def database_path(root):
    return root / "guiConfigs" / "guiNDB.db"


def route_rules(db):
    row = db.execute("SELECT RuleSet, IsActive FROM RoutingItem WHERE Id=?", (oneclick.ROUTE_ID,)).fetchone()
    return (json.loads(row[0]), bool(row[1])) if row else ([], False)


def set_routes(db, rules):
    db.execute("UPDATE RoutingItem SET RuleSet=?, RuleNum=? WHERE Id=?",
               (json.dumps(rules, ensure_ascii=False), len(rules), oneclick.ROUTE_ID))


def configure_routes(root, state):
    db_path = database_path(root)
    backup = root / "agentroute" / ("backup-domestic-" + uuid.uuid4().hex[:10])
    backup.mkdir(parents=True)
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=rw", uri=True, timeout=8)) as db:
        with closing(sqlite3.connect(backup / db_path.name)) as copy:
            db.backup(copy)
        with db:
            db.execute("BEGIN IMMEDIATE")
            rules, active = route_rules(db)
            if not active:
                raise ValueError("请先启用 AgentRoute 路由。")
            if db.execute("SELECT 1 FROM ProfileItem WHERE IndexId=? OR Remarks=? COLLATE NOCASE", (NODE_ID, NODE)).fetchone():
                raise ValueError("国内直连节点已存在，请先关闭国内直连并恢复配置。")
            updated = domestic_overlay(rules)
            oneclick.write_profile(db, dict(IndexId=NODE_ID, ConfigType=4, CoreType=2, ConfigVersion=4,
                                           Remarks=NODE, Address="127.0.0.1", Port=state["port"], Subid="", IsSub=0,
                                           Username=USER, Password=state["token"], Network="tcp", StreamSecurity=""))
            set_routes(db, updated)
    return backup


def restore_routes(root, state):
    db_path = database_path(root)
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=rw", uri=True, timeout=8)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        rules, active = route_rules(db)
        updated = [rule for rule in rules if not owned_rule(rule)]
        if updated != rules:
            set_routes(db, updated)
        db.execute("DELETE FROM ProfileItem WHERE IndexId=? AND Remarks=? AND Address=? AND Port=? AND Username=? AND Password=?",
                   (NODE_ID, NODE, "127.0.0.1", state["port"], USER, state["token"]))
    return active


def relay_request(state, action, digest=""):
    request = f"C{state['token']} {action} {digest}\n".encode("ascii")
    with socket.create_connection(("127.0.0.1", state["port"]), timeout=1.5) as connection:
        connection.sendall(request)
        with connection.makefile("rb") as reply:
            result = json.loads(reply.readline(2048))
    if result.get("ok") is not True:
        raise RuntimeError("国内直连组件未返回有效状态。")
    return result


def status():
    try:
        state = read_state()
        if not state:
            return "未启用", "开启后仅对经核验的国内 IPv4 HTTPS 连接直连。", "quiet"
        sample = relay_request(state, "status")
        if sample.get("healthy") is True:
            checked = state.get("checked")
            checked = checked if isinstance(checked, dict) else {}
            details = "，".join(f"{host} {result}" for host, result in checked.items() if host in TEST_HOSTS)
            paths = f"本次提交直连 {sample.get('connected', 0)} 条，交给固定代理 {sample.get('proxied', 0)} 条。"
            issue = sample.get("lastIssue")
            if issue:
                paths += f" 最近未直连原因：{issue}。"
            if "直连通过" in checked.values():
                return "直连实测通过", f"{details}。{paths}", "good"
            if "固定代理通过" in checked.values():
                return "实测走固定代理", f"{details}。{paths}", "warn"
            if checked:
                return "直连实测未通过", f"{details}。{paths}", "bad"
            return "已启用 · 待实测", f"{paths} 点击「实测国内站点」确认访问。", "warn"
        return "已暂停", sample["reason"], "warn"
    except (OSError, ValueError, KeyError, RuntimeError):
        return "已暂停", "后台未能核验。可关闭国内直连后重新应用或恢复规则。", "warn"


def sample_result(http_ok, before, after, host):
    if not http_ok:
        return "HTTPS 未通过"
    before = before.get("samples", {}).get(host, {})
    after = after.get("samples", {}).get(host, {})
    if after.get("direct", 0) > before.get("direct", 0):
        return "直连通过"
    if after.get("proxy", 0) > before.get("proxy", 0):
        return "固定代理通过"
    return "未确认直连路径"


def test_sites(state, config):
    listener, port, _ = oneclick.local_socket(config)
    address = f"[{listener}]:{port}" if ":" in listener else f"{listener}:{port}"
    curl = Path(os.environ["SystemRoot"]) / "System32" / "curl.exe"
    before = relay_request(state, "status")
    if before.get("healthy") is not True:
        raise RuntimeError(f"国内直连暂不可用。{before['reason']}")

    def request(host):
        try:
            result = subprocess.run([str(curl), "-q", "--silent", "--head", "--http1.1", "--noproxy", "localhost",
                                     "--proxy", f"socks5h://{address}", "--max-time", "10", "--output", "NUL",
                                     "--write-out", "%{http_code}", f"https://{host}/"],
                                    capture_output=True, timeout=12, creationflags=oneclick.NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            return False
        return result.returncode == 0 and result.stdout.isdigit() and 200 <= int(result.stdout) < 600

    with ThreadPoolExecutor(max_workers=len(TEST_HOSTS)) as executor:
        responses = tuple(executor.map(request, TEST_HOSTS))
    after = relay_request(state, "status")
    if after.get("healthy") is not True:
        raise RuntimeError(f"实测期间国内直连已暂停。{after['reason']}")
    return {host: sample_result(ok, before, after, host) for host, ok in zip(TEST_HOSTS, responses)}


def verify_sites():
    state = read_state()
    if not state:
        raise ValueError("请先启用国内直连。")
    root, config = diagnostics.active_runtime()
    if root != Path(state["root"]):
        raise ValueError("当前 v2rayN 与登记的国内直连不同。")
    results = test_sites(state, config)
    if read_state() == state:
        write_state({**state, "checked": results})
    return "，".join(f"{host} {value}" for host, value in results.items())


def wait_after_reload(state, timeout=28):
    deadline = monotonic() + timeout
    while True:
        current = relay_request(state, "status")
        if current.get("healthy") is True:
            return
        if monotonic() >= deadline:
            raise RuntimeError(f"重载后 TUN 连通性未通过。{current['reason']}")
        sleep(.3)


def fallback_plan(root, config, tag, port, token):
    outbounds = diagnostics.route_outbounds(config, tag)
    fallback = {
        "log": {"loglevel": "none"},
        "inbounds": [{"tag": "cn-fallback", "listen": "127.0.0.1", "port": port, "protocol": "socks",
                      "settings": {"auth": "password", "accounts": [{"user": USER, "pass": token}]}}],
        "outbounds": outbounds,
        "routing": {"domainStrategy": "AsIs", "rules": [
            {"type": "field", "inboundTag": ["cn-fallback"], "network": "tcp", "outboundTag": tag}
        ]},
    }
    return {"core": str(diagnostics.xray(root).resolve(strict=True)), "port": port, "config": fallback}


def wait_runtime(path, state, *, active):
    deadline = monotonic() + 16
    port = state["port"]
    while monotonic() < deadline:
        try:
            raw = path.read_bytes()
            config = json.loads(raw)
            outbounds = config.get("outbounds", [])
            expected_tag = f"{NODE_ID}-proxy-{NODE}"
            tags = [out for out in outbounds if out.get("tag") == expected_tag]
            if not active and not tags:
                return raw, config
            if active and len(tags) == 1 and oneclick.endpoint(tags[0]) == ("socks", "127.0.0.1", port):
                settings = tags[0].get("settings") or {}
                servers = settings.get("servers") or []
                if servers:
                    credentials = [(item["user"], item["pass"]) for item in servers[0].get("users", [])]
                else:
                    credentials = [(settings.get("user"), settings.get("pass"))]
                matched = [rule for rule in config.get("routing", {}).get("rules", []) if rule.get("outboundTag") == expected_tag]
                if (credentials == [(USER, state["token"])] and len(matched) == len(RULE_NAMES)
                        and all(rule.get("network") == "tcp" and str(rule.get("port")) == "443" for rule in matched)):
                    return raw, config
        except (OSError, ValueError, KeyError):
            pass
        sleep(.2)
    raise RuntimeError("v2rayN 未生成预期的国内直连出站或规则。")


def stop_relay():
    import tunnel_guard

    tunnel_guard._worker("cn-stop")


def disable():
    state = read_state()
    if state is None:
        return
    stop_relay()
    root = Path(state["root"])
    if (root / "v2rayN.exe").is_file():
        active = restore_routes(root, state)
        try:
            app, pid = oneclick.current_app()
        except oneclick.ClientNotRunning:
            app, pid = None, None
        if active and app and app.parent == root:
            oneclick.native_reload(app, pid)
            wait_runtime(root / "binConfigs" / "config.json", state, active=False)
    state_path().unlink(missing_ok=True)


def enable():
    import tunnel_guard

    if read_state() is not None:
        raise ValueError("已有国内直连登记。请先关闭后重新应用。")
    app, pid = oneclick.current_app()
    root, config = diagnostics.active_runtime()
    runtime = root / "binConfigs" / "config.json"
    if app.parent != root or not diagnostics.active_rule_set(root):
        raise ValueError("请先启用 v2rayN 的 AgentRoute。")
    oneclick.require_profile_schema(root)
    sidecars = []
    index = tunnel_guard.verified_interface(config, root=root, sidecar_paths=sidecars)
    record = tunnel_guard.policy_record()
    if record["mode"] != "tun" or record["luid"] != tunnel_guard.interface_luid(index):
        raise ValueError("请先启用全机 TUN 防护，确认登记的网卡与当前 TUN 一致。")
    if record.get("strict") and not record.get("upstream"):
        raise ValueError("代理上游已熔断。请在「全机规则」核验状态，再开启国内直连。")
    physical, address = choose_physical()
    asset = root / "bin" / oneclick.ASSET
    metadata = asset.stat()
    networks = domestic_networks(asset)
    verified = asset.stat()
    if (metadata.st_size, metadata.st_mtime_ns) != (verified.st_size, verified.st_mtime_ns):
        raise ValueError("读取期间 AgentRoute IP 数据已更新。请重试。")
    domains, openai = diagnostics.package_domains(), diagnostics.package_domains(openai=True)
    fixed = diagnostics.fixed_route(config, domains)
    if not fixed or diagnostics.fixed_route(config, openai) != fixed:
        raise ValueError("请先核对 Claude 和 GPT 的固定出口。")
    with socket.socket() as relay, socket.socket() as fallback:
        relay.bind(("127.0.0.1", 0))
        fallback.bind(("127.0.0.1", 0))
        port, fallback_port = relay.getsockname()[1], fallback.getsockname()[1]
    state = {"root": str(root), "port": port, "token": secrets.token_hex(32)}
    plan = {"port": port, "token": state["token"], "tunnel": index, "physical": physical,
            "client": str((root / "v2rayN.exe").resolve()), "core": str(diagnostics.xray(root).resolve()),
            "sidecar": sidecars[0] if sidecars else "",
            "source": address, "runtime": str(runtime), "asset": str(asset), "assetSize": metadata.st_size,
            "assetTime": metadata.st_mtime_ns, "networks": networks, "deniedNames": domains + openai,
            "fallback": fallback_plan(root, config, fixed, fallback_port, state["token"])}
    write_state(state)
    process = None
    relay_started = False
    try:
        process = subprocess.Popen([str(desktop_guard.installed_worker()), "cn-serve"], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                   env=diagnostics.xray_env(root), creationflags=oneclick.NO_WINDOW)
        with process.stdin as stream:
            stream.write(json.dumps(plan).encode("utf-8"))
        deadline = monotonic() + 6
        while True:
            try:
                relay_request(state, "status")
                process.stdout.close()
                relay_started = True
                break
            except (OSError, ValueError, RuntimeError):
                if process.poll() is not None:
                    tunnel_guard.decode_report(process.stdout.read(16384))
                    raise RuntimeError("国内直连组件提前退出。")
                if monotonic() >= deadline:
                    raise RuntimeError("无法启动国内直连组件。请核对管理员权限、全机防护与本地端口。")
                sleep(.15)
        configure_routes(root, state)
        oneclick.native_reload(app, pid)
        raw, loaded = wait_runtime(runtime, state, active=True)
        samples = domains + openai + diagnostics.SERVICE_SAMPLES
        if (diagnostics.fixed_route(loaded, domains) != fixed or diagnostics.fixed_route(loaded, openai) != fixed
                or diagnostics.route_outbounds(loaded, fixed) != plan["fallback"]["config"]["outbounds"]
                or diagnostics.check_route_matches(root, loaded, samples, fixed) != len(samples)):
            raise RuntimeError("Claude / GPT 固定出口样本未通过核对。")
        relay_request(state, "arm", sha256(raw).hexdigest())
        wait_after_reload(state)
    except Exception:
        if relay_started:
            try:
                disable()
            except Exception as rollback:
                raise RuntimeError(f"国内直连应用失败。已请求恢复，请重试「关闭国内直连」。{rollback}")
        else:
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(timeout=8)
            if process is not None and not process.stdout.closed:
                process.stdout.close()
            state_path().unlink(missing_ok=True)
        raise
    try:
        return verify_sites()
    except (OSError, ValueError, RuntimeError) as error:
        return f"国内直连已启用，站点实测未完成。{error}"
