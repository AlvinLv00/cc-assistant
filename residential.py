"""Validate and add a residential SOCKS5 profile without replacing existing nodes."""

from base64 import urlsafe_b64encode
from contextlib import closing
from datetime import datetime
import ipaddress
import json
import re
import sqlite3
import time
from urllib.parse import quote
import uuid


SOCKS_MATCH = (
    "a.ConfigType=4 AND a.Address=? COLLATE NOCASE AND a.Port=? "
    "AND COALESCE(a.Username, '')=? AND COALESCE(a.Password, '')=? "
    "AND COALESCE(a.Network, '') IN ('', 'tcp', 'raw') AND COALESCE(a.StreamSecurity, '') IN ('', 'none')"
)
REFRESH_NODES = "在 v2rayN 选「所有」并清空筛选，输入节点名后按回车。要使用这条线路，右键设为活动节点。"


def measured_address(detail):
    """Accept only public addresses from our probe's address fields."""
    first = detail.splitlines()[0].split()[0] if detail.strip() else ""
    candidates = [first, *re.findall(r"(?:^| · )IPv[46] ([0-9a-fA-F:.]+)(?=\s|$)", detail, re.M)]
    for candidate in candidates:
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.is_global and not address.is_multicast and "%" not in candidate:
            return str(address)
    return None


def remember_measurement(root, fingerprint, address):
    import oneclick

    observed = time.time()
    directory = oneclick.settings_directory()
    directory.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(directory / "residential-egress.db", timeout=1)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS last_exit (client TEXT PRIMARY KEY, binding TEXT, ip TEXT, measured REAL)")
        db.execute("INSERT INTO last_exit VALUES (?,?,?,?) ON CONFLICT(client) DO UPDATE SET "
                   "binding=excluded.binding, ip=excluded.ip, measured=excluded.measured "
                   "WHERE excluded.measured >= last_exit.measured",
                   (str(root.resolve()).casefold(), fingerprint, address, observed))


def last_measurement(root, fingerprint):
    import oneclick

    try:
        path = oneclick.settings_directory() / "residential-egress.db"
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=.2)) as db:
            row = db.execute("SELECT binding, ip, measured FROM last_exit WHERE client=?",
                             (str(root.resolve()).casefold(),)).fetchone()
        if row:
            previous, address, observed = row
            if str(ipaddress.ip_address(address)) != measured_address(address):
                return "暂无记录"
            stamp = datetime.fromtimestamp(observed).strftime("%Y-%m-%d %H:%M:%S")
            source = "（此前绑定）" if previous != fingerprint else ""
            return f"{address} · {stamp}{source}"
    except (OSError, TypeError, ValueError, OverflowError, sqlite3.Error, KeyError):
        pass
    return "暂无记录"


def validate(data):
    address = data["address"].strip().strip("[]").lower()
    try:
        address = str(ipaddress.ip_address(address))
    except ValueError:
        labels = address.split(".")
        if (len(address) > 253 or len(labels) < 2
                or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
                or not any(c.isalpha() for c in labels[-1])):
            raise ValueError("填写 SOCKS5 服务提供的 IP 地址或域名。") from None
    port = str(data["port"]).strip()
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("端口应在 1 到 65535 之间。")
    name = data["name"].strip() or "住宅 SOCKS5"
    user, secret = data["user"], data["password"]
    if any(ord(c) < 32 or ord(c) == 127 for c in name + user + secret) or len(name) > 80:
        raise ValueError("名称限 80 个字符，输入中不能包含控制字符。")
    if bool(user) != bool(secret):
        raise ValueError("请填写用户名和密码。免认证时两项都留空。")
    if ":" in user or max(len(user.encode()), len(secret.encode())) > 255:
        raise ValueError("用户名不能包含冒号，用户名和密码各限 255 字节。")
    mode = data.get("mode", "chain" if data.get("chain") is True else "single")
    if mode not in ("single", "subscription", "chain"):
        raise ValueError("请选择有效的接入方式。")
    return {"address": address, "port": int(port), "name": name, "user": user, "password": secret,
            "mode": mode, "chain": mode == "chain"}


def share_link(data):
    profile = validate(data)
    address = profile["address"]
    if ":" in address:
        address = f"[{address}]"
    auth = ""
    if profile["user"]:
        credentials = f"{profile['user']}:{profile['password']}".encode("utf-8")
        auth = urlsafe_b64encode(credentials).decode("ascii").rstrip("=") + "@"
    return f"socks://{auth}{address}:{profile['port']}#{quote(profile['name'], safe='')}"


def _standalone_matches(db, profile):
    rows = db.execute(
        "SELECT a.IndexId, a.Remarks, COALESCE(a.Subid, ''), COALESCE(b.Remarks, '') "
        "FROM ProfileItem a LEFT JOIN SubItem b ON a.Subid=b.Id "
        f"WHERE {SOCKS_MATCH} "
        "AND (COALESCE(a.Subid, '')='' OR (b.Id IS NOT NULL AND "
        "COALESCE(b.PrevProfile, '')='' AND COALESCE(b.NextProfile, '')='')) "
        "ORDER BY CASE WHEN COALESCE(a.Subid, '')='' THEN 0 ELSE 1 END, a.Remarks, a.IndexId",
        (profile["address"], profile["port"], profile["user"], profile["password"]),
    ).fetchall()
    if not rows:
        return []
    child_ids = set()
    for (extra,) in db.execute("SELECT ProtoExtra FROM ProfileItem WHERE ConfigType=102"):
        try:
            options = json.loads(extra or "{}")
        except (ValueError, TypeError):
            continue
        if isinstance(options, dict):
            for key, value in options.items():
                if key.casefold() == "childitems" and isinstance(value, str):
                    child_ids.update(part.strip() for part in value.split(","))
    return [(name or "未命名 SOCKS5", (group or "分组未命名") if subid else "未分组")
            for index, name, subid, group in rows if index not in child_ids]


def find_standalone(exe, data):
    profile = validate(data)
    db_path = exe.parent / "guiConfigs" / "guiNDB.db"
    if not db_path.is_file():
        raise FileNotFoundError("未找到所选 v2rayN 的节点库。")
    with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
        return _standalone_matches(db, profile)


def existing_message(matches, *, added=False):
    name, group = matches[0]
    detail = f"另有 {len(matches) - 1} 条相同配置。" if len(matches) > 1 else ""
    action = "出口已实测并添加" if added else "已找到相同节点"
    return f"{action}「{name}」（{group}）。{detail}{REFRESH_NODES}"


def _subscription_front(db, selected, expected):
    import oneclick

    if len(expected) != 1:
        raise ValueError("订阅分组前置需要当前线路是单个 Xray 节点。请先激活所需的前置节点。")
    front, = oneclick.resolve_hops(db, selected, expected)
    alias = front["Remarks"] or ""
    if not alias.strip() or len(db.execute(
        "SELECT 1 FROM ProfileItem WHERE Remarks=? COLLATE NOCASE LIMIT 2", (alias,)
    ).fetchall()) != 1:
        raise ValueError("订阅分组需要唯一的前置节点别名。请在 v2rayN 给当前节点设置唯一名称。")
    return dict(front)


def _subscription_group(db, alias):
    base = f"家宽 · {alias[:36]}"
    name = base
    number = 1
    while True:
        groups = db.execute(
            "SELECT Id, PrevProfile, NextProfile, Url, MoreUrl, Filter, PreSocksPort, CustomCoreType "
            "FROM SubItem WHERE Remarks=? COLLATE NOCASE LIMIT 2", (name,),
        ).fetchall()
        if not groups:
            return None, name
        if len(groups) == 1:
            group = groups[0]
            if (group["PrevProfile"] == alias and not any(group[key] for key in
                    ("NextProfile", "Url", "MoreUrl", "Filter", "PreSocksPort"))
                    and group["CustomCoreType"] in (None, 0, 2)):
                return group["Id"], name
        number += 1
        name = f"{base} ({number})"


def _subscription_matches(db, profile, group_id, group_name):
    if not group_id:
        return []
    rows = db.execute(
        f"SELECT a.Remarks FROM ProfileItem a WHERE {SOCKS_MATCH} AND a.Subid=? ORDER BY a.Remarks, a.IndexId",
        (profile["address"], profile["port"], profile["user"], profile["password"], group_id),
    )
    return [(name or "未命名 SOCKS5", group_name) for (name,) in rows]


def _subscription_message(matches, *, added=False):
    name, group = matches[0]
    action = "出口已实测并添加" if added else "已找到相同节点"
    return (f"{action}「{name}」（{group}）。{REFRESH_NODES}"
            "要显示分组标签，在「订阅分组设置」双击该分组，点「确定」并关闭设置。")


def _available_name(db, base):
    number = 1
    name = base
    while db.execute("SELECT 1 FROM ProfileItem WHERE Remarks=? COLLATE NOCASE", (name,)).fetchone():
        number += 1
        suffix = f" ({number})"
        name = base[:80-len(suffix)] + suffix
    return name


def front_config(config_file, gui_file):
    import diagnostics
    import oneclick

    try:
        config = diagnostics.read_json(config_file)
        selected = diagnostics.read_json(gui_file)["IndexId"]
    except FileNotFoundError as error:
        raise ValueError("未找到 v2rayN 当前线路配置。请激活前置 Xray 节点并重启服务，或选择「独立 SOCKS5」。") from error
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError("无法读取 v2rayN 当前前置配置。请重启服务后重试。") from error
    try:
        hops = oneclick.outbound_path(config)
    except (ValueError, KeyError, TypeError) as error:
        raise ValueError("当前线路无法作为 Xray 前置。请在 v2rayN 选用 Xray 节点后重试。") from error
    if not isinstance(selected, str) or not selected:
        raise ValueError("v2rayN 尚未选择前置节点。")
    return config, selected, hops


def add_to_v2rayn(exe, data):
    import diagnostics
    import oneclick

    residential = validate(data)
    mode = residential["mode"]
    root = exe.parent
    server = {"address": residential["address"], "port": residential["port"]}
    if residential["user"]:
        server["users"] = [{"user": residential["user"], "pass": residential["password"]}]
    tag = "cc-residential-probe"
    outbound = {"protocol": "socks", "tag": tag, "settings": {"servers": [server]}}
    config_file = root / "binConfigs" / "config.json"
    gui_file = root / "guiConfigs" / "guiNConfig.json"
    db_path = root / "guiConfigs" / "guiNDB.db"
    paths = []
    if mode != "single":
        current, selected, expected = front_config(config_file, gui_file)
        if any((host, port) == (server["address"], server["port"]) for _, host, port in expected):
            raise ValueError("当前链路已有该住宅出口。请选择其他前置线路。")
        if mode == "subscription":
            with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=3)) as db:
                db.row_factory = sqlite3.Row
                front = _subscription_front(db, selected, expected)
                group = _subscription_group(db, front["Remarks"])
                if matches := _subscription_matches(db, residential, *group):
                    return _subscription_message(matches)
        outbound["streamSettings"] = {"sockopt": {"dialerProxy": "proxy"}}
        paths = diagnostics.route_outbounds(current, "proxy")
    else:
        matches = find_standalone(exe, residential)
        if matches:
            return existing_message(matches)
    try:
        diagnostics.probe_route_ip(root, {"outbounds": [outbound, *paths]}, tag, "住宅 SOCKS5")
    except (OSError, RuntimeError, ValueError) as error:
        label = "独立 SOCKS5" if mode == "single" else "前置线路 → 住宅 SOCKS5"
        detail = ("无法读取客户端文件或启动本机检测程序。" if isinstance(error, OSError)
                  else str(error).partition("\n")[0] or "检测程序未返回结果。")
        raise RuntimeError(f"住宅出口预检未通过（{label}）。{detail}") from error
    backup_dir = root / "agentroute" / ("backup-residential-" + datetime.now().strftime("%Y%m%d-%H%M%S-"))
    backup_dir = backup_dir.with_name(backup_dir.name + uuid.uuid4().hex[:8])
    with closing(sqlite3.connect(db_path, timeout=5, isolation_level=None)) as db:
        db.row_factory = sqlite3.Row
        if not {"Username", "Password", "ConfigVersion", "Network"}.issubset(
                {column[1] for column in db.execute("PRAGMA table_info(ProfileItem)")}):
            raise ValueError("当前 v2rayN 的节点格式无法核实。")
        backup_dir.mkdir(parents=True)
        with closing(sqlite3.connect(backup_dir / db_path.name)) as backup:
            db.backup(backup)
        db.execute("BEGIN IMMEDIATE")
        try:
            if mode == "single" and (matches := _standalone_matches(db, residential)):
                db.rollback()
                return existing_message(matches)
            hop_ids = []
            group_id = ""
            group_name = "未分组"
            if mode != "single":
                newest, active, endpoints = front_config(config_file, gui_file)
                if (active != selected or endpoints != expected
                        or diagnostics.route_outbounds(newest, "proxy") != paths):
                    raise ValueError("预检期间当前前置线路已变化，请重试。")
            if mode == "subscription":
                if _subscription_front(db, selected, expected) != front:
                    raise ValueError("预检期间当前前置节点已变化，请重试。")
                alias = front["Remarks"]
                group_id, group_name = _subscription_group(db, alias)
                if matches := _subscription_matches(db, residential, group_id, group_name):
                    db.rollback()
                    return _subscription_message(matches)
                if not group_id:
                    group_id = uuid.uuid4().hex
                    sort = db.execute("SELECT COALESCE(MAX(Sort), 0)+1 FROM SubItem").fetchone()[0]
                    db.execute("INSERT INTO SubItem (Id, Remarks, Url, MoreUrl, Enabled, Sort, "
                               "AutoUpdateInterval, PrevProfile, NextProfile) VALUES (?,?,'','',0,?,0,?,'')",
                               (group_id, group_name, sort, alias))
            elif mode == "chain":
                if db.execute("SELECT 1 FROM ProfileItem WHERE Remarks=? COLLATE NOCASE", (residential["name"],)).fetchone():
                    raise ValueError("已有同名链式配置。请在 v2rayN 选「所有」核对，或为新链路填写不同名称。")
                token = uuid.uuid4().hex[:8]
                for index, row in enumerate(oneclick.resolve_hops(db, selected, expected), start=1):
                    hop = dict(row)
                    hop.update(IndexId=uuid.uuid4().hex, Remarks=f"家宽前置 {token} · {index}",
                               CoreType=2, Subid="", IsSub=0)
                    oneclick.write_profile(db, hop)
                    hop_ids.append(hop["IndexId"])
            node_id = uuid.uuid4().hex
            name = _available_name(db, residential["name"])
            oneclick.write_profile(db, dict(IndexId=node_id, ConfigType=4, CoreType=2, ConfigVersion=4,
                                           Remarks=f"{name} · SOCKS5 {token}" if hop_ids else name,
                                           Address=server["address"], Port=server["port"], Subid=group_id, IsSub=0,
                                           Username=residential["user"], Password=residential["password"],
                                           Network="tcp", StreamSecurity=""))
            if hop_ids:
                node_id, last = uuid.uuid4().hex, node_id
                oneclick.write_profile(db, dict(IndexId=node_id, ConfigType=oneclick.CHAIN_TYPE, CoreType=2,
                                               ConfigVersion=4, Remarks=name, Address="", Port=0, Subid="", IsSub=0,
                                               ProtoExtra=json.dumps({"GroupType": "ProxyChain",
                                                                      "ChildItems": ",".join([*hop_ids, last])})))
            stored = db.execute("SELECT Remarks, Subid FROM ProfileItem WHERE IndexId=?", (node_id,)).fetchone()
            if not stored or tuple(stored) != (name, group_id):
                raise RuntimeError("新节点未通过写入核验。")
            db.commit()
        except BaseException:
            db.rollback()
            raise
    if mode == "subscription":
        return _subscription_message([(name, group_name)], added=True)
    return existing_message([(name, group_name)], added=True)
