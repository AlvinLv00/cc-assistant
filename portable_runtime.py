"""Read local Mihomo configuration, loaded rules and active connection evidence."""

from collections import Counter
from dataclasses import dataclass, field
import http.client
from ipaddress import ip_address
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
from urllib.parse import urlsplit

import proxy_profiles


CLASH = proxy_profiles.FORMATS[0]
VERGE = "io.github.clash-verge-rev.clash-verge-rev"
LIMIT = 8 * 1024 * 1024


def discover_configs():
    home = Path.home()
    paths = [home / ".config/mihomo/config.yaml", home / ".config/clash/config.yaml"]
    if sys.platform == "darwin":
        support = home / "Library/Application Support"
        paths.extend((support / VERGE / "clash-verge.yaml",
                      support / "mihomo-party/work/config.yaml"))
    return list(dict.fromkeys(path.resolve() for path in paths if path.is_file()))


@dataclass(frozen=True)
class Controller:
    host: str
    port: int = 0
    secret: str = field(default="", repr=False)

    @property
    def label(self):
        if not self.port:
            return f"Unix socket {self.host}"
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"


def loopback_controller(value, secret):
    if not isinstance(value, str) or not value or not isinstance(secret, str):
        return None
    if any(ord(c) < 32 or ord(c) == 127 for c in value + secret):
        return None
    try:
        url = urlsplit("//" + value)
        host = "127.0.0.1" if url.hostname == "localhost" else url.hostname
        if (url.username is not None or url.password is not None or url.path or url.query or url.fragment
                or not host or "%" in host or not ip_address(host).is_loopback or not url.port):
            return None
        return Controller(host, url.port, secret)
    except ValueError:
        return None


def configured_controllers(path, data):
    unix = data.get("external-controller-unix")
    if isinstance(unix, str) and unix.startswith("/") and "\x00" not in unix:
        yield Controller(unix)
    elif sys.platform == "darwin" and path.parent.name == VERGE and path.name == "clash-verge.yaml":
        # Verge can supply the IPC path on the core command line. Only examine its
        # per-user socket locations. A Unix request never carries the TCP secret.
        paths = [Path("/var/run/clash-verge-service/users") / str(os.getuid()) / "verge-mihomo.sock",
                 Path(tempfile.gettempdir()) / "verge-mihomo.sock"]
        sockets = [candidate for candidate in paths if candidate.is_socket()]
        if len(sockets) == 1:
            yield Controller(str(sockets[0]))
    tcp = loopback_controller(data.get("external-controller"), data.get("secret", ""))
    if tcp:
        yield tcp


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=2)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


class ReadbackError(ValueError):
    pass


def controller_items(controller, resource):
    if resource not in ("rules", "connections"):
        raise ValueError("不支持的只读接口。")
    connection = (http.client.HTTPConnection(controller.host, controller.port, timeout=2)
                  if controller.port else UnixHTTPConnection(controller.host))
    try:
        headers = {"Accept": "application/json"}
        if controller.port and controller.secret:
            headers["Authorization"] = b"Bearer " + controller.secret.encode("utf-8")
        connection.request("GET", "/" + resource, headers=headers)
        response = connection.getresponse()
        if response.status in (401, 403):
            raise ReadbackError("控制器拒绝访问，请核对本地配置中的 secret。")
        if response.status != 200:
            raise ReadbackError(f"控制器返回 HTTP {response.status}。")
        raw = response.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ReadbackError("控制器响应超出读取上限。")
        data = json.loads(raw)
        if isinstance(data, dict) and resource in data:
            items = data[resource]
            if items is None and resource == "connections":
                return []
            if isinstance(items, list) and all(isinstance(entry, dict) for entry in items):
                return items
        raise ReadbackError("控制器未返回可识别的数据。")
    except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
        raise ReadbackError("控制器响应无法解析。") from None
    finally:
        connection.close()


def domain_rules():
    return [tuple(rule.split(",")[:2]) for rule in proxy_profiles.build_rules(CLASH, "target")]


def saved_rules(data, expected):
    rules = data.get("rules")
    if not isinstance(rules, list) or not rules or not isinstance(rules[0], str):
        return None
    first = rules[0].split(",")
    if len(first) != 3 or first[2] not in proxy_profiles.fixed_targets(data, CLASH):
        return None
    target = first[2]
    prefix = [f"{kind},{host},{target}" for kind, host in expected]
    return target if rules[:len(prefix)] == prefix else None


def text_field(value):
    return value if isinstance(value, str) else ""


def display(value):
    return "".join(c for c in value if c.isprintable())[:96]


def rule_key(rule_type, payload):
    return (text_field(rule_type).upper().replace("-", ""), text_field(payload).lower().rstrip("."))


def loaded_rules(items, expected, target):
    keys = [rule_key(kind, host) for kind, host in expected]
    wanted = set(keys)
    found = set()
    prefix = []
    for item in items:
        key = rule_key(item.get("type"), item.get("payload"))
        extra = item.get("extra")
        disabled = isinstance(extra, dict) and extra.get("disabled") is True
        proxy = text_field(item.get("proxy"))
        if key in wanted and not disabled and proxy and (not target or proxy == target):
            found.add(key)
        if len(prefix) < len(keys):
            prefix.append((key, proxy, disabled))
    if target and prefix == [(key, target, False) for key in keys]:
        return f"已加载 · {len(keys)} 条首部规则均指向 {display(target)}。"
    if not target:
        return f"内核中找到 {len(found)}/{len(keys)} 项启用的域名匹配。缺少文件中的固定节点基准。"
    return f"与文件首部不一致 · {len(found)}/{len(keys)} 项在启用规则中指向 {display(target)}。"


def matched_domain(host, expected):
    host = text_field(host).lower().rstrip(".")
    for kind, domain in expected:
        if host == domain or (kind == "DOMAIN-SUFFIX" and host.endswith("." + domain)):
            return domain
    return ""


def observed_connections(items, expected, target):
    counts = Counter()
    findings = []
    keys = {rule_key(kind, domain) for kind, domain in expected}
    for item in items:
        meta = item.get("metadata")
        if not isinstance(meta, dict):
            continue
        domain = (matched_domain(meta.get("host"), expected) or
                  matched_domain(meta.get("sniffHost"), expected))
        process = Path(text_field(meta.get("process")) or text_field(meta.get("processPath"))).name
        if not domain and process.lower() not in {"claude", "chatgpt", "codex"}:
            continue
        chain = item.get("chains")
        leaf = (chain[0] if isinstance(chain, list) and chain and isinstance(chain[0], str) else "")
        if not leaf:
            state = "出口未知"
        elif leaf.upper() in ("DIRECT", "REJECT", "REJECT-DROP"):
            state = leaf.upper()
        elif target:
            state = "固定节点一致" if leaf == target else "其他节点"
        else:
            state = "已报告节点"
        counts[state] += 1
        rule = display(text_field(item.get("rule"))) or "未回报规则"
        payload = text_field(item.get("rulePayload"))
        if payload and rule_key(rule, payload) in keys:
            rule += " " + display(payload)
        detail = (f"{display(process) or '进程未知'} · {domain or '进程匹配'} · "
                  f"{rule} → {display(leaf) or '出口未知'}")
        if detail not in findings and len(findings) < 5:
            findings.append(detail)
    if not counts:
        return "本次快照未见目标域名或已识别 Agent 进程的活动连接。"
    return "，".join(f"{key} {value}" for key, value in counts.items()) + "\n" + "\n".join(findings)


def inspect_config(selected=None, stopped=lambda: False):
    """Return three independent UI readings. Credentials and raw traffic stay local."""
    unavailable = "未核验。"
    if selected is None:
        paths = discover_configs()
        if len(paths) != 1:
            why = "发现多个候选配置" if paths else "未发现内核配置"
            return f"{why}，请选择本地 Mihomo YAML。", unavailable, unavailable
        selected = paths[0]
    path = Path(selected)
    try:
        if not path.is_file():
            raise ValueError()
        _, _, data = proxy_profiles.read_profile(path, CLASH)
        expected = domain_rules()
        target = saved_rules(data, expected)
        controllers = list(configured_controllers(path, data))
    except (OSError, ValueError, TypeError, RecursionError):
        return "无法读取所选本地 YAML 配置。", unavailable, unavailable
    saved = (f"{path}\n文件首部 {len(expected)} 条固定规则 → {display(target)}。" if target else
             f"{path}\n文件首部未找到完整的 AgentRoute 固定节点规则。")
    reason = "未发现已配置的本机回环控制器或 Unix socket。"
    for controller in controllers:
        if stopped():
            break
        try:
            rules = controller_items(controller, "rules")
            loaded = loaded_rules(rules, expected, target)
        except (OSError, http.client.HTTPException):
            reason = "本机控制器未连接。"
            continue
        except ReadbackError as error:
            loaded = f"未核验 · {error}"
        try:
            if stopped():
                break
            items = controller_items(controller, "connections")
            observed = observed_connections(items, expected, target)
        except (OSError, http.client.HTTPException):
            observed = "未核验 · 未能读取控制器连接快照。"
        except ReadbackError as error:
            observed = f"未核验 · {error}"
        return saved, f"{controller.label}\n{loaded}", observed
    return saved, f"未核验 · {reason}", unavailable
