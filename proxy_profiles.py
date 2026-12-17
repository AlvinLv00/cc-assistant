"""Apply the assistant's fixed Claude and OpenAI rules to selected local profiles."""

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
from threading import Lock
import uuid

import diagnostics
import yaml


FORMATS = ("Clash / Mihomo", "sing-box", "Xray")
NON_FIXED = {"direct", "freedom", "blackhole", "block", "dns", "selector", "urltest", "loopback", "reject"}
LOCK = Lock()
MAX_CONFIG_SIZE = 6 * 1024 * 1024


def read_profile(path, kind):
    if kind not in FORMATS:
        raise ValueError("请选择支持的配置格式。")
    if path.stat().st_size > MAX_CONFIG_SIZE:
        raise ValueError("配置文件过大，未执行检查。")
    raw = path.read_bytes()
    text = raw.decode("utf-8-sig")
    try:
        data = yaml.safe_load(text) if kind == FORMATS[0] else json.loads(text)
    except (yaml.YAMLError, json.JSONDecodeError) as error:
        raise ValueError("文件无法按所选格式解析。请检查语法或重新导出配置。") from error
    if not isinstance(data, dict):
        raise ValueError("配置文件必须包含顶层对象。")
    return raw, text, data


def fixed_targets(data, kind):
    clash = kind == FORMATS[0]
    outbounds = data.get("proxies" if clash else "outbounds") or []
    name_key = "name" if clash else "tag"
    names = [item.get(name_key) for item in outbounds if isinstance(item, dict)]
    return [name for item in outbounds if isinstance(item, dict)
            and isinstance(name := item.get(name_key), str) and name.strip() and names.count(name) == 1
            and isinstance(protocol := item.get("type" if kind != "Xray" else "protocol"), str)
            and protocol.casefold() not in NON_FIXED and name.upper() not in {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
            and not any(c in name for c in ",\r\n")]


def build_rules(kind, target):
    domains = diagnostics.package_domains() + diagnostics.package_domains(openai=True)
    if kind == "Clash / Mihomo":
        return [f"{'DOMAIN-SUFFIX' if match == 'domain' else 'DOMAIN'},{host},{target}"
                for match, host in (item.split(":", 1) for item in domains)]
    if kind == "Xray":
        return [{"type": "field", "domain": domains, "outboundTag": target}]
    return [{key: [item.split(":", 1)[1] for item in domains if item.startswith(prefix)],
             "action": "route", "outbound": target} for prefix, key in (("full:", "domain"), ("domain:", "domain_suffix"))]


def rule_container(data, kind):
    if kind == "sing-box":
        return data.setdefault("route", {})
    if kind == "Xray":
        return data.setdefault("routing", {})
    return data


def rewrite_yaml(text, old_count, rules):
    document = yaml.compose(text)
    pairs = [(key, node) for key, node in document.value if getattr(key, "value", None) == "rules"]
    if not pairs:
        return text.rstrip("\r\n") + "\nrules: " + json.dumps(rules, ensure_ascii=False) + "\n"
    if len(pairs) != 1 or not isinstance(pairs[0][1], yaml.SequenceNode):
        raise ValueError("请选择包含普通 rules 列表的本地 Clash 配置。")
    _, node = pairs[0]
    start, end = node.start_mark.index, node.end_mark.index
    if not node.value or old_count == len(node.value):
        suffix = text[end:]
        if not node.flow_style and suffix and not suffix.startswith((" ", "\r", "\n", "#")):
            suffix = "\n" + suffix
        return text[:start] + json.dumps(rules, ensure_ascii=False) + suffix
    count = len(rules) - len(node.value) + old_count
    if node.flow_style:
        stop = node.value[old_count].start_mark.index if old_count else start + 1
        return text[:start+1] + ", ".join(json.dumps(rule, ensure_ascii=False) for rule in rules[:count]) + ", " + text[stop:]
    indent = " " * node.start_mark.column
    stop = text.rfind("\n", 0, node.value[old_count].start_mark.index) + 1 + len(indent) if old_count else start
    return text[:start] + "".join(f"- {json.dumps(rule, ensure_ascii=False)}\n{indent}" for rule in rules[:count]) + text[stop:]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def state_path(path):
    return path.with_name(f".{path.name}.cc-assistant.json")


def read_state(path):
    receipt = state_path(path)
    return json.loads(receipt.read_bytes()) if receipt.exists() else None


def atomic_write(path, contents):
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".cc-", delete=False) as temp:
        scratch = Path(temp.name)
        temp.write(contents)
    try:
        if path.exists():
            shutil.copymode(path, scratch)
        os.replace(scratch, path)
    finally:
        scratch.unlink(missing_ok=True)


def prepare(path, kind, target):
    raw, text, original = read_profile(path, kind)
    if target not in fixed_targets(original, kind):
        raise ValueError("请选择配置内的固定节点。自动切换、直连和策略组不属于固定节点。")
    data = rule_container(original, kind)
    if not isinstance(data, dict):
        raise ValueError("配置中的路由段无法读取。")
    old = data.get("rules", [])
    if not isinstance(old, list):
        raise ValueError("配置中的规则列表无法读取。")
    state = read_state(path)
    prior = state["rules"] if state else []
    if state and (state["kind"] != kind or old[:len(prior)] != prior):
        raise ValueError("已有助手规则被修改或移走。请先在客户端核对，避免覆盖现有更改。")
    managed = build_rules(kind, target)
    data["rules"] = managed + old[len(prior):]
    if kind == FORMATS[0]:
        updated = rewrite_yaml(text, len(prior), data["rules"])
        try:
            parsed = yaml.safe_load(updated)
        except yaml.YAMLError as error:
            raise ValueError("合并后的 YAML 未通过解析，现有配置已保留。") from error
        if parsed != original:
            raise ValueError("无法保留此 YAML 配置的原始设置。请导出常规 YAML 配置。")
    else:
        updated = json.dumps(original, indent=2, ensure_ascii=False) + "\n"
    return raw, updated.encode("utf-8"), managed


def apply(path, kind, target):
    path = Path(path).resolve(strict=True)
    with LOCK:
        original, updated, rules = prepare(path, kind, target)
        if updated == original:
            return "规则已写入，无需重复下发。请在客户端重载后确认。"
        if path.read_bytes() != original:
            raise ValueError("配置在下发前发生变化，请重新核对。")
        state = state_path(path)
        previous = state.read_bytes() if state.exists() else None
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        backup = path.with_name(f".{path.name}.cc-backup-{stamp}-{uuid.uuid4().hex[:8]}")
        atomic_write(backup, original)
        shutil.copymode(path, backup)
        receipt = {"applied": digest(updated), "original": digest(original), "backup": backup.name,
                   "kind": kind, "rules": rules, "prior_state": previous.decode("utf-8") if previous else None}
        atomic_write(path, updated)
        try:
            atomic_write(state, json.dumps(receipt, ensure_ascii=False).encode("utf-8"))
        except OSError:
            atomic_write(path, original)
            raise
    return "已备份并写入配置。请在代理客户端重载所选配置，运行态尚未核验。"


def rollback(path):
    path = Path(path).resolve(strict=True)
    with LOCK:
        state = read_state(path)
        if not state:
            raise ValueError("该配置没有可用的下发记录。")
        current = path.read_bytes()
        if digest(current) != state["applied"]:
            raise ValueError("下发后另有自定义改动，已保留现有文件。")
        name = state["backup"]
        if Path(name).name != name or not name.startswith(f".{path.name}.cc-backup-"):
            raise ValueError("备份名称无效。")
        backup = path.with_name(name).read_bytes()
        if digest(backup) != state["original"]:
            raise ValueError("备份校验失败，已保留现有配置。")
        atomic_write(path, backup)
        try:
            if state["prior_state"]:
                atomic_write(state_path(path), state["prior_state"].encode("utf-8"))
            else:
                state_path(path).unlink()
        except OSError:
            atomic_write(path, current)
            raise
    return "已恢复下发前的配置，请在客户端重新载入。"


def verify(path, kind):
    path = Path(path).resolve(strict=True)
    raw, _, data = read_profile(path, kind)
    receipt = read_state(path)
    if not receipt or receipt["kind"] != kind:
        return "未下发。"
    saved = receipt["rules"]
    rules = rule_container(data, kind).get("rules", [])
    if not saved or not isinstance(rules, list) or rules[:len(saved)] != saved:
        return "规则不在列表首部，或已被客户端替换。"
    if kind == "Clash / Mihomo":
        if str(data.get("mode", "rule")).casefold() != "rule":
            return "专项规则已写入，但文件未使用规则模式。请核对客户端当前模式。"
        target = saved[0].rsplit(",", 1)[-1]
    else:
        target = saved[0].get("outboundTag" if kind == "Xray" else "outbound")
    if target not in fixed_targets(data, kind):
        return "专项规则指向的固定节点已缺失、重名或类型发生变化。请重新选择节点。"
    if saved != build_rules(kind, target):
        return "文件仍保留上次下发的规则，当前专项清单已变化。请核对后重新下发。"
    delta = "检测到其他文件改动。" if digest(raw) != receipt["applied"] else "文件内容与下发时一致。"
    return f"固定规则已写入配置首部。{delta}客户端运行态尚未核验。"
