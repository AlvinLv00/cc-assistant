"""Preview the actual v2rayN merge in memory; rollback only the managed rule set."""
from collections import Counter
from contextlib import closing
from datetime import datetime
import json
import sqlite3
import time

import diagnostics as d
import health_report
import local_records
import oneclick as o


def fields(rule):
    return {k.lower(): v for k, v in rule.items() if k.lower() not in ("id", "sort", "remarks") and v not in (None, "", [])}


def diff(old, new, targets):
    def index(items):
        output, counts = {}, Counter()
        for i, item in enumerate(items, 1):
            label = item.get("remarks") or item.get("Remarks") or "未命名"
            counts[label] += 1
            output[(label, counts[label])] = (i, fields(item))
        return output
    before, after = index(old), index(new)
    changes, warnings = [], []
    seen, domains = {}, {}
    fallback = False
    for key, (i, row) in after.items():
        title = f"{i}. {key[0]}"
        if key not in before:
            changes.append("新增    " + title)
        elif row != before[key][1]:
            changes.append("修改    " + title)
        elif before[key][0] != i:
            changes.append(f"顺序    {before[key][0]} → {title}")
        if not row.get("enabled", True):
            continue
        target = row.get("outboundtag")
        if not target or target not in targets:
            warnings.append("出站待核验    " + title)
        if fallback:
            warnings.append("位于通配规则之后    " + title)
        selector = {k: v for k, v in row.items() if k not in ("outboundtag", "enabled", "type", "ruletype")}
        sig = json.dumps(selector, sort_keys=True)
        if sig in seen:
            warnings.append(f"条件与第 {seen[sig]} 条重复    {title}")
        seen[sig] = i
        if set(selector) == {"network"} and selector["network"] in ("tcp,udp", "udp,tcp"):
            fallback = True
        if set(selector) == {"domain"}:
            for item in selector["domain"]:
                if item in domains and domains[item] != target:
                    warnings.append("域名与前序规则出站冲突    " + title)
                    break
                domains[item] = target
    changes.extend("移除    " + key[0] for key in before if key not in after)
    return "\n".join([f"当前 {len(old)} 条    下发后 {len(new)} 条    提醒 {len(warnings)} 项",
                      *warnings, "", *(changes or ["规则内容与顺序未变化。"])])


def active(db):
    rows = db.execute("SELECT Id,RuleSet FROM RoutingItem WHERE IsActive=1").fetchall()
    if len(rows) != 1:
        raise ValueError("请在 v2rayN 选择一个活动路由。")
    return tuple(rows[0])


def preview_digest(root, config, original, merged):
    def normalized(raw):
        return [{k.lower():v for k,v in item.items() if k.lower() != "id"} for item in json.loads(raw)]
    return o.binding_token([str(root.resolve()).casefold(), config, original, normalized(merged)])


def preview():
    root, config = d.active_runtime()
    o.require_profile_schema(root)
    path = root / "guiConfigs/guiNDB.db"
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro", uri=True)) as db, closing(sqlite3.connect(":memory:")) as tmp:
        tmp.row_factory = sqlite3.Row
        tmp.execute("CREATE TABLE RoutingItem(Id TEXT PRIMARY KEY, Remarks, Url, RuleSet, RuleNum, Enabled, Locked, DomainStrategy, Sort, IsActive)")
        tmp.executemany("INSERT INTO RoutingItem VALUES (?,?,?,?,?,?,?,?,?,?)", db.execute(
            "SELECT Id,Remarks,Url,RuleSet,RuleNum,Enabled,Locked,DomainStrategy,Sort,IsActive FROM RoutingItem"))
        original = active(tmp)
        _, old = original
        o.install_route(tmp, o.routing_rules())
        _, merged = active(tmp)
    tags = {node.get("tag") for node in config["outbounds"]}
    if d.binding_outbound(config)[1]:
        tags.add(o.FIXED)
    summary = health_report.rule_version(root) + "\n" + diff(json.loads(old), json.loads(merged), tags)
    return summary, preview_digest(root, config, original, merged)


def snapshot_key(root):
    return "route-" + o.binding_token(str(root.resolve()).casefold())


def checkpoint(root, old, new):
    if old and old != new:
        with local_records.database() as store:
            key = snapshot_key(root)
            previous = local_records.read(store, key, [])
            entry = {"date": datetime.now().isoformat(timespec="seconds"), "old": old, "hash": o.binding_token(new)}
            local_records.save(store, key, [entry, *previous[:4]])


def snapshots(root):
    with local_records.database() as store:
        return local_records.read(store, snapshot_key(root), [])


def find_snapshot(root, current):
    return next((s for s in snapshots(root) if s["hash"] == o.binding_token(current)), None)


def review_snapshot():
    root, _ = d.active_runtime()
    with closing(sqlite3.connect((root / "guiConfigs/guiNDB.db").as_uri()+"?mode=ro", uri=True)) as db:
        key, current = active(db)
    entry = find_snapshot(root, current) if key == o.ROUTE_ID else None
    if not entry:
        raise ValueError("没有匹配当前 AgentRoute 的快照。首次下发后可用「回滚代理配置」恢复原路由。")
    return entry["date"], o.binding_token(entry)


def swap(db, before, after):
    db.execute("BEGIN IMMEDIATE")
    if active(db) != (o.ROUTE_ID, before):
        raise ValueError("路由已变化，已停止写入。")
    db.execute("UPDATE RoutingItem SET RuleSet=?,RuleNum=? WHERE Id=?", (after, len(json.loads(after)), o.ROUTE_ID))


def restore(exe, pid, token):
    root, config = d.active_runtime()
    if root != exe.parent:
        raise ValueError("客户端已变化。")
    file = root / "binConfigs/config.json"
    modified = file.stat().st_mtime_ns
    with closing(sqlite3.connect((root / "guiConfigs/guiNDB.db").as_uri()+"?mode=rw", uri=True)) as db:
        _, current = active(db)
        entry = find_snapshot(root, current)
        if not entry or o.binding_token(entry) != token:
            raise ValueError("快照或当前规则已变化。")
        old = entry["old"]
        groups = d.service_groups()
        samples = d.service_samples(groups)
        fixed = d.shared_fixed_route(config, groups)
        if not fixed:
            raise ValueError("当前固定出站未载入。")
        identity = d.route_identity(config, fixed)
        with db:
            swap(db, current, old)
        try:
            o.native_reload(exe, pid)
            for _ in range(60):
                if file.is_file() and file.stat().st_mtime_ns != modified:
                    break
                time.sleep(.25)
            loaded = json.loads(file.read_bytes())
            if (file.stat().st_mtime_ns == modified or not o.listener_ready(loaded)
                    or d.shared_fixed_route(loaded, groups) != fixed
                    or d.route_identity(loaded, fixed) != identity
                    or not d.strict_desktop_route(loaded, fixed)
                    or d.check_route_matches(root, loaded, samples, fixed) != len(samples)):
                raise RuntimeError("快照未通过固定线路核验。")
        except Exception:
            with db:
                swap(db, old, current)
            o.native_reload(exe, pid)
            raise
    return "已恢复规则快照并核验固定出站，未改动节点。"
