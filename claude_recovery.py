"""Windows-only cleanup journal and opt-in recovery of allowlisted CLI preferences."""
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import tempfile

import agent_maintenance as maintenance
import claude_privacy
import claude_sources
import local_records

JOURNAL = "claude-cleanup-last"
SNAPSHOT = "claude-preferences"
FILES = ("settings.json", "settings.local.json")
BOOLEANS = ("autoUpdates", "verbose", "showTurnDuration", "spinnerTipsEnabled",
            "respectGitignore", "alwaysThinkingEnabled", "showProgressBar")


def preferences(config):
    # No arbitrary strings, commands, API addresses, project grants, logins or chat data.
    result = {k: config[k] for k in BOOLEANS if type(config.get(k)) is bool}
    if config.get("theme") in ("dark", "light", "dark-daltonized", "light-daltonized"):
        result["theme"] = config["theme"]
    env = {k: v for k, v in config.get("env", {}).items()
           if k in claude_privacy.FLAGS and v in ("1", "true", "0", "false", "")}
    if env:
        result["env"] = env
    return result


def stamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def tracked(action, work):
    # Commit the pending marker before operations that may be interrupted.
    with local_records.database() as db:
        local_records.save(db, JOURNAL, [stamp(), action, "未完成，请重新检测"])
    result, failures = work()
    review = failures or (hasattr(result, "entries") and
                          (result.entries() or result.processes or result.issues))
    with local_records.database() as db:
        local_records.save(db, JOURNAL, [stamp(), action, "有待核对项目" if review else "已完成"])
    return result, failures


def run_cleanup(items, backup):
    def perform():
        if backup:
            snapshot(items)
        count, errors = maintenance.clean(items)
        remaining = set(maintenance.inventory())
        errors.extend("复查仍存在：" + str(i.path) for i in items if i in remaining)
        return count, errors
    return tracked("清理所选项目", perform)


def snapshot(items):
    root = Path.home() / ".claude"
    selected = {i.path for i in items}
    saved = {}
    for name in FILES:
        if root not in selected and root / name not in selected:
            continue
        try:
            config, _ = claude_sources.read_config(root / name)
        except FileNotFoundError:
            continue
        prefs = preferences(config)
        if prefs:
            saved[name] = prefs
    if not saved:
        raise ValueError("未找到支持备份的偏好，未清理。若确认无需备份，请取消勾选。")
    with local_records.database() as db:
        if local_records.read(db, SNAPSHOT):
            raise ValueError("已有偏好备份，请先恢复或删除旧备份。未执行清理。")
        payload = {"date": stamp(), "files": saved}
        local_records.save(db, SNAPSHOT, payload)
        if local_records.read(db, SNAPSHOT) != payload:
            raise ValueError("偏好备份回读失败，已停止清理。")


def pending():
    # Startup only reads the previous marker. It never resumes destructive work.
    if not (local_records.oneclick.settings_directory() / "local-records.db").is_file():
        return False
    from contextlib import closing
    import sqlite3
    path = local_records.oneclick.settings_directory() / "local-records.db"
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=.25)) as db:
        entry = local_records.read(db, JOURNAL)
        return bool(entry and entry[-1].startswith("未完成"))


def summary():
    with local_records.database() as db:
        journal = local_records.read(db, JOURNAL, [])
        backup = local_records.read(db, SNAPSHOT)
    text = " · ".join(journal) if journal else "暂无清理记录"
    if backup:
        text += f"\n偏好备份 · {backup['date']} · {len(backup['files'])} 个文件"
        text += "（仅支持常用偏好，不含登录、会话和代理）"
    else:
        text += "\n暂无偏好备份"
    return text, bool(backup)


def discard():
    with local_records.database() as db:
        db.execute("DELETE FROM vault WHERE name=?", (SNAPSHOT,))


def restore():
    maintenance.require_idle()
    root = Path.home() / ".claude"
    if claude_sources.user_settings().parent != root:
        raise ValueError("正在使用自定义目录，已停止恢复。")
    with local_records.database() as db:
        backup = local_records.read(db, SNAPSHOT)
    if not backup:
        raise ValueError("未找到偏好备份。")
    plans = []
    for name, prefs in backup["files"].items():
        if name not in FILES or preferences(prefs) != prefs:
            raise ValueError("备份内容无法核验。")
        item = maintenance.Item(maintenance.SETTINGS, root, Path(name))
        item.verify()
        try:
            config, raw = claude_sources.read_config(item.path)
        except FileNotFoundError:
            config, raw = {}, None
        for key, value in prefs.items():
            if key == "env":
                env = config.setdefault("env", {})
                for k, v in value.items():
                    if any(known.upper() == k and (known != k or env[known] != v) for known in env):
                        raise ValueError(f"{name} 中 {k} 已变化，未覆盖。")
                    env[k] = v
            elif key in config and config[key] != value:
                raise ValueError(f"{name} 中 {key} 已变化，未覆盖。")
            else:
                config[key] = value
        plans.append((item, config, raw))
    for item, config, raw in plans:
        item.verify()
        if raw is None:
            root.mkdir(exist_ok=True)
            item.verify()
            with tempfile.NamedTemporaryFile(dir=root, delete=False) as temp:
                path = Path(temp.name)
            try:
                path.write_bytes(json.dumps(config, ensure_ascii=False, indent=2).encode())
                os.rename(path, item.path)  # Windows refuses replacement if the target appeared.
            finally:
                path.unlink(missing_ok=True)
        else:
            plan = claude_privacy.Change(item.path, hashlib.sha256(raw).hexdigest(), True, (), "env" in config)
            claude_privacy.replace_settings(plan, config)
        if claude_sources.read_config(item.path)[0] != config:
            raise ValueError("回读未通过，已保留备份，请复查。")
    return "偏好已恢复并回读，备份保留至手动删除。"
