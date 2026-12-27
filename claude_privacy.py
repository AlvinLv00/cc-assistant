"""Opt-in Windows privacy changes. Never copy the user's settings to the vault."""
import ctypes
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import tempfile

from claude_sources import LIMIT, read_config, user_settings
import local_records

FLAGS = ("DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING")


@dataclass(frozen=True)
class Change:
    path: Path
    digest: str
    restore: bool
    fields: tuple
    had_env: bool

    @property
    def key(self):
        return "claude-privacy-" + hashlib.sha256(os.fsencode(os.path.normcase(self.path))).hexdigest()


def prepare(restore=False):
    path = user_settings()
    try:
        config, data = read_config(path)
    except FileNotFoundError:
        raise ValueError("未找到用户 settings.json，请先初始化 Claude Code。") from None
    env = config.get("env", {})
    if any(k.upper() in FLAGS and (k not in FLAGS or not isinstance(v, str)) for k, v in env.items()):
        raise ValueError("隐私字段大小写或类型异常，未修改。")
    digest = hashlib.sha256(data).hexdigest()
    fields = tuple((key, key in env) for key in FLAGS if not env.get(key))
    plan = Change(path, digest, restore, fields, "env" in config)
    with local_records.database() as db:
        saved = local_records.read(db, plan.key)
    if saved is None:
        if restore:
            raise ValueError("此用户配置没有可撤销的助手改动。")
        if not fields:
            raise ValueError("用户设置已经停用这两项，无需重复修改。")
        return plan
    before = saved["fields"]
    if (not before or not before.keys() <= set(FLAGS) or any(type(v) is not bool for v in before.values())
            or type(saved["had_env"]) is not bool):
        raise ValueError("撤销记录格式异常，未修改。")
    if not restore:
        raise ValueError("已有助手改动记录，请先撤销上次设置。")
    if any(env.get(k) != "1" for k in before):
        # Interrupted write: allow removing a stale receipt only if all old values match.
        if all((k in env) == existed and not env.get(k) for k, existed in before.items()):
            return Change(path, digest, True, (), saved["had_env"])
        raise ValueError("隐私字段已被修改，已停止撤销以保留当前值。")
    return Change(path, digest, True, tuple(before.items()), saved["had_env"])


def current(plan):
    config, raw = read_config(plan.path)
    if hashlib.sha256(raw).hexdigest() != plan.digest:
        raise ValueError("文件已更改，请重新预览。")
    return config


def replace_settings(plan, config):
    data = (json.dumps(config, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()
    if len(data) > LIMIT:
        raise ValueError("修改后超过 1 MiB，已停止。")
    temp = tempfile.NamedTemporaryFile(dir=plan.path.parent, prefix=".settings-", delete=False)
    try:
        with temp:
            temp.write(data)
            temp.flush()
            os.fsync(temp.fileno())
        current(plan)
        # Preserve the original Windows ACL even when directory defaults differ.
        replace = ctypes.WinDLL("kernel32", use_last_error=True).ReplaceFileW
        if not replace(str(plan.path), temp.name, None, 0, None, None):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        Path(temp.name).unlink(missing_ok=True)


def apply(plan):
    if prepare(plan.restore) != plan:
        raise ValueError("配置或撤销记录已变化，请重新预览。")
    config = current(plan)
    env = config.setdefault("env", {})
    for key, existed in plan.fields:
        if not plan.restore:
            env[key] = "1"
        elif existed:
            env[key] = ""
        else:
            del env[key]
    if not env and not plan.had_env:
        del config["env"]
    if not plan.restore:
        with local_records.database() as db:
            local_records.save(db, plan.key, {"fields": dict(plan.fields), "had_env": plan.had_env})
    if plan.fields:
        replace_settings(plan, config)
        if read_config(plan.path)[0] != config:
            raise ValueError("写入后核验不一致，已保留撤销记录。")
    if plan.restore:
        with local_records.database() as db:
            db.execute("DELETE FROM vault WHERE name=?", (plan.key,))
