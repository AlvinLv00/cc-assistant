"""User-scoped Windows data. Never export profile values or raw addresses."""
from contextlib import closing, contextmanager
import ctypes as c
from datetime import date, datetime
import hashlib
import hmac
import ipaddress
import json
import secrets
import sqlite3
import time

import oneclick
import residential


class Blob(c.Structure):
    _fields_ = [("size", c.c_uint32), ("ptr", c.c_void_p)]


def crypt(data, decrypt=False):
    buffer = c.create_string_buffer(data)
    source, target = Blob(len(data), c.addressof(buffer)), Blob()
    api = c.WinDLL("crypt32", use_last_error=True)
    fn = api.CryptUnprotectData if decrypt else api.CryptProtectData
    if not fn(c.byref(source), None, None, None, None, 1, c.byref(target)):
        raise OSError("Windows 无法处理当前用户的加密数据。")
    try:
        return c.string_at(target.ptr, target.size)
    finally:
        c.memset(target.ptr, 0, target.size)
        c.windll.kernel32.LocalFree(c.c_void_p(target.ptr))


@contextmanager
def database():
    folder = oneclick.settings_directory()
    folder.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(folder / "local-records.db", timeout=1)) as db, db:
        db.execute("PRAGMA secure_delete=ON")
        db.execute("CREATE TABLE IF NOT EXISTS vault (name TEXT PRIMARY KEY, payload BLOB)")
        db.execute("CREATE TABLE IF NOT EXISTS history (ts INTEGER, kind TEXT, mask TEXT, token TEXT, reason TEXT)")
        db.execute("DELETE FROM history WHERE ts < ?", (time.time() - 7 * 86400,))
        yield db


def read(db, key, default=None):
    row = db.execute("SELECT payload FROM vault WHERE name=?", (key,)).fetchone()
    return json.loads(crypt(row[0], True)) if row else default


def save(db, key, value):
    data = crypt(json.dumps(value, ensure_ascii=False).encode())
    db.execute("INSERT OR REPLACE INTO vault VALUES (?,?)", (key, data))


def profiles():
    with database() as db:
        return read(db, "profiles", {})


def store_profile(name, spec=None, expiry=""):
    if not name or len(name) > 80:
        raise ValueError("请填写档案名称，最多 80 字。")
    if expiry:
        expiry = date.fromisoformat(expiry).isoformat()
    with database() as db:
        values = read(db, "profiles", {})
        if spec is None:
            values.pop(name, None)
        else:
            values[name] = {"node": residential.validate(spec), "expiry": expiry}
        save(db, "profiles", values)


def expiring():
    return [name for name, item in profiles().items() if item["expiry"]
            and (date.fromisoformat(item["expiry"]) - date.today()).days <= 3]


def exit_ips(rows):
    ips = {}
    for summary, _, _, ok in rows:
        if not ok:
            continue
        header, _, detail = summary.partition(" · IPinfo · ")
        if not detail:
            detail = summary.splitlines()[0].rpartition(" · ")[2]
        address = residential.measured_address(detail)
        if address:
            if "Claude" in header:
                ips["固定"] = address
            if "Claude" not in header or "当前" in header:
                ips["当前"] = address
    return ips


def record(ips, manual=False, now=None):
    changed = []
    with database() as db:
        key = read(db, "history-key")
        if not key:
            key = secrets.token_hex(32)
            save(db, "history-key", key)
        for kind, raw in ips.items():
            address = ipaddress.ip_address(raw)
            mask = str(ipaddress.ip_network((address, 24 if address.version == 4 else 48), strict=False))
            token = hmac.new(key.encode(), address.packed, hashlib.sha256).hexdigest()
            prev = db.execute("SELECT token FROM history WHERE kind=? ORDER BY rowid DESC LIMIT 1", (kind,)).fetchone()
            if prev and prev[0] == token:
                continue
            reason = "首次记录" if not prev else "手动变更后" if manual else "检测到变化"
            if prev and not manual:
                changed.append(kind)
            db.execute("INSERT INTO history VALUES (?,?,?,?,?)",
                       (int(now or time.time()), kind, mask, token, reason))
    return changed


def history(clear=False):
    with database() as db:
        if clear:
            db.execute("DELETE FROM history")
            db.execute("DELETE FROM vault WHERE name='history-key'")
        return "\n".join(f"{datetime.fromtimestamp(ts):%m-%d %H:%M:%S}    {kind}    {mask}    {reason}"
                         for ts, kind, mask, reason in db.execute(
                             "SELECT ts,kind,mask,reason FROM history ORDER BY rowid DESC LIMIT 500"))
