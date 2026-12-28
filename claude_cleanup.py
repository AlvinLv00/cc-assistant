"""Preview, remove and independently rescan the current Windows user's Claude environment."""
from dataclasses import dataclass, field
import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import winreg

import agent_maintenance as m
import app_inventory
import claude_sources
import claude_recovery
import oneclick


@dataclass
class Audit:
    installs: list = field(default_factory=list)
    files: list = field(default_factory=list)
    variables: list = field(default_factory=list)
    credentials: list = field(default_factory=list)
    stale_keys: list = field(default_factory=list)
    processes: list = field(default_factory=list)
    issues: list = field(default_factory=list)

    def entries(self):
        return [*(i.name for i in self.installs), *(str(i.path) for i in self.files),
                *("用户变量 · " + n for n in self.variables),
                *("Windows 凭据 · " + n for n in self.credentials),
                *("卸载登记 · HKCU\\" + n for n in self.stale_keys)]

    def report(self):
        lines = self.entries()
        lines.extend("请先退出 · " + s for s in self.processes)
        lines.extend("需核对 · " + s for s in self.issues)
        return "\n".join(lines) or "本次核查范围内未发现残留。"


APPX = "Claude 桌面版 · Windows 应用包"
CLASSIC = "Claude 桌面版 · WinGet"
REMOVE_APPX = """
Get-AppxPackage -Name Claude -ErrorAction Stop | Where-Object {
    $_.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc'
} | Remove-AppxPackage -ErrorAction Stop
"""
PROCESSES = r"""
$sid = (Get-Process -Id $PID).SessionId
$names = 'Claude.exe','claude-code.exe','claude-desktop.exe','ClaudeDesktop.exe','Claude Helper.exe'
$rows = @(Get-CimInstance Win32_Process -Filter "SessionId=$sid" -Property Name,ProcessId,CommandLine |
    Where-Object { $_.Name -in $names -or ($_.Name -eq 'node.exe' -and
        $_.CommandLine -match '^\s*(?:"[^"]+"|\S+)\s+"?[^"]*?[\\/]@anthropic-ai[\\/]claude-code[\\/]cli\.js(?:"|\s|$)') } |
    ForEach-Object { if ($_.Name -eq 'node.exe') { "Claude Code (Node, PID $($_.ProcessId))" }
                     else { "$($_.Name) (PID $($_.ProcessId))" } })
ConvertTo-Json -Compress -InputObject $rows
"""


def running():
    try:
        result = json.loads(oneclick.powershell(PROCESSES))
        if isinstance(result, list) and all(isinstance(v, str) for v in result):
            return result
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        pass
    raise RuntimeError("未能读取本次会话的进程，未清理。")
ARP = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
CREDENTIAL_TARGETS = {"claude code-credentials", "claude code", "claude desktop", "claude desktop safe storage"}


def credential_names():
    from ctypes import wintypes
    class Header(ctypes.Structure):
        _fields_ = [("Flags", wintypes.DWORD), ("Type", wintypes.DWORD), ("TargetName", wintypes.LPWSTR)]
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    records = ctypes.POINTER(ctypes.POINTER(Header))()
    count = wintypes.DWORD()
    if not api.CredEnumerateW(None, 0, ctypes.byref(count), ctypes.byref(records)):
        code = ctypes.get_last_error()
        if code == 1168:
            return []
        raise ctypes.WinError(code)
    try:
        return [records[i].contents.TargetName for i in range(count.value)
                if records[i].contents.Type == 1 and
                any(s in records[i].contents.TargetName.casefold() for s in ("claude", "anthropic"))]
    finally:
        api.CredFree(records)


def environment_names(key, path):
    try:
        with winreg.OpenKey(key, path) as reg:
            return [name for i in range(winreg.QueryInfoKey(reg)[1])
                    if (name := winreg.EnumValue(reg, i)[0]).upper().startswith(("CLAUDE_", "ANTHROPIC_"))]
    except FileNotFoundError:
        return []


def custom_dirs():
    values = [os.environ.get("CLAUDE_CONFIG_DIR")]
    for hive, key in ((winreg.HKEY_CURRENT_USER, "Environment"), (winreg.HKEY_LOCAL_MACHINE,
                      r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")):
        try:
            with winreg.OpenKey(hive, key) as reg:
                values.append(winreg.QueryValueEx(reg, "CLAUDE_CONFIG_DIR")[0])
        except FileNotFoundError:
            pass
    return set(Path(os.path.expandvars(v)).expanduser() for v in values if v)


def file_inventory(a):
    home = Path.home()
    local, roaming = (Path(os.environ[x]) for x in ("LOCALAPPDATA", "APPDATA"))
    protected = []
    # Preserve account archives independently of the translated report text.
    archive = home / ".claude/accounts"
    try:
        archive.lstat()
    except FileNotFoundError:
        pass
    else:
        protected.append(archive)
    for marker in claude_sources.tool_markers():
        a.issues.append("第三方或多配置目录（保留）：" + marker)
    for custom in custom_dirs():
        if custom.absolute() != home / ".claude" and os.path.lexists(custom):
            protected.append(custom.absolute())
            a.issues.append(f"自定义 CLAUDE_CONFIG_DIR：{custom}。请核对目录内的专用文件。")
            a.variables[:] = [n for n in a.variables if n.upper() != "CLAUDE_CONFIG_DIR"]
    def add(root, names, group):
        for name in names:
            item = m.Item(group, root, Path(name))
            try:
                item.path.lstat()
                item.verify()
                if any(path.is_relative_to(item.path) or item.path.is_relative_to(path) for path in protected):
                    a.issues.append(f"与保留目录重叠，已跳过，请手动核对：{item.path}")
                    continue
            except FileNotFoundError:
                continue
            except (OSError, ValueError) as exc:
                a.issues.append(str(exc))
            else:
                a.files.append(item)
    add(home, [".local/bin/claude.exe", ".claude", ".claude.json", ".claude.json.backup", ".local/share/claude",
               ".local/state/claude", ".cache/claude", ".cache/claude-cli-nodejs"], "Claude Code 用户数据")
    add(home, [p.name for p in home.glob(".claude.json.backup.*") if p.is_file()
               and p.name.removeprefix(".claude.json.backup.").isdigit()], "Claude Code 配置备份")
    add(roaming, ["Claude", "Claude-3p", "claude-code"], "Claude 用户数据")
    add(local, ["AnthropicClaude", "Programs/Claude", "Claude", "claude-cli-nodejs",
                "Packages/" + app_inventory.CLAUDE_FAMILY], "Claude 本地文件")
    npm = roaming / "npm"
    add(npm, ["node_modules/@anthropic-ai/claude-code"], "npm 用户包")
    for shim in ("claude", "claude.cmd", "claude.ps1"):
        path = npm / shim
        if path.is_file() and path.stat().st_size < 65536:
            if b"@anthropic-ai/claude-code" in path.read_bytes().replace(b"\\", b"/"):
                add(npm, [shim], "Claude Code npm 启动器")
    add(local, ["Microsoft/WinGet/Packages/Anthropic.ClaudeCode_Microsoft.Winget.Source_8wekyb3d8bbwe"],
        "Claude Code 用户安装目录")
    policy = Path(os.environ.get("ProgramFiles") or "C:/Program Files") / "ClaudeCode"
    if policy.is_dir():
        a.issues.append("机器级 Claude Code 配置，请管理员核对：" + str(policy))
    add(roaming, ["Microsoft/Windows/Start Menu/Programs/Anthropic Claude/Claude.lnk"], "Claude 快捷方式")


def orphan_registration(item):
    # Only remove an exact per-user publisher-owned leaf with a vanished installation and uninstaller.
    prefix = "HKEY_CURRENT_USER\\" + ARP + "\\"
    key = (item.get("key") or "").split("::")[-1]
    if not key.lower().startswith(prefix.lower()) or "\\" in key[len(prefix):] or not key[len(prefix):]:
        return None
    if (item.get("publisher") or "").lower().strip(" .,") not in {"anthropic", "anthropic pbc", "anthropic, pbc"}:
        return None
    import re
    cmd = (item.get("uninstaller") or "").strip()
    match = re.match(r'^(?:"([^"]+\.exe)"|(.+?\.exe))(?:\s|$)', cmd, re.I)
    if not match:
        return None
    path = Path(os.path.expandvars(match[1] or match[2]))
    if not path.is_absolute() or path.exists():
        return None
    return ARP + "\\" + key[len(prefix):]


def audit():
    a = Audit()
    def check(label, fn):
        try:
            fn()
        except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as exc:
            a.issues.append(f"{label}核验未完成：{exc}")

    def environment():
        a.variables.extend(environment_names(winreg.HKEY_CURRENT_USER, "Environment"))
        machine = environment_names(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
        for n in machine:
            a.issues.append("系统级变量（保留）：" + n)
        for n in os.environ:
            if n.startswith(("CLAUDE_", "ANTHROPIC_")) and n not in a.variables and n not in machine:
                a.issues.append("进程环境仍含 " + n + "，请核对终端配置并重新打开助手。")

    def credentials():
        for n in credential_names():
            if n.casefold() in CREDENTIAL_TARGETS:
                a.credentials.append(n)
            else:
                a.issues.append("凭据管理器内有相关目标，请核对归属：" + n)

    def installs():
        methods, failures = m.installations()
        for method in methods:
            if method.name == "WinGet":
                method = m.Install(method.name, (*method.args, "--scope", "user"))
            elif method.name == "npm":
                root = Path(m.run([method.args[0], "root", "-g"]).stdout.strip())
                if not root.is_absolute() or not root.resolve().is_relative_to(Path.home().resolve()):
                    a.issues.append("npm 的 Claude Code 安装位于共享或未核实的位置，请核对：" + str(root))
                    continue
            a.installs.append(method)
        a.issues.extend("安装渠道核验未完成：" + err for err in failures)
        reg = json.loads(oneclick.powershell(app_inventory.REGISTRATION, timeout=30))
        evidence = app_inventory.detect(reg)
        cli, desktop = (evidence[k] for k in ("claude", "claude-desktop"))
        for p in reg["desktop"]:
            if p["name"].casefold().startswith("claude code") and not cli[2] and (key := orphan_registration(p)):
                a.stale_keys.append(key)
        if cli[0] and not methods:
            a.issues.append("Claude Code 可执行文件或安装登记仍存在：" + str(cli[2] or cli[1] or "见 Agent 环境"))
        if any(p.get("family") == app_inventory.CLAUDE_FAMILY for p in reg["store"]):
            a.installs.append(m.Install(APPX))
        classic = [p for p in reg["desktop"] if p["name"].casefold().startswith("claude")
                   and not p["name"].casefold().startswith("claude code")]
        managed = False
        for p in classic:
            key = orphan_registration(p) if not desktop[2] else None
            if key:
                a.stale_keys.append(key)
            else:
                managed = True
        if managed:
            exe = shutil.which("winget.exe")
            if exe:
                a.installs.append(m.Install(CLASSIC, (exe, "uninstall", "--exact", "--id", "Anthropic.Claude",
                                                      "--scope", "user", "--disable-interactivity")))
            else:
                a.issues.append("仍有 Claude 桌面版卸载登记，WinGet 不可用，请通过 Windows 已安装的应用卸载。")
        if desktop[2] and not any(desktop[2].is_relative_to(i.path) for i in a.files) and not managed:
            a.issues.append("发现其他位置的 Claude 桌面程序：" + str(desktop[2]))
        for cmd in ("claude.exe", "claude.cmd", "claude.ps1", "claude"):
            path = shutil.which(cmd)
            if path and not methods:
                msg = "PATH 中仍有启动器：" + path
                if msg not in a.issues:
                    a.issues.append(msg)

    check("用户环境", environment)
    check("用户目录", lambda: file_inventory(a))
    check("安装及登记", installs)
    check("凭据", credentials)
    check("进程", lambda: a.processes.extend(running()))
    return a


def execute(plan, backup=False):
    return claude_recovery.tracked("完整清理", lambda: _execute(plan, backup))


def _execute(plan, backup):
    # Re-enumerate immediately; work only on entries that were shown in the confirmed preview.
    current = audit()
    failures = []
    if current.processes or any(i.startswith("进程核验未完成") for i in current.issues):
        return current, ["请关闭 Claude 桌面版和 CLI，再重新检测。"]
    if backup:
        claude_recovery.snapshot([i for i in plan.files if i in current.files])
    for method in plan.installs:
        if method not in current.installs:
            continue
        try:
            if method.name == APPX:
                oneclick.powershell(REMOVE_APPX, timeout=180)
            elif method.name in (CLASSIC, "WinGet"):
                res = m.run(method.args, timeout=180)
                if res.returncode:
                    raise RuntimeError(f"退出码 {res.returncode}")
            else:
                m.uninstall(method)
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            failures.append(f"{method.name} 卸载未完成：{exc}")
    if failures:
        return audit(), failures
    # Don't strip an application's data or binaries if its registered uninstall failed silently.
    post = audit() if plan.installs else current
    if post.processes or any(i.startswith("进程核验未完成") for i in post.issues) or any(method in post.installs for method in plan.installs) or (
            plan.installs and any(i.startswith(("安装及登记核验未完成", "安装渠道核验未完成", "进程核验未完成")) for i in post.issues)):
        return post, ["卸载状态尚未确认，请查阅清单后重试。"]
    if any(i.startswith(("用户目录核验未完成", "安装及登记核验未完成")) for i in post.issues):
        return post, ["目录或安装登记读取不完整，请重新检测后清理。"]
    _, errors = m.clean([i for i in plan.files if i in post.files])
    failures.extend(errors)
    for key in set(plan.stale_keys).intersection(post.stale_keys):
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key)
        except OSError as exc:
            failures.append(f"{key}：{exc}")
    for name in set(plan.credentials).intersection(post.credentials):
        api = ctypes.WinDLL("advapi32", use_last_error=True)
        if not api.CredDeleteW(ctypes.c_wchar_p(name), 1, 0) and ctypes.get_last_error() != 1168:
            failures.append(f"凭据未移除：{name}")
    names = set(plan.variables).intersection(post.variables)
    if names:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as reg:
                for name in names:
                    winreg.DeleteValue(reg, name)
                    os.environ.pop(name, None)
            ctypes.windll.user32.SendMessageTimeoutW(0xffff, 0x001a, 0, "Environment", 2, 1000, None)
        except OSError as exc:
            failures.append("用户环境变量：" + str(exc))
    return audit(), failures
