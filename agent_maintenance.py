"""Scoped local maintenance for Claude and Chromium-based browser profiles."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys


CACHE = "Claude 缓存和日志"
HISTORY = "Claude Code 项目记录和会话历史"
SETTINGS = "Claude Code 设置"
ACCOUNT = "Claude Code 本地登录文件"
BROWSER = "所选浏览器配置的缓存"
ENV_KEYS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CONFIG_DIR")
CLI_PACKAGE = "@anthropic-ai/claude-code"
CACHE_NAMES = ("Cache", "Code Cache", "GPUCache")


def linked(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


@dataclass(frozen=True)
class Item:
    group: str
    root: Path
    relative: Path

    @property
    def path(self):
        return self.root / self.relative

    def verify(self):
        if (not self.root.is_absolute() or self.relative.is_absolute() or self.relative.anchor
                or not self.relative.parts or ".." in (*self.root.parts, *self.relative.parts)):
            raise ValueError(f"路径越界：{self.path}")
        for node in (self.path, *self.path.parents):
            if linked(node):
                raise ValueError(f"路径包含链接或重解析点：{node}")
        if not self.path.resolve().is_relative_to(self.root.resolve()):
            raise ValueError(f"路径越界：{self.path}")


@dataclass(frozen=True)
class Profile:
    browser: str
    executable: Path
    root: Path
    cache: Path
    directory: str
    isolated: bool = False

    @property
    def label(self):
        kind = f"独立配置 {self.root.name}" if self.isolated else self.directory
        return f"{self.browser} · {kind}"

    def launch(self, url):
        args = [str(self.executable), "--new-window", "--profile-directory=" + self.directory]
        if self.isolated:
            args.extend(("--user-data-dir=" + str(self.root), "--no-first-run", "--no-default-browser-check"))
        subprocess.Popen([*args, url], cwd=Path.home(), stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def browsers():
    home = Path.home()
    if sys.platform == "win32":
        local = Path(os.environ["LOCALAPPDATA"])
        bases = [Path(os.environ[k]) for k in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA") if os.environ.get(k)]
        definitions = [(name, [b / app / "Application" / exe for b in bases], local / app / "User Data",
                        local / app / "User Data") for name, app, exe in
                       (("Chrome", "Google/Chrome", "chrome.exe"), ("Edge", "Microsoft/Edge", "msedge.exe"))]
        owned = local / "CC Assistant" / "BrowserProfiles"
    elif sys.platform == "darwin":
        definitions = [(name, [b / (app + ".app") / "Contents/MacOS" / app for b in
                                (Path("/Applications"), home / "Applications")],
                        home / "Library/Application Support" / sub, home / "Library/Caches" / sub)
                       for name, app, sub in (("Chrome", "Google Chrome", "Google/Chrome"),
                                             ("Edge", "Microsoft Edge", "Microsoft Edge"))]
        owned = home / "Library/Application Support/CC Assistant/BrowserProfiles"
    else:
        config = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
        cache = Path(os.environ.get("XDG_CACHE_HOME") or home / ".cache")
        owned = config / "cc-assistant/browser-profiles"
        definitions = [(name, [Path(exe)] if (exe := shutil.which(cmd)) else [], config / sub, cache / sub)
                       for name, cmd, sub in (("Chrome", "google-chrome", "google-chrome"),
                                             ("Edge", "microsoft-edge", "microsoft-edge"),
                                             ("Chromium", "chromium", "chromium"))]
    result = []
    for name, paths, root, cache in definitions:
        exe = next((p for p in paths if p.is_file()), None)
        if not exe:
            continue
        directories = ["Default"]
        if root.is_dir():
            directories += sorted(p.name for p in root.iterdir() if re.fullmatch(r"Profile [0-9]+", p.name)
                                  and not linked(p) and p.is_dir())
        result.extend(Profile(name, exe, root, cache, part) for part in directories)
        for slot in ("A", "B"):
            isolated = owned / name / slot
            result.append(Profile(name, exe, isolated, isolated, "Default", True))
    return result


def inventory(profile=None):
    home = Path.home()
    cli = Path(os.environ.get("CLAUDE_CONFIG_DIR") or home / ".claude").expanduser()
    items = []
    def add(group, root, names):
        for name in names:
            item = Item(group, root, Path(name))
            if os.path.lexists(item.path):
                items.append(item)
    # A custom config may point at a shared workspace (even HOME). Never interpret
    # its generically named children such as projects or cache as disposable.
    if cli == home / ".claude":
        add(CACHE, cli, ("cache", "debug"))
        add(HISTORY, cli, ("projects", "history.jsonl"))
        add(SETTINGS, cli, ("settings.json", "settings.local.json"))
        add(ACCOUNT, cli, (".credentials.json",))
        add("Claude Code 全局状态与项目授权", home, (".claude.json",))
    if sys.platform == "win32":
        desktop = [Path(os.environ["APPDATA"]) / "Claude", Path(os.environ["LOCALAPPDATA"]) /
                   "Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude"]
    elif sys.platform == "darwin":
        desktop = [home / "Library/Application Support/Claude", home / "Library/Caches/Claude"]
    else:
        desktop = [Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "Claude"]
    for root in desktop:
        add(CACHE, root, (*CACHE_NAMES, "logs"))
    if profile:
        for root in dict.fromkeys((profile.root, profile.cache)):
            add(BROWSER, root / profile.directory, CACHE_NAMES)
    return items


def clean(items):
    removed, errors = 0, []
    for item in items:
        try:
            item.verify()
            if not os.path.lexists(item.path):
                continue
            if item.path.is_dir():
                shutil.rmtree(item.path)
            else:
                item.path.unlink()
            removed += 1
        except (OSError, ValueError) as exc:
            errors.append(str(exc))
    return removed, errors


@dataclass(frozen=True)
class Install:
    name: str
    args: tuple = ()
    launcher: Path | None = None


def run(args, timeout=15):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          encoding="utf-8", errors="replace", timeout=timeout, cwd=Path.home(),
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def running_claude():
    """Return names only. A failed process check cannot authorize a cleanup."""
    if os.name == "nt":
        import claude_cleanup
        return claude_cleanup.running()
    result = run(["/bin/ps", "-U", str(os.getuid()), "-o", "comm="])
    if result.returncode or not result.stdout.strip():
        raise RuntimeError("无法核验运行进程，未清理。")
    return sorted({Path(line.strip()).name for line in result.stdout.splitlines()
                   if re.fullmatch(r"claude(?:-code|-desktop| helper(?: \([a-z]+\))?)?",
                                   Path(line.strip()).name, re.I)})


def require_idle():
    if running_claude():
        raise RuntimeError("Claude 或关联进程仍在运行，请退出桌面版和 CLI 后重新检测。")


def clean_selected(items, backup=False):
    if all(i.group == BROWSER for i in items):
        return clean(items)
    require_idle()
    current = inventory()
    if any(i not in current for i in items):
        raise ValueError("清单已变化，请重新检测后选择。")
    if os.name == "nt":
        import claude_recovery
        return claude_recovery.run_cleanup(items, backup)
    return clean(items)


def installations():
    result = []
    issues = []
    def query(args):
        try:
            p = run(args)
            if p.returncode == 0:
                return p.stdout.strip()
            manager_name = Path(args[0]).name.lower()
            absent = ((manager_name == "winget.exe" and p.returncode & 0xffffffff == 0x8a150014)
                      or (manager_name == "brew" and p.returncode == 1))
            if not absent:
                issues.append(f"{Path(args[0]).name} 查询未完成（退出码 {p.returncode}）")
            return ""
        except (OSError, subprocess.SubprocessError) as exc:
            issues.append(f"{Path(args[0]).name} 检测未完成：{type(exc).__name__}")
            return ""
    if sys.platform == "win32" and (manager := shutil.which("winget.exe")):
        args = ("--exact", "--id", "Anthropic.ClaudeCode")
        listing = query([manager, "list", *args, "--source", "winget", "--disable-interactivity"])
        if re.search(r"(?<!\S)Anthropic\.ClaudeCode(?=\s|$)", listing, re.I):
            result.append(Install("WinGet", (manager, "uninstall", *args, "--disable-interactivity")))
    if manager := shutil.which("npm.cmd" if os.name == "nt" else "npm"):
        folder = query([manager, "root", "-g"])
        if folder and Path(folder).is_absolute():
            manifest = Path(folder) / CLI_PACKAGE / "package.json"
            try:
                data = json.loads(manifest.read_text(encoding="utf-8")) if manifest.is_file() else {}
            except (OSError, ValueError):
                data = {}
                issues.append("npm 软件包信息无法读取，请检查安装。")
            if isinstance(data, dict) and data.get("name") == CLI_PACKAGE:
                result.append(Install("npm", (manager, "uninstall", "-g", "--ignore-scripts", CLI_PACKAGE)))
    if manager := shutil.which("brew"):
        for cask in ("claude-code", "claude-code@latest"):
            if query([manager, "list", "--cask", "--versions", cask]).split()[:1] == [cask]:
                result.append(Install(f"Homebrew · {cask}", (manager, "uninstall", "--cask", cask)))
    launcher = Path.home() / ".local/bin" / ("claude.exe" if os.name == "nt" else "claude")
    versions = Path.home() / ".local/share/claude/versions"
    if ((launcher.is_symlink() and launcher.resolve().is_relative_to(versions.resolve()))
            or (os.name == "nt" and launcher.is_file() and not linked(launcher) and versions.is_dir())):
        result.append(Install("官方原生安装", launcher=launcher))
    return result, issues


def uninstall(install):
    current, _ = installations()
    if install not in current:
        raise ValueError("安装状态已变化，请重新检测。")
    if install.launcher:
        launcher = install.launcher
        versions = Item("Claude Code 版本文件", Path.home() / ".local/share/claude", Path("versions"))
        versions.verify()
        for parent in launcher.parents:
            if linked(parent):
                raise ValueError(f"启动器路径包含链接：{parent}")
        if launcher.is_symlink() and not launcher.resolve().is_relative_to(versions.path.resolve()):
            raise ValueError("启动器已指向其他程序。")
        _, errors = clean([versions])
        if errors:
            raise RuntimeError("；".join(errors))
        launcher.unlink(missing_ok=True)
    else:
        p = run(install.args, timeout=180)
        if p.returncode:
            raise RuntimeError(f"{install.name} 卸载未完成（退出码 {p.returncode}）。请关闭运行中的 Claude Code 后复查。")
    remaining, issues = installations()
    if install in remaining:
        raise RuntimeError("卸载操作已结束，复查仍发现该安装。")
    if issues:
        return "卸载命令已完成，部分安装状态尚未核实：" + "；".join(issues)
    return "已卸载 " + install.name + ("；另有安装方式：" + "、".join(i.name for i in remaining) if remaining else "")


def user_environment():
    if os.name != "nt":
        return []
    import winreg
    names = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            for name in ENV_KEYS:
                try:
                    winreg.QueryValueEx(key, name)
                    names.append(name)
                except FileNotFoundError:
                    pass
    except FileNotFoundError:
        pass
    return names


def reset_environment(names):
    if os.name != "nt" or not set(names).issubset(ENV_KEYS):
        raise ValueError("请选择已检测的用户变量。")
    import ctypes
    import winreg
    removed = 0
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
        for name in names:
            try:
                winreg.DeleteValue(key, name)
                removed += 1
                os.environ.pop(name, None)
            except FileNotFoundError:
                pass
    ctypes.windll.user32.SendMessageTimeoutW(0xffff, 0x001a, 0, "Environment", 2, 1000, None)
    return f"已清除 {removed} 个用户变量。请重新打开终端。"
