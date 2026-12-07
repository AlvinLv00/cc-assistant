"""Discover supported Windows applications and their known local data paths."""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import shutil
import time
import subprocess

import oneclick


@dataclass(frozen=True)
class App:
    name: str
    website: str
    help_page: str
    package_id: str
    source: str = "winget"

    @property
    def command(self):
        return f"winget install --exact --id {self.package_id} --source {self.source}"


APPS = {
    "claude": App("Claude Code", "https://claude.ai/", "https://code.claude.com/docs/en/setup", "Anthropic.ClaudeCode"),
    "claude-desktop": App("Claude 桌面版", "https://claude.com/download",
                          "https://support.claude.com/en/articles/10065433-install-claude-desktop", "Anthropic.Claude"),
    "codex": App("Codex CLI", "https://chatgpt.com/codex", "https://github.com/openai/codex#installing-and-running-codex-cli", "OpenAI.Codex"),
    "chatgpt": App("ChatGPT 桌面版", "https://chatgpt.com/", "https://chatgpt.com/download/", "9PLM9XGG6VKS", "msstore"),
    "antigravity": App("Google Antigravity 桌面版", "https://antigravity.google/", "https://antigravity.google/download", "Google.Antigravity"),
    "antigravity-ide": App("Google Antigravity IDE", "https://antigravity.google/",
                           "https://antigravity.google/download?app=antigravity-ide", "Google.AntigravityIDE"),
}
STORE_FAMILIES = ("OpenAI.Codex_2p2nqsd0c76g0", "OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0")
CLAUDE_FAMILY = "Claude_pzs8sxrjxfjjc"

REGISTRATION = r"""
$paths = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)
$desktop = @($paths | Where-Object { Test-Path -LiteralPath $_ -ErrorAction Stop } |
  ForEach-Object { Get-ChildItem -LiteralPath $_ -ErrorAction Stop } |
  ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop } | Where-Object {
  $_.DisplayName -match '^(Claude Code|Codex CLI|OpenAI Codex CLI|Google Antigravity|Antigravity)(\b|$)' -or
  $_.DisplayName -match '^Claude( Desktop)?(\s+[0-9][\d.]+)?$'
} | ForEach-Object { @{name=$_.DisplayName; version=$_.DisplayVersion; location=$_.InstallLocation; icon=$_.DisplayIcon; key=$_.PSPath; publisher=$_.Publisher; uninstaller=$_.UninstallString} })
$store = @(@(Get-AppxPackage -Name 'OpenAI.*') + @(Get-AppxPackage -Name 'Claude') | ForEach-Object {
  $pkg = $_
  $launchable = $false
  if ($pkg.PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc' -and $pkg.Status -eq 'Ok' -and $pkg.InstallLocation) {
    $apps = (Get-AppxPackageManifest -Package $pkg.PackageFullName -ErrorAction SilentlyContinue).Package.Applications.Application
    foreach ($app in $apps) {
      if ($app.Executable -and (Test-Path -LiteralPath (Join-Path $pkg.InstallLocation $app.Executable) -PathType Leaf)) {
        $launchable = $true
        break
      }
    }
  }
  @{family=$pkg.PackageFamilyName; version=$pkg.Version.ToString(); launchable=$launchable}
})
@{desktop=$desktop; store=$store} | ConvertTo-Json -Compress -Depth 3
"""


def detect(registered=None):
    home = Path.home()
    local = Path(os.environ["LOCALAPPDATA"])
    roaming = Path(os.environ["APPDATA"])
    claude = Path(os.environ.get("CLAUDE_CONFIG_DIR") or home / ".claude")
    codex = Path(os.environ.get("CODEX_HOME") or home / ".codex")
    bin_dir = home / ".local" / "bin"
    winget = local / "Microsoft" / "WinGet" / "Links"
    program_files = Path(os.environ.get("ProgramFiles", "C:/Program Files"))
    desktop = local / "AnthropicClaude"
    claude_package = local / "Packages" / CLAUDE_FAMILY
    candidates = {
        "claude": (shutil.which("claude.exe"), shutil.which("claude.cmd"), bin_dir / "claude.exe", winget / "claude.exe"),
        "claude-desktop": (desktop / "Claude.exe", *sorted(desktop.glob("app-*/Claude.exe"), reverse=True),
                           local / "Programs" / "Claude" / "Claude.exe"),
        "codex": (shutil.which("codex.exe"), shutil.which("codex.cmd"), bin_dir / "codex.exe", winget / "codex.exe"),
        "chatgpt": (),
        "antigravity": (local / "Programs" / "Antigravity" / "Antigravity.exe",
                        program_files / "Antigravity" / "Antigravity.exe"),
        "antigravity-ide": tuple(root / "Antigravity IDE" / name
                                 for root in (local / "Programs", program_files)
                                 for name in ("Antigravity IDE.exe", "Antigravity.exe")),
    }
    histories = {
        "claude": (claude / "projects", claude / "history.jsonl", claude / "settings.json", home / ".claude.json"),
        "claude-desktop": (roaming / "Claude", claude_package / "LocalState",
                           claude_package / "LocalCache" / "Roaming" / "Claude"),
        "codex": (codex / "sessions", codex / "archived_sessions", codex / "history.jsonl", codex / "config.toml"),
        "chatgpt": tuple(local / "Packages" / family / "LocalState" for family in STORE_FAMILIES),
        "antigravity": (home / ".gemini" / "antigravity", roaming / "Antigravity"),
        "antigravity-ide": (home / ".gemini" / "antigravity-ide", roaming / "Antigravity IDE"),
    }
    registry_failed = False
    try:
        if registered is None:
            registered = json.loads(oneclick.powershell(REGISTRATION, timeout=16))
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        registered = {"desktop": [], "store": []}
        registry_failed = True
    versions = {}
    claude_store_launchable = False
    for item in registered["desktop"]:
        name = item["name"].casefold()
        if name.startswith("claude"):
            key = "claude" if name.startswith("claude code") else "claude-desktop"
        elif "antigravity" in name:
            if "cli" in name:
                continue
            key = "antigravity-ide" if " ide" in name else "antigravity"
        else:
            key = "codex"
        if key == "claude-desktop":
            location = item.get("location")
            icon = os.path.expandvars((item.get("icon") or "").split(",0")[0].strip('" '))
            if location and Path(location).is_absolute():
                candidates[key] += (Path(location) / "Claude.exe",)
            if icon and Path(icon).is_absolute() and Path(icon).name.casefold() == "claude.exe":
                candidates[key] += (Path(icon),)
        versions.setdefault(key, item.get("version") or "")
    for item in registered["store"]:
        if item.get("family") in STORE_FAMILIES:
            versions["chatgpt"] = item.get("version") or ""
        elif item.get("family") == CLAUDE_FAMILY:
            claude_store_launchable |= item.get("launchable") is True
            versions["claude-desktop"] = item.get("version") or ""
    result = {}
    for key, paths in candidates.items():
        executable = next((Path(path) for path in paths if path and Path(path).is_file()), None)
        traces = tuple(path for path in histories[key] if path.exists())
        installed = executable is not None or (claude_store_launchable if key == "claude-desktop" else key in versions)
        version = versions.get(key, "") or ("未知" if key == "claude-desktop" and key in versions else "")
        result[key] = (installed, version, executable, traces, registry_failed)
    return result


def install(key, *, reinstall=False):
    app = APPS[key]
    local_winget = Path(os.environ["LOCALAPPDATA"]) / "Microsoft" / "WindowsApps" / "winget.exe"
    if not local_winget.is_file():
        raise RuntimeError("未找到 WinGet。可打开该应用的官方安装说明。")
    shell = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    # A fixed package ID and source are used for each button. WinGet handles any prompts.
    force = " --force" if key == "claude-desktop" and reinstall else ""
    script = (
        "& (Join-Path $env:LOCALAPPDATA 'Microsoft/WindowsApps/winget.exe') "
        f"install --exact --id {app.package_id} --source {app.source}{force}; exit $LASTEXITCODE"
    )
    result = subprocess.run([str(shell), "-NoLogo", "-NoProfile", "-Command", script],
                            cwd=Path.home(), creationflags=subprocess.CREATE_NEW_CONSOLE)
    if result.returncode:
        code = result.returncode & 0xFFFFFFFF
        if code != 0x8A15002B:  # Already installed, without an applicable upgrade.
            raise RuntimeError(f"{app.name} 安装未完成（0x{code:08X}）。可查看官方安装说明。")
    if key == "claude-desktop":
        for attempt in range(3):
            if attempt:
                time.sleep(1)
            if detect()[key][0]:
                break
        else:
            raise RuntimeError("WinGet 已结束，仍未检测到 Claude 桌面版程序。可点「官网」下载官方安装包。")
    return f"{app.name} 的 WinGet 操作已完成，正在复查安装状态。"
