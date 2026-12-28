"""Persistent Windows Firewall rules for explicitly selected AI executables.

Rules cover the selected native program paths. Packaged app updates can change
those paths, and child processes, shared runtimes, brokers, and VMs can use
different executable identities. Policy read-back describes these rules, not
the routing or network behavior of an entire app or process tree.
"""

from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from oneclick import powershell


RULE_GROUP = "v2rayN AgentRoute Desktop Guard"
WFP_HELPER = Path(__file__).with_name("cc-wfp-guard.exe")
RULE_PREFIX = "V2rayN.AgentRoute.DesktopGuard.v1."
RULE_MARKER = "Managed by v2rayN AgentRoute Desktop Guard (761f7715-a32a-449f-b948-b44b57ffef06)."
RULE_ID = re.compile(re.escape(RULE_PREFIX) + r"[a-f0-9]{64}", re.ASCII | re.IGNORECASE)


def installed_worker():
    """Keep workers which outlive this process outside the one-file extraction."""
    if not WFP_HELPER.is_file():
        raise ValueError("请使用含 WFP 组件的 Windows 发行包。")
    folder = ctypes.create_unicode_buffer(260)
    if ctypes.windll.shell32.SHGetFolderPathW(None, 0x0026, None, 0, folder) != 0:
        raise OSError("无法定位 Windows Program Files。")
    data = WFP_HELPER.read_bytes()
    path = Path(folder.value) / "CC Assistant Runtime" / hashlib.sha256(data).hexdigest()
    for directory in (path.parent, path):
        directory.mkdir(exist_ok=True)
        if directory.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("后台组件目录不能使用重解析点。")
    worker = path / WFP_HELPER.name
    try:
        attributes = worker.lstat().st_file_attributes
    except FileNotFoundError:
        attributes = None
    if attributes is not None:
        if (attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT or not worker.is_file()
                or hashlib.sha256(worker.read_bytes()).digest() != hashlib.sha256(data).digest()):
            raise ValueError("后台组件校验未通过。")
        return worker
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path, suffix=".tmp", delete=False) as output:
            temporary = Path(output.name)
            output.write(data)
        temporary.replace(worker)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return worker


REMOTE_ADDRESSES = (
    "0.0.0.0-126.255.255.255",
    "128.0.0.0/1",
    "::/128",
    "::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
)
PROFILE_BITS = {"Domain": 1, "Private": 2, "Public": 4}
CLAUDE_HELPERS = ("claude-bin.exe", "cowork-svc.exe", "claude-ssh-proxy.exe", "claude-ssh-broker.exe",
                  "claude-ssh-askpass.exe", "claude-make-data-folder.exe", "chrome-native-host.exe",
                  "github-mcp-server.exe")
EXECUTABLES = (
    *CLAUDE_HELPERS,
    "claude.exe", "claude-code.exe", "claude-desktop.exe", "claudedesktop.exe",
    "chatgpt.exe", "chatgpt-desktop.exe", "chatgptdesktop.exe", "chatgptclassic.exe",
    "codex.exe", "codex-desktop.exe", "codex-app-server.exe", "codex-code-mode-host.exe",
    "codex-command-runner.exe", "codex-windows-sandbox.exe",
    "codex-windows-sandbox-service.exe", "codex-windows-sandbox-setup.exe",
)
CODEX_VERSIONED_HELPER = re.compile(
    r"codex-(?:command-runner|code-mode-host|windows-sandbox-(?:service|setup))-"
    r"\d[0-9a-z.\-]*\.exe", re.ASCII | re.IGNORECASE,
)
MAX_PATHS = 64

_DISCOVER = r"""
$names = ConvertFrom-Json -InputObject $env:AGENTROUTE_GUARD_EXECUTABLES
$session = (Get-Process -Id $PID).SessionId
$processNames = @($names | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_) }) +
    @('codex-command-runner-*', 'codex-code-mode-host-*', 'codex-windows-sandbox-*')
$paths = @(Get-Process -Name $processNames `
    -ErrorAction SilentlyContinue | Where-Object { $_.SessionId -eq $session } |
    ForEach-Object { $_.Path })
$packageNames = @('Claude', 'Anthropic.Claude', 'Anthropic.ClaudeDesktop', 'OpenAI.Codex',
    'OpenAI.ChatGPT', 'OpenAI.ChatGPT-Desktop')
foreach ($package in (Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { $_.Name -in $packageNames })) {
    if (!$package.InstallLocation) { continue }
    $manifest = Get-AppxPackageManifest -Package $package.PackageFullName -ErrorAction SilentlyContinue
    foreach ($application in $manifest.Package.Applications.Application) {
        if ($application.Executable) {
            $paths += Join-Path $package.InstallLocation $application.Executable
        }
    }
    foreach ($folder in @($package.InstallLocation, (Join-Path $package.InstallLocation 'app'),
            (Join-Path $package.InstallLocation 'app\resources'))) {
        $paths += Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -in $names } | ForEach-Object { $_.FullName }
    }
}
ConvertTo-Json -Compress -InputObject @($paths | Where-Object { $_ } | Sort-Object -Unique)
"""

_PROCESS_TREE = r"""
ConvertTo-Json -Compress -InputObject @(Get-CimInstance Win32_Process | ForEach-Object {
    @{
        pid = [int]$_.ProcessId
        parent = [int]$_.ParentProcessId
        birth = [long]$_.CreationDate.Ticks
        program = [string]$_.ExecutablePath
        name = [string]$_.Name
    }
})
"""

_OWNERSHIP = r"""
function Get-GuardCandidates([string]$Store) {
    Get-NetFirewallRule -PolicyStore $Store -ErrorAction Stop |
        Where-Object { $_.Name.StartsWith($env:AGENTROUTE_GUARD_PREFIX, [StringComparison]::OrdinalIgnoreCase) }
}
function Test-GuardOwner($Rule) {
    $Rule.Name -match ('^' + [Regex]::Escape($env:AGENTROUTE_GUARD_PREFIX) + '[a-f0-9]{64}$') -and
        $Rule.Group -ceq $env:AGENTROUTE_GUARD_GROUP -and
        $Rule.Description -ceq $env:AGENTROUTE_GUARD_MARKER
}
"""

_READ = _OWNERSHIP + r"""
function Read-GuardRules([string]$Store) {
    foreach ($rule in (Get-GuardCandidates $Store | Where-Object { Test-GuardOwner $_ })) {
        $app = $rule | Get-NetFirewallApplicationFilter
        $address = $rule | Get-NetFirewallAddressFilter
        $port = $rule | Get-NetFirewallPortFilter
        $alias = $rule | Get-NetFirewallInterfaceFilter
        $interface = $rule | Get-NetFirewallInterfaceTypeFilter
        $service = $rule | Get-NetFirewallServiceFilter
        $security = $rule | Get-NetFirewallSecurityFilter
        @{
            name = $rule.Name
            program = [string]$app.Program
            remote = @($address.RemoteAddress)
            source = [string]$rule.PolicyStoreSource
            primary = [string]$rule.PrimaryStatus
            enforcement = @($rule.EnforcementStatus | ForEach-Object { [string]$_ })
            expectedScope = (
                $rule.Enabled -eq 'True' -and $rule.Direction -eq 'Outbound' -and
                $rule.Action -eq 'Block' -and $rule.Profile -eq 'Any' -and !$rule.Platform -and
                !$rule.Owner -and !$rule.RemoteDynamicKeywordAddresses -and
                (!$app.Package -or $app.Package -eq 'Any') -and
                [string]$address.LocalAddress -eq 'Any' -and $port.Protocol -eq 'Any' -and
                [string]$port.LocalPort -eq 'Any' -and [string]$port.RemotePort -eq 'Any' -and
                [string]$port.IcmpType -eq 'Any' -and $port.DynamicTarget -eq 'Any' -and
                [string]$alias.InterfaceAlias -eq 'Any' -and [string]$interface.InterfaceType -eq 'Any' -and
                $service.Service -eq 'Any' -and $security.Authentication -eq 'NotRequired' -and
                $security.Encryption -eq 'NotRequired' -and $security.LocalUser -eq 'Any' -and
                $security.RemoteUser -eq 'Any' -and $security.RemoteMachine -eq 'Any' -and
                [string]$security.OverrideBlockRules -eq 'False'
            )
        }
    }
}
$policy = New-Object -ComObject HNetCfg.FwPolicy2
$profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
    @{
        name = [string]$_.Name
        enabled = [string]$_.Enabled -eq 'True'
        localRules = [string]$_.AllowLocalFirewallRules -in @('True', 'NotConfigured')
        excluded = @($_.DisabledInterfaceAliases | Where-Object { $_ -and $_ -ne 'NotConfigured' })
    }
})
$services = @{}
Get-Service -Name BFE,MpsSvc | ForEach-Object { $services[$_.Name] = [string]$_.Status }
ConvertTo-Json -Compress -Depth 7 -InputObject @{
    mask = [int]$policy.CurrentProfileTypes
    profiles = $profiles
    services = $services
    persisted = @(Read-GuardRules 'PersistentStore')
    effective = @(Read-GuardRules 'ActiveStore')
}
"""

_RULE_NAMES = _OWNERSHIP + r"""
ConvertTo-Json -Compress -InputObject @{
    persisted = @(Get-GuardCandidates 'PersistentStore' | Where-Object { Test-GuardOwner $_ } |
        ForEach-Object { $_.Name })
    effective = @(Get-GuardCandidates 'ActiveStore' |
        Where-Object { (Test-GuardOwner $_) -and $_.PolicyStoreSource -eq 'PersistentStore' } |
        ForEach-Object { $_.Name })
}
"""

_ADD = _OWNERSHIP + r"""
$planned = ConvertFrom-Json -InputObject $env:AGENTROUTE_GUARD_PLANNED
$addresses = ConvertFrom-Json -InputObject $env:AGENTROUTE_GUARD_ADDRESSES
$occupiedNames = @(Get-GuardCandidates 'PersistentStore' | ForEach-Object { $_.Name })
foreach ($item in $planned) {
    if ($item.name -in $occupiedNames) {
        throw "AgentRoute rule ID is already in use: $($item.name)"
    }
}
foreach ($item in $planned) {
    New-NetFirewallRule -PolicyStore PersistentStore -Name $item.name `
        -DisplayName ('AgentRoute block direct connections · ' + [IO.Path]::GetFileName($item.program) +
            ' · ' + $item.name.Substring($item.name.Length - 8)) `
        -Group $env:AGENTROUTE_GUARD_GROUP -Description $env:AGENTROUTE_GUARD_MARKER `
        -Enabled True -Direction Outbound -Action Block -Profile Any -Program $item.program `
        -Protocol Any -RemoteAddress $addresses | Out-Null
}
"""

_REMOVE = _OWNERSHIP + r"""
$only = ConvertFrom-Json -InputObject $env:AGENTROUTE_GUARD_REMOVE
$rules = @(Get-GuardCandidates 'PersistentStore' | Where-Object {
    (Test-GuardOwner $_) -and ($env:AGENTROUTE_GUARD_REMOVE_ALL -eq '1' -or $_.Name -in $only)
})
foreach ($rule in $rules) {
    Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -Confirm:$false
}
ConvertTo-Json -Compress -InputObject $rules.Count
"""


def _key(path):
    return os.path.normcase(path)


def _known_executable(name):
    return name.lower() in EXECUTABLES or bool(CODEX_VERSIONED_HELPER.fullmatch(name))


def claude_helper(path):
    path = Path(path)
    # Several generic helpers also ship with unrelated applications.
    return path.name.lower() in CLAUDE_HELPERS and any(
        p.lower() in {"anthropicclaude", "claude", ".claude", "claude-desktop"} or
        p.lower().startswith("claude_") and p.lower().endswith("_pzs8sxrjxfjjc")
        for p in path.parent.parts)


def _validate_path(value):
    path = Path(value)
    if not path.is_absolute() or not re.fullmatch(r"[a-zA-Z]:", path.drive):
        raise ValueError(f"请选择本地磁盘上的完整可执行文件路径。\n{path}")
    try:
        actual = path.resolve(strict=True)
        is_exe = actual.is_file() and actual.stat().st_size > 0
    except OSError:
        raise ValueError(f"找不到或无法读取可执行文件。\n{path}") from None
    if (not re.fullmatch(r"[a-zA-Z]:", actual.drive) or not is_exe
            or not _known_executable(actual.name) or "%" in str(actual)
            or actual.name.lower() in CLAUDE_HELPERS and not claude_helper(actual)):
        raise ValueError(f"请选择 Claude、Codex 或 ChatGPT 的原生应用 EXE。\n{path}")
    return str(actual)


def validate_paths(paths):
    """Return deduplicated absolute executable paths or raise ValueError."""
    if paths is None or isinstance(paths, (str, bytes, os.PathLike)):
        raise ValueError("请提供要保护的原生应用 EXE 路径列表。")
    unique = {}
    for path in paths:
        try:
            canonical = _validate_path(path)
        except TypeError:
            raise ValueError("防护路径必须是本地原生应用 EXE 的完整文件路径。") from None
        unique.setdefault(_key(canonical), canonical)
    if not unique:
        raise ValueError("请至少选择一个原生应用 EXE。")
    if len(unique) > MAX_PATHS:
        raise ValueError(f"一次最多保护 {MAX_PATHS} 个可执行文件。")
    return list(unique.values())


def discover():
    """Find known application paths without making firewall changes."""
    proc_paths = json.loads(powershell(
        _DISCOVER, timeout=25, AGENTROUTE_GUARD_EXECUTABLES=json.dumps(EXECUTABLES),
    ))
    home = Path.home()
    local = Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local"))
    portable_roots = (
        home / ".local" / "bin", local / "AnthropicClaude", local / "Programs" / "Claude",
        local / "Programs" / "ChatGPT", local / "Programs" / "Codex",
        local / "OpenAI" / "Codex" / "bin",
    )
    candidates = [*proc_paths, *(shutil.which(name) for name in EXECUTABLES)]
    for root in portable_roots:
        candidates.extend(root / name for name in EXECUTABLES)
    candidates.extend(local.glob("AnthropicClaude/app-*/Claude.exe"))
    for root in (local / "AnthropicClaude", local / "Programs" / "Claude"):
        for folder in (root, *root.glob("app-*")):
            for directory in (folder, folder / "resources", folder / "resources" / "bin"):
                if directory.is_dir():
                    candidates.extend(directory / name for name in CLAUDE_HELPERS)
    candidates.extend((local / "OpenAI" / "Codex" / "bin").glob("*/codex*.exe"))
    sandbox = Path(os.environ.get("CODEX_HOME", home / ".codex")) / ".sandbox-bin"
    candidates.extend(sandbox.glob("codex-*.exe"))
    unique = {}
    for path in filter(None, candidates):
        try:
            canonical = _validate_path(path)
        except ValueError:
            continue
        unique.setdefault(_key(canonical), canonical)
    return sorted(unique.values(), key=lambda path: (Path(path).name.lower(), _key(path)))


def unprotected_children(paths, processes=None, *, covered=None):
    """List unselected running descendant executables visible in a snapshot."""
    protected = {_key(path) for path in paths}
    if not protected:
        return []
    exclusions = protected if covered is None else {_key(path) for path in covered}
    if processes is None:
        processes = json.loads(powershell(_PROCESS_TREE, timeout=20))
    by_parent = {}
    pending = []
    for process in processes:
        by_parent.setdefault(process["parent"], []).append(process)
        if process["program"] and _key(process["program"]) in protected:
            pending.append(process)
    seen = {process["pid"] for process in pending}
    uncovered = {}
    while pending:
        parent = pending.pop()
        for process in by_parent.get(parent["pid"], ()):
            if parent["birth"] and process["birth"] and process["birth"] < parent["birth"]:
                continue
            if process["name"] and _key(process["program"]) not in exclusions:
                uncovered.setdefault(process["name"].lower(), process["name"])
            if process["pid"] not in seen:
                seen.add(process["pid"])
                pending.append(process)
    return sorted(uncovered.values(), key=str.lower)


def _command(script, **values):
    try:
        return powershell(
            script, timeout=75, AGENTROUTE_GUARD_PREFIX=RULE_PREFIX,
            AGENTROUTE_GUARD_GROUP=RULE_GROUP, AGENTROUTE_GUARD_MARKER=RULE_MARKER, **values,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError("Windows 防火墙操作超时。") from exc


def _name(path):
    return RULE_PREFIX + hashlib.sha256(_key(path).encode("utf-8")).hexdigest()


def _coverage(addresses):
    networks = {4: [], 6: []}
    for spec in addresses:
        if "-" in spec:
            first, last = (ipaddress.ip_address(value) for value in spec.split("-", 1))
            networks[first.version].extend(ipaddress.summarize_address_range(first, last))
        else:
            network = ipaddress.ip_network(spec, strict=False)
            networks[network.version].append(network)
    return tuple(network for version in networks for network in ipaddress.collapse_addresses(networks[version]))


_EXPECTED_COVERAGE = _coverage(REMOTE_ADDRESSES)


def _valid_rule(rule):
    program = rule["program"]
    if (not rule["expectedScope"] or not program or not RULE_ID.fullmatch(rule["name"])
            or rule["name"].lower() != _name(program).lower()):
        return False
    try:
        return _coverage(rule["remote"]) == _EXPECTED_COVERAGE
    except (TypeError, ValueError):
        return False


def _snapshot():
    return json.loads(_command(_READ))


def _report(snapshot):
    profiles = {}
    errors = []
    warnings = []
    mask = snapshot["mask"]
    if not mask or mask & ~sum(PROFILE_BITS.values()):
        errors.append("无法确认当前活动的 Windows 防火墙配置文件。")
    profile_data = {item["name"]: item for item in snapshot["profiles"]}
    for name, bit in sorted(PROFILE_BITS.items(), key=lambda pair: not (mask & pair[1])):
        current = bool(mask & bit)
        item = profile_data.get(name, {})
        profile = profiles[name] = {
            "active": current, "enabled": item.get("enabled"),
            "local_rules": item.get("localRules"), "excluded_interfaces": item.get("excluded", []),
        }
        active_label = "当前活动" if current else "切换网络后可能生效"
        if not profile["enabled"]:
            errors.append(f"Windows 防火墙的 {name} 配置未启用（{active_label}）。")
        if not profile["local_rules"]:
            errors.append(f"Windows 防火墙的 {name} 配置未允许合并本地规则（{active_label}）。")
        if profile["excluded_interfaces"]:
            aliases = "、".join(profile["excluded_interfaces"])
            errors.append(f"Windows 防火墙的 {name} 配置排除了这些网络接口（{active_label}）：{aliases}")
    for service in ("BFE", "MpsSvc"):
        if snapshot["services"].get(service) != "Running":
            errors.append(f"Windows 防火墙服务 {service} 未运行。")
    ready = not errors
    persisted = {rule["name"].lower(): rule for rule in snapshot["persisted"]}
    effective = {rule["name"].lower(): rule for rule in snapshot["effective"]}
    # Ignore identically named managed rules from managed policy. This module
    # only owns the PersistentStore rules it can remove and verify locally.
    effective = {name: rule for name, rule in effective.items() if rule["source"] == "PersistentStore"}
    paths = sorted({rule["program"] for rule in (persisted | effective).values() if rule["program"]}, key=_key)
    stale = [path for path in paths if not os.path.isfile(path)]
    if stale:
        warnings.append("这些防护路径目前无法读取，新版本可能已更换路径。\n" + "\n".join(stale))
    for name, rule in persisted.items():
        label = rule["program"] or rule["name"]
        live = effective.get(name)
        if not _valid_rule(rule):
            errors.append(f"防护规则设置已变更：{label}")
        elif not live or not _valid_rule(live) or "Full" not in live["enforcement"] or live["primary"] != "OK":
            errors.append(f"Windows 活动策略未确认规则已生效：{label}")
    if effective.keys() - persisted.keys():
        errors.append("Windows 活动策略仍有未在本地持久策略中找到的防护规则。")
    active = bool(persisted or effective)
    healthy = active and not errors
    if errors:
        message = errors[0]
    elif healthy:
        message = f"当前活动配置已确认 {len(paths)} 个指定 EXE 的阻断规则。"
    else:
        message = "未安装桌面防护规则。"
    return dict(active=active, healthy=healthy, ready=ready, paths=paths, profiles=profiles,
                errors=errors, warnings=warnings, rule_count=len(persisted), message=message)


def _firewall_status():
    """Read local persistent and effective firewall policy without changing it."""
    try:
        return _report(_snapshot())
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        message = f"无法读取 Windows 防火墙状态。\n{exc}"
        return dict(active=False, healthy=False, ready=False, paths=[], profiles={}, errors=[message],
                    warnings=[], rule_count=0, message=message)


def _wfp(action, paths=()):
    process = subprocess.run([str(WFP_HELPER), action], input=json.dumps(list(paths)).encode("utf-8"),
                             capture_output=True, timeout=30, creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        report = json.loads(process.stdout)
    except (ValueError, UnicodeError) as error:
        raise RuntimeError("WFP 未返回可读状态。") from error
    if process.returncode or report.get("error"):
        raise RuntimeError(f"WFP {action} 未完成。{report.get('error') or process.returncode}")
    return report


def status():
    legacy = _firewall_status()
    if not WFP_HELPER.is_file():
        return legacy
    try:
        report = _wfp("probe")
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        if not legacy["ready"]:
            legacy["message"] = f"WFP 状态未验证。{error}"
        return legacy
    paths, count = report["paths"], report["count"]
    healthy = bool(paths) and count == 2 * len(paths)
    if count == 0 and legacy["healthy"]:
        return legacy
    if healthy:
        message = f"WFP 已读回 {len(paths)} 个应用的 IPv4 和 IPv6 阻断规则。"
    elif count:
        message = "WFP 规则读回不完整，应用保护待验证。"
    else:
        message = "WFP 可用。请选择要保护的应用。"
    return {**legacy, "paths": paths, "rule_count": count + legacy["rule_count"],
            "active": bool(count or legacy["active"]), "ready": True, "healthy": healthy,
            "errors": [] if count == 0 or healthy else [message], "message": message}


@contextmanager
def _mutation_lock():
    """Serialize elevated guard changes across sessions on the machine."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateMutexW.argtypes = (ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR)
    kernel.CreateMutexW.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.ReleaseMutex.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = kernel.CreateMutexW(None, False, r"Global\V2rayN.AgentRoute.DesktopGuard.761f7715")
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        waited = kernel.WaitForSingleObject(handle, 15000)
        if waited not in (0, 0x80):  # acquired, or acquired after an interrupted worker
            raise RuntimeError("另一项桌面防护操作正在进行，或 Windows 无法取得防护操作锁。")
        try:
            yield
        finally:
            kernel.ReleaseMutex(handle)
    finally:
        kernel.CloseHandle(handle)


def _remove(names=None):
    return json.loads(_command(
        _REMOVE, AGENTROUTE_GUARD_REMOVE=json.dumps(list(names or ())),
        AGENTROUTE_GUARD_REMOVE_ALL="1" if names is None else "0",
    ))


def install(paths):
    """Add persistent rules for selected EXEs and verify effective policy."""
    selected = validate_paths(paths)
    with _mutation_lock():
        if WFP_HELPER.is_file():
            report = _wfp("install", selected)
            return f"WFP 已读回 {len(report['paths'])} 个应用的双栈规则。请实测专用代理。"
        before = _snapshot()
        report = _report(before)
        if report["errors"]:
            raise RuntimeError("\n".join(report["errors"]))
        existing = {rule["name"].lower() for rule in before["persisted"]}
        planned = [{"name": _name(path), "program": path} for path in selected if _name(path).lower() not in existing]
        if not planned:
            return report["message"]
        attempted = {item["name"].lower() for item in planned}
        try:
            _command(_ADD, AGENTROUTE_GUARD_PLANNED=json.dumps(planned),
                     AGENTROUTE_GUARD_ADDRESSES=json.dumps(REMOTE_ADDRESSES))
            after = _snapshot()
            verified = _report(after)
            if not verified["healthy"] or not attempted.issubset(
                rule["name"].lower() for rule in after["persisted"]
            ):
                raise RuntimeError("\n".join(verified["errors"]) or "Windows 未读回所有本次请求的防护规则。")
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
            try:
                _remove(attempted)
                leftovers = {name.lower() for names in _snapshot_rule_names().values() for name in names}
                if attempted & leftovers:
                    raise RuntimeError("Windows 仍报告本次新增的防护规则。")
            except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as rollback:
                raise RuntimeError(f"防护未验证，回滚也未能确认。请刷新防护状态。\n{exc}\n{rollback}") from exc
            raise RuntimeError(f"防护未验证，已回滚本次新增规则。\n{exc}") from exc
        return verified["message"]


def _snapshot_rule_names():
    return json.loads(_command(_RULE_NAMES))


def restore():
    """Remove only this guard's persistent local firewall rules and verify."""
    with _mutation_lock():
        wfp_count = _wfp("restore")["count"] if WFP_HELPER.is_file() else 0
        count = _remove()
        remaining = _snapshot_rule_names()
        if remaining["persisted"] or remaining["effective"]:
            raise RuntimeError("Windows 防火墙仍报告本助手的本地防护规则，请重试恢复。")
        count += wfp_count
        return f"已移除 {count} 条桌面防护规则。" if count else "没有可移除的桌面防护规则。"
