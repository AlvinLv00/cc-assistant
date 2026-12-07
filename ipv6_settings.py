"""Read and restore the IPv6 bindings of connected Windows physical adapters."""

from contextlib import contextmanager
import json
import msvcrt
import os
from pathlib import Path
import subprocess
import tempfile
from uuid import UUID

import oneclick


READ = r"""
$bindings = @{}
Get-NetAdapterBinding -Name '*' -IncludeHidden -ComponentID 'ms_tcpip6' | ForEach-Object {
    $bindings[$_.Name] = [bool]$_.Enabled
}
@{ adapters = @(Get-NetAdapter -Physical -IncludeHidden | ForEach-Object {
    if ($bindings.ContainsKey($_.Name)) {
        @{ id=([guid]$_.InterfaceGuid).ToString(); name=$_.Name;
           up=($_.Status -eq 'Up'); enabled=$bindings[$_.Name] }
    }
}) } | ConvertTo-Json -Compress
"""

WRITE = r"""
$ids = ConvertFrom-Json $env:CC_IPV6_ADAPTERS
$enable = $env:CC_IPV6_ENABLE -eq '1'
foreach ($adapter in Get-NetAdapter -Physical -IncludeHidden) {
    if (([guid]$adapter.InterfaceGuid).ToString() -notin $ids) { continue }
    $name = [WildcardPattern]::Escape($adapter.Name)
    $binding = Get-NetAdapterBinding -Name $name -IncludeHidden -ComponentID 'ms_tcpip6'
    if ([bool]$binding.Enabled -ne $enable) {
        Set-NetAdapterBinding -Name $name -IncludeHidden -ComponentID 'ms_tcpip6' -Enabled $enable -Confirm:$false
    }
}
"""

COMMAND_ERRORS = (OSError, ValueError, RuntimeError, subprocess.SubprocessError)


def read_adapters():
    data = json.loads(oneclick.powershell(READ))
    return {item["id"]: item for item in data["adapters"]}


def set_bindings(targets, enabled):
    oneclick.powershell(WRITE, timeout=55, CC_IPV6_ADAPTERS=json.dumps(sorted(targets)),
                       CC_IPV6_ENABLE="1" if enabled else "0")


def backup_path():
    return oneclick.settings_directory() / "ipv6-backup.json"


@contextmanager
def mutation_lock(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a+b") as lock:
        lock.seek(0)
        try:
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as error:
            raise RuntimeError("另一个 IPv6 操作正在进行，请稍后重试。") from error
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


def read_backup(path):
    if not path.is_file():
        return set()
    data = json.loads(path.read_bytes())
    if (not isinstance(data, dict) or data.get("version") != 1
            or not isinstance(data.get("adapterGuids"), list)
            or not all(isinstance(value, str) for value in data["adapterGuids"])):
        raise ValueError("IPv6 备份格式无效，请检查备份文件。")
    return {str(UUID(value)) for value in data["adapterGuids"]}


def save_backup(path, ids):
    if not ids:
        path.unlink(missing_ok=True)
        return
    stream = tempfile.NamedTemporaryFile(dir=path.parent, prefix="ipv6-", suffix=".tmp", delete=False)
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(json.dumps({"version": 1, "adapterGuids": sorted(ids)}).encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def unmatched(ids, enabled):
    adapters = read_adapters()
    return {key for key in ids if key not in adapters or adapters[key]["enabled"] != enabled}


def disable():
    path = backup_path()
    with mutation_lock(path):
        adapters = read_adapters()
        connected = {key for key, item in adapters.items() if item["up"]}
        if not connected:
            raise ValueError("未找到已连接的物理网卡，请连接网络后刷新读数。")
        targets = {key for key in connected if adapters[key]["enabled"]}
        if not targets:
            return "当前联网的物理网卡已关闭 IPv6。"
        prior = read_backup(path)
        save_backup(path, prior | targets)
        try:
            set_bindings(targets, False)
            if unmatched(targets, False):
                raise RuntimeError("Windows 回读发现部分网卡仍未关闭 IPv6。")
        except COMMAND_ERRORS as error:
            try:
                set_bindings(targets, True)
                if unmatched(targets, True):
                    raise RuntimeError("未完整恢复")
                save_backup(path, prior)
            except COMMAND_ERRORS as recovery:
                raise RuntimeError("IPv6 关闭未完成。已保留备份，请重新连接网卡并点击「恢复 IPv6」。") from recovery
            raise RuntimeError("IPv6 关闭未完成，已恢复本次改动。") from error
        return f"已关闭 {len(targets)} 个联网物理网卡的 IPv6。可随时恢复。"


def restore():
    path = backup_path()
    with mutation_lock(path):
        targets = read_backup(path)
        if not targets:
            return "暂无待恢复的 IPv6 备份。"
        set_bindings(targets, True)
        pending = unmatched(targets, True)
        save_backup(path, pending)
        if pending:
            raise RuntimeError("部分网卡尚未恢复。请重新连接网卡后再点击「恢复 IPv6」。")
        return f"已恢复 {len(targets)} 个物理网卡的 IPv6。"
