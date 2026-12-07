"""Inspect and adjust the loopback exception for Microsoft Store only."""

import os
from pathlib import Path
import re
import subprocess

import oneclick


PACKAGE = "Microsoft.WindowsStore_8wekyb3d8bbwe"
PACKAGE_QUERY = "(Get-AppxPackage -Name 'Microsoft.WindowsStore').PackageFamilyName"


def installed():
    return PACKAGE.casefold() in oneclick.powershell(PACKAGE_QUERY, timeout=12).casefold().splitlines()


def command(*flags):
    tool = Path(os.environ["SystemRoot"]) / "System32" / "CheckNetIsolation.exe"
    result = subprocess.run([str(tool), "LoopbackExempt", *flags], capture_output=True, timeout=15,
                            creationflags=oneclick.NO_WINDOW)
    if result.returncode:
        raise RuntimeError(f"Windows 回环设置操作失败（{result.returncode}）。")
    return result.stdout


def is_exempt():
    report = command("-s").replace(b"\0", b"").lower()
    exact = rb"(?<![a-z0-9_.-])" + re.escape(PACKAGE.lower().encode("ascii")) + rb"(?![a-z0-9_.-])"
    return re.search(exact, report) is not None


def status():
    return is_exempt() if installed() else None


def change(enable):
    if not installed():
        raise ValueError("当前 Windows 用户未安装 Microsoft Store。")
    if is_exempt() != enable:
        command("-a" if enable else "-d", f"-n={PACKAGE}")
    if is_exempt() != enable:
        raise RuntimeError("Windows 回环豁免状态未通过核验。")
    return "已允许 Microsoft Store 访问回环地址。请关闭并重开商店测试。" if enable else "已移除 Microsoft Store 的回环豁免。"
