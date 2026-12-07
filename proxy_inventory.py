"""Identify running Windows proxy clients without reading their credentials."""

import json

import oneclick


CLIENTS = {
    "v2rayN": ("v2rayn",),
    "Clash Verge Rev / Verge": ("clash-verge", "clash verge", "clash-verge-service"),
    "Clash Party / Mihomo Party": ("clash party", "mihomo party", "clash-party", "mihomo-party"),
    "Clash for Windows": ("clash for windows",),
    "FlClash": ("flclash",),
    "GUI.for.Clash": ("gui.for.clash", "gui-for-clash"),
    "Clash Mi": ("clashmi", "clash mi"),
    "Hiddify": ("hiddify", "hiddify-next", "hiddify next"),
    "NekoRay / Throne": ("nekoray", "throne"),
    "Clash / Mihomo 内核": ("clash", "clash-meta", "mihomo", "verge-mihomo", "clash-win64", "mihomo-windows-amd64"),
    "sing-box 内核": ("sing-box",),
}


def identify(processes):
    names = {name.casefold().removesuffix(".exe") for name in processes if isinstance(name, str)}
    return [client for client, aliases in CLIENTS.items() if names.intersection(aliases)]


def running_clients():
    output = oneclick.powershell(
        "$session = [Diagnostics.Process]::GetCurrentProcess().SessionId; "
        "ConvertTo-Json -Compress -InputObject @(Get-Process | Where-Object SessionId -eq $session | "
        "Select-Object -ExpandProperty ProcessName)", timeout=8,
    )
    running = identify(json.loads(output))
    note = "仅显示当前 Windows 会话的进程。Quantumult X 属 Apple 平台。"
    if not running:
        return "未发现", f"未发现支持识别的代理进程。{note}", "quiet"
    return "已检测", "、".join(running) + "。" + note, "good"
