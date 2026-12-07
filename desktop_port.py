"""Set v2rayN's second port through its native settings dialog."""

import json
import subprocess
import time

import diagnostics
import oneclick


UI_SETTINGS = r"""
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class CCOptions {
    [StructLayout(LayoutKind.Sequential)] public struct Point { public int x, y; }
    [DllImport("user32.dll")] public static extern bool ScreenToClient(IntPtr hwnd, ref Point point);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr hwnd, uint msg, UIntPtr wparam, IntPtr lparam);
    public static bool Click(int handle, uint clientId, int x, int y) {
        IntPtr hwnd = new IntPtr(handle);
        uint owner;
        GetWindowThreadProcessId(hwnd, out owner);
        var point = new Point { x = x, y = y };
        if (owner != clientId || !ScreenToClient(hwnd, ref point) || point.x < 0 || point.y < 0 || point.x > 32767 || point.y > 32767) return false;
        IntPtr coordinates = new IntPtr((point.y << 16) | point.x);
        return PostMessage(hwnd, 0x200, UIntPtr.Zero, coordinates)
            && PostMessage(hwnd, 0x201, new UIntPtr(1), coordinates)
            && PostMessage(hwnd, 0x202, UIntPtr.Zero, coordinates);
    }
}
'@
$clientId = [int]$env:CC_PORT_PID
$root = [Windows.Automation.AutomationElement]::RootElement
$children = [Windows.Automation.TreeScope]::Children
$below = [Windows.Automation.TreeScope]::Descendants
$process = [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::ProcessIdProperty, $clientId)
function Find-Option($Element, [string]$Id) {
    if ($null -ne $Element) {
        return $Element.FindFirst($below, [Windows.Automation.PropertyCondition]::new([Windows.Automation.AutomationElement]::AutomationIdProperty, $Id))
    }
}
function Find-ConfigWindow {
    foreach ($window in $root.FindAll($children, $process)) {
        if ($null -ne (Find-Option $window 'togSecondLocalPortEnabled')) { return $window }
    }
}
function Find-MainWindow {
    foreach ($window in $root.FindAll($children, $process)) {
        if ($window.Current.Name -match '^v2rayn' -and -not $window.Current.IsOffscreen) {return $window}
    }
}
function Wait-Element([scriptblock]$Find) {
    for ($i=0; $i -lt 44; $i++) {
        $item = & $Find
        if ($null -ne $item) { return $item }
        Start-Sleep -Milliseconds 180
    }
}
function Invoke-Option($Element) {
    $pattern = $null
    if ($null -eq $Element -or -not $Element.Current.IsEnabled) { throw 'invoke-unavailable' }
    if ($Element.TryGetCurrentPattern([Windows.Automation.InvokePattern]::Pattern, [ref]$pattern)) {
        $pattern.Invoke()
        return
    }
    # Avalonia's menu items in these versions may expose only ScrollItemPattern.
    $bounds = $Element.Current.BoundingRectangle
    if ($Element.Current.IsOffscreen -or $bounds.IsEmpty -or $bounds.Width -lt 3 -or $bounds.Height -lt 3) {
        throw 'option-offscreen'
    }
    $parent = $Element
    while ($null -ne $parent -and $parent.Current.ProcessId -eq $clientId) {
        $handle = $parent.Current.NativeWindowHandle
        if ($handle -ne 0) { break }
        $parent = [Windows.Automation.TreeWalker]::RawViewWalker.GetParent($parent)
    }
    if (-not $handle -or -not [CCOptions]::Click($handle, $clientId, [int]($bounds.X+$bounds.Width/2), [int]($bounds.Y+$bounds.Height/2))) {
        throw 'option-click-unavailable'
    }
}
if ($null -ne (Find-ConfigWindow)) { Write-Output 'already-open'; exit 0 }
$main = Wait-Element { Find-MainWindow }
if ($null -eq $main) { Write-Output 'window-unavailable'; exit 0 }
$settings = Find-Option $main 'menuOptionSetting'
if ($null -eq $settings -or $settings.Current.IsOffscreen) {
    foreach ($element in $main.FindAll($below, [Windows.Automation.PropertyCondition]::new(
        [Windows.Automation.AutomationElement]::ControlTypeProperty, [Windows.Automation.ControlType]::MenuItem))) {
        if ($element.Current.Name -in @('设置','設定','Settings','Setting')) {
            $expand = $null
            if ($element.TryGetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$expand)) {
                if ($expand.Current.ExpandCollapseState -eq [Windows.Automation.ExpandCollapseState]::Collapsed) {$expand.Expand()}
            } else { Invoke-Option $element }
            break
        }
    }
    $settings = Wait-Element {
        foreach ($window in $root.FindAll($children, $process)) {
            $menu = Find-Option $window 'menuOptionSetting'
            if ($null -ne $menu -and -not $menu.Current.IsOffscreen) { return $menu }
        }
    }
}
if ($null -eq $settings) { Write-Output 'menu-unavailable'; exit 0 }
Invoke-Option $settings
$dialog = Wait-Element { Find-ConfigWindow }
if ($null -eq $dialog) { Write-Output 'dialog-unavailable'; exit 0 }
$saveAttempted = $false
try {
    $toggleControl = Find-Option $dialog 'togSecondLocalPortEnabled'
    $save = Find-Option $dialog 'btnSave'
    $pattern = $null
    if ($null -eq $save -or -not $toggleControl.TryGetCurrentPattern([Windows.Automation.TogglePattern]::Pattern, [ref]$pattern)) {
        throw 'toggle-unavailable'
    }
    $desired = if ($env:CC_PORT_ENABLE -eq '1') {[Windows.Automation.ToggleState]::On} else {[Windows.Automation.ToggleState]::Off}
    if ($pattern.Current.ToggleState -ne $desired) {
        $pattern.Toggle()
        Start-Sleep -Milliseconds 220
    }
    if ($pattern.Current.ToggleState -ne $desired) { throw 'toggle-unchanged' }
    $saveAttempted = $true
    Invoke-Option $save
    Write-Output 'save-requested'
} catch {
    if (-not $saveAttempted) { try { Invoke-Option (Find-Option $dialog 'btnCancel') } catch {} }
    Write-Output 'settings-unavailable'
}
"""


def set_second_port(exe, pid, enabled):
    # A second launch asks this same v2rayN instance to show its main window.
    visible = oneclick.powershell("[bool]((Get-Process -Id ([int]$env:CC_PORT_PID)).MainWindowHandle)",
                                 timeout=5, CC_PORT_PID=str(pid))
    if visible.casefold() != "true":
        subprocess.Popen([str(exe)], cwd=exe.parent, creationflags=oneclick.NO_WINDOW)
    try:
        outcome = oneclick.powershell(UI_SETTINGS, timeout=35, CC_PORT_PID=str(pid), CC_PORT_ENABLE="1" if enabled else "0")
    except (RuntimeError, subprocess.SubprocessError) as error:
        raise RuntimeError("无法操作 v2rayN 设置窗口。请打开客户端主窗口并确认权限。") from error
    if outcome == "already-open":
        raise RuntimeError("v2rayN 已打开参数设置。请先完成当前编辑并关闭设置窗口，再重试。")
    if outcome != "save-requested":
        raise RuntimeError("无法通过客户端保存第二端口。请确认 v2rayN 主窗口可用，再重试。")


def port_settings(path):
    data = diagnostics.read_json(path)
    inbound = data["Inbound"][0]
    base = inbound["LocalPort"]
    enabled = inbound.get("SecondLocalPortEnabled", False)
    if type(base) is not int or not 1024 <= base < 65535 or type(enabled) is not bool:
        raise ValueError("v2rayN 第二端口设置无法识别。")
    return base + 1, enabled


def wait_for_state(gui, runtime, enabled, port, fixed_route):
    until = time.monotonic() + 15
    last_error = None
    while time.monotonic() < until:
        try:
            if port_settings(gui) == (port, enabled):
                config = diagnostics.read_json(runtime)
                if not enabled:
                    if not any(item.get("tag") == "socks2" for item in config.get("inbounds", [])):
                        return ""
                else:
                    tag = diagnostics.fixed_route(config, diagnostics.package_domains())
                    if fixed_route is not None and diagnostics.route_identity(config, tag) != fixed_route:
                        raise ValueError("固定出站发生变化。")
                    address = diagnostics.strict_proxy_address(config, tag)
                    if address.rsplit(":", 1)[1] == str(port):
                        return address
        except (OSError, ValueError, TypeError, KeyError) as error:
            last_error = error
        time.sleep(.25)
    raise RuntimeError("运行配置未通过第二端口和固定出站核对。") from last_error


def change(exe, pid, *, restore=False):
    root = exe.parent
    gui = root / "guiConfigs" / "guiNConfig.json"
    runtime = root / "binConfigs" / "config.json"
    receipt = root / "agentroute" / "desktop-port-backup.json"
    port, current = port_settings(gui)
    saved = diagnostics.read_json(receipt) if receipt.is_file() else None
    if saved is not None and (not isinstance(saved, dict) or saved.get("enabled") is not False):
        raise ValueError("专用入口备份无法识别。")
    fixed_route = None
    created_backup = False
    if restore:
        if saved is None:
            raise ValueError("没有可恢复的专用入口备份。")
        desired = False
    else:
        if not diagnostics.active_rule_set(root):
            raise ValueError("请先下发并启用 AgentRoute 固定路由，再配置专用入口。")
        config = diagnostics.read_json(runtime)
        tag = diagnostics.fixed_route(config, diagnostics.package_domains())
        if not diagnostics.strict_desktop_route(config, tag):
            raise ValueError("专用入口的固定 TCP 和 UDP 阻断规则缺失。请重新下发到 v2rayN 后重试。")
        fixed_route, desired = diagnostics.route_identity(config, tag), True
        if current:
            address = wait_for_state(gui, runtime, True, port, fixed_route)
            return f"专用入口已经就绪。{address}"
        if saved is None:
            receipt.parent.mkdir(exist_ok=True)
            # Only retain the original toggle state. v2rayN persists all other settings.
            with receipt.open("x", encoding="utf-8") as file:
                json.dump({"enabled": current}, file)
            created_backup = True
    try:
        if current != desired:
            set_second_port(exe, pid, desired)
        address = wait_for_state(gui, runtime, desired, port, fixed_route)
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        if current == desired:
            raise
        try:
            if port_settings(gui)[1] != current:
                set_second_port(exe, pid, current)
            wait_for_state(gui, runtime, current, port, fixed_route)
        except (OSError, ValueError, RuntimeError, KeyError) as rollback:
            raise RuntimeError("入口核验失败，自动恢复未获确认。请在 v2rayN 检查第二端口设置，备份已保留。") from rollback
        if created_backup:
            receipt.unlink(missing_ok=True)
        raise RuntimeError(f"{error} 原第二端口设置已确认。") from error
    if restore:
        receipt.unlink()
        return "已恢复原第二端口设置。"
    return f"专用入口已启用并核验。{address}"
