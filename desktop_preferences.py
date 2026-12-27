"""Per-user logon registration and deduplicated check notifications."""

import ctypes
import hashlib
from ctypes import wintypes
from pathlib import Path
import subprocess
import sys
import winreg

import oneclick


RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
APPROVAL = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
PREFS = r"Software\CC Assistant"
START_VALUE = "CC Assistant"


def startup_command():
    exe = Path(sys.executable).resolve()
    if oneclick.FROZEN:
        stable = exe.with_name("CC Assistant.exe")
        # Prefer this release's stable alias so updating the EXE preserves logon startup.
        if stable != exe and stable.is_file() and not stable.is_symlink():
            # filecmp caches equal-size results by timestamp, including stale matches.
            try:
                with stable.open("rb") as alias, exe.open("rb") as running:
                    if hashlib.file_digest(alias, "sha256").digest() == hashlib.file_digest(running, "sha256").digest():
                        exe = stable
            except OSError:
                pass  # Keep the running executable if the alias is being replaced.
        command = [str(exe), "--startup"]
    else:
        pythonw = exe.with_name("pythonw.exe")
        command = [str(pythonw if pythonw.is_file() else exe), str(oneclick.HERE / "assistant_exe.py"), "--startup"]
    return subprocess.list2cmdline(command)


def get_value(path, name, default=None):
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except FileNotFoundError:
        return default


def startup_enabled():
    return bool(get_value(RUN, START_VALUE))


def startup_allowed():
    approval = get_value(APPROVAL, START_VALUE)
    return not isinstance(approval, bytes) or not approval or not approval[0] & 1


def set_startup(enable):
    if enable:
        command = startup_command()
        if len(command) > 260:
            raise ValueError("启动命令路径过长，请把 EXE 放到路径较短的文件夹。")
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN) as key:
            winreg.SetValueEx(key, START_VALUE, 0, winreg.REG_SZ, command)
    else:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, START_VALUE)
        except FileNotFoundError:
            pass
    if startup_enabled() != enable:
        raise RuntimeError("Windows 开机启动设置未通过回读。")


def notifications_enabled():
    return get_value(PREFS, "Notifications", 1) == 1


def set_notifications(enable):
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, PREFS) as key:
        winreg.SetValueEx(key, "Notifications", 0, winreg.REG_DWORD, int(enable))


class NotificationGate:
    def __init__(self):
        self.counts = {}
        self.active = set()

    def update(self, key, issue, threshold=1):
        if not issue:
            self.counts.pop(key, None)
            self.active.discard(key)
            return False
        self.counts[key] = min(threshold, self.counts.get(key, 0) + 1)
        if key in self.active or self.counts[key] < threshold:
            return False
        self.active.add(key)
        return True


def claim_app_window(title):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    mutex = kernel.CreateMutexW
    mutex.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    mutex.restype = wintypes.HANDLE
    handle = mutex(None, False, r"Local\CCAssistant.Window.355e3ba2")
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    if ctypes.get_last_error() == 183:
        from windows_tray import restore_existing

        if restore_existing():
            release_app_window(handle)
            return None
        user = ctypes.WinDLL("user32", use_last_error=True)
        find = user.FindWindowW
        find.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        find.restype = wintypes.HWND
        window = find(None, title)
        if window:
            user.ShowWindowAsync.argtypes = [wintypes.HWND, ctypes.c_int]
            user.SetForegroundWindow.argtypes = [wintypes.HWND]
            user.ShowWindowAsync(window, 9)
            user.SetForegroundWindow(window)
        release_app_window(handle)
        return None
    return handle


def release_app_window(handle):
    close = ctypes.windll.kernel32.CloseHandle
    close.argtypes = [wintypes.HANDLE]
    close(handle)
