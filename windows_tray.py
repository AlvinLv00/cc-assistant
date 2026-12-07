"""Windows notification area icon on the Tk event thread."""

import ctypes as c
from ctypes import wintypes as w
from collections import deque


WINDOW_CLASS = "CCAssistant.NotificationArea.355e3ba2"
ICON_EVENT, RESTORE = 0x8001, 0x8002
WNDPROC = c.WINFUNCTYPE(w.LPARAM, w.HWND, w.UINT, w.WPARAM, w.LPARAM)


class WindowClass(c.Structure):
    _fields_ = [("style", w.UINT), ("proc", WNDPROC), ("class_extra", c.c_int), ("window_extra", c.c_int),
                ("instance", w.HINSTANCE), ("icon", w.HICON), ("cursor", w.HANDLE), ("brush", w.HBRUSH),
                ("menu", w.LPCWSTR), ("name", w.LPCWSTR)]


class IconData(c.Structure):
    _fields_ = [("size", w.DWORD), ("window", w.HWND), ("identifier", w.UINT), ("flags", w.UINT),
                ("callback", w.UINT), ("icon", w.HICON), ("tip", w.WCHAR * 128), ("state", w.DWORD),
                ("mask", w.DWORD), ("info", w.WCHAR * 256), ("version", w.UINT), ("info_title", w.WCHAR * 64),
                ("info_flags", w.DWORD), ("guid", c.c_byte * 16), ("balloon_icon", w.HICON)]


def bind(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


user = c.WinDLL("user32", use_last_error=True)
notify_icon = bind(c.WinDLL("shell32"), "Shell_NotifyIconW", w.BOOL, w.DWORD, c.POINTER(IconData))
instance_handle = bind(c.WinDLL("kernel32"), "GetModuleHandleW", w.HMODULE, w.LPCWSTR)
register_class = bind(user, "RegisterClassW", w.ATOM, c.POINTER(WindowClass))
unregister_class = bind(user, "UnregisterClassW", w.BOOL, w.LPCWSTR, w.HINSTANCE)
create_window = bind(user, "CreateWindowExW", w.HWND, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD,
                     c.c_int, c.c_int, c.c_int, c.c_int, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID)
destroy_window = bind(user, "DestroyWindow", w.BOOL, w.HWND)
default_window_proc = bind(user, "DefWindowProcW", w.LPARAM, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
register_message = bind(user, "RegisterWindowMessageW", w.UINT, w.LPCWSTR)
load_image = bind(user, "LoadImageW", w.HANDLE, w.HINSTANCE, w.LPCWSTR, w.UINT, c.c_int, c.c_int, w.UINT)
destroy_icon = bind(user, "DestroyIcon", w.BOOL, w.HICON)
system_metric = bind(user, "GetSystemMetrics", c.c_int, c.c_int)
find_window = bind(user, "FindWindowW", w.HWND, w.LPCWSTR, w.LPCWSTR)
post_message = bind(user, "PostMessageW", w.BOOL, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
foreground = bind(user, "SetForegroundWindow", w.BOOL, w.HWND)
allow_foreground = bind(user, "AllowSetForegroundWindow", w.BOOL, w.DWORD)
window_process = bind(user, "GetWindowThreadProcessId", w.DWORD, w.HWND, c.POINTER(w.DWORD))
popup_menu = bind(user, "CreatePopupMenu", w.HMENU)
append_menu = bind(user, "AppendMenuW", w.BOOL, w.HMENU, w.UINT, c.c_size_t, w.LPCWSTR)
destroy_menu = bind(user, "DestroyMenu", w.BOOL, w.HMENU)
cursor_position = bind(user, "GetCursorPos", w.BOOL, c.POINTER(w.POINT))
track_menu = bind(user, "TrackPopupMenu", w.UINT, w.HMENU, w.UINT, c.c_int, c.c_int, c.c_int, w.HWND, w.LPVOID)


def restore_existing():
    window = find_window(WINDOW_CLASS, None)
    if not window:
        return False
    pid = w.DWORD()
    window_process(window, c.byref(pid))
    if pid.value:
        allow_foreground(pid.value)
    return bool(post_message(window, RESTORE, 0, 0))


class WindowsTray:
    def __init__(self, app, icon_path, restore, exit_app, release_and_exit, has_exit_protection):
        self.app, self.restore, self.exit_app = app, restore, exit_app
        self.release_and_exit = release_and_exit
        self.has_exit_protection = has_exit_protection
        self.instance = instance_handle(None)
        self.proc = WNDPROC(self.dispatch)
        self.restart = register_message("TaskbarCreated")
        self.visible = self.version4 = False
        self.events = deque()
        self.poll_id = None
        self.data = IconData(size=c.sizeof(IconData), identifier=1, flags=0x87, callback=ICON_EVENT,
                             tip="CC Assistant", version=4)
        if not register_class(c.byref(WindowClass(proc=self.proc, instance=self.instance, name=WINDOW_CLASS))):
            raise c.WinError(c.get_last_error())
        self.data.window = create_window(0, WINDOW_CLASS, "", 0x80000000, 0, 0, 0, 0,
                                         None, None, self.instance, None)
        self.data.icon = load_image(None, str(icon_path), 1, system_metric(49), system_metric(50), 0x10)
        if not self.data.window or not self.data.icon:
            self.close()
            raise OSError("无法创建 Windows 托盘图标。")
        self.poll_id = self.app.after(60, self.poll)

    def show(self):
        if not self.visible:
            if not notify_icon(0, c.byref(self.data)):
                raise OSError("Windows 通知区域暂不可用。")
            self.visible = True
            self.version4 = bool(notify_icon(4, c.byref(self.data)))

    def hide(self):
        if self.visible:
            notify_icon(2, c.byref(self.data))
            self.visible = False

    def close(self):
        if self.poll_id is not None:
            self.app.after_cancel(self.poll_id)
            self.poll_id = None
        self.hide()
        if self.data.window:
            destroy_window(self.data.window)
            self.data.window = None
        if self.data.icon:
            destroy_icon(self.data.icon)
            self.data.icon = None
        unregister_class(WINDOW_CLASS, self.instance)

    def dispatch(self, window, message, wparam, lparam):
        # Windows can call this inside Tcl's message pump. Defer Tk calls to a Tk timer.
        if message == RESTORE:
            self.events.append(self.restore)
            return 0
        if message == self.restart and self.visible:
            self.events.append(self.reinstall)
            return 0
        if message == ICON_EVENT and self.visible:
            event = lparam & 0xffff
            if event in (0x202, 0x400, 0x401):
                self.events.append(self.restore)
            elif event == (0x7b if self.version4 else 0x205):
                self.events.append(self.menu)
            return 0
        return default_window_proc(window, message, wparam, lparam)

    def poll(self):
        self.poll_id = None
        while self.data.window and self.events:
            self.events.popleft()()
        if self.data.window:
            self.poll_id = self.app.after(60, self.poll)

    def reinstall(self):
        if self.visible:
            self.visible = False
            try:
                self.show()
            except OSError:
                self.restore()

    def menu(self):
        if not self.visible:
            return
        menu = popup_menu()
        if not menu:
            return
        protected = self.has_exit_protection()
        try:
            append_menu(menu, 0, 1, "打开 CC Assistant")
            append_menu(menu, 0, 2, "保留防护并退出" if protected else "退出")
            if protected:
                append_menu(menu, 0, 3, "解除全机防护并退出")
            point = w.POINT()
            cursor_position(c.byref(point))
            foreground(self.data.window)
            action = track_menu(menu, 0x182, point.x, point.y, 0, self.data.window, None)
            post_message(self.data.window, 0, 0, 0)
        finally:
            destroy_menu(menu)
        if action == 1:
            self.restore()
        elif action == 2:
            self.exit_app()
        elif action == 3 and protected:
            self.release_and_exit()
        else:
            notify_icon(3, c.byref(self.data))
