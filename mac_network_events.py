"""Observe configd and powerd changes while the Tk window is open."""

import ctypes


class MacNetworkEvents:
    NAMES = ((b"com.apple.system.config.network_change", "网络路径变化"),
             (b"com.apple.powermanagement.systempowerstate", "休眠／唤醒"),
             (b"com.apple.powermanagement.lastwaketime", "系统唤醒"))

    def __init__(self, root, on_change, on_failure, library=None):
        self.root = root
        self.on_change = on_change
        self.on_failure = on_failure
        self.library = library or ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        self.tokens = {}
        self.poll_id = self.refresh_id = None
        self.reasons = set()
        try:
            for name, label in self.NAMES:
                token = ctypes.c_int()
                if self.library.notify_register_check(name, ctypes.byref(token)):
                    raise OSError("系统通知注册失败")
                self.tokens[token.value] = label
                # notify_check reports the first check as changed for a new token.
                if self.library.notify_check(token.value, ctypes.byref(ctypes.c_int())):
                    raise OSError("系统通知读取失败")
            self.poll_id = root.after(750, self.poll)
        except (OSError, AttributeError):
            self.close()
            raise

    def poll(self):
        self.poll_id = None
        changed = ctypes.c_int()
        for token, label in self.tokens.items():
            if self.library.notify_check(token, ctypes.byref(changed)):
                self.close()
                self.on_failure()
                return
            if changed.value:
                self.reasons.add(label)
                if self.refresh_id is not None:
                    self.root.after_cancel(self.refresh_id)
                self.refresh_id = self.root.after(2000, self.deliver)
        self.poll_id = self.root.after(750, self.poll)

    def deliver(self):
        self.refresh_id = None
        reason = "、".join(sorted(self.reasons))
        self.reasons.clear()
        self.on_change(reason)

    def close(self):
        for callback in (self.poll_id, self.refresh_id):
            if callback is not None:
                self.root.after_cancel(callback)
        self.poll_id = self.refresh_id = None
        for token in self.tokens:
            self.library.notify_cancel(token)
        self.tokens.clear()
        self.reasons.clear()
