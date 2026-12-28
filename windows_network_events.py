"""Coalesce IP-interface notifications. The native callback never calls Tk."""
import ctypes
from threading import Lock
from time import monotonic


class InterfaceChanges:
    def __init__(self):
        self.lock = Lock()
        self.changed_at = None
        self.woke = self.last_resume = False
        self.power_handle = ctypes.c_void_p()
        self.handle = ctypes.c_void_p()

    def changed(self, *_):
        with self.lock:
            self.changed_at = monotonic()

    def power_event(self, context, kind, setting):
        if kind in (7, 18):  # PBT_APMRESUMESUSPEND / PBT_APMRESUMEAUTOMATIC
            with self.lock:
                self.woke = True
                self.changed_at = monotonic()
        return 0

    def ready(self, now):
        with self.lock:
            if self.changed_at is None or now - self.changed_at < 2:
                return False
            self.changed_at = None
            self.last_resume, self.woke = self.woke, False
            return True

    def start(self):
        api = ctypes.WinDLL("iphlpapi")
        callback = ctypes.WINFUNCTYPE(None, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int)
        self.callback = callback(self.changed)
        api.NotifyIpInterfaceChange.argtypes = [ctypes.c_ushort, callback, ctypes.c_void_p,
                                                ctypes.c_ubyte, ctypes.POINTER(ctypes.c_void_p)]
        api.CancelMibChangeNotify2.argtypes = [ctypes.c_void_p]
        self.api = api
        error = api.NotifyIpInterfaceChange(0, self.callback, None, False, ctypes.byref(self.handle))
        if error:
            raise ctypes.WinError(error)

        # Optional on older Windows builds. Polling remains the fallback.
        try:
            self.power = ctypes.WinDLL("PowrProf")
            routine = ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.c_void_p)

            class Parameters(ctypes.Structure):
                _fields_ = [("callback", routine), ("context", ctypes.c_void_p)]

            self.subscription = Parameters(routine(self.power_event), None)
            register = self.power.PowerRegisterSuspendResumeNotification
            register.argtypes = [ctypes.c_ulong, ctypes.POINTER(Parameters), ctypes.POINTER(ctypes.c_void_p)]
            self.power.PowerUnregisterSuspendResumeNotification.argtypes = [ctypes.c_void_p]
            if register(2, ctypes.byref(self.subscription), ctypes.byref(self.power_handle)):
                self.power_handle = ctypes.c_void_p()
        except (OSError, AttributeError):
            pass

    def close(self):
        if self.power_handle.value:
            if not self.power.PowerUnregisterSuspendResumeNotification(self.power_handle):
                self.power_handle = ctypes.c_void_p()
        if self.handle.value:
            error = self.api.CancelMibChangeNotify2(self.handle)
            if not error:
                self.handle = ctypes.c_void_p()

