"""Network repair controls scoped to Microsoft Store."""

import os
import tkinter as tk
from tkinter import messagebox, ttk

import dashboard_theme as theme


class StoreRepair:
    def __init__(self, panel, change, refresh):
        self.window = tk.Toplevel(panel.app, bg=theme.PAPER, padx=16, pady=14)
        self.window.title("Microsoft Store 网络修复")
        self.window.transient(panel.app)
        self.window.resizable(False, False)
        self.window.bind("<Escape>", lambda _: self.window.destroy())
        self.exempt = None
        self.checking = True
        self.change = change

        panel.heading(self.window, "windows", "Microsoft Store 网络修复")
        panel.label(self.window, "商店通过本机代理联网时，需要 Windows 允许它访问回环地址。",
                    background=theme.PAPER, color=theme.MUTED, wraplength=475).pack(fill="x")
        status_row = tk.Frame(self.window, bg=theme.PAPER)
        status_row.pack(fill="x", pady=(10, 8))
        panel.label(status_row, "回环权限", background=theme.PAPER).pack(side="left", padx=(0, 8))
        self.pill = theme.Pill(status_row)
        self.pill.pack(side="left")
        actions = tk.Frame(self.window, bg=theme.PAPER)
        actions.pack(fill="x")
        self.enable = ttk.Button(actions, text="修复商店联网", style="Primary.TButton",
                                 command=lambda: self.request_change(True))
        self.remove = ttk.Button(actions, text="移除豁免", command=lambda: self.request_change(False))
        self.recheck = ttk.Button(actions, text="重新检查", command=refresh)
        self.open = ttk.Button(actions, text="打开商店", command=lambda: os.startfile("ms-windows-store:"))
        for button in (self.enable, self.remove, self.recheck, self.open):
            button.pack(side="left", padx=(0, 6))
        self.info = panel.label(self.window, background=theme.PAPER, color=theme.MUTED, wraplength=475)
        self.info.pack(fill="x", pady=(8, 0))
        self.set_busy(True)

    def set_busy(self, busy):
        busy = busy or self.checking
        for button, ready in ((self.enable, self.exempt is False), (self.remove, self.exempt is True),
                              (self.recheck, True), (self.open, self.exempt is not None)):
            button.state(["!disabled"] if ready and not busy else ["disabled"])

    def request_change(self, enable):
        message = ("允许 Microsoft Store 访问本机回环地址。Windows 会要求管理员授权。" if enable else
                   "移除 Microsoft Store 的回环豁免。使用本机代理时，商店可能无法连接。")
        if messagebox.askyesno(self.window.title(), message, parent=self.window):
            self.change(enable)

    def display(self, exempt, error, *, busy):
        self.checking = False
        self.exempt = exempt
        if error:
            self.pill.set("未核验", "warn")
            self.info.configure(text=error)
        elif exempt is None:
            self.pill.set("未安装商店", "quiet")
        elif exempt:
            self.pill.set("已允许回环", "good")
        else:
            self.pill.set("待配置", "warn")
        self.set_busy(busy)
