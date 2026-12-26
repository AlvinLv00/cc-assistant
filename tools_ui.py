"""Shared official download catalog and residential setup form."""

from queue import Empty, Queue
import sqlite3
import subprocess
from threading import Thread
import tkinter as tk
from tkinter import ttk
import webbrowser

import dashboard_theme as theme
import residential
import tools_catalog


def residential_settings(parent, open_form, *, native=False):
    pane = tk.Frame(parent, bg=theme.PAPER)
    ttk.Label(pane, text="家宽出口设置", font=(theme.FONT[0], 15, "bold")).pack(anchor="w")
    detail = ("配置独立住宅 SOCKS5，或使用当前 v2rayN 线路作前置。" if native
              else "填写住宅 SOCKS5 地址和端口，生成客户端导入链接。")
    hint = ttk.Label(pane, text=detail, foreground=theme.MUTED, wraplength=200, justify="left")
    hint.pack(fill="x", pady=(5, 8))
    pane.bind("<Configure>", lambda e: hint.configure(wraplength=max(100, e.width - 4)))
    ttk.Button(pane, text="配置家宽出口", command=open_form, style="CatalogLink.TButton").pack(anchor="w")
    return pane


def catalog(parent):
    box = tk.Frame(parent, bg=theme.PAPER, padx=18, pady=14)
    box.pack(fill="x")
    toolbar = tk.Frame(box, bg=theme.PAPER)
    toolbar.pack(fill="x")
    ttk.Label(toolbar, text="工具目录", font=(theme.FONT[0], 17, "bold")).pack(side="left")
    platform = tk.StringVar(master=parent, value=tools_catalog.current_platform())
    chooser = ttk.Combobox(toolbar, values=tools_catalog.PLATFORMS, textvariable=platform,
                          state="readonly", width=10)
    chooser.pack(side="right")
    ttk.Label(toolbar, text="下载平台", foreground=theme.MUTED).pack(side="right", padx=8)
    groups = tk.Frame(box, bg=theme.PAPER)
    groups.pack(fill="x", pady=(10, 0))
    group = tk.StringVar(master=parent, value="Agent 工具")
    body = tk.Frame(box, bg=theme.PAPER)
    body.pack(fill="x")
    icons = {}

    def copy(command, button):
        try:
            parent.clipboard_clear()
            parent.clipboard_append(command)
            button.configure(text="已复制")
        except tk.TclError:
            button.configure(text="重试复制")

    def render(_=None):
        for child in body.winfo_children():
            child.destroy()
        system = platform.get()
        for tool in tools_catalog.GROUPS[group.get()]:
            tk.Frame(body, bg=theme.LINE, height=1).pack(fill="x")
            row = tk.Frame(body, bg=theme.PAPER, pady=7)
            row.pack(fill="x")
            row.columnconfigure(1, weight=1)
            if tool.name not in icons:
                icon_path = theme.ASSETS / "tool-icons" / (tools_catalog.ICON_FILES[tool.name] + ".png")
                icons[tool.name] = tk.PhotoImage(master=parent, file=icon_path)
            ttk.Label(row, image=icons[tool.name]).grid(row=0, column=0, rowspan=2, padx=(0, 12))
            heading = tk.Frame(row, bg=theme.PAPER)
            heading.grid(row=0, column=1, sticky="ew")
            heading.columnconfigure(1, weight=1)
            ttk.Label(heading, text=tool.name, font=(theme.FONT[0], 13, "bold")).grid(row=0, column=0, sticky="w")
            package = ttk.Label(heading, text=tool.packages.get(system, tools_catalog.PACKAGES[system]),
                                foreground=theme.MUTED, font=(theme.FONT[0], 9), width=1, wraplength=180)
            package.grid(row=0, column=1, sticky="ew", padx=(10, 0))
            desc = ttk.Label(row, text=tool.description, foreground=theme.MUTED, justify="left", width=1, wraplength=300)
            desc.grid(row=1, column=1, sticky="ew")
            for label in (desc, package):
                label.bind("<Configure>", lambda e: e.widget.configure(wraplength=max(40, e.width - 4)))
            if command := tool.commands.get(system):
                button = ttk.Button(row, text="复制安装命令", style="CatalogSecondary.TButton")
                button.configure(command=lambda cmd=command, btn=button: copy(cmd, btn))
                button.grid(row=0, column=2, rowspan=2, padx=(4, 8))
            ttk.Button(row, text="官方下载 ↗", style="CatalogLink.TButton",
                       command=lambda url=tool.url: webbrowser.open(url)).grid(row=0, column=3, rowspan=2)

    for label in tools_catalog.GROUPS:
        ttk.Radiobutton(groups, text=label, variable=group, value=label,
                        command=render, style="ToolGroup.TRadiobutton").pack(side="left", padx=(0, 10))
    chooser.bind("<<ComboboxSelected>>", render)
    render()


def residential_form(parent, add_profile, lookup_profile=None, is_busy=None):
    dialog = tk.Toplevel(parent, bg=theme.BG)
    dialog.title("配置家宽出口")
    dialog.transient(parent.winfo_toplevel())
    card = theme.Card(dialog)
    card.pack(fill="both", expand=True, padx=12, pady=12)
    box = card.body
    box.columnconfigure(1, weight=1)
    ttk.Label(box, text="SOCKS5 服务器", font=(theme.FONT[0], 14, "bold")).grid(
        row=0, column=0, columnspan=2, sticky="w", pady=(0, 6))
    fields = {"address": "住宅 IP 或服务器域名", "port": "端口", "user": "用户名（按需）",
              "password": "密码（按需）", "name": "节点名称（可空）"}
    inputs = {}
    for row, (key, label) in enumerate(fields.items(), 1):
        ttk.Label(box, text=label).grid(row=row, column=0, sticky="w", padx=(0, 12), pady=3)
        entry = ttk.Entry(box, width=28, show="*" if key == "password" else "")
        entry.grid(row=row, column=1, sticky="ew", pady=3)
        inputs[key] = entry

    mode = tk.StringVar(master=dialog, value="single")
    ttk.Label(box, text="需要认证时填写用户名和密码，免认证时两项留空。", wraplength=375).grid(
        row=6, column=0, columnspan=2, sticky="ew", pady=(4, 6))
    if add_profile:
        choices = ttk.Frame(box)
        choices.grid(row=7, column=0, columnspan=2, sticky="ew", pady=(5, 5))
        ttk.Label(choices, text="接入方式", font=(theme.FONT[0], 11, "bold")).pack(anchor="w", pady=(0, 3))
        options = (
            ("single", "独立 SOCKS5", "本机直接连接住宅出口，只新增一个节点。"),
            ("subscription", "订阅分组前置", "引用当前活动单节点，只新增一个住宅节点。"),
            ("chain", "用当前 v2rayN 线路作前置", "复制当前线路的成员，保存为独立代理链。"),
        )
        for value, label, description in options:
            ttk.Radiobutton(choices, text=label, variable=mode, value=value).pack(anchor="w")
            ttk.Label(choices, text=description, wraplength=355).pack(anchor="w", padx=(20, 0), pady=(0, 5))
    feedback = ttk.Label(box, wraplength=375)
    feedback.grid(row=9, column=0, columnspan=2, sticky="ew", pady=4)
    buttons = ttk.Frame(box)
    buttons.grid(row=8, column=0, columnspan=2, sticky="ew")
    copy_status = ttk.Label(box, wraplength=375)
    copy_status.grid(row=10, column=0, columnspan=2, sticky="ew", pady=(5, 0))
    last_copied = None
    add_button = None

    def get_data():
        return {**{key: value.get() for key, value in inputs.items()}, "mode": mode.get()}

    def finish_copy(link, matches, verified=True):
        nonlocal last_copied
        if matches:
            if last_copied == link:
                try:
                    if dialog.clipboard_get() == link:
                        dialog.clipboard_clear()
                except tk.TclError:
                    pass
                last_copied = None
            copy_status.configure(text=f"本次未复制，避免重复导入。{residential.existing_message(matches)}")
            return
        try:
            dialog.clipboard_clear()
            dialog.clipboard_append(link)
        except tk.TclError:
            copy_status.configure(text="暂时无法写入剪贴板，请再试一次。")
            return
        last_copied = link
        note = "" if verified else "当前无法核对已有节点，请确认后仅导入一次。"
        copy_status.configure(text=f"已复制独立节点链接。请在 v2rayN 从剪贴板导入。{note}")

    def copy_link():
        if is_busy and is_busy():
            copy_status.configure(text="请等添加操作完成，再核对是否需要复制。")
            return
        try:
            spec = residential.validate(get_data())
            link = residential.share_link(spec)
        except ValueError as error:
            copy_status.configure(text=str(error))
            return
        if lookup_profile is None:
            finish_copy(link, [])
            return
        copy_status.configure(text="正在核对 v2rayN 中是否已有该节点。")
        copy_button.state(["disabled"])
        if add_button is not None:
            add_button.state(["disabled"])
        outcome = Queue()

        def check():
            try:
                outcome.put(lookup_profile(spec))
            except (OSError, ValueError, RuntimeError, sqlite3.Error, subprocess.SubprocessError):
                outcome.put(None)

        def receive():
            try:
                matches = outcome.get_nowait()
            except Empty:
                dialog.after(80, receive)
                return
            copy_button.state(["!disabled"])
            if add_button is not None:
                add_button.state(["!disabled"])
            if is_busy and is_busy():
                copy_status.configure(text="有添加操作正在进行，请完成后再核对。")
            else:
                finish_copy(link, matches, verified=matches is not None)

        Thread(target=check, daemon=True).start()
        dialog.after(80, receive)

    def apply():
        try:
            spec = residential.validate(get_data())
        except ValueError as error:
            feedback.configure(text=str(error))
            return
        add_profile(spec, feedback)

    if add_profile:
        import assistant_dialogs
        ttk.Button(box, text="家宽档案", command=lambda: assistant_dialogs.profiles(
            dialog, inputs, mode, get_data)).grid(row=0, column=1, sticky="e")
        add_button = ttk.Button(buttons, text="检测并添加到 v2rayN", command=apply, style="Primary.TButton")
        add_button.pack(anchor="w", pady=(3, 0))
        ttk.Label(buttons, text="连通性通过后才写入节点。").pack(anchor="w", pady=(2, 7))
    copy_button = ttk.Button(buttons, text="复制独立 SOCKS5 链接", command=copy_link)
    copy_button.pack(anchor="w")
    ttk.Label(buttons, text="复制后自行在客户端导入，适合独立节点。").pack(anchor="w", pady=(2, 0))
    dialog.bind("<Escape>", lambda _: dialog.destroy())
    inputs["address"].focus_set()
