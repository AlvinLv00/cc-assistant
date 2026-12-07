"""Shared local route deployment dialog."""

from pathlib import Path
import tkinter as tk
from tkinter import filedialog, ttk

import dashboard_theme as theme
import proxy_profiles


def open_dialog(parent, *, v2ray_apply=None, v2ray_ready=False):
    dialog = tk.Toplevel(parent, bg=theme.BG)
    dialog.title("下发 AgentRoute")
    dialog.transient(parent.winfo_toplevel())
    card = theme.Card(dialog)
    card.pack(fill="both", expand=True, padx=12, pady=12)
    body = card.body
    body.columnconfigure(1, weight=1)
    kinds = (("v2rayN",) if v2ray_apply else ()) + proxy_profiles.FORMATS
    selected = tk.StringVar(master=dialog, value=kinds[0])
    file = tk.StringVar(master=dialog)
    target = tk.StringVar(master=dialog)
    widgets = []
    ttk.Label(body, text="代理或配置格式").grid(row=0, column=0, sticky="w", padx=(0, 10), pady=5)
    choose_kind = ttk.Combobox(body, textvariable=selected, values=kinds, state="readonly", width=26)
    choose_kind.grid(row=0, column=1, sticky="ew", pady=5)
    for row, name in ((1, "本地配置"), (2, "固定出口节点")):
        widget = ttk.Label(body, text=name)
        widget.grid(row=row, column=0, sticky="w", pady=5)
        widgets.append(widget)
    file_button = ttk.Button(body, textvariable=file, width=34)
    file_button.grid(row=1, column=1, sticky="ew", pady=5)
    pick_target = ttk.Combobox(body, textvariable=target, state="readonly", width=26)
    pick_target.grid(row=2, column=1, sticky="ew", pady=5)
    widgets += [file_button, pick_target]
    status = ttk.Label(body, wraplength=410, justify="left")
    status.grid(row=3, column=0, columnspan=2, sticky="ew", pady=8)
    actions = ttk.Frame(body)
    actions.grid(row=4, column=0, columnspan=2, sticky="ew")
    profile = None

    def show(message):
        status.configure(text=message)

    def choose_file():
        nonlocal profile
        kind = selected.get()
        filters = (("Clash YAML", "*.yaml *.yml"),) if kind == proxy_profiles.FORMATS[0] else (("JSON 配置", "*.json"),)
        filename = filedialog.askopenfilename(parent=dialog, filetypes=filters)
        if not filename:
            return
        path = Path(filename)
        try:
            _, _, data = proxy_profiles.read_profile(path, kind)
            targets = proxy_profiles.fixed_targets(data, kind)
            message = proxy_profiles.verify(path, kind)
        except (OSError, ValueError, TypeError, KeyError) as error:
            show(str(error))
            return
        profile = path
        file.set(path.name)
        pick_target.configure(values=targets)
        target.set(targets[0] if len(targets) == 1 else "")
        show(message if targets else f"{message} 未发现可绑定的固定节点。")

    def run(action):
        if selected.get() == "v2rayN":
            if action == "apply" and v2ray_ready:
                dialog.destroy()
                v2ray_apply()
            return
        if profile is None:
            show("请先选择客户端正在使用的本地配置文件。")
            return
        try:
            if action == "apply":
                message = proxy_profiles.apply(profile, selected.get(), target.get())
            elif action == "verify":
                message = proxy_profiles.verify(profile, selected.get())
            else:
                message = proxy_profiles.rollback(profile)
        except (OSError, ValueError, TypeError, KeyError) as error:
            message = str(error)
        show(message)

    apply = ttk.Button(actions, text="下发规则", style="Primary.TButton", command=lambda: run("apply"))
    apply.pack(side="left", padx=(0, 7))
    verify = ttk.Button(actions, text="核对文件", command=lambda: run("verify"))
    verify.pack(side="left", padx=(0, 7))
    restore = ttk.Button(actions, text="回滚文件", command=lambda: run("rollback"))
    restore.pack(side="left")
    ttk.Button(actions, text="关闭", command=dialog.destroy).pack(side="right")
    file_button.configure(command=choose_file)

    def change_kind(_=None):
        nonlocal profile
        profile = None
        file.set("选择配置文件…")
        pick_target.configure(values=())
        target.set("")
        native = selected.get() == "v2rayN"
        for widget in widgets:
            widget.grid_remove() if native else widget.grid()
        for button in (verify, restore):
            button.configure(state="disabled" if native else "normal")
        apply.configure(state="disabled" if native and not v2ray_ready else "normal")
        if native:
            show("使用当前 v2rayN 线路，备份、下发、重载并核验。" if v2ray_ready else
                 "等待受支持版本的 v2rayN 和活动线路就绪。")
        else:
            show("选择本地配置与固定节点。修改后，在代理客户端重载该配置。")

    choose_kind.bind("<<ComboboxSelected>>", change_kind)
    dialog.bind("<Escape>", lambda _: dialog.destroy())
    change_kind()
    choose_kind.focus_set()
