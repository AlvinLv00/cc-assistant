"""Proxy setup and Windows Firewall controls for dedicated desktop executables."""

import os
import subprocess
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import desktop_guard
import diagnostics
import oneclick


def local_http_proxy():
    root, config = diagnostics.active_runtime()
    if not diagnostics.active_rule_set(root):
        raise ValueError("专用入口规则尚未生效。先回到「路由出口」，点击「下发到 v2rayN」。")
    tag = diagnostics.shared_fixed_route(config, diagnostics.service_groups())
    if not tag or oneclick.outbound_path(config, tag)[-1][0] != "socks":
        raise ValueError("五组专项域名未共用固定 SOCKS 出口，请核对住宅线路并重新下发。")
    return diagnostics.strict_proxy_address(config, tag)


class DesktopControls:
    def __init__(self, parent, configure_port, changed=None):
        self.changed = changed
        self.window = tk.Toplevel(parent)
        self.window.title("桌面端熔断")
        self.window.geometry("880x510")
        self.window.minsize(650, 430)
        self.window.transient(parent)
        self.actions = Queue()
        self.paths = []
        self.guarded = set()
        self.busy = False
        self.port_busy = False

        frame = ttk.Frame(self.window, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="专用入口供单独设置代理的应用使用。连接此入口的 TCP 只走固定线路，UDP 会被阻断。",
                  wraplength=600).pack(anchor="w")
        ttk.Label(frame, text="先下发 AgentRoute，然后配置专用入口并将代理地址填入需要保护的应用。",
                  wraplength=600).pack(anchor="w", pady=(5, 0))
        port_actions = ttk.Frame(frame)
        port_actions.pack(fill="x", pady=(8, 0))
        self.port_enable = ttk.Button(port_actions, text="配置专用入口", command=lambda: configure_port(False))
        self.port_restore = ttk.Button(port_actions, text="恢复入口", command=lambda: configure_port(True))
        self.port_enable.pack(side="left", padx=(0, 8))
        self.port_restore.pack(side="left")
        setup = ttk.Frame(frame)
        setup.pack(fill="x", pady=(10, 8))
        ttk.Button(setup, text="打开 Windows 代理", command=lambda: os.startfile("ms-settings:network-proxy")).pack(side="left")
        ttk.Button(setup, text="复制专用代理地址", command=lambda: self.copy_proxy(as_commands=False)).pack(side="left", padx=(8, 0))
        ttk.Button(setup, text="复制终端代理命令", command=self.copy_proxy).pack(side="left", padx=(8, 0))
        ttk.Button(setup, text="打开 Windows 防火墙", command=lambda: os.startfile("windowsdefender://network/")).pack(side="left", padx=(8, 0))
        ttk.Label(frame, text="只限制所选 EXE 的非本机连接。升级后请复查路径。辅助程序需按 Ctrl 单独选择。",
                  wraplength=600).pack(anchor="w")

        list_frame = ttk.Frame(frame)
        list_frame.pack(fill="both", expand=True, pady=(5, 8))
        list_frame.columnconfigure(0, weight=1)
        list_frame.rowconfigure(0, weight=1)
        self.programs = tk.Listbox(list_frame, selectmode="extended", exportselection=False, height=5)
        self.programs.grid(row=0, column=0, sticky="nsew")
        vertical = ttk.Scrollbar(list_frame, command=self.programs.yview)
        vertical.grid(row=0, column=1, sticky="ns")
        horizontal = ttk.Scrollbar(list_frame, orient="horizontal", command=self.programs.xview)
        horizontal.grid(row=1, column=0, sticky="ew")
        self.programs.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.programs.bind("<<ListboxSelect>>", lambda _: self.update_controls())

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x")
        self.enable = ttk.Button(buttons, text="启用所选程序熔断", style="Primary.TButton", command=self.install)
        self.restore = ttk.Button(buttons, text="撤销桌面端熔断", command=self.remove)
        self.scan = ttk.Button(buttons, text="扫描程序和规则", command=self.refresh)
        self.browse = ttk.Button(buttons, text="选择 EXE", command=self.pick)
        for button in (self.enable, self.restore, self.scan, self.browse):
            button.pack(side="left", padx=(0, 8))
        ttk.Button(buttons, text="验证方法", command=self.show_verification).pack(side="right")
        self.feedback = ttk.Label(frame, wraplength=600, justify="left")
        self.feedback.pack(fill="x", pady=(8, 0))
        self.status = ttk.Label(frame, wraplength=600, justify="left", text="代理节点或内核停止后的应用实测待完成。")
        self.status.pack(fill="x", pady=(4, 0))
        self.window.after(100, self.consume)
        self.refresh()

    def show_verification(self):
        messagebox.showinfo(
            "验证桌面端熔断",
            "1. 确认专用入口和防火墙规则都已通过检查。完全退出并重启待测应用，先确认它能正常联网。\n\n"
            "2. 保持应用代理设置和防火墙规则，临时停止 v2rayN 代理服务。重新发起一次请求，确认连接失败。\n\n"
            "3. 恢复代理服务，重新确认请求成功。对每个应用及其需要联网的专用子进程分别验证。外部浏览器、共享进程和系统 DNS 需要单独验证。",
            parent=self.window,
        )

    def copy_proxy(self, as_commands=True):
        try:
            proxy = local_http_proxy()
        except (OSError, ValueError, KeyError, RuntimeError) as error:
            self.feedback.configure(text=str(error))
            return
        commands = (f'$env:HTTP_PROXY = "{proxy}"\n$env:HTTPS_PROXY = "{proxy}"\n'
                    '$env:NO_PROXY = "localhost,127.0.0.1,::1"')
        self.window.clipboard_clear()
        self.window.clipboard_append(commands if as_commands else proxy)
        if as_commands:
            text = f"已复制 {proxy} 的 PowerShell 命令。在同一终端执行后，再启动 Claude Code 或 Codex CLI。"
        else:
            text = f"已复制 {proxy}。支持独立代理的客户端可填此地址。使用 Windows 手动代理会影响所有读取系统代理的应用。"
        self.feedback.configure(text=text)

    def pick(self):
        names = filedialog.askopenfilenames(parent=self.window, title="选择 Claude、Codex 或 ChatGPT 的专用 EXE",
                                           filetypes=[("应用程序", "*.exe")])
        if not names:
            return
        try:
            paths = desktop_guard.validate_paths(names)
        except (OSError, ValueError, RuntimeError) as error:
            self.feedback.configure(text=str(error))
            return
        self.set_paths([*self.paths, *paths], paths)

    def set_paths(self, paths, selected):
        self.paths = list(dict.fromkeys(str(path) for path in paths))
        selected = {str(path).casefold() for path in selected}
        self.programs.delete(0, tk.END)
        for index, path in enumerate(self.paths):
            suffix = " · 有熔断规则" if path.casefold() in self.guarded else ""
            self.programs.insert(tk.END, f"{Path(path).name}{suffix}   {path}")
            if path.casefold() in selected:
                self.programs.selection_set(index)
        self.update_controls()

    def update_controls(self):
        busy = self.busy or self.port_busy
        self.enable.configure(state="normal" if not busy and self.programs.curselection() else "disabled")
        can_restore = bool(self.guarded) or desktop_guard.WFP_HELPER.is_file()
        self.restore.configure(state="normal" if not busy and can_restore else "disabled")
        for button in (self.scan, self.browse, self.port_enable, self.port_restore):
            button.configure(state="disabled" if busy else "normal")

    def set_port_busy(self, busy):
        self.port_busy = busy
        self.update_controls()

    def launch(self, action, work):
        if self.busy or self.port_busy:
            return
        self.busy = True
        self.update_controls()

        def execute():
            try:
                self.actions.put((action, work(), None))
            except subprocess.TimeoutExpired:
                self.actions.put((action, None, "本机检测超时，请重新扫描程序和规则。"))
            except Exception as error:
                self.actions.put((action, None, str(error).splitlines()[0] if str(error) else "操作未完成。"))

        Thread(target=execute, daemon=True).start()

    def refresh(self):
        def read():
            try:
                gateway = f"已读到专用入口 {local_http_proxy()}。请用应用实测连接及断线。"
            except (OSError, ValueError, KeyError, RuntimeError) as error:
                gateway = str(error)
            state = desktop_guard.status()
            children = desktop_guard.unprotected_children(state["paths"]) if state["paths"] else []
            return state, desktop_guard.discover(), gateway, children

        self.launch("scan", read)

    def install(self):
        selected = [self.paths[index] for index in self.programs.curselection()]
        if selected:
            self.feedback.configure(text="正在启用。请确认 Windows 管理员权限提示。")
            def enable():
                local_http_proxy()
                return diagnostics.run_change("guard-install", selected)

            self.launch("change", enable)

    def remove(self):
        self.feedback.configure(text="正在撤销。请确认 Windows 管理员权限提示。")
        self.launch("change", lambda: diagnostics.run_change("guard-restore"))

    def consume(self):
        try:
            action, value, error = self.actions.get_nowait()
        except Empty:
            pass
        else:
            self.busy = False
            if action == "scan":
                if error:
                    self.status.configure(text=error)
                else:
                    state, discovered, gateway, children = value
                    protected = state["paths"]
                    self.guarded = {str(path).casefold() for path in protected}
                    selected = [p for p in discovered if Path(p).name.lower().startswith("claude")
                                and not desktop_guard.claude_helper(p)]
                    self.set_paths([*protected, *discovered, *self.paths], selected)
                    child_note = f"\n覆盖不全：发现未受保护的子进程 { '、'.join(children[:6]) }。" if children else ""
                    self.status.configure(text=f"{gateway}\n{state['message']}{child_note}")
            else:
                self.feedback.configure(text=error or value)
                self.refresh()
                if self.changed:
                    self.changed()
            self.update_controls()
        self.window.after(100, self.consume)
