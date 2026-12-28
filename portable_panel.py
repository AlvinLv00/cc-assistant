"""CC Assistant diagnostic desktop on macOS and Linux."""

from datetime import datetime
from pathlib import Path
import platform
from queue import Empty, Queue
import shutil
import subprocess
from threading import Event, Thread
import tkinter as tk
from tkinter import filedialog, ttk
import webbrowser

import browser_privacy
from copy_menu import CopyMenu
import dashboard_theme as theme
import diagnostics
import environment_check
import ipinfo_result
import network_checks
import proxy_inventory
import proxy_profile_ui
import tools_catalog
import tools_ui
import maintenance_ui
import mac_network_events
import portable_runtime


def running_clients():
    process = subprocess.run(["ps", "-eo", "comm="], capture_output=True, text=True, check=True, timeout=5)
    names = [Path(command.strip()).name for command in process.stdout.splitlines()]
    return proxy_inventory.identify(names)


class PortablePanel:
    def __init__(self, root):
        self.root = root
        self.browser = None
        self.queue = Queue()
        self.pending = {}
        self.resample = set()
        self.generation = 0
        self.closed = Event()
        self.events = None
        self.core_config = None
        self.local_busy = False
        self.local_again = None
        self.measured_exit = False
        self.copy_menu = CopyMenu(root)
        self.browser_report = {}
        self.browser_facts = {}
        self.dns_samples = ([], [])
        root.title(theme.APP_NAME)
        root.geometry(f"{min(1000, root.winfo_screenwidth()-64)}x{min(720, root.winfo_screenheight()-72)}")
        root.minsize(660, 520)
        root.configure(bg=theme.BG)
        root.option_add("*Font", theme.FONT)
        self.header = theme.Header(root)
        self.header.pack(fill="x")
        root.iconphoto(True, self.header.logo)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TLabel", background=theme.PAPER, foreground=theme.TEXT)
        style.configure("TFrame", background=theme.PAPER)
        self.theme_images = theme.install_button_styles(root, style)
        navigation = tk.Frame(root, bg=theme.BG)
        navigation.pack(fill="x", padx=14, pady=(12, 8))
        content = tk.Frame(root, bg=theme.BG)
        content.pack(fill="both", expand=True, padx=14)
        symbols = theme.load_symbols(root)
        boards = {}
        buttons = {}
        self.pages = {}

        def select(title):
            for name, (board, glyph) in boards.items():
                selected = name == title
                if selected:
                    board.pack(fill="both", expand=True)
                else:
                    board.pack_forget()
                buttons[name].configure(style="ActiveNav.TButton" if selected else "Nav.TButton",
                                        image=symbols[glyph, selected])

        for index, (title, glyph) in enumerate((("本机环境检测", "shield"), ("路由出口", "route"),
                                                 ("Agent 环境", "display"), ("常见工具", "globe"))):
            board = theme.ScrollBody(content)
            boards[title] = board, glyph
            self.pages[title] = board.content
            button = ttk.Button(navigation, text=title, compound="left", command=lambda name=title: select(name))
            button.grid(row=0, column=index, sticky="ew", padx=2)
            navigation.columnconfigure(index, weight=1, uniform="navigation")
            buttons[title] = button
        select("本机环境检测")
        local_board = self.pages["本机环境检测"]
        actions = ttk.Frame(local_board)
        actions.pack(fill="x", pady=(0, 8))
        for label, command in (("重新检测", self.refresh), ("浏览器实测并同步", self.open_browser),
                               ("复制检测地址", self.copy_browser), ("IPinfo", lambda: webbrowser.open(ipinfo_result.PAGE)),
                               ("DNS 外部复核", lambda: webbrowser.open("https://browserleaks.com/dns")),
                               ("WebRTC 外部复核", lambda: webbrowser.open("https://browserleaks.com/webrtc"))):
            ttk.Button(actions, text=label, command=command).pack(side="left", padx=(0, 4))
        self.public = self.reading(local_board, "公网出口", "启动后自动检测公网出口和 IP 评分。")
        self.exit_metrics = theme.ExitMetrics(self.public.master, None)
        self.exit_metrics.pack(side="right", before=self.public)
        self.public.pack_configure(side="left", expand=True)
        self.public.master.bind("<Configure>", lambda event: self.public.configure(
            wraplength=max(160, event.width-self.exit_metrics.winfo_reqwidth()-12)))
        self.dns = self.reading(local_board, "DNS 核验", "尚未检测。可通过「重新检测」和浏览器实测对照 DNS 样本。")
        self.profile = self.reading(local_board, "浏览器实测", "等待打开检测页")
        self.reading(local_board, "本机系统", f"{platform.system()} {platform.release()} · {platform.machine()}")
        routes = self.pages["路由出口"]
        card = theme.Card(routes)
        card.pack(fill="x", pady=(0, 8))
        card.body.columnconfigure(0, weight=3, uniform="route")
        card.body.columnconfigure(2, weight=2, uniform="route")
        rules = ttk.Frame(card.body)
        rules.grid(row=0, column=0, sticky="new", padx=(0, 12))
        ttk.Label(rules, text="代理规则", font=(theme.FONT[0], 15, "bold")).pack(anchor="w")
        hint = ttk.Label(rules, text="可下发到 Clash / Mihomo、sing-box 和 Xray 的本地配置。", wraplength=260)
        hint.pack(fill="x", pady=7)
        rules.bind("<Configure>", lambda e: hint.configure(wraplength=max(120, e.width)))
        ttk.Button(rules, text="下发 AgentRoute", command=lambda: proxy_profile_ui.open_dialog(root)).pack(anchor="w")
        tk.Frame(card.body, bg=theme.LINE, width=1).grid(row=0, column=1, sticky="ns")
        tools_ui.residential_settings(card.body, lambda: tools_ui.residential_form(root, None)).grid(
            row=0, column=2, sticky="new", padx=(12, 0))
        self.clients = self.reading(routes, "代理客户端", "正在检测")
        controls = ttk.Frame(routes)
        controls.pack(fill="x", pady=(0, 6))
        ttk.Button(controls, text="核验 Mihomo 运行态", command=lambda: self.refresh_local("手动核验")).pack(side="left")
        ttk.Button(controls, text="选择内核 YAML…", command=self.choose_config).pack(side="left", padx=6)
        self.local_time = ttk.Label(controls, text="等待核验")
        self.local_time.pack(side="left")
        self.saved = self.reading(routes, "配置文件", "等待核验")
        self.loaded = self.reading(routes, "内核已加载规则", "等待核验")
        self.observed = self.reading(routes, "当前连接归属", "等待核验")
        if platform.system() == "Darwin":
            self.monitor_status = self.reading(local_board, "网络变化自动复核", "面板打开期间，监测网络变化与系统唤醒。")
            try:
                self.events = mac_network_events.MacNetworkEvents(root, self.network_changed, self.monitor_failed)
            except (OSError, AttributeError):
                self.monitor_failed()
            root.createcommand("tk::mac::Quit", self.close)
        agents = self.pages["Agent 环境"]
        def refresh_cli():
            self.claude_reading.configure(text="已发现" if shutil.which("claude") else "常用路径未发现")
        ttk.Button(agents, text="Claude 与浏览器维护", command=lambda: maintenance_ui.open_window(
            root, self.browser_url, refresh_cli, facts=self.browser_facts)).pack(anchor="w", pady=(0, 6))
        paths = (("Claude Code", shutil.which("claude")), ("Codex CLI", shutil.which("codex")),
                 ("Claude 桌面版", self.app_path("Claude", "claude-desktop")),
                 ("ChatGPT 桌面版", self.app_path("ChatGPT", "chatgpt")),
                 ("Google Antigravity 桌面版", self.app_path("Antigravity", "antigravity")),
                 ("Google Antigravity IDE", self.app_path("Antigravity IDE", "antigravity-ide")))
        for name, path in paths:
            reading = self.reading(agents, name, "已发现" if path else "常用路径未发现")
            if name == "Claude Code":
                self.claude_reading = reading
        tools_ui.catalog(self.pages["常见工具"])
        ttk.Label(root, text=f"v{theme.APP_VERSION} · Author: {theme.APP_AUTHOR}").pack(anchor="e", padx=16, pady=(0, 5))
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(70, self.consume)
        self.header.update_check("globe", "公网待检测")
        self.header.update_check("database", "DNS 待检测")
        root.after(100, lambda: self.refresh("启动时本机核验", include_dns=False))

    @staticmethod
    def app_path(name, command):
        return (shutil.which(command) or any((root / f"{name}.app").is_dir()
                                            for root in (Path("/Applications"), Path.home() / "Applications")))

    def reading(self, parent, title, message):
        card = theme.Card(parent)
        card.pack(fill="x", pady=(0, 8))
        header = ttk.Label(card.body, text=title, font=(theme.FONT[0], 13, "bold"))
        header.pack(anchor="w")
        label = ttk.Label(card.body, text=message, justify="left", wraplength=650)
        label.pack(fill="x", pady=(4, 0))
        self.copy_menu.bind(label)
        card.body.bind("<Configure>", lambda event: label.configure(wraplength=max(event.width-12, 200)))
        return label

    def refresh(self, reason="重新检测", *, include_dns=True):
        self.refresh_local(reason)
        self.request_sample("ip")
        if include_dns:
            self.request_sample("dns")

    def request_sample(self, key):
        generation = self.generation
        if key in self.pending:
            if self.pending[key] != generation:
                self.resample.add(key)
            return
        self.pending[key] = generation
        if key == "ip":
            self.public.configure(text="正在检测公网出口。", foreground=theme.TEXT)
            self.measured_exit = False
            self.exit_metrics.set_score(None)
            self.update_exit_metrics()
            self.header.update_check("globe", "公网检测中")
            action = lambda: diagnostics.probe_egress(network_checks.system_https, "系统当前网络", families=True)
        else:
            self.dns.configure(text="正在核验当前线路的 DNS 样本。")
            self.header.update_check("database", "DNS 检测中")
            action = browser_privacy.background_dns_evidence

        def check():
            try:
                outcome = action()
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                outcome = None
            self.queue.put((key, (generation, outcome)))

        Thread(target=check, daemon=True).start()

    def monitor_failed(self):
        self.monitor_status.configure(text="系统通知不可用，可在路由出口手动核验。")

    def network_changed(self, reason):
        # Public and browser measurements belong to the network on which they began.
        self.generation += 1
        self.resample.clear()
        self.measured_exit = False
        self.browser_report.clear()
        self.browser_facts.clear()
        self.dns_samples = [], []
        if self.browser is not None:
            Thread(target=self.browser.close, daemon=True).start()
            self.browser = None
        self.public.configure(text="网络已变化，正在等待核验新的公网出口。", foreground=theme.TEXT)
        self.exit_metrics.set_score(None)
        self.profile.configure(text="网络已变化，可重新打开浏览器实测。")
        self.render_dns()
        self.header.update_check("globe", "公网待复测")
        self.monitor_status.configure(text=f"{datetime.now():%H:%M:%S} · {reason}，正在复核本机代理。")
        self.refresh(reason, include_dns=False)

    def choose_config(self):
        name = filedialog.askopenfilename(parent=self.root, title="选择客户端内核配置",
                                          filetypes=(("Mihomo YAML", "*.yaml *.yml"),))
        if name:
            self.core_config = Path(name)
            self.refresh_local("所选配置")

    def refresh_local(self, reason):
        if self.closed.is_set():
            return
        if self.local_busy:
            self.local_again = reason
            return
        self.local_busy = True
        self.local_time.configure(text="核验中…")
        path = self.core_config

        def inspect():
            try:
                names = "、".join(running_clients()) or "未发现可识别的代理进程。"
            except (OSError, subprocess.SubprocessError, ValueError):
                names = "无法读取代理进程。"
            try:
                readings = portable_runtime.inspect_config(path, self.closed.is_set)
            except (OSError, ValueError, TypeError, RuntimeError):
                readings = ("读取失败。", "未核验。", "未核验。")
            if not self.closed.is_set():
                self.queue.put(("local", (names, readings, reason)))

        Thread(target=inspect, daemon=True).start()

    def render_local(self, result):
        self.local_busy = False
        if self.local_again is not None:
            reason, self.local_again = self.local_again, None
            self.refresh_local(reason)
            return
        names, readings, reason = result
        self.clients.configure(text=names)
        self.header.update_status(tools_catalog.current_platform(), names, "只读检测")
        for row, message in zip((self.saved, self.loaded, self.observed), readings):
            row.configure(text=message)
        stamp = f"{datetime.now():%H:%M:%S} · {reason}"
        self.local_time.configure(text=stamp)
        if self.events is not None and self.events.tokens:
            summary = "客户端或配置待核对" if "未发现" in names or "无法读取" in names or "读取失败" in readings[0] else "已复查进程与配置"
            self.monitor_status.configure(text=f"{stamp} · {summary}，未实测公网。")

    def browser_url(self):
        if self.browser is None:
            self.browser = environment_check.BrowserSession()
        return self.browser.url

    def open_browser(self):
        if self.browser is not None:
            Thread(target=self.browser.close, daemon=True).start()
            self.browser = None
        self.browser_report.clear()
        self.browser_facts.clear()
        self.dns_samples = [], self.dns_samples[1]
        self.render_dns()
        self.profile.configure(text="等待浏览器回传")
        webbrowser.open(self.browser_url())

    def copy_browser(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.browser_url())
        self.profile.configure(text="已复制地址。在日常浏览器配置档中打开即可回传。")

    def consume(self):
        if self.browser is not None:
            try:
                _, browser = self.browser.dns_results.get_nowait()
                self.dns_samples = browser, self.dns_samples[1]
                self.render_dns()
            except Empty:
                pass
            try:
                self.render_browser(self.browser.network_results.get_nowait())
            except Empty:
                pass
            try:
                facts, report = self.browser.results.get_nowait()
                self.browser_facts.update(facts)
                self.render_browser(report)
            except Empty:
                pass
        try:
            key, data = self.queue.get_nowait()
        except Empty:
            self.root.after(120, self.consume)
            return
        if key == "local":
            self.render_local(data)
            self.root.after(120, self.consume)
            return
        generation, data = data
        self.pending.pop(key, None)
        if generation != self.generation:
            if key in self.resample:
                self.resample.remove(key)
                self.request_sample(key)
            self.root.after(120, self.consume)
            return
        if key == "ip":
            status, tone = ipinfo_result.exit_status([data[2]] if data else [])
            detail = f"{data[0]} · {data[1]}" if data else "公网出口未测得。"
            if status == "中国大陆出口":
                detail = f"{status}\n{detail}"
            self.measured_exit = bool(data)
            self.exit_metrics.set_score(ipinfo_result.suitability(data[2], data[1]) if data else None)
            self.update_exit_metrics()
            self.public.configure(text=detail, foreground={"bad": "#a51b36", "warn": "#a74a14", "good": theme.ACCENT}[tone])
            self.header.update_check("globe", status if status == "中国大陆出口" else f"公网{status}", tone)
        elif key == "dns":
            self.dns_samples = self.dns_samples[0], data[1] if data else []
            self.render_dns()
        self.root.after(120, self.consume)

    def update_exit_metrics(self):
        dns = browser_privacy.assess_dns(*self.dns_samples)[0]
        webrtc = self.browser_report.get("WebRTC 实测", ("未验证",))[0]
        states = {"样本一致": "match", "有差异": "mismatch", "发现偏差": "mismatch"}
        self.exit_metrics.update_checks([(label, states.get(state, "unverified") if self.measured_exit else "unverified")
                                         for label, state in (("浏览器 DNS 样本", dns), ("浏览器 WebRTC 出口", webrtc))])

    def render_browser(self, report):
        self.browser_report.update(report)
        self.update_exit_metrics()
        self.profile.configure(text="\n".join(f"{key} · {self.browser_report.get(key, (None, '待回传'))[1]}"
                                              for key in ("浏览器公网 IP", "WebRTC 实测")))

    def render_dns(self):
        state, message, tone = browser_privacy.assess_dns(*self.dns_samples)
        self.update_exit_metrics()
        self.dns.configure(text=f"{state}\n{message}")
        self.header.update_check("database", f"DNS · {state}", tone)

    def close(self):
        self.closed.set()
        if self.events is not None:
            self.events.close()
        if self.browser is not None:
            Thread(target=self.browser.close, daemon=True).start()
        self.root.destroy()


def main():
    root = tk.Tk()
    PortablePanel(root)
    root.mainloop()
