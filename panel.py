"""Windows diagnostics panel for the AgentRoute one-click package."""

from datetime import datetime
import json
import os
from pathlib import Path
from queue import Empty, Queue
import subprocess
from threading import Thread
from time import monotonic
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
import webbrowser

import app_inventory
import assistant_dialogs
import local_records
import browser_privacy
from copy_menu import CopyMenu
import diagnostics
import desktop_controls
import claude_protection
import claude_recovery
import desktop_preferences
import dashboard_theme as theme
import ipinfo_result
import environment_check
import environment_guidance
import environment_settings
import ipv6_settings
import oneclick
from protection_ui import ProtectionControls
import proxy_inventory
import proxy_profile_ui
import store_loopback
from store_repair_ui import StoreRepair
import tools_ui
import maintenance_ui
import tunnel_guard
import windows_update
from windows_tray import WindowsTray
from windows_network_events import InterfaceChanges


BG, PAPER, TEXT, MUTED, LINE, ACCENT, FONT = (
    theme.BG, theme.PAPER, theme.TEXT, theme.MUTED, theme.LINE, theme.ACCENT, theme.FONT,
)
COLORS = {"good": ACCENT, "warn": "#a74a14", "bad": "#a51b36", "quiet": MUTED}
LINKS = (
    ("IPinfo 复核", "https://ipinfo.io/what-is-my-ip"),
    ("DNS 外部复核", "https://browserleaks.com/dns"),
    ("WebRTC 外部复核", "https://browserleaks.com/webrtc"),
)
DESKTOP_PORT_ACTIONS = oneclick.DESKTOP_PORT_ACTIONS
ENV_FIELDS = (
    ("exitCountry", "线路出口国家"), ("browserZone", "网页时区"), ("exitZone", "线路出口时区"),
    ("systemZone", "Windows 时区"), ("browserLanguage", "网页语言"), ("systemLanguage", "Windows 首选语言"),
    ("region", "Windows 区域"), ("platform", "浏览器平台"), ("browserCpu", "逻辑 CPU"),
    ("browserVersion", "浏览器版本"), ("browserLocation", "检测页定位权限"), ("systemLocation", "Windows 定位设置"),
)
ENV_STATUS = {"match": "一致", "mismatch": "不一致", "unverified": "未验证", "info": ""}
AUTO_REGION = "自动匹配出口"
LOCAL_ENV = "本机环境检测"
ROUTING = "路由出口"
AGENT_ENV = "Agent 环境"
TOOLS = "常见工具"
PRIVACY_FIELDS = (("浏览器公网 IP", "globe"), ("代理出口对照", "shield"),
                  ("DNS 实测", "database"), ("WebRTC 实测", "video"))
ROUTE_ISSUES = {
    "未运行", "未配置", "未监听", "未就绪", "线路待确认", "待应用", "待启用", "待升级",
    "有差异", "线路不同", "异常", "上次失败", "读取失败", "校验失败", "文件缺失", "分协议", "其他代理",
}


class Panel:
    def __init__(self, app, autostart=True, *, startup=False):
        self.app = app
        self.results = Queue()
        self.can_apply = False
        self.can_restore = False
        self.can_update = False
        self.can_disable_ipv6 = False
        self.busy = False
        self.rule_update_started = None
        self.scanning = False
        self.probing_ip = False
        self.system_probe_offer = False
        self.ip_request_generation = None
        self.ip_retry_generation = None
        self.scan_id = 0
        self.route_generation = 0
        self.exit_rows = ()
        self.manual_until = 0
        self.exit_status = ""
        self.last_probe_failed = None
        self.environment_id = 0
        self.windows_refresh = None
        self.copy_menu = CopyMenu(app)
        self.tray = None
        self.close_dialog = None
        self.rows = {}
        self.wrap = []
        self.environment = {}
        self.environment_values = {}
        self.environment_actions = {}
        self.environment_dialog = None
        self.windows = None
        self.browser = None
        self.browser_attempt = 0
        self.browser_route_generation = 0
        self.browser_pending = False
        self.browser_status = ""
        self.reported_rejections = None
        self.privacy = {}
        self.privacy_rows = {}
        self.dns_generation = None
        self.dns_browser = (None, [])
        self.dns_baseline = (None, [])
        self.monitor_state = None
        self.desktop_panel = None
        self.store_repair = None
        self.notice = desktop_preferences.NotificationGate()
        self.notice_queue = []
        self.notice_window = None
        self.notice_after = monotonic() + (25 if startup else 0)
        self.app_rows = {}
        self.app_results = {}
        self.apps_loading = False
        self.apps_checked = False
        self.installing_app = None
        app.title(theme.APP_NAME)
        width = min(1060, max(805, app.winfo_screenwidth() - 96))
        height = min(770, max(700, app.winfo_screenheight() - 100))
        app.geometry(f"{width}x{height}")
        app.minsize(805, 700)
        app.configure(bg=BG)
        app.option_add("*Font", FONT)
        self.styles()
        self.layout()
        app.protocol("WM_DELETE_WINDOW", self.prompt_close)
        app.bind("<Destroy>", self.cancel_timers, add="+")
        app.after(90, self.consume)
        self.interface_changes = None
        self.next_protection_check = 0
        if autostart:
            try:
                watcher = InterfaceChanges()
                watcher.start()
                self.interface_changes = watcher
            except OSError:
                self.protection.event("网卡变化通知未能订阅，将继续定时读取本机状态。")
            app.after(90, self.verify_network)
            app.after(110, self.public_ip)
            app.after(150, self.monitor)
            app.after(250, self.monitor_protection)
            app.after(450, self.scan_apps)
            app.after(27000, self.profile_reminders)
            app.after(60000, self.background_checks)

    def cancel_timers(self, event):
        # A root owns its entire Tcl interpreter, including callbacks from destroyed children.
        if event.widget is self.app:
            for timer in self.app.tk.splitlist(self.app.tk.call("after", "info")):
                self.app.tk.call("after", "cancel", timer)

    def styles(self):
        style = ttk.Style(self.app)
        style.theme_use("clam")
        style.configure("TFrame", background=PAPER)
        style.configure("TLabel", background=PAPER, foreground=TEXT, font=FONT)
        style.configure("Vertical.TScrollbar", background="#b9cde4", troughcolor="#edf4fb",
                        bordercolor=LINE, lightcolor=LINE, darkcolor=LINE, arrowsize=9)
        self.theme_images = theme.install_button_styles(self.app, style)
        self.symbols = theme.load_symbols(self.app)
        style.configure("Compact.TButton", padding=(7, 2), width=5, font=(FONT[0], 9))
        style.configure("TCombobox", padding=6, font=FONT, fieldbackground=PAPER, background="#edf4fc",
                        bordercolor=LINE, lightcolor=LINE, darkcolor=LINE, foreground=TEXT)
        style.map("TCombobox", fieldbackground=[("readonly", "#f0f6fe")], foreground=[("readonly", TEXT)])

    def label(self, parent, text="", *, background=BG, color=TEXT, font=FONT, wraplength=0):
        return tk.Label(parent, text=text, background=background, foreground=color,
                        font=font, anchor="w", justify="left", wraplength=wraplength)

    def heading(self, parent, glyph, title):
        row = tk.Frame(parent, bg=parent["bg"])
        row.pack(fill="x", pady=(0, 9))
        theme.icon(row, glyph, background=parent["bg"], size=16).pack(side="left", padx=(1, 9))
        self.label(row, title, background=parent["bg"], font=(FONT[0], 15, "bold")).pack(side="left")
        return row

    def button(self, parent, text, glyph, command, *, primary=False):
        return ttk.Button(parent, text=text, image=self.symbols[glyph, primary], compound="left", command=command,
                          style="Primary.TButton" if primary else "TButton")

    def layout(self):
        self.live = theme.Header(self.app)
        self.live.pack(fill="x")
        self.app.iconphoto(True, self.live.logo)
        shell = tk.Frame(self.app, bg=BG)
        shell.pack(fill="both", expand=True, padx=18, pady=(14, 12))
        navigation = tk.Frame(shell, bg=BG)
        navigation.pack(anchor="w", fill="x", pady=(0, 10))
        self.navigation = {}
        self.nav_symbols = {LOCAL_ENV: "shield", ROUTING: "route", AGENT_ENV: "display", TOOLS: "globe"}
        for index, (title, glyph) in enumerate(self.nav_symbols.items()):
            button = self.button(navigation, title, glyph, lambda target=title: self.show_page(target))
            button.grid(row=0, column=index, sticky="ew", padx=(0, 2) if index == 0 else (2, 0))
            navigation.columnconfigure(index, weight=1, uniform="navigation")
            self.navigation[title] = button

        footer = tk.Frame(shell, bg=BG)
        footer.pack(side="bottom", fill="x", pady=(5, 0))
        self.label(footer, f"v{theme.APP_VERSION} · Author: {theme.APP_AUTHOR}", color=MUTED).pack(side="right")
        tk.Button(footer, text="检查更新", relief="flat", cursor="hand2", bg=BG, fg=ACCENT,
                  font=FONT, bd=0, command=lambda: assistant_dialogs.updates(self)).pack(side="right", padx=10)
        self.scroll = theme.ScrollBody(shell)
        self.scroll.pack(fill="both", expand=True)
        board = self.board = self.scroll.content
        board.columnconfigure(0, weight=2, uniform="dashboard")
        board.columnconfigure(1, weight=1, uniform="dashboard")
        main = self.main = tk.Frame(board, bg=BG)
        main.grid(row=0, column=0, sticky="new", padx=(0, 11))
        sidebar = self.sidebar = tk.Frame(board, bg=BG)
        sidebar.grid(row=0, column=1, sticky="new")

        workspace = tk.Frame(main, bg=BG)
        workspace.pack(fill="x", pady=(0, 10))
        self.pages = {
            name: tk.Frame(workspace, bg=BG) for name in self.nav_symbols
        }
        self.sidebar_layout(sidebar)
        self.routing_layout(self.pages[ROUTING])
        self.environment_tools(self.pages[LOCAL_ENV])
        self.environment_layout(self.pages[LOCAL_ENV])
        self.apps_layout(self.pages[AGENT_ENV])
        tools_ui.catalog(self.pages[TOOLS])

        footer = self.footer = tk.Frame(main, bg=BG)
        theme.icon(footer, "info", background=BG, size=12, color=MUTED).pack(side="left", padx=(0, 6))
        self.info = self.label(footer, "正在读取本机配置。", color=MUTED)
        self.info.pack(side="left", fill="x", expand=True)
        main.bind("<Configure>", self.resize_dashboard)
        self.current_page = None
        self.show_page(LOCAL_ENV)
        self.show_environment()

    def show_page(self, target):
        if self.current_page:
            self.pages[self.current_page].pack_forget()
        self.current_page = target
        self.pages[target].pack(fill="x")
        if target == TOOLS:
            self.footer.pack_forget()
        elif not self.footer.winfo_manager():
            self.footer.pack(fill="x", pady=(2, 4), padx=4)
        if target == LOCAL_ENV:
            self.main.grid_configure(columnspan=1, padx=(0, 11))
            self.sidebar.grid()
        else:
            self.sidebar.grid_remove()
            self.main.grid_configure(columnspan=2, padx=0)
        for name, button in self.navigation.items():
            selected = name == target
            button.configure(style="ActiveNav.TButton" if selected else "Nav.TButton",
                             image=self.symbols[self.nav_symbols[name], selected])
        self.scroll.viewport.yview_moveto(0)
        self.scroll.after_idle(self.scroll.update_scroll)
        if target == AGENT_ENV and not self.apps_checked:
            self.scan_apps()
        if target == ROUTING:
            self.protection.refresh()

    def action_row(self, parent, text, glyph, command, detail, *, primary=False):
        row = tk.Frame(parent, bg=parent["bg"])
        row.pack(fill="x", pady=(0, 5))
        button = self.button(row, text, glyph, command, primary=primary)
        button.pack(side="left", padx=(0, 8))
        hint = self.label(row, detail, background=row["bg"], color=MUTED, wraplength=390)
        hint.pack(side="left", fill="x", expand=True)
        self.wrap.append(hint)
        return button

    def more_actions(self, parent, title):
        control = self.button(parent, title, "copy", lambda: toggle())
        content = tk.Frame(parent, bg=parent["bg"])

        def toggle():
            expanded = bool(content.winfo_manager())
            control.configure(text=title if expanded else "收起" + title)
            if expanded:
                content.pack_forget()
            else:
                content.pack(fill="x", pady=(8, 0), after=control)
            self.scroll.after_idle(self.scroll.update_scroll)

        control.pack(anchor="w", pady=(5, 0))
        return content

    def routing_toolbar(self, workspace):
        card = theme.Card(workspace, variant="compact")
        card.pack(fill="x", pady=(0, 12))
        split = tk.Frame(card.body, bg=PAPER)
        split.pack(fill="x")
        split.columnconfigure(0, weight=3, uniform="route")
        split.columnconfigure(2, weight=2, uniform="route")
        toolbar = tk.Frame(split, bg=PAPER)
        toolbar.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        tk.Frame(split, bg=LINE, width=1).grid(row=0, column=1, sticky="ns")
        residential = tools_ui.residential_settings(
            split, lambda: tools_ui.residential_form(self.app, self.add_residential, self.lookup_residential,
                                                     lambda: self.busy), native=True)
        residential.grid(row=0, column=2, sticky="new", padx=(16, 0))
        self.binding_badge = theme.Pill(residential, PAPER)
        self.binding_badge.pack(anchor="w", pady=(5, 0))
        self.residential_status = self.label(residential, background=PAPER, color=MUTED, wraplength=220)
        self.residential_status.pack(fill="x", pady=(6, 2))
        self.residential_status.bind("<Configure>", lambda e: self.residential_status.configure(wraplength=max(100, e.width)))
        self.residential_replace = self.button(residential, "替换为当前住宅出口", "refresh", self.replace_socks)
        self.render_binding(diagnostics.BindingReading())
        self.heading(toolbar, "route", "代理规则")
        summary = tk.Frame(toolbar, bg=toolbar["bg"])
        summary.pack(fill="x", pady=(0, 10))
        self.route_badge = theme.Pill(summary, toolbar["bg"])
        self.route_badge.set("待核验", "quiet")
        self.route_badge.pack(side="left", anchor="n", padx=(0, 10))
        self.route_summary = self.label(summary, "检查当前配置可确认 AgentRoute 是否已启用。",
                                        color=MUTED, background=toolbar["bg"], wraplength=500)
        self.route_summary.bind("<Configure>", lambda e: self.route_summary.configure(wraplength=max(110, e.width)))
        self.route_summary.pack(side="left", fill="x", expand=True, pady=(2, 0))
        self.route_actions = tk.Frame(toolbar, bg=toolbar["bg"])
        self.route_actions.pack(fill="x")
        self.apply_button = self.button(self.route_actions, "下发 AgentRoute", "play", lambda: proxy_profile_ui.open_dialog(
            self.app, v2ray_apply=lambda: assistant_dialogs.preview(self), v2ray_ready=self.can_apply), primary=True)
        self.scan_button = self.button(self.route_actions, "检查当前配置", "refresh", self.verify_network)
        self.reset_button = self.button(self.route_actions, "一键恢复助手改动", "back", self.reset_configuration)
        self.apply_button.grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.scan_button.grid(row=0, column=1, sticky="w")
        self.reset_button.grid(row=1, column=0, sticky="w", padx=(0, 8), pady=(4, 0))
        self.button(self.route_actions, "公司内网直连", "route", self.edit_lan).grid(
            row=1, column=1, sticky="w", pady=(4, 0))
        self.action_feedback = self.label(toolbar, color=MUTED, background=toolbar["bg"])
        tk.Frame(card.body, height=1, bg=LINE).pack(fill="x", pady=(11, 3))
        maintenance = self.more_actions(card.body, "规则维护与客户端")
        self.route_maintenance = maintenance
        self.route_maintenance_layout(maintenance)

    def route_maintenance_layout(self, parent):
        sections = (
            ("规则维护", (
                ("rules", "查看规则", "copy", self.show_rules, "固定域名及规则顺序"),
                ("update", "更新规则库", "refresh", lambda: self.change("update"), "下载并校验规则"),
                ("restore", "回滚代理配置", "back", lambda: self.change("restore"), "恢复下发前的 v2rayN 路由"),
                ("snapshot", "恢复规则快照", "back", lambda: assistant_dialogs.rollback(self), "仅撤销上次规则覆盖"),
            )),
            ("客户端与应用", (
                ("client", "定位 v2rayN", "display", self.choose_client, "选择实际使用的客户端"),
                ("desktop", "桌面端熔断", "shield", self.open_desktop_guard, "配置专用入口和应用防护"),
            )),
        )
        buttons = {}
        for col, (title, actions) in enumerate(sections):
            parent.columnconfigure(col, weight=1, uniform="maintenance")
            group = tk.Frame(parent, bg=parent["bg"], highlightbackground=LINE, highlightthickness=1, padx=9, pady=8)
            group.grid(row=0, column=col, sticky="nsew", padx=(0, 4) if col == 0 else (4, 0))
            self.label(group, title, background=group["bg"], font=(FONT[0], 10, "bold")).grid(
                row=0, column=0, columnspan=2, sticky="w", pady=(0, 7))
            group.columnconfigure(1, weight=1)
            for row, (key, label, glyph, command, detail) in enumerate(actions, 1):
                buttons[key] = self.button(group, label, glyph, command)
                buttons[key].grid(row=row, column=0, sticky="ew", padx=(0, 8), pady=(0, 5))
                self.label(group, detail, color=MUTED, background=group["bg"], wraplength=155).grid(
                    row=row, column=1, sticky="w", pady=(0, 5))
        self.update_button, self.restore_button = buttons["update"], buttons["restore"]

    def show_route_feedback(self, text, *, color=MUTED):
        self.action_feedback.configure(text=text, fg=color)
        if text and not self.action_feedback.winfo_manager():
            self.action_feedback.pack(fill="x", after=self.route_actions, pady=(8, 0))
        elif not text:
            self.action_feedback.pack_forget()

    def result_table(self, panel, title, headers):
        card = theme.Card(panel, variant="compact")
        card.pack(fill="x")
        self.heading(card.body, "pulse", title)
        table = tk.Frame(card.body, bg=PAPER, highlightbackground=LINE, highlightthickness=1)
        table.pack(fill="x")
        table.columnconfigure(3, weight=1)
        tint = "#eaf2fb"
        tk.Frame(table, bg=tint).grid(row=0, column=0, columnspan=5, sticky="nsew")
        self.label(table, headers[0], background=tint, color=MUTED).grid(
            row=0, column=0, columnspan=2, sticky="ew", padx=(12, 4), pady=7)
        for col, label in enumerate(headers[1:], 2):
            self.label(table, label, background=tint, color=MUTED).grid(
                row=0, column=col, sticky="ew", padx=9, pady=7)
        return table

    def result_row(self, table, index, name, glyph, *, compact=False):
        row = 2 * index + 2
        background = PAPER if index % 2 else "#f4f8fe"
        tk.Frame(table, bg=LINE, height=1).grid(row=row-1, column=0, columnspan=5, sticky="ew")
        tk.Frame(table, bg=background).grid(row=row, column=0, columnspan=5, sticky="nsew")
        theme.icon(table, glyph, background=background, size=12).grid(row=row, column=0, sticky="w", padx=(10, 5))
        self.label(table, name, background=background).grid(row=row, column=1, sticky="w", padx=(0, 9),
                                                           pady=4 if compact else 5)
        status = theme.Pill(table, background)
        status.grid(row=row, column=2, padx=(0, 8), sticky="w")
        detail = self.label(table, background=background)
        self.copy_menu.bind(detail)
        detail.configure(wraplength=190)
        detail.grid(row=row, column=3, sticky="ew", padx=(5, 10), pady=4)
        return row, status, detail

    def routing_layout(self, route):
        self.routing_toolbar(route)
        security = tk.Frame(route, bg=route["bg"])
        security.pack(fill="x", pady=(0, 12))
        self.protection = ProtectionControls(self, security)
        self.claude_layout(route)
        table = self.result_table(route, "检测结果", ("检查项目", "状态", "结果 / 详情"))
        glyphs = ("display", "display", "link", "windows", "database", "file", "file", "stack", "refresh", "shield")
        for index, (name, glyph) in enumerate(zip(diagnostics.ROWS, glyphs)):
            _, status, detail = self.result_row(table, index, name, glyph)
            self.wrap.append(detail)
            self.rows[name] = (status, detail)

    def edit_lan(self):
        try:
            original = oneclick.lan_entries()
        except (ValueError, OSError):
            self.show_route_feedback("内网清单 lan-domains.json 无法读取，请检查文件内容或权限。", color=COLORS["bad"])
            return
        dialog = tk.Toplevel(self.app, bg=BG)
        dialog.title("公司内网直连")
        dialog.transient(self.app)
        card = theme.Card(dialog)
        card.pack(fill="both", expand=True, padx=14, pady=14)
        self.heading(card.body, "route", "公司内网直连")
        self.label(card.body, "每行填一个主机名，如 wiki.example.com。要包含子域名，填 domain:office.example.com。"
                   "\n内网 IP、常用内网后缀和国内域名已有规则。五组专项服务和专用入口优先。"
                   "\n仅保存在本机，保存后需重新下发 AgentRoute。清空并保存可移除自定义项。",
                   background=PAPER, wraplength=500).pack(anchor="w", pady=(0, 10))
        editor = scrolledtext.ScrolledText(card.body, width=62, height=10, font=(FONT, 10), wrap="none")
        editor.pack(fill="both", expand=True)
        editor.insert("1.0", "\n".join(original))
        hint = self.label(card.body, "", background=PAPER, color=COLORS["bad"], wraplength=500)
        hint.pack(anchor="w", pady=4)
        def save():
            entries = [s.strip() for s in editor.get("1.0", "end").splitlines() if s.strip()]
            try:
                count = oneclick.save_lan_entries(entries, original)
            except (ValueError, OSError) as error:
                hint.configure(text=str(error))
                return
            dialog.destroy()
            self.show_route_feedback(f"已保存 {count} 项内网域名。点击「下发 AgentRoute」后生效。", color=COLORS["warn"])
        self.button(card.body, "保存清单", "database", save, primary=True).pack(side="left")
        self.button(card.body, "取消", "back", dialog.destroy).pack(side="right")

    def claude_layout(self, route):
        area = tk.Frame(route, bg=route["bg"])
        area.pack(fill="x", pady=(0, 12))
        table = self.result_table(area, "Claude 专项防护", ("检查项目", "状态", "本机快照 · 不连接 Claude"))
        self.claude_rows = {}
        self.review_pending = False
        _, self.browser_snapshot, self.browser_note = self.result_row(table, 0, "网页端样本", "globe", compact=True)
        self.wrap.append(self.browser_note)
        self.reset_browser_snapshot()
        for i, title in enumerate(claude_protection.CHECKS, 1):
            _, badge, detail = self.result_row(table, i, title, "shield", compact=True)
            self.claude_rows[title] = (badge, detail)
            self.wrap.append(detail)
        bar = tk.Frame(table.master, bg=PAPER)
        bar.pack(fill="x", pady=(8, 0))
        self.review_button = self.button(bar, "重新核验", "refresh", self.review_claude)
        self.review_button.pack(side="left")
        self.button(bar, "应用熔断", "shield", self.open_desktop_guard).pack(side="left", padx=6)
        self.button(bar, "CLI 配置来源", "display", lambda: maintenance_ui.open_window(
            self.app, self.begin_browser, self.scan_apps, show_sources=True, facts=self.environment)).pack(side="left")
        self.review_time = self.label(bar, "仅读取，不改规则", background=PAPER, color=MUTED)
        self.review_time.pack(side="right")

    def reset_browser_snapshot(self):
        self.browser_snapshot.set("未实测", "quiet")
        self.browser_note.configure(text="在「本机环境检测」运行浏览器实测。样本只代表检测页，不代表 Claude 请求。", fg=MUTED)

    def reset_claude_review(self):
        self.reset_browser_snapshot()
        for badge, detail in self.claude_rows.values():
            badge.set("待核验", "quiet")
            detail.configure(text="")
        self.review_time.configure(text="线路已变更，请复查")

    def review_claude(self):
        if self.review_pending:
            return
        generation = self.route_generation
        self.review_pending = True
        self.review_button.state(["disabled"])
        self.review_time.configure(text="正在读取本机状态…")
        def done(report, error):
            self.review_pending = False
            self.review_button.state(["!disabled"])
            if generation != self.route_generation:
                if not self.busy:
                    self.review_claude()
                return
            for name, (badge, detail) in self.claude_rows.items():
                state, description, tone = (report or {}).get(name, claude_protection.UNREAD)
                badge.set(state, tone)
                detail.configure(text=description, fg=COLORS.get(tone, TEXT))
            self.review_time.configure(text=datetime.now().strftime("%H:%M:%S 本机快照"))
        assistant_dialogs.task(self, self.app, claude_protection.inspect, done, scoped=False)

    def change_desktop_port(self, restore):
        if self.busy or self.protection.working:
            return
        mode = DESKTOP_PORT_ACTIONS[restore]
        action = "恢复" if restore else "配置"
        message = f"正在{action} v2rayN 桌面专用入口，并核对运行状态。"
        if self.desktop_panel and self.desktop_panel.window.winfo_exists():
            self.desktop_panel.feedback.configure(text=message)
        self.submit(mode, lambda: diagnostics.run_change(mode), message)

    def show_rules(self):
        dialog = tk.Toplevel(self.app, bg=BG)
        dialog.title("AgentRoute 规则")
        dialog.transient(self.app)
        card = theme.Card(dialog)
        card.pack(fill="both", expand=True, padx=14, pady=14)
        self.heading(card.body, "stack", "五项服务的固定出口")
        for key in ("规则下发状态", "Claude 固定路由"):
            badge, detail = self.rows[key]
            state = badge.itemcget(badge.find_all()[-1], "text")
            label = self.label(card.body, f"{key}  {state}\n{detail.cget('text')}", background=PAPER)
            label.configure(wraplength=470)
            label.pack(fill="x", pady=(0, 8))
        text = scrolledtext.ScrolledText(card.body, width=70, height=18, wrap="word", font=FONT)
        text.pack(fill="both", expand=True, pady=(0, 8))

        request = 0

        def display(value):
            text.configure(state="normal")
            text.delete("1.0", "end")
            text.insert("1.0", value)
            text.configure(state="disabled")

        try:
            rules = oneclick.routing_rules()
            domains = (f"{r['remarks']}\n" + "\n".join(r["domain"]) for r in rules
                       if r["remarks"] in oneclick.SERVICE_RULES)
            listing = ("以下五组共用固定出口，含本机增补。点击「核验专项域名」可查看遥测、42 个扩展域名和服务入口 IP 样本。\n\n"
                       + "\n\n".join(domains) + "\n\n模板规则顺序\n" +
                       "\n".join(f"{i}. {r['remarks']} → {r['outboundTag']}" for i, r in enumerate(rules, 1)))
        except (OSError, ValueError) as error:
            listing = str(error)
        display(listing)

        def edit_domains():
            path = oneclick.service_domains_file()
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with path.open("x", encoding="utf-8") as file:
                        file.write(json.dumps({key: [] for key in oneclick.SERVICE_KEYS}, indent=2) + "\n")
                except FileExistsError:
                    pass
                subprocess.Popen([str(Path(os.environ["SystemRoot"]) / "System32" / "notepad.exe"), str(path)])
            except OSError as error:
                display(str(error))

        def show(action=None):
            nonlocal request
            request += 1
            if action is None:
                display(listing)
                return
            ticket = request
            display("正在读取本机配置和日志…" if action == diagnostics.recent_rejected_domains
                    else "正在本地模拟域名路由，不连接目标网站…")

            def finish(value):
                audit.state(["!disabled"])
                rejected.state(["!disabled"])
                if ticket == request:
                    display(value)

            audit.state(["disabled"])
            rejected.state(["disabled"])
            self.auxiliary("rule-rejections", (dialog, finish), action)

        self.label(card.body, "增补格式为 full:精确域名或 domain:域名后缀。保存后重新下发。", background=PAPER).pack(anchor="w")
        actions = tk.Frame(card.body, bg=PAPER)
        actions.pack(fill="x", pady=(8, 0))
        audit = self.button(actions, "核验专项域名", "shield", lambda: show(diagnostics.audit_claude_domains), primary=True)
        audit.pack(side="left", padx=(0, 6))
        rejected = self.button(actions, "查看近期拒绝", "target", lambda: show(diagnostics.recent_rejected_domains))
        rejected.pack(side="left", padx=(0, 6))
        self.button(actions, "规则清单", "route", show).pack(side="left", padx=(0, 6))
        self.button(actions, "编辑增补清单", "copy", edit_domains).pack(side="left", padx=(0, 6))
        close = self.button(actions, "关闭", "back", dialog.destroy)
        close.pack(side="right")
        dialog.bind("<Escape>", lambda _: dialog.destroy())
        close.focus_set()

    def add_residential(self, spec, feedback):
        if self.busy:
            feedback.configure(text="已有操作正在运行，请稍候。")
            return False
        self.residential_feedback = feedback
        feedback.configure(text="正在预检住宅线路并写入新节点。必要时请确认管理员权限。")
        self.submit("residential", lambda: diagnostics.run_change("residential", spec))
        return True

    @staticmethod
    def lookup_residential(spec):
        import residential

        try:
            exe, _ = oneclick.current_app()
        except oneclick.ClientNotRunning:
            exe = oneclick.selected_client()
            if not exe or not exe.is_file():
                return None
        return residential.find_standalone(exe, spec)

    def environment_tools(self, page):
        card = theme.Card(page)
        card.pack(fill="x", pady=(0, 10))
        heading = self.heading(card.body, "globe", "公网出口")
        self.public_button = self.button(heading, "重新检测", "target", self.manual_public_ip)
        self.public_button.pack(side="right")
        self.public_state = theme.Pill(heading)
        self.public_state.set("待检查", "quiet")
        self.public_state.pack(side="right", padx=(0, 8))
        self.public = self.label(card.body, "启动后自动检测公网出口和 IP 匹配度。", background=PAPER, color=MUTED)
        self.public.configure(wraplength=340)
        self.public.pack(fill="x")
        self.exit_metrics = []
        self.public_details = tk.Frame(card.body, bg=PAPER)
        self.public_details.pack(fill="x")

        self.binding_action = tk.Frame(card.body, bg=PAPER)
        self.bind_socks = self.button(self.binding_action, "替换为当前住宅出口", "refresh", self.replace_socks)
        self.bind_socks.pack(side="left")
        self.binding_note = self.label(self.binding_action, "五项服务仍绑定另一条线路。", background=PAPER, color=MUTED)
        self.binding_note.pack(side="left", padx=6)

        tools = theme.Card(page)
        tools.pack(fill="x", pady=(0, 9))
        self.heading(tools.body, "tools", "检测工具")
        toolbar = tk.Frame(tools.body, bg=PAPER)
        toolbar.pack(fill="x")
        sync = self.button(toolbar, "浏览器实测并同步", "database", self.open_browser, primary=True)
        buttons = [sync, *(self.button(toolbar, label, glyph, lambda link=url: webbrowser.open(link))
                           for (label, url), glyph in zip(LINKS, ("globe", "database", "video")))]
        buttons.append(self.button(toolbar, "Microsoft Store 网络修复", "display", self.open_store_repair))
        buttons.insert(0, self.button(toolbar, "网络诊断", "target", lambda: assistant_dialogs.diagnostic(self)))
        buttons.insert(2, self.button(toolbar, "出口历史", "database", lambda: assistant_dialogs.history(self)))
        self.label(tools.body, "浏览器实测会访问 IPinfo、DNS Leak 和 Google STUN，可能暴露当前出口。结果回传本机。",
                   background=PAPER, color=MUTED).pack(anchor="w")
        theme.wrap_buttons(toolbar, buttons)

        update = theme.Card(page, variant="compact")
        update.pack(fill="x", pady=(0, 10))
        header = self.heading(update.body, "windows", "Windows 自动更新")
        self.wu_pill = theme.Pill(header)
        self.wu_pill.pack(side="right")
        self.wu_detail = self.label(update.body, background=PAPER, color=MUTED, wraplength=440)
        self.wu_detail.pack(fill="x", pady=(0, 6))
        bar = tk.Frame(update.body, bg=PAPER)
        bar.pack(fill="x")
        self.wu_button = self.button(bar, "关闭自动更新", "shield", self.change_windows_update)
        self.wu_button.pack(side="left")
        self.button(bar, "系统更新设置", "display", lambda: os.startfile("ms-settings:windowsupdate")).pack(
            side="left", padx=6)
        self.button(bar, "刷新状态", "refresh", self.read_windows_update).pack(side="left")
        self.read_windows_update()

    def read_windows_update(self, message=""):
        state = windows_update.status()
        self.wu_action = state.action
        self.wu_pill.set(state.title, state.tone)
        self.wu_detail.configure(text=(message + "\n" if message else "") + state.detail)
        self.wu_button.configure(text="恢复原设置" if state.action == "restore" else "关闭自动更新",
                                 state="normal" if state.action and not self.busy else "disabled")

    def change_windows_update(self):
        if self.busy or self.protection.working:
            return
        requested = self.wu_action
        self.read_windows_update()
        if not requested or requested != self.wu_action:
            return
        disable = requested == "disable"
        if disable and not messagebox.askyesno(
                "关闭 Windows 自动更新",
                "这会影响整台电脑，安全补丁也需要手动安装。已开始的更新可能继续。\n\n"
                "助手将保留手动更新功能，可随时恢复原设置。确定关闭自动更新？",
                default="no", parent=self.app):
            return
        mode = oneclick.WINDOWS_UPDATE_ACTIONS[0 if disable else 1]
        self.wu_detail.configure(text="正在修改本机策略，请确认 Windows 管理员授权。")
        self.submit(mode, lambda: diagnostics.run_change(mode))

    def open_store_repair(self):
        if self.store_repair and self.store_repair.window.winfo_exists():
            self.store_repair.window.lift()
            return
        self.store_repair = StoreRepair(self, self.change_store_repair, self.refresh_store_repair)
        self.refresh_store_repair()

    def refresh_store_repair(self):
        repair = self.store_repair
        repair.checking = True
        repair.set_busy(True)
        self.auxiliary("store-loopback-read", repair, store_loopback.status)

    def change_store_repair(self, enable):
        if self.busy or self.protection.working:
            return
        mode = oneclick.STORE_ACTIONS[0 if enable else 1]
        self.store_repair.info.configure(text="请处理 Windows 管理员授权提示。")
        self.submit(mode, lambda: diagnostics.run_change(mode))

    def paint_public(self, rows):
        self.exit_rows = tuple(rows)
        self.exit_metrics.clear()
        for item in self.public_details.winfo_children():
            item.destroy()
        self.public.configure(text="")
        for summary, country, zone, okay in rows:
            headline, *fields = summary.splitlines()
            surface = theme.Card(self.public_details, variant="compact")
            surface.pack(fill="x", pady=(0, 5))
            source, separator, address = headline.rpartition(" · ") if okay else (headline, "", "")
            body = surface.body
            body.columnconfigure(0, weight=1)
            if separator:
                self.label(body, source, background=PAPER, color=MUTED).grid(row=0, columnspan=2, sticky="w")
            status, tone = ipinfo_result.exit_status([country if okay else None])
            text = address if separator else headline
            if status == "中国大陆出口":
                text += " · 中国大陆出口"
            reading = self.label(body, text, background=PAPER,
                                 color=ACCENT if tone == "good" else COLORS[tone], font=(FONT[0], 13, "bold"))
            reading.grid(row=1, column=0, sticky="ew")
            self.copy_menu.bind(reading, (lambda value=address: value.split()[0]) if address else None)
            badges = theme.ExitMetrics(body, ipinfo_result.suitability(country, summary) if okay else None)
            badges.grid(row=1, column=1, sticky="e")
            self.exit_metrics.append((badges, country, zone, okay))
            labels = []
            for row, field in enumerate(fields, 3):
                title, separator, value = field.partition(" · ")
                if title not in {"IP 估算位置", "出口类型"}:
                    value = field
                    title = "地址族" if field.startswith("IPv") else "详情"
                label = self.label(body, f"{title}  {value}", background=PAPER, color=MUTED)
                label.grid(row=row, columnspan=2, sticky="ew", pady=(3, 0))
                self.copy_menu.bind(label, lambda current=value: current)
                labels.append(label)
            def resize(event, address_label=reading, metrics=badges, details=labels):
                width = event.width
                stacked = width < metrics.winfo_reqwidth() + 180
                metrics.grid_configure(row=2 if stacked else 1, column=0 if stacked else 1,
                                       columnspan=2 if stacked else 1, sticky="w" if stacked else "e")
                address_label.grid_configure(columnspan=2 if stacked else 1)
                address_label.configure(wraplength=max(90, width - (0 if stacked else metrics.winfo_reqwidth()) - 4))
                for label in details:
                    label.configure(wraplength=max(width - 4, 100))
            body.bind("<Configure>", resize)
        self.update_exit_metrics()

    def update_exit_metrics(self):
        for badges, country, zone, okay in self.exit_metrics:
            target = (environment_settings.preset_for_exit(country, zone) if self.region.get() == AUTO_REGION
                      else environment_settings.PRESETS.get(self.region.get()))
            checks = [(label, environment_guidance.reading(key, self.environment, target, self.windows).status
                       if okay else "unverified") for key, label in ENV_FIELDS
                      if key in {"region", "systemZone", "systemLanguage", "browserZone", "browserLanguage",
                                 "systemLocation", "browserLocation"}]
            badges.update_checks(checks)

    def sidebar_layout(self, sidebar):
        overview = theme.Card(sidebar)
        overview.pack(fill="x", pady=(0, 10))
        self.heading(overview.body, "stack", "线路概览")
        grid = tk.Frame(overview.body, bg=PAPER)
        grid.pack(fill="x")
        grid.columnconfigure(2, weight=1)
        fields = (("route", "当前线路", "pulse"), ("exitCountry", "路由出口国家", "region"),
                  ("browserZone", "网页时区", "clock"), ("systemZone", "Windows 时区", "windows"),
                  ("region", "Windows 区域", "globe"), ("browserVersion", "浏览器版本", "display"),
                  ("browserCpu", "逻辑 CPU", "cpu"))
        self.overview_values = {}
        self.mode_chip = theme.Pill(grid)
        self.mode_chip.set("待确认", "quiet")
        for index, (key, name, glyph) in enumerate(fields):
            label = self.mode_chip if key == "route" else self.label(grid, "未验证", background=PAPER)
            self.sidebar_row(grid, index, glyph, name, label)
            self.overview_values[key] = label

        card = theme.Card(sidebar)
        card.pack(fill="x")
        self.heading(card.body, "windows", "Windows 地区配置")
        grid = tk.Frame(card.body, bg=PAPER)
        grid.pack(fill="x")
        grid.columnconfigure(2, weight=1)
        self.region = tk.StringVar(value=AUTO_REGION)
        self.region_selector = ttk.Combobox(grid, state="readonly", values=(AUTO_REGION, *environment_settings.PRESETS),
                                            textvariable=self.region, width=11)
        self.sidebar_row(grid, 0, "location", "设置地区", self.region_selector)
        self.environment_plan = self.label(grid, "选择目标地区后可查看差异。", background=PAPER, color=MUTED)
        self.sidebar_row(grid, 1, "globe", "系统一致性", self.environment_plan)
        for index, (key, label, glyph) in enumerate((("systemLanguage", "Windows 首选语言", "file"),
                                                    ("browserLanguage", "网页语言", "globe")), 2):
            line = self.label(grid, "未验证", background=PAPER)
            self.sidebar_row(grid, index, glyph, label, line)
            self.overview_values[key] = line
        buttons = tk.Frame(card.body, bg=PAPER)
        buttons.pack(fill="x", pady=(13, 0))
        self.env_apply = self.button(buttons, "一键设置环境", "play", self.apply_environment, primary=True)
        self.env_restore = self.button(buttons, "恢复环境", "back", self.restore_environment)
        self.env_apply.pack(side="left", fill="x", expand=True, padx=(0, 7))
        self.env_restore.pack(side="right")
        self.env_feedback = self.label(card.body, "", background=PAPER, color=MUTED)
        self.env_feedback.pack(fill="x", pady=(3, 0))
        self.region.trace_add("write", lambda *_: self.show_environment())
        sidebar.bind("<Configure>", self.resize_sidebar)

        preferences = theme.Card(sidebar)
        preferences.pack(fill="x", pady=(10, 0))
        self.heading(preferences.body, "tools", "启动与通知")
        try:
            starts = desktop_preferences.startup_enabled()
            notifies = desktop_preferences.notifications_enabled()
        except OSError:
            starts, notifies = False, True
        self.startup_pref = tk.BooleanVar(value=starts)
        self.notice_pref = tk.BooleanVar(value=notifies)
        self.preference_status = self.label(preferences.body, "", background=PAPER, color=MUTED)
        ttk.Checkbutton(preferences.body, text="登录 Windows 时启动", variable=self.startup_pref,
                        command=self.toggle_startup).pack(anchor="w")
        ttk.Checkbutton(preferences.body, text="弹出异常通知", variable=self.notice_pref,
                        command=self.toggle_notifications).pack(anchor="w", pady=(5, 0))
        test = self.button(preferences.body, "测试通知", "display", self.test_notification)
        test.pack(anchor="w", pady=(8, 0))
        self.preference_status.configure(wraplength=210)
        self.preference_status.pack(fill="x")
        if starts:
            self.refresh_startup_feedback()

    def refresh_startup_feedback(self):
        allowed = desktop_preferences.startup_allowed()
        detail = "已登记。登录后以最小化方式运行。" if allowed else "此项已被 Windows 启动应用设置关闭。"
        self.preference_status.configure(text=detail, fg=MUTED if allowed else COLORS["warn"])

    def toggle_startup(self):
        enabled = self.startup_pref.get()
        try:
            desktop_preferences.set_startup(enabled)
            if enabled:
                self.refresh_startup_feedback()
            else:
                self.preference_status.configure(text="已关闭登录启动。", fg=MUTED)
        except (OSError, ValueError, RuntimeError) as error:
            self.startup_pref.set(not enabled)
            self.preference_status.configure(text=str(error), fg=COLORS["warn"])

    def toggle_notifications(self):
        enabled = self.notice_pref.get()
        try:
            desktop_preferences.set_notifications(enabled)
        except OSError as error:
            self.notice_pref.set(not enabled)
            self.preference_status.configure(text=str(error), fg=COLORS["warn"])
            return
        self.notice = desktop_preferences.NotificationGate()
        if not enabled:
            self.notice_queue.clear()
            if self.notice_window:
                self.notice_window.destroy()
                self.notice_window = None

    def test_notification(self):
        self.notice_queue.append(("通知测试", "CC Assistant 可以显示异常提示。", None))
        self.show_notice()

    def notify(self, key, issue, heading, detail, threshold=1, *, action=None):
        if (not self.notice_pref.get() or monotonic() < self.notice_after
                or not self.notice.update(key, issue, threshold)):
            return
        if len(self.notice_queue) < 4:
            self.notice_queue.append((heading, detail, action))
        self.show_notice()

    def show_notice(self):
        if self.notice_window or not self.notice_queue:
            return
        heading, detail, action = self.notice_queue.pop(0)
        window = tk.Toplevel(self.app)
        self.notice_window = window
        window.title("CC Assistant 通知")
        window.resizable(False, False)
        window.attributes("-topmost", True)
        window.attributes("-toolwindow", True)
        card = theme.Card(window)
        card.pack(fill="both", expand=True)
        self.heading(card.body, "info", heading)
        label = self.label(card.body, detail, background=PAPER, color=MUTED)
        label.configure(wraplength=290)
        label.pack(fill="x", pady=(3, 8))

        def dismiss():
            if self.notice_window is window:
                self.notice_window = None
                window.destroy()
                self.app.after(150, self.show_notice)

        buttons = tk.Frame(card.body, bg=PAPER)
        buttons.pack(fill="x")
        if action is not None:
            def open_action():
                dismiss()
                action()
            self.button(buttons, "查看防护", "shield", open_action, primary=True).pack(side="left")
        self.button(buttons, "关闭", "back", dismiss).pack(side="right")
        window.protocol("WM_DELETE_WINDOW", dismiss)
        window.update_idletasks()
        width, height = max(330, window.winfo_reqwidth()), window.winfo_reqheight()
        x = max(0, self.app.winfo_screenwidth() - width - 24)
        y = max(0, self.app.winfo_screenheight() - height - 92)
        window.geometry(f"{width}x{height}+{x}+{y}")
        self.app.after(8000, dismiss)

    def background_checks(self):
        if not self.busy:
            self.system_info()
            self.auxiliary("notice-task", 0, diagnostics.task_result)
            self.auxiliary("scan-clients", self.scan_id, proxy_inventory.running_clients)
            if self.notice_pref.get():
                self.auxiliary("agent-rejection-notice", 0,
                               lambda: diagnostics.recent_rejected_domains(desktop_only=True))
        self.app.after(60000, self.background_checks)

    def notice_environment(self):
        target = environment_settings.PRESETS.get(self.region.get())
        if self.region.get() == AUTO_REGION:
            target = environment_settings.preset_for_exit(self.environment.get("exitCountry"), self.environment.get("exitZone"))
        mismatches = [title for key, title in ENV_FIELDS
                      if environment_guidance.reading(key, self.environment, target, self.windows).status == "mismatch"]
        self.notify("environment", bool(mismatches), "环境与预设不一致", "请打开本机环境检测查看：" + "、".join(mismatches))

    def apps_layout(self, page):
        toolbar = tk.Frame(page, bg=page["bg"])
        toolbar.pack(fill="x", pady=(0, 8))
        self.app_scan_button = self.button(toolbar, "重新扫描", "refresh", self.scan_apps, primary=True)
        self.app_scan_button.pack(side="left")
        self.button(toolbar, "Claude 与浏览器维护", "display", lambda: maintenance_ui.open_window(
            self.app, self.begin_browser, self.scan_apps, facts=self.environment)).pack(side="left", padx=6)
        self.cleanup_hint = self.label(toolbar, "", background=page["bg"], color=COLORS["warn"])
        self.cleanup_hint.pack(side="left", padx=5)
        self.app_status = self.label(page, "检查 Windows 应用和已知的本地数据路径。", background=page["bg"], color=MUTED)
        self.app_status.configure(wraplength=390)
        self.app_status.pack(fill="x", pady=(0, 8))
        for key, app in app_inventory.APPS.items():
            card = theme.Card(page, variant="compact")
            card.pack(fill="x", pady=(0, 7))
            title = self.heading(card.body, "display", app.name)
            pill = theme.Pill(title)
            pill.set("待扫描", "quiet")
            pill.pack(side="right")
            detail = self.label(card.body, "等待检测", background=PAPER, color=MUTED)
            detail.configure(wraplength=355)
            detail.pack(fill="x", pady=(0, 4))
            self.copy_menu.bind(detail)
            self.wrap.append(detail)
            command = ttk.Entry(card.body)
            command.insert(0, app.command)
            command.configure(state="readonly")
            command.pack(fill="x", pady=(0, 5))
            self.copy_menu.bind(command, command.get)
            actions = tk.Frame(card.body, bg=PAPER)
            actions.pack(fill="x")
            install = self.button(actions, "一键安装", "play", lambda name=key: self.install_app(name), primary=True)
            links = [
                self.button(actions, "复制命令", "copy", lambda value=app.command: self.copy_command(value)),
                self.button(actions, "官网", "globe", lambda url=app.website: webbrowser.open(url)),
                self.button(actions, "安装说明", "target", lambda url=app.help_page: webbrowser.open(url)),
                self.button(actions, "打开数据位置", "display", lambda name=key: self.open_app_data(name)),
            ]
            theme.wrap_buttons(actions, (install, *links))
            self.app_rows[key] = (pill, detail, install, links[-1])

    def copy_command(self, command):
        self.app.clipboard_clear()
        self.app.clipboard_append(command)
        self.app_status.configure(text="PowerShell 安装命令已复制。", fg=MUTED)

    def open_app_data(self, key):
        data = self.app_results.get(key)
        if data and data[3]:
            path = data[3][0]
            try:
                os.startfile(path if path.is_dir() else path.parent)
            except OSError as error:
                self.app_status.configure(text=str(error), fg=COLORS["warn"])

    def scan_apps(self):
        if self.apps_loading or self.installing_app is not None:
            return
        self.apps_loading = True
        self.app_status.configure(text="正在读取 Windows 应用登记与历史路径。", fg=MUTED)
        self.refresh_controls()
        self.auxiliary("apps", 0, app_inventory.detect)
        self.auxiliary("cleanup-record", 0, claude_recovery.pending)

    def render_apps(self, data):
        self.app_results = data
        for key, report in data.items():
            installed, version, executable, traces, incomplete = report
            pill, detail, _, open_data = self.app_rows[key]
            state = "已发现" if installed else "待验证" if incomplete else "未发现"
            pill.set(state, "good" if installed else "quiet")
            if key == "claude-desktop" and version and not installed:
                pill.set("仅有安装登记", "warn")
            lines = []
            if key == "claude-desktop" and version and not installed:
                lines.append(f"登记版本 {version}，未找到可启动程序。可重新安装。")
            elif version:
                lines.append(f"已登记版本 {version}")
            elif executable:
                lines.append(f"已找到 {executable.name}")
            if traces:
                paths = "、".join(self.display_user_path(path) for path in traces)
                label = "本地数据" if installed or incomplete else "疑似遗留数据"
                lines.append(f"发现 {len(traces)} 项{label}：{paths}")
            else:
                lines.append("常用位置未发现本地数据。")
            detail.configure(text="\n".join(lines))
            open_data.configure(state="normal" if traces else "disabled")

    @staticmethod
    def display_user_path(path):
        try:
            return "~/" + path.relative_to(Path.home()).as_posix()
        except ValueError:
            return str(path)

    def install_app(self, key):
        report = self.app_results.get(key, (False, ""))
        reinstall = key == "claude-desktop" and bool(report[0] or report[1])
        if self.apps_loading or self.installing_app is not None or (report[0] and not reinstall):
            return
        self.installing_app = key
        self.app_status.configure(text=f"正在用 PowerShell 安装 {app_inventory.APPS[key].name}。如有提示，请在安装窗口处理。", fg=MUTED)
        self.refresh_controls()
        self.auxiliary("app-install", key, lambda: app_inventory.install(key, reinstall=True) if reinstall else app_inventory.install(key))

    def sidebar_row(self, grid, index, glyph, text, value):
        row = index * 3
        tk.Frame(grid, bg=LINE, height=1).grid(row=row, column=0, columnspan=3, sticky="ew")
        theme.icon(grid, glyph, size=11).grid(row=row+1, column=0, sticky="w", padx=(1, 6))
        self.label(grid, text, background=PAPER).grid(row=row+1, column=1, sticky="w", padx=(0, 8), pady=7)
        value.grid(row=row+1, column=2, sticky="w" if isinstance(value, theme.Pill) else "ew", pady=3)
        if isinstance(value, tk.Label):
            self.copy_menu.bind(value)


    def open_desktop_guard(self):
        if self.desktop_panel and self.desktop_panel.window.winfo_exists():
            self.desktop_panel.window.lift()
        else:
            self.desktop_panel = desktop_controls.DesktopControls(self.app, self.change_desktop_port,
                                                                   self.review_claude)
            self.desktop_panel.set_port_busy(self.busy or self.protection.working)

    def choose_client(self):
        filename = filedialog.askopenfilename(
            parent=self.app, title="选择 v2rayN 客户端", filetypes=[("v2rayN 客户端", "v2rayN.exe"), ("可执行文件", "*.exe")])
        if filename:
            try:
                oneclick.select_client(filename)
            except (OSError, ValueError) as error:
                self.info.configure(text=str(error), fg=COLORS["warn"])
            else:
                self.scan()

    def environment_layout(self, page):
        toolbar = tk.Frame(page, bg=page["bg"])
        toolbar.pack(fill="x", pady=(0, 12))
        actions = (("复制检测地址", "copy", self.copy_browser, False),
                   ("刷新 Windows 读数", "refresh", lambda: self.system_info(manual=True), False),
                   ("定位设置", "location", lambda: os.startfile("ms-settings:privacy-location"), False))
        buttons = [self.button(toolbar, label, glyph, command, primary=primary)
                   for label, glyph, command, primary in actions]
        theme.wrap_buttons(toolbar, buttons)
        self.environment_toolbar = toolbar
        self.windows_refresh_status = self.label(page, "", color=MUTED, background=page["bg"])
        privacy = self.result_table(page, "DNS 和浏览器实测", ("检查项目", "状态", "当前读数"))
        for index, (name, glyph) in enumerate(PRIVACY_FIELDS):
            row, status, detail = self.result_row(privacy, index, "DNS 核验" if name == "DNS 实测" else name, glyph, compact=True)
            self.privacy_rows[name] = status, detail
            self.wrap.append(detail)
            if name == "DNS 实测":
                ttk.Button(privacy, text="详情", style="Compact.TButton", command=self.show_dns_details).grid(
                    row=row, column=4, padx=(0, 8), sticky="e")
        self.render_privacy({})
        table = self.result_table(page, "本机环境检测结果", ("检查项目", "状态", "当前读数"))
        glyphs = ("region", "clock", "clock", "windows", "globe", "file",
                  "region", "display", "cpu", "display", "location", "location")
        self.environment_pills = {}
        row, self.ipv6_pill, self.ipv6_value = self.result_row(table, 0, "物理网卡 IPv6", "globe", compact=True)
        self.ipv6_pill.set("未验证", "quiet")
        self.ipv6_value.configure(text="等待读取联网物理网卡。")
        ipv6_actions = tk.Frame(table, bg=self.ipv6_value["bg"])
        ipv6_actions.grid(row=row, column=4, sticky="e", padx=(0, 8), pady=3)
        self.ipv6_disable = ttk.Button(ipv6_actions, text="一键关闭", style="Compact.TButton",
                                       command=lambda: self.change_ipv6("ipv6-disable"))
        self.ipv6_restore = ttk.Button(ipv6_actions, text="恢复 IPv6", style="Compact.TButton",
                                       command=lambda: self.change_ipv6("ipv6-restore"))
        self.ipv6_disable.pack(side="left", padx=(0, 4))
        self.ipv6_restore.pack(side="left")
        for index, ((key, title), glyph) in enumerate(zip(ENV_FIELDS, glyphs), start=1):
            row, status, detail = self.result_row(table, index, title, glyph, compact=True)
            button = ttk.Button(table, text="核验", style="Compact.TButton",
                                command=lambda field=key, name=title: self.open_environment_guide(field, name))
            button.grid(row=row, column=4, sticky="e", padx=(0, 8), pady=3)
            self.environment_actions[key] = button
            self.environment_values[key] = detail
            self.environment_pills[key] = status
        self.environment_info = self.label(page, "用日常配置档打开检测页。", color=MUTED, background=page["bg"])
        self.environment_info.pack(fill="x", pady=(7, 0))
        self.ipv6_feedback = self.label(page, "", color=MUTED, background=page["bg"])


    def open_environment_guide(self, key, title):
        if self.environment_dialog and self.environment_dialog.winfo_exists():
            self.environment_dialog.lift()
            return
        target = environment_settings.PRESETS.get(self.region.get())
        measured = environment_guidance.reading(key, self.environment, target, self.windows)
        instructions, actions = environment_guidance.guidance(key, self.environment, target, self.browser is not None)
        dialog = tk.Toplevel(self.app, bg=PAPER, padx=18, pady=16)
        self.environment_dialog = dialog
        dialog.withdraw()
        dialog.title(title)
        dialog.transient(self.app)
        dialog.resizable(False, False)
        dialog.bind("<Escape>", lambda _: dialog.destroy())

        self.label(dialog, title, background=PAPER, font=(FONT[0], 12, "bold")).pack(anchor="w")
        status = ENV_STATUS[measured.status]
        details = f"当前读数  {measured.value}"
        if status and status != measured.value:
            details += f"    {status}"
        if measured.expected:
            details += f"\n目标  {measured.expected}"
        elif key in (*environment_guidance.EXIT_FIELDS, *environment_guidance.WINDOWS_REGIONAL_FIELDS,
                     "browserZone", "browserLanguage"):
            details += "\n目标  尚未选择地区"
        summary = self.label(dialog, details, background=PAPER,
                             color=COLORS["warn"] if measured.status == "mismatch" else MUTED)
        summary.configure(wraplength=530)
        summary.pack(fill="x", pady=(6, 10))
        self.copy_menu.bind(summary, lambda: measured.value)
        steps = self.label(dialog, instructions, background=PAPER)
        steps.configure(wraplength=530)
        steps.pack(fill="x")
        buttons = tk.Frame(dialog, bg=PAPER)
        buttons.pack(fill="x", pady=(14, 0))
        feedback = self.label(dialog, background=PAPER, color=MUTED)
        feedback.configure(wraplength=530)
        for action in actions:
            ready = ((action.kind != "apply" or (target is not None and not self.busy))
                     and (action.kind != "probe" or not (self.probing_ip or self.busy)))
            button = ttk.Button(buttons, text=action.label, state="normal" if ready else "disabled",
                                command=lambda item=action: self.run_environment_action(item, dialog, feedback))
            button.pack(side="left", padx=(0, 8))
        close = ttk.Button(buttons, text="关闭", command=dialog.destroy)
        close.pack(side="right")
        dialog.update_idletasks()
        left = self.app.winfo_rootx() + (self.app.winfo_width() - dialog.winfo_reqwidth()) // 2
        top = self.app.winfo_rooty() + (self.app.winfo_height() - dialog.winfo_reqheight()) // 2
        dialog.geometry(f"+{max(0, left)}+{max(0, top)}")
        dialog.deiconify()
        dialog.grab_set()
        close.focus_set()

    def run_environment_action(self, action, dialog, feedback):
        in_panel = {
            "apply": self.apply_environment, "browser": self.copy_browser,
            "browser-current": lambda: self.copy_browser(reuse=True),
            "routing": lambda: self.show_page("路由出口"), "probe": self.public_ip,
        }
        if callback := in_panel.get(action.kind):
            dialog.destroy()
            callback()
            return
        message = ""
        try:
            if action.kind == "settings":
                os.startfile(action.value)
            elif action.kind == "copy":
                self.app.clipboard_clear()
                self.app.clipboard_append(action.value)
                message = "已复制。请粘贴到实测配置档的地址栏。"
            elif action.kind == "help" and not webbrowser.open(action.value):
                message = "无法打开官方帮助。请按上面的步骤操作。"
        except OSError:
            message = "无法打开设置或帮助。请按上面的步骤操作。"
        if message:
            feedback.configure(text=message)
            feedback.pack(fill="x", pady=(8, 0))

    def apply_environment(self):
        target = self.region.get()
        if target == AUTO_REGION:
            self.env_feedback.configure(text="正在实测出口并匹配可恢复的地区设置。", fg=MUTED)
            self.submit("env-apply", lambda: environment_settings.apply_for_exit(diagnostics.probe_public_ip))
            return
        if target not in environment_settings.PRESETS:
            return
        self.env_feedback.configure(text="正在备份并设置 Windows。", fg=MUTED)
        self.submit("env-apply", lambda: environment_settings.apply(target))

    def restore_environment(self):
        self.env_feedback.configure(text="正在恢复上次 Windows 设置。", fg=MUTED)
        self.submit("env-restore", environment_settings.restore)

    def ensure_browser(self):
        if self.browser is None:
            self.browser = environment_check.BrowserSession()
        return self.browser.url

    def open_browser(self):
        try:
            url = self.begin_browser()
            os.startfile(url)
        except OSError:
            self.browser_pending = False
            self.browser_status = "浏览器启动失败，可复制地址到目标配置档。"
            self.render_privacy(self.privacy)
            self.show_environment()
        else:
            self.public_ip()

    def copy_browser(self, *, reuse=False):
        current = (reuse and self.browser is not None and self.browser_route_generation == self.route_generation)
        try:
            url = self.browser.url if current else self.begin_browser()
        except OSError:
            self.browser_pending = False
            self.browser_status = "无法启动本机检测页，请稍后重试。"
            self.render_privacy(self.privacy)
            self.show_environment()
            return
        self.app.clipboard_clear()
        self.app.clipboard_append(url)
        self.browser_status = ("已复制当前检测地址，请继续使用原配置档。" if current
                               else "地址已复制，请在目标配置档打开。")
        self.show_environment()

    def begin_browser(self):
        if self.browser:
            Thread(target=self.browser.close, daemon=True).start()
            self.browser = None
        for field in environment_check.BROWSER_FIELDS:
            self.environment.pop(field, None)
        self.dns_browser = (None, [])
        url = self.ensure_browser()
        self.refresh_dns()
        self.browser_attempt += 1
        self.browser_route_generation = self.route_generation
        self.browser_pending = True
        self.browser_status = "正在等待浏览器打开检测页。"
        self.render_privacy({})
        self.app.after(48000, self.browser_timeout, self.browser_attempt)
        self.show_environment()
        return url

    def browser_timeout(self, attempt):
        if attempt != self.browser_attempt or not self.browser_pending:
            return
        self.browser_pending = False
        if self.browser.opened.is_set():
            self.browser_status = "浏览器回传未完成，可在检测页点击「重新检测」。"
        else:
            self.browser_status = "浏览器未打开检测页。请复制地址，在目标配置档访问。"
        self.render_privacy(self.privacy)
        self.show_environment()

    def system_info(self, *, manual=False):
        self.read_windows_update()
        if self.windows_refresh is not None:
            return
        self.environment_id += 1
        if manual:
            self.windows_refresh = {"windows-facts": None, "ipv6-facts": None}
            self.windows_refresh_status.configure(text="正在读取 Windows 时区、语言、区域、定位和 IPv6。", fg=MUTED)
            self.windows_refresh_status.pack(after=self.environment_toolbar, fill="x", pady=(0, 8))
        self.auxiliary("windows-facts", self.environment_id, environment_check.windows_environment)
        self.auxiliary("ipv6-facts", self.environment_id, ipv6_settings.read_adapters)

    def record_windows_refresh(self, name, error):
        if self.windows_refresh is None:
            return
        self.windows_refresh[name] = error or ""
        if None in self.windows_refresh.values():
            return
        failed = [part for key, part in (("windows-facts", "Windows 设置"), ("ipv6-facts", "网卡 IPv6"))
                  if self.windows_refresh[key]]
        self.windows_refresh = None
        message = f"读取失败（{'、'.join(failed)}）" if failed else "已刷新 Windows 读数"
        self.windows_refresh_status.configure(text=f"{message} · {datetime.now():%H:%M:%S}",
                                              fg=COLORS["warn"] if failed else ACCENT)

    def render_ipv6(self, adapters, error):
        connected = [item for item in (adapters or {}).values() if item["up"]]
        enabled = [item["name"] for item in connected if item["enabled"]]
        self.can_disable_ipv6 = bool(enabled)
        if error or not connected:
            status, tone = "未验证", "quiet"
            detail = "无法读取 IPv6 绑定，请刷新 Windows 读数。" if error else "没有已连接的物理网卡。"
        elif enabled:
            status, tone = "已启用", "bad"
            detail = "、".join(enabled) + "。关闭可能短暂断网。"
        else:
            status, tone = "已关闭", "good"
            detail = "当前联网物理网卡已关闭 IPv6。"
        self.ipv6_pill.set(status, tone)
        self.ipv6_value.configure(text=detail)
        self.refresh_controls()

    def change_ipv6(self, mode):
        if self.busy:
            return
        self.ipv6_feedback.configure(text="等待 Windows 管理员确认并回读网卡设置。", fg=MUTED)
        self.ipv6_feedback.pack(fill="x", pady=(5, 0))
        self.submit(mode, lambda: diagnostics.run_change(mode))

    def profile_reminders(self):
        def finish(names, error):
            if names:
                self.notify("profile-expiry", True, "家宽档案即将到期或已过期",
                            "请在家宽出口设置核对档案：" + "、".join(names[:3]))
        assistant_dialogs.task(self, self.app, local_records.expiring, finish, scoped=False)

    def advance_route(self):
        self.route_generation += 1
        self.reset_claude_review()
        if self.browser is not None:
            self.browser_attempt += 1
            self.browser_pending = False
            Thread(target=self.browser.close, daemon=True).start()
            self.browser = None
            self.browser_status = "线路已变化，请重新打开浏览器检测页。"
        self.scan_id += 1
        self.scanning = False
        self.can_apply = self.can_restore = self.can_update = False
        if not self.protection.working:
            self.protection.generation += 1

    def invalidate_route(self):
        self.advance_route()
        self.live.update_check("shield", "当前路由待核验", "quiet")
        self.exit_status = "线路已变化，正在等待核验新的公网出口。"
        self.public_state.set("待复测", "quiet")
        self.live.update_check("globe", "公网待复测", "quiet")
        self.paint_public([])
        self.public.configure(text=self.exit_status, fg=MUTED)
        self.environment.pop("exitCountry", None)
        self.environment.pop("exitZone", None)
        self.dns_browser = self.dns_baseline = (None, [])
        self.render_privacy({})
        self.show_environment()

    def monitor(self):
        self.auxiliary("live-state", self.route_generation, diagnostics.live_state)

    def monitor_protection(self):
        now = monotonic()
        previous = vars(self).get("_last_tick")
        self._last_tick = now
        if previous is not None and now - previous > 45:
            self._resume_pending = True
        if not self.protection.working and not self.protection.polling:
            changed = self.interface_changes and self.interface_changes.ready(now)
            resumed = vars(self).get("_resume_pending", False)
            if resumed or changed or now >= self.next_protection_check:
                if changed or resumed:
                    self._resume_pending = False
                    self.invalidate_route()
                    self.scan()
                    reason = ("Windows 已唤醒" if changed and self.interface_changes.last_resume else
                              "检测到长时间暂停" if resumed else "Windows 网卡发生变化")
                    self.protection.event(reason + "，正在只读复查本机状态。", source="网络事件")
                self.protection.refresh()
                self.next_protection_check = now + (4 if changed or resumed or
                                                     self.protection.states.get("全机规则") in
                                                     ("公网已熔断", "等待恢复", "正在重试") else 15)
        self.app.after(1000 if self.interface_changes else 15000, self.monitor_protection)

    def show_environment(self):
        self.update_exit_metrics()
        target = environment_settings.PRESETS.get(self.region.get())
        if self.region.get() == AUTO_REGION:
            target = environment_settings.preset_for_exit(self.environment.get("exitCountry"), self.environment.get("exitZone"))
        for key, value in self.environment_values.items():
            measured = environment_guidance.reading(key, self.environment, target, self.windows)
            color = {"match": ACCENT, "mismatch": COLORS["bad"], "unverified": MUTED}.get(measured.status, TEXT)
            action = {"mismatch": "处理", "unverified": "核验"}.get(measured.status, "说明")
            value.configure(text=measured.value, fg=color)
            tone = {"match": "good", "mismatch": "bad", "unverified": "quiet", "info": "blue"}[measured.status]
            self.environment_pills[key].set(ENV_STATUS[measured.status] or "已读取", tone)
            self.environment_actions[key].configure(text=action)
        for key, value in self.overview_values.items():
            if key != "route":
                measured = environment_guidance.reading(key, self.environment, target, self.windows)
                value.configure(text=measured.value, fg=MUTED if measured.status == "unverified" else TEXT)
        if target and self.windows:
            labels = {"zone": "时区", "languages": "首选语言", "geo": "地区", "culture": "区域格式"}
            differences = environment_settings.differences(self.windows, target)
            text = "待设置 " + "、".join(labels[key] for key in differences) if differences else "Windows 设置已与所选地区一致"
            self.environment_plan.configure(text=text, fg=COLORS["bad"] if differences else ACCENT)
        elif not target:
            self.environment_plan.configure(text="一键实测当前出口，匹配后再备份和设置 Windows。", fg=MUTED)
        else:
            self.environment_plan.configure(text="预览暂不可用，应用时会先读取并备份 Windows 设置。", fg=MUTED)
        count = sum(self.environment.get(key) not in (None, "", "未验证") for key, _ in ENV_FIELDS)
        browser = self.browser_status or "用日常配置档打开浏览器检测页。"
        self.environment_info.configure(text=f"已读到 {count}/{len(ENV_FIELDS)} 项。{browser}".strip())
        self.refresh_controls()

    def dismiss_close(self):
        if self.close_dialog:
            self.close_dialog.destroy()
            self.close_dialog = None

    def prompt_close(self):
        if self.close_dialog:
            self.close_dialog.lift()
            return
        dialog = self.close_dialog = tk.Toplevel(self.app, bg=PAPER, padx=18, pady=15)
        dialog.withdraw()
        dialog.title("关闭 CC Assistant")
        dialog.transient(self.app)
        dialog.resizable(False, False)
        protected = self.protection.has_exit_protection()
        self.label(dialog, self.protection.close_message(), background=PAPER).pack(anchor="w")
        buttons = tk.Frame(dialog, bg=PAPER)
        buttons.pack(fill="x", pady=(14, 0))
        minimize = self.button(buttons, "最小化到托盘", "back", self.minimize_to_tray, primary=protected)
        minimize.pack(side="left", padx=(0, 7))
        exit_button = ttk.Button(buttons, text="保留防护并退出" if protected else "退出",
                                 command=self.request_exit, style="TButton" if protected else "Primary.TButton")
        exit_button.pack(side="left", padx=(0, 7))
        if protected:
            ttk.Button(buttons, text="解除全机防护并退出", command=self.release_and_exit).pack(side="left", padx=(0, 7))
        ttk.Button(buttons, text="取消", command=self.dismiss_close).pack(side="left")
        dialog.protocol("WM_DELETE_WINDOW", self.dismiss_close)
        dialog.bind("<Escape>", lambda _: self.dismiss_close())
        dialog.update_idletasks()
        x = self.app.winfo_rootx() + (self.app.winfo_width() - dialog.winfo_reqwidth()) // 2
        y = self.app.winfo_rooty() + (self.app.winfo_height() - dialog.winfo_reqheight()) // 2
        dialog.geometry(f"{x:+d}{y:+d}")
        dialog.deiconify()
        dialog.grab_set()
        (minimize if protected else exit_button).focus_set()

    def minimize_to_tray(self):
        try:
            if self.tray is None:
                self.tray = WindowsTray(self.app, oneclick.HERE / "cc-assistant.ico", self.restore_from_tray,
                                        self.request_exit, self.release_and_exit, self.protection.has_exit_protection)
            self.tray.show()
        except OSError as error:
            self.close_tray()
            messagebox.showerror("无法最小化到托盘", str(error), parent=self.close_dialog or self.app)
            return
        self.dismiss_close()
        self.app.withdraw()

    def restore_from_tray(self):
        self.app.deiconify()
        self.app.lift()
        self.app.focus_force()
        self.close_tray()

    def request_exit(self):
        if self.busy or self.installing_app is not None or self.protection.working:
            if self.app.state() == "withdrawn":
                self.restore_from_tray()
            messagebox.showinfo(theme.APP_NAME, "配置或安装操作正在进行。完成后即可退出。",
                                parent=self.close_dialog or self.app)
            return
        self.close()

    def release_and_exit(self):
        self.open_protection()
        self.protection.apply("tun-restore", exit_after=True)

    def open_protection(self):
        if self.app.state() == "withdrawn":
            self.restore_from_tray()
        elif self.app.state() == "iconic":
            self.app.deiconify()
        self.show_page(ROUTING)
        self.app.lift()

    def close_tray(self):
        if self.tray is not None:
            self.tray.close()
            self.tray = None

    def close(self):
        if self.interface_changes:
            self.interface_changes.close()
        self.close_tray()
        if self.browser:
            Thread(target=self.browser.close, daemon=True).start()
        self.app.destroy()

    def resize_dashboard(self, event):
        width = event.width
        for label in self.wrap:
            label.configure(wraplength=max(120, width - 320))
        for label in self.environment_values.values():
            label.configure(wraplength=max(105, width - 374))
        self.info.configure(wraplength=max(230, width - 40))
        self.action_feedback.configure(wraplength=max(180, int(width * .6) - 50))
        self.public.configure(wraplength=max(140, width - 35))
        self.environment_info.configure(wraplength=max(230, width - 38))

    def resize_sidebar(self, event):
        for key, value in self.overview_values.items():
            if key != "route":
                value.configure(wraplength=max(90, event.width - 175))
        self.environment_plan.configure(wraplength=max(90, event.width - 175))
        self.env_feedback.configure(wraplength=max(190, event.width - 37))
        compact = event.width < 294
        if getattr(self, "sidebar_compact", None) != compact:
            self.sidebar_compact = compact
            for control in (self.region_selector, self.mode_chip):
                control.grid_configure(row=2 if compact else 1, column=1 if compact else 2,
                                       columnspan=2 if compact else 1)

    def refresh_controls(self):
        for button, ready in (
            (self.wu_button, bool(self.wu_action)),
            (self.bind_socks, True), (self.residential_replace, True),
            (self.apply_button, True), (self.restore_button, self.can_restore),
            (self.scan_button, not self.scanning), (self.public_button, not self.probing_ip),
            (self.reset_button, self.installing_app is None),
            (self.update_button, self.can_update),
            (self.env_apply, self.region.get() in environment_settings.PRESETS or self.region.get() == AUTO_REGION),
            (self.env_restore, environment_settings.backup_path().is_file()),
            (self.ipv6_disable, self.can_disable_ipv6),
            (self.ipv6_restore, ipv6_settings.backup_path().is_file()),
        ):
            button.configure(state="normal" if ready and not self.busy and not self.protection.working else "disabled")
        if self.desktop_panel and self.desktop_panel.window.winfo_exists():
            self.desktop_panel.set_port_busy(self.busy or self.protection.working)
        if self.store_repair and self.store_repair.window.winfo_exists():
            self.store_repair.set_busy(self.busy or self.protection.working)
        app_busy = self.apps_loading or self.installing_app is not None
        self.app_scan_button.configure(state="disabled" if app_busy else "normal")
        for key, (_, _, install, _) in self.app_rows.items():
            installed = self.app_results.get(key, (False,))[0]
            if key == "claude-desktop":
                registered = bool(self.app_results.get(key, (False, ""))[1])
                install.configure(text="重新安装" if installed or registered else "一键安装",
                                  state="disabled" if app_busy else "normal")
            else:
                install.configure(state="disabled" if app_busy or installed else "normal")

    def submit(self, name, action, label=""):
        if self.busy or self.protection.working:
            return
        self.busy = True
        if name in ("install", "restore", "restore-snapshot", "update", "reset-assistant", *DESKTOP_PORT_ACTIONS):
            self.show_route_feedback(label)
        self.refresh_controls()

        def perform():
            try:
                self.results.put((name, action(), None))
            except subprocess.TimeoutExpired:
                self.results.put((name, None, "本机操作超时，请检查当前状态后重试。"))
            except Exception as error:
                message = str(error).splitlines()[0] if str(error) else "操作未完成"
                self.results.put((name, None, message))
        Thread(target=perform, daemon=True).start()

    def scan(self):
        if self.scanning or self.busy:
            return
        self.scanning = True
        self.scan_id += 1
        self.info.configure(text="正在检查本机代理。", fg=MUTED)
        self.refresh_controls()
        self.auxiliary("scan-base", self.scan_id, diagnostics.inspect_base)
        self.auxiliary("scan-task", self.scan_id, diagnostics.task_result)
        self.auxiliary("scan-clients", self.scan_id, proxy_inventory.running_clients)

    def verify_network(self):
        if self.busy:
            return
        self.review_claude()
        self.system_info()
        self.scan()
        self.protection.refresh()

    def refresh_dns(self):
        if self.dns_generation == self.route_generation:
            return
        self.dns_generation = self.route_generation
        if not self.privacy:
            self.live.update_check("database", "DNS 检测中")
        self.auxiliary("dns-background", self.route_generation, browser_privacy.background_dns_evidence)

    def show_dns_details(self):
        dialog = tk.Toplevel(self.app, bg=BG)
        dialog.title("DNS 检测依据")
        dialog.transient(self.app)
        card = theme.Card(dialog)
        card.pack(fill="both", expand=True, padx=12, pady=12)
        for title, evidence in (("浏览器配置档", self.dns_browser), ("当前线路样本", self.dns_baseline)):
            self.heading(card.body, "database", title)
            detail = evidence[0][1] if evidence[0] else "未测得样本。"
            label = self.label(card.body, detail, background=PAPER)
            label.configure(wraplength=440)
            label.pack(fill="x", pady=(0, 10))
            self.copy_menu.bind(label)
        self.button(card.body, "关闭", "back", dialog.destroy).pack(anchor="e")

    def render_dns(self):
        state, description, tone = browser_privacy.assess_dns(self.dns_browser[1], self.dns_baseline[1])
        if self.dns_browser[0] is not None and not self.dns_browser[1]:
            state, description, tone = self.dns_browser[0]
        elif state == "待浏览器核验" and self.browser_pending:
            state, description, tone = "检测中", "正在等待 DNS 回传。", "blue"
        status, detail = self.privacy_rows["DNS 实测"]
        status.set(state, tone)
        detail.configure(text=description)
        self.live.update_check("database", f"DNS · {state}", tone)
        self.notify("dns", state == "发现偏差", "DNS 解析路径有偏差", description)
        return state

    def auxiliary(self, kind, generation, action):
        def run():
            try:
                self.results.put((kind, (generation, action()), None))
            except oneclick.ClientLookupError as error:
                key = "ip-lookup" if kind == "ip" else kind
                self.results.put((key, (generation, None), str(error)))
            except subprocess.TimeoutExpired:
                self.results.put((kind, (generation, None), "本机检测超时，请稍后重新检测。"))
            except Exception as error:
                message = str(error).splitlines()[0] if str(error) else "读取失败"
                self.results.put((kind, (generation, None), message))
        Thread(target=run, daemon=True).start()

    def render_routes(self, report):
        for key, (state, description, tone) in report.items():
            if key == "浏览器检测" and self.privacy:
                continue
            status, detail = self.rows[key]
            status.set(state, "bad" if state in ROUTE_ISSUES else "blue" if state == "待验证" else tone)
            detail.configure(text=description)
            if key == "规则下发状态":
                self.route_badge.set(state, tone)
                self.live.update_check("shield", f"规则 · {state}", tone)
                self.route_summary.configure(text=description)
            elif key == "Claude 固定路由" and state == "匹配通过":
                self.live.update_check("shield", "规则命中通过", "good")
            elif key == "Claude 固定路由" and state in {"有差异", "线路不同", "异常"}:
                self.live.update_check("shield", f"规则 · {state}", "bad")
            if key == "规则更新":
                self.notify("updates", state == "上次失败", "规则更新失败", "请在「路由出口」查看上次更新结果。")
            elif key == "Windows 系统代理":
                self.notify("system-proxy", state in ("分协议", "其他代理", "代理例外"), "Windows 代理需核对", description)
            elif key == "Claude 固定路由" and state not in ("待检查", "检查中"):
                issue = state in ("线路不同", "有差异", "异常")
                self.notify("routing", issue, "固定线路需核对", description)

    def render_privacy(self, report):
        self.privacy = report
        comparison = browser_privacy.route_comparison(self.exit_rows, report)
        different = comparison[0] == "出口不同"
        for name, (status, detail) in self.privacy_rows.items():
            if name == "DNS 实测":
                continue
            pending = ("检测中", "正在等待此项回传。", "blue") if self.browser_pending else (
                "未验证", "使用「浏览器实测并同步」读取此项。", "quiet")
            state, message, tone = report.get(name, pending)
            if name == "代理出口对照" and "浏览器公网 IP" in report:
                state, message, tone = comparison
            if state == "样本一致" and name == "WebRTC 实测" and different:
                state, message, tone = "核对出口", "候选与浏览器一致，但浏览器和当前代理的出口不同。", "warn"
            status.set(state, "bad" if state == "有差异" else tone)
            detail.configure(text=message)
        dns = self.render_dns()
        if hasattr(self, "browser_snapshot"):
            if not report:
                self.reset_browser_snapshot()
            else:
                rtc = report.get("WebRTC 实测", ("未实测",))[0]
                checks = (comparison[0], dns, rtc)
                different_sample = different or rtc == "有差异" or dns == "发现偏差"
                badge = (("样本有差异", "warn") if different_sample else
                         ("样本一致", "good") if all(x == "样本一致" for x in checks) else ("样本不足", "quiet"))
                self.browser_snapshot.set(*badge)
                self.browser_note.configure(text=f"当前代理对照 {checks[0]} · DNS {dns} · WebRTC {rtc}。仅限检测页。",
                                            fg=COLORS.get(badge[1], TEXT))
        if report or self.dns_browser[0] is not None:
            waiting = "检测中" if self.browser_pending else "未验证"
            webrtc = report.get("WebRTC 实测", (waiting,))[0]
            address = report.get("浏览器公网 IP", (waiting,))[0]
            mismatch = different or webrtc == "有差异" or dns == "发现偏差"
            status, detail = self.rows["浏览器检测"]
            status.set("有差异" if mismatch else "已回传", "bad" if different or webrtc == "有差异" else "warn" if mismatch else "quiet")
            summary = f"浏览器 IP {address} · 代理对照 {comparison[0]} · DNS {dns} · WebRTC {webrtc}"
            detail.configure(text=summary)
            if webrtc in ("有差异", "样本一致"):
                self.notify("webrtc", webrtc == "有差异", "WebRTC 公网地址有差异", "WebRTC 与同地址族 HTTPS 出口不同，请在同一配置档核对。")
        elif "浏览器检测" in self.rows:
            status, detail = self.rows["浏览器检测"]
            status.set("待验证", "quiet")
            detail.configure(text="在实际使用的配置档运行 IP、DNS 和 WebRTC 检测。")

    def manual_public_ip(self):
        allow_system = self.system_probe_offer
        if allow_system and not messagebox.askyesno(
                "仅本次允许系统网络检测",
                "若仍未检测到 v2rayN，将用 Windows 当前网络访问 IPinfo，可能暴露本机公网 IP。继续吗？",
                parent=self.app, default=messagebox.NO):
            return
        self.public_ip(allow_system=allow_system)

    def public_ip(self, *, allow_system=False):
        if self.probing_ip or self.busy:
            return
        self.probing_ip = True
        self.system_probe_offer = False
        self.public_button.configure(text="重新检测")
        self.ip_request_generation = self.route_generation
        self.exit_status = "正在核验当前网络的公网出口。"
        self.public_state.set("检测中", "blue")
        self.live.update_check("globe", "公网检测中")
        self.paint_public([])
        self.public.configure(text=self.exit_status, fg=MUTED)
        self.refresh_controls()
        self.show_environment()
        action = (lambda: diagnostics.probe_exits(allow_system=True)) if allow_system else diagnostics.probe_exits
        self.auxiliary("ip", self.route_generation, action)

    def reset_configuration(self):
        if self.busy or self.protection.working or self.installing_app is not None:
            return
        scope = (
            "撤销助手创建的全机和桌面防护、Windows 自动更新策略，并恢复原代理路由及有备份的专用入口、IPv6、地区、语言和时区设置。\n\n"
            "代理节点、订阅和备份会保留。恢复后，全机熔断会关闭，网络连接可能短暂中断。"
        )
        if messagebox.askyesno("一键恢复助手改动", scope, parent=self.app):
            self.advance_route()
            self.submit("reset-assistant", lambda: diagnostics.run_change("reset-assistant"),
                        "正在恢复助手改动。请按 Windows 提示确认管理员权限。")

    def render_binding(self, reading):
        self.binding_badge.set(*reading.badge)
        measured = reading.measured
        if "此前绑定" in measured:
            measured = "此前绑定的记录已隐藏"
        elif reading.badge[1] != "good" and measured != "暂无记录":
            measured = "历史 · " + measured
        self.residential_status.configure(text=f"当前线路　{reading.current}\n五项服务固定出口　{reading.bound}\n"
                                              f"绑定状态　{reading.state}\n固定出口最近实测　{measured}")
        if reading.token:
            self.residential_replace.pack(anchor="w", pady=(3, 0))
        else:
            self.residential_replace.pack_forget()

    def replace_socks(self):
        if self.busy or not self.monitor_state or not self.monitor_state[3].token:
            return
        self.change("replace-socks", self.monitor_state[3].token)

    def change(self, mode, token=None):
        if self.busy or self.protection.working:
            return
        if mode != "update":
            self.advance_route()
            self.monitor_state = None
            self.render_binding(diagnostics.BindingReading(state="等待重载后回读"))
            self.exit_status = ""
            self.dns_browser = self.dns_baseline = (None, [])
            self.render_privacy({})
            self.public_state.set("待检查", "quiet")
            self.paint_public([])
            self.public.configure(text="配置变更完成后会重新检测。", fg=MUTED)
            self.environment.pop("exitCountry", None)
            self.environment.pop("exitZone", None)
            self.show_environment()
        descriptions = {"replace-socks": "正在替换固定出口并核对重载后的节点和认证。", "install": "正在检查当前线路、备份并应用配置。", "restore": "正在恢复原路由。",
                        "update": "正在下载并校验规则。如出现 Windows 权限确认，请在该窗口处理。"}
        descriptions["restore-snapshot"] = "正在恢复并核验 AgentRoute 规则快照。"
        self.submit(mode, lambda: diagnostics.run_change(mode, token) if token else diagnostics.run_change(mode), descriptions[mode])
        if mode == "update":
            self.rule_update_started = monotonic()
            self.app.after(1000, self.show_update_elapsed, self.rule_update_started)

    def show_update_elapsed(self, started):
        if self.rule_update_started != started:
            return
        elapsed = int(monotonic() - started)
        self.show_route_feedback(f"正在更新规则，已用 {elapsed} 秒。如出现 Windows 权限确认，请在该窗口处理。")
        self.app.after(1000, self.show_update_elapsed, started)

    def consume(self):
        if self.browser:
            try:
                dns = self.browser.dns_results.get_nowait()
            except Empty:
                pass
            else:
                if self.browser_route_generation == self.route_generation:
                    self.dns_browser = dns
                    self.render_privacy(self.privacy)
            try:
                observation = self.browser.network_results.get_nowait()
            except Empty:
                pass
            else:
                if self.browser_route_generation == self.route_generation:
                    self.render_privacy({**self.privacy, **observation})
            try:
                measured, privacy = self.browser.results.get_nowait()
            except Empty:
                if self.browser_pending and self.browser.opened.is_set() and self.browser_status != "检测页已打开，正在读取浏览器。":
                    self.browser_status = "检测页已打开，正在读取浏览器。"
                    self.show_environment()
            else:
                self.browser_pending = False
                if self.browser_route_generation == self.route_generation:
                    for field in environment_check.BROWSER_FIELDS:
                        self.environment.pop(field, None)
                    self.environment.update(measured)
                    self.browser_status = "已收到浏览器环境及网络读数。"
                    self.render_privacy(privacy)
                    self.notice_environment()
                else:
                    self.browser_status = "检测期间线路已变化，请重新打开检测页。"
                self.show_environment()
        try:
            name, result, error = self.results.get_nowait()
        except Empty:
            self.app.after(90, self.consume)
            return
        if name == "dialog-result":
            (dialog, generation, callback), data = result
            self.app.after(90, self.consume)
            if dialog.winfo_exists():
                if generation is not None and generation != self.route_generation:
                    callback(None, "线路已变化，请重新检查。")
                else:
                    callback(data, error)
            return
        if name == "store-loopback-read":
            repair, exempt = result
            if repair is self.store_repair and repair.window.winfo_exists():
                repair.display(exempt, error, busy=self.busy or self.protection.working)
            self.app.after(90, self.consume)
            return
        if name == "live-state":
            generation, result = result
            if generation != self.route_generation or self.busy or not result:
                self.app.after(1500, self.monitor)
                self.app.after(90, self.consume)
                return
            name = "monitor"
        if name == "monitor":
            changed = self.monitor_state is not None and self.monitor_state != result
            if changed:
                self.invalidate_route()
            self.monitor_state = result
            service, mode, routing, binding = result
            self.render_binding(binding)
            if binding.token:
                self.binding_action.pack(fill="x", pady=(6, 0))
            else:
                self.binding_action.pack_forget()
            self.live.update_status(service if service.startswith("监听正常") else "v2rayN 未就绪", mode, routing)
            self.mode_chip.set(mode, "quiet" if mode == "线路待确认" else "good")
            if not self.busy:
                self.notify("proxy", not service.startswith("监听正常"), "本地代理未就绪",
                            "连续检测未发现可用的 v2rayN 本地代理入口。", threshold=3)
                self.notify("socks-binding", routing.endswith("待手动绑定"), "固定出口待手动绑定",
                            "在「路由出口 → 家宽出口设置」点「替换为当前住宅出口」，更新五项服务的绑定。")
                if changed:
                    self.verify_network()
                if self.ip_request_generation != self.route_generation:
                    self.public_ip()
            self.app.after(5000, self.monitor)
            self.app.after(90, self.consume)
            return
        if name == "apps":
            _, data = result
            self.apps_loading = False
            if data:
                self.apps_checked = True
                self.render_apps(data)
                self.app_status.configure(text="扫描完成。已知路径中存在的数据会保留。", fg=MUTED)
            else:
                self.app_status.configure(text=error or "暂时无法读取应用清单。", fg=COLORS["warn"])
            self.refresh_controls()
            self.app.after(90, self.consume)
            return
        if name == "app-install":
            _, message = result
            self.installing_app = None
            self.app_status.configure(text=error or message, fg=COLORS["warn"] if error else ACCENT)
            self.refresh_controls()
            if not error:
                self.app.after(400, self.scan_apps)
            self.app.after(90, self.consume)
            return
        if name == "rule-rejections":
            (dialog, display), message = result
            if dialog.winfo_exists():
                display(error or "\n".join([message[0], *message[1]]))
            self.app.after(90, self.consume)
            return
        if name == "protection":
            (operation, context), data = result
            self.app.after(90, self.consume)
            self.protection.result(operation, context, data, error)
            return
        if name == "agent-rejection-notice":
            _, report = result
            if report:
                current = set(report[1])
                previous = self.reported_rejections
                self.reported_rejections = current
                new = current - previous if previous is not None else set()
                for domain in sorted(new)[:3]:
                    self.notify(f"blocked-agent:{domain}", True, "专用入口拒绝了新域名", domain)
            self.app.after(90, self.consume)
            return
        if name == "cleanup-record":
            _, pending = result
            self.cleanup_hint.configure(text="上次清理中断，请打开维护复查" if pending else "")
            self.app.after(90, self.consume)
            return
        if name == "notice-task":
            _, data = result
            if data:
                self.render_routes({"规则更新": data})
            self.app.after(90, self.consume)
            return
        if name == "dns-background":
            generation, data = result
            if generation == self.dns_generation:
                self.dns_generation = None
            if generation == self.route_generation:
                self.dns_baseline = data or (("未验证", "探测服务未返回对照样本。", "quiet"), [])
                self.render_privacy(self.privacy)
            self.app.after(90, self.consume)
            return
        if name == "scan-clients":
            generation, data = result
            if generation == self.scan_id:
                self.render_routes({"代理客户端": data or ("未验证", "无法读取 Windows 进程。", "quiet")})
            self.app.after(90, self.consume)
            return
        if name == "windows-facts":
            generation, data = result
            if generation == self.environment_id:
                for field in environment_check.WINDOWS_FIELDS:
                    self.environment.pop(field, None)
                if data:
                    self.environment.update(data)
                    self.windows = environment_settings.preview_settings(data)
                elif error:
                    self.windows = None
                self.show_environment()
                self.notice_environment()
                self.record_windows_refresh(name, error or (None if data else "无读数"))
            self.app.after(90, self.consume)
            return
        if name == "ipv6-facts":
            generation, data = result
            if generation == self.environment_id:
                self.render_ipv6(data, error)
                self.record_windows_refresh(name, error)
            self.app.after(90, self.consume)
            return
        if name in ("scan-base", "scan-task", "scan-managed"):
            generation, data = result
            if generation == self.scan_id:
                if name == "scan-base":
                    self.scanning = False
                    if error:
                        self.can_apply = self.can_restore = self.can_update = False
                        self.render_routes({"本地代理": ("读取失败", error, "warn")})
                        self.info.configure(text="本机代理检查未完成，可重新检测。", fg=COLORS["warn"])
                    else:
                        report, self.can_apply, self.can_restore, managed, self.can_update = data
                        if getattr(self, "task_generation", None) == generation:
                            report["规则更新"] = self.task_state
                        self.render_routes(report)
                        if managed:
                            self.auxiliary("scan-managed", generation, lambda: diagnostics.inspect_managed(*managed))
                        self.info.configure(text=f"本机代理检查完成  {datetime.now():%H:%M:%S}", fg=MUTED)
                    self.refresh_controls()
                elif name == "scan-task":
                    self.task_generation = generation
                    self.task_state = data or ("未验证", "无法读取 Windows 计划任务。", "warn")
                    self.render_routes({"规则更新": self.task_state})
                else:
                    self.render_routes(data or {
                        "规则文件": ("未验证", "规则检查未完成，稍后可重试。", "warn"),
                        "Claude 固定路由": ("未验证", "固定路由检查未完成。", "warn"),
                    })
            self.app.after(90, self.consume)
            return
        if name in ("ip", "ip-lookup"):
            generation, data = result
            self.probing_ip = False
            if generation == self.route_generation and name == "ip-lookup":
                # Allow one resample after the monitor can read the client again.
                retry = self.ip_retry_generation != generation
                if retry:
                    self.ip_retry_generation = generation
                    self.ip_request_generation = None
                self.exit_status = ("暂时无法确认 v2rayN 状态，读取恢复后将自动复测。" if retry else error)
                self.public_state.set("待核验", "warn")
                self.live.update_check("globe", "客户端待核验", "warn")
                self.public.configure(text=self.exit_status, fg=COLORS["warn"])
                self.environment.pop("exitCountry", None)
                self.environment.pop("exitZone", None)
            elif generation == self.route_generation and data is None and not error:
                self.system_probe_offer = True
                self.public_button.configure(text="仅本次测系统出口")
                self.exit_status = "未确认 v2rayN 代理，已暂停自动公网检测。启动代理后会自动复测。"
                self.public_state.set("已暂停", "quiet")
                self.live.update_check("globe", "公网检测暂停", "quiet")
                self.public.configure(text=self.exit_status, fg=MUTED)
                self.environment.pop("exitCountry", None)
                self.environment.pop("exitZone", None)
            elif generation == self.route_generation:
                self.ip_retry_generation = None
                failed = bool(error or not data or not all(row[3] for row in data))
                if failed != self.last_probe_failed:
                    if failed:
                        self.protection.event("只读检测 · 本次出口未测得（一个或多个出口）", source="出口诊断")
                    elif self.last_probe_failed:
                        self.protection.event("只读检测 · 出口实测已恢复", source="出口诊断")
                    self.last_probe_failed = failed
                state = "未测得"
                if error or not data:
                    self.exit_status = error or "没有收到公网检测结果。"
                    self.public_state.set("未测得", "bad")
                    self.live.update_check("globe", "公网未测得", "bad")
                    self.public.configure(text=self.exit_status, fg=COLORS["bad"])
                    self.environment.pop("exitCountry", None)
                    self.environment.pop("exitZone", None)
                else:
                    summary, country, zone, _ = data[0]
                    ips = local_records.exit_ips(data)
                    if ips:
                        manual = monotonic() < self.manual_until
                        self.manual_until = 0
                        def report_change(changed, failure):
                            if failure:
                                self.protection.event("本次出口历史未能保存。", source="出口诊断")
                            elif changed:
                                self.notify("exit-changed", False, "", "")
                                self.notify("exit-changed", True, "公网出口发生变化",
                                            "、".join(changed) + "线路已变化，可查看出口历史。")
                            else:
                                self.notify("exit-changed", False, "", "")
                        assistant_dialogs.task(self, self.app, lambda: local_records.record(ips, manual), report_change)
                    self.exit_status = summary.split("\n", 1)[0]
                    state, tone = ipinfo_result.exit_status([row[1] if row[3] else None for row in data])
                    self.public_state.set(state, tone)
                    self.live.update_check("globe", state if state == "中国大陆出口" else f"公网{state}", tone)
                    self.paint_public(data)
                    self.environment.update(exitCountry=country, exitZone=zone)
                self.notify("domestic-exit", state == "中国大陆出口",
                            "检测到中国大陆公网出口", "请查看「本机环境检测」中标红的线路及出口 IP。")
                self.notify("exit", not data or not all(row[3] for row in data),
                            "公网出口未验证", "请打开「本机环境检测」查看公网检测结果。")
                self.notice_environment()
            if generation == self.route_generation and self.privacy:
                self.render_privacy(self.privacy)
            self.refresh_controls()
            self.show_environment()
            self.app.after(90, self.consume)
            return
        self.busy = False
        if name == "reset-assistant":
            complete = bool(result and result["complete"])
            heading = "恢复完成" if complete else "恢复有待处理项目"
            if result and (record := result["policy"]):
                self.protection.remember(record, force=True)
                self.protection.render("全机规则", tunnel_guard.policy_reading(record, live=True))
            details = error or "\n".join(
                f"{step['label']} · {'' if step['ok'] else '待处理 · '}{step['detail']}"
                for step in (result or {}).get("steps", ())
            )
            self.show_route_feedback(heading, color=ACCENT if complete else COLORS["warn"])
            self.refresh_controls()
            self.protection.refresh()
            self.system_info()
            self.app.after(120, self.scan)
            self.app.after(90, self.consume)
            show = messagebox.showinfo if complete else messagebox.showwarning
            show(heading, details or "未收到恢复结果。请重新核验后重试。", parent=self.app)
            return
        if name in oneclick.WINDOWS_UPDATE_ACTIONS:
            self.read_windows_update(error or result)
            self.refresh_controls()
            self.app.after(90, self.consume)
            return
        if name in oneclick.STORE_ACTIONS:
            if self.store_repair and self.store_repair.window.winfo_exists():
                self.store_repair.info.configure(text=error or result)
                self.refresh_store_repair()
            self.refresh_controls()
            self.app.after(90, self.consume)
            return
        if name in DESKTOP_PORT_ACTIONS:
            self.review_claude()
            self.show_route_feedback(error or result, color=COLORS["warn"] if error else ACCENT)
            self.refresh_controls()
            if self.desktop_panel and self.desktop_panel.window.winfo_exists():
                self.desktop_panel.feedback.configure(text=error or result)
                self.desktop_panel.refresh()
            self.app.after(120, self.scan)
            self.app.after(90, self.consume)
            return
        if name == "residential":
            if self.residential_feedback.winfo_exists():
                self.residential_feedback.configure(text=error or result)
            self.refresh_controls()
            self.app.after(90, self.consume)
            return
        if name in ("ipv6-disable", "ipv6-restore"):
            self.ipv6_feedback.configure(text=error or result, fg=COLORS["warn"] if error else ACCENT)
            self.can_disable_ipv6 = False
            self.refresh_controls()
            self.system_info()
            self.app.after(90, self.consume)
            return
        if name in ("env-apply", "env-restore"):
            display = result
            if isinstance(result, tuple):
                target, country, zone, result = result
                self.environment.update(exitCountry=country, exitZone=zone)
                display = f"{target} · {result}"
            self.env_feedback.configure(text=error or display, fg=COLORS["warn"] if error else ACCENT)
            if name == "env-restore" or (name == "env-apply" and result and result.startswith("已设置")):
                for field in environment_check.BROWSER_FIELDS:
                    self.environment.pop(field, None)
                self.browser_status = "请重新实测浏览器。"
            self.show_environment()
            self.system_info()
            self.app.after(90, self.consume)
            return
        done = {"replace-socks": "已替换固定出口。", "install": "路由已下发并重载，请查看规则下发和命中状态。", "restore": "已恢复并重载原路由。",
                "update": "规则检查和更新完成。"}
        done["restore-snapshot"] = "已恢复规则快照。"
        if name in done:
            if not error and name != "update":
                self.manual_until = monotonic() + 120
            if name == "update":
                self.rule_update_started = None
            if name == "replace-socks":
                self.public.configure(text=error or result or done[name], fg=COLORS["warn"] if error else ACCENT)
                if error:
                    messagebox.showerror("固定出口替换未完成", error, parent=self.app)
            warning = error or (result and name not in ("update", "replace-socks", "restore-snapshot"))
            self.show_route_feedback(error or result or done[name], color=COLORS["warn"] if warning else ACCENT)
            self.notify("action", bool(error), "代理配置未完成", "请在「路由出口」查看操作结果。")
            callback = self.verify_network if name in ("install", "restore", "replace-socks", "restore-snapshot") and not error else self.scan
            self.app.after(120, callback)
        self.refresh_controls()
        self.app.after(90, self.consume)


def main(*, startup=False):
    handle = desktop_preferences.claim_app_window(theme.APP_NAME)
    if not handle:
        return
    try:
        root = tk.Tk()
        dashboard = Panel(root, startup=startup)
        if startup:
            root.iconify()
        try:
            root.mainloop()
        finally:
            if dashboard.interface_changes:
                dashboard.interface_changes.close()
            dashboard.close_tray()
    finally:
        desktop_preferences.release_app_window(handle)


if __name__ == "__main__":
    main()
