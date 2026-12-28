"""Status, recovery actions, and recent events for Windows Internet protection."""

from collections import deque
from datetime import datetime
import tkinter as tk
from tkinter import messagebox, scrolledtext

import dashboard_theme as theme
import diagnostics
import domestic_direct
import tunnel_guard


ACTIONS = {
    "tun-enable": "启用 TUN 防护", "tun-upgrade": "升级 TUN 防护", "tun-rebind": "重新登记 TUN",
    "tun-refresh": "更新 TUN 守护", "tun-lock": "手动锁定公网", "tun-restore": "解除全机防护", "tun-report": "核验系统规则",
    "cn-enable": "开启国内直连", "cn-disable": "关闭国内直连",
}
POLICY_FIELDS = ("mode", "luid", "strict", "upstream", "watching", "processBound")


def policy_evidence(record, previous=None):
    state = tunnel_guard.policy_reading(record, live=True)[0]
    if record["mode"] != "tun" or not record.get("strict"):
        return state
    if record.get("upstream"):
        restored = (previous and previous["mode"] == "tun" and previous.get("strict")
                    and previous.get("upstream") is False)
        upstream = "上游放行已恢复" if restored else "读到上游放行"
    else:
        upstream = "未读到上游放行"
    watcher = "守护运行中" if record.get("watching") else "守护未运行"
    return f"{state} · {upstream}，登记网卡 LUID {record['luid']}，{watcher}"


class ProtectionControls:
    def __init__(self, panel, parent):
        self.panel = panel
        self.app = panel.app
        self.last = tunnel_guard.load_last_record()
        self.generation = 0
        self.polling = False
        self.working = False
        self.claude_checking = False
        self.domestic_checking = False
        self.claude_sample = None
        self.events = deque(maxlen=100)
        self.guard_events = {}
        self.observed_readings = {}
        self.last_live_policy = None
        self.readback_unavailable = False
        self.states = {}
        self.tun_issue = False
        self.domestic_enable_error = ""
        self.history = None
        self.history_entries = None

        table = panel.result_table(parent, "Windows 公网防护", ("功能", "状态", "用途与下一步", "操作"))
        card = table.master
        overview = tk.Frame(card, bg=card["bg"])
        overview.pack(fill="x", before=table, pady=(0, 8))
        intro = panel.label(overview, "启用 TUN 防护后，隧道异常时会阻断绕行公网的连接，保留局域网访问。",
                            background=overview["bg"], color=theme.MUTED, wraplength=460)
        panel.button(overview, "阻断说明", "shield", self.show_block_help).pack(side="right", padx=(8, 0))
        intro.pack(side="left", fill="x", expand=True)
        panel.wrap.append(intro)
        warning_bg, warning_text, _ = theme.Pill.PALETTE["warn"]
        self.recovery = tk.Frame(card, bg=warning_bg, padx=9, pady=6)
        self.recovery_button = panel.button(self.recovery, "解除全机防护", "back", lambda: self.apply("tun-restore"))
        self.recovery_button.pack(side="right", padx=(8, 0))
        self.block_notice = panel.label(self.recovery, background=warning_bg, color=warning_text, wraplength=520)
        self.block_notice.pack(side="left", fill="x", expand=True)
        panel.wrap.append(self.block_notice)
        self.table = table
        self.rows = {}
        actions = (
            ("TUN 本机状态", "pulse", "查看 TUN 设置", "shield", self.next_tun_action),
            ("全机规则", "shield", "核验系统规则", "refresh", lambda: self.apply("tun-report")),
            ("Claude 固定出口", "route", "复测 Claude", "refresh", self.check_claude),
            ("国内公网直连", "globe", "开启国内直连", "globe", self.toggle_domestic),
        )
        controls = {}
        for index, (title, icon, label, glyph, callback) in enumerate(actions):
            row, pill, value = panel.result_row(table, index, title, icon, compact=True)
            self.rows[title] = (pill, value)
            panel.wrap.append(value)
            pill.set("待核验", "quiet")
            if title == "全机规则":
                policy_actions = tk.Frame(table, bg=value["bg"])
                policy_actions.grid(row=row, column=4, sticky="e", padx=(0, 8), pady=4)
                controls[title] = panel.button(policy_actions, label, glyph, callback)
                controls[title].pack(fill="x")
                self.upgrade_tun_button = panel.button(policy_actions, "升级熔断", "shield", self.upgrade_tun)
                self.rebind_tun_button = panel.button(policy_actions, "重新登记 TUN", "shield", lambda: self.apply("tun-rebind"))
                self.stop_tun_button = panel.button(policy_actions, "关闭 TUN 防护", "back",
                                                    lambda: self.apply("tun-restore"))
            elif title == "国内公网直连":
                domestic_actions = tk.Frame(table, bg=value["bg"])
                domestic_actions.grid(row=row, column=4, sticky="e", padx=(0, 8), pady=4)
                controls[title] = panel.button(domestic_actions, label, glyph, callback)
                controls[title].pack(fill="x")
                self.test_domestic_button = panel.button(domestic_actions, "实测国内站点", "refresh", self.check_domestic)
            else:
                controls[title] = panel.button(table, label, glyph, callback)
                controls[title].grid(row=row, column=4, sticky="e", padx=(0, 8), pady=4)

        self.tun_button = controls["TUN 本机状态"]
        self.report_button = controls["全机规则"]
        self.claude_button = controls["Claude 固定出口"]
        self.domestic_button = controls["国内公网直连"]
        self.info = panel.label(card, "", background=card["bg"], color=theme.MUTED)
        self.info.pack(fill="x", pady=(6, 0))
        panel.wrap.append(self.info)
        self.last_checked = panel.label(card, "", background=card["bg"], color=theme.MUTED)
        self.last_checked.pack(fill="x")
        advanced = panel.more_actions(card, "防护高级操作")
        self.lock_button = panel.action_row(advanced, "手动锁定公网", "target", lambda: self.apply("tun-lock"),
                                             "点击并确认后断开公网。使用 TUN 防护时，此按钮不可用。")
        self.refresh_guard_button = panel.action_row(advanced, "更新 TUN 守护", "refresh", lambda: self.apply("tun-refresh"),
                                                     "升级助手后，将正在运行的守护换成当前版本。保留公网阻断，连接会短暂中断。")
        self.restore_button = panel.action_row(advanced, "解除全机防护", "back", lambda: self.apply("tun-restore"),
                                               "停止国内直连并撤销助手设置的 Windows 公网规则。")
        panel.action_row(advanced, "查看状态记录", "copy", self.show_history, "按时间查看用户操作、Windows 规则、TUN 变化和出口诊断。")
        if self.last:
            self.render("全机规则", tunnel_guard.policy_reading(self.last, live=False))
            self.event(policy_evidence(self.last), source="上次保存的 WFP 读回", when=self.last["checked"])
        self.set_controls()

    def next_tun_action(self):
        if self.can_enable_tun():
            self.apply("tun-enable")
        elif self.can_recheck_tun():
            self.refresh(recheck=True)
        elif self.states.get("TUN 本机状态") == "TUN 核验超时":
            self.refresh()
        else:
            self.show_tun_setup()

    def upgrade_tun(self):
        if self.tun_ready() or self.states.get("TUN 本机状态") in ("网卡已变化", "连接失败"):
            self.apply("tun-upgrade")
        else:
            self.show_tun_setup()

    def show_tun_setup(self):
        detail = self.rows["TUN 本机状态"][1].cget("text")
        messagebox.showinfo(
            "设置 v2rayN TUN",
            f"{detail}\n\n"
            "1. 打开 v2rayN 的 Settings → Option settings → Tun mode settings。\n"
            "2. 开启 Auto route，保存。当前节点用 Xray 出站时，可开启 Legacy TUN protection 使用 sing-box TUN，也可关闭它使用 Xray TUN。\n"
            "3. 在 v2rayN 主界面重新开启 Enable Tun，再回到助手点「检查当前配置」。",
            parent=self.app,
        )

    def show_block_help(self):
        messagebox.showinfo(
            "Windows 公网阻断如何生效",
            "助手通过 Windows 筛选平台（WFP）控制 IPv4 和 IPv6 出站。\n\n"
            "全机锁定会阻断公网并保留局域网。恢复时，在「全机规则」点「解除全机防护」。\n\n"
            "TUN 防护允许已登记的隧道和代理上游。隧道路由失效时，后台收回上游放行。"
            "同一网卡重新上线后可自动找回。身份变化时保留阻断，需要重新登记。公网探测失败不会切断连接。系统 DNS 无法解析前置时，会尝试已登记物理网卡的局域网 DNS，"
            "仅查询代理前置域名。可在「查看状态记录」查看恢复情况。\n\n"
            "桌面端熔断限制所选程序的非回环连接，在「桌面端熔断」中管理。"
            "Chrome 的 ERR_NETWORK_ACCESS_DENIED 表明连接被拒绝。可点「核验系统规则」确认当前防护。",
            parent=self.app,
        )

    def event(self, message, *, source="助手", when=None):
        stamp = datetime.fromisoformat(when) if when else datetime.now()
        if stamp.tzinfo:
            stamp = stamp.astimezone().replace(tzinfo=None)
        stamp = stamp.replace(microsecond=stamp.microsecond // 1000 * 1000)
        self.events.append((stamp, source, message))
        self.render_history()

    def collect_guard_events(self):
        for event in tunnel_guard.monitor_history():
            stamp, _, message = event
            # An older monitor reports both installation and recovery as "已建立".
            # Preserve the first interpretation when its preceding cutoff later ages out.
            key = stamp, message.replace("上游放行已恢复", "上游放行已建立", 1)
            self.guard_events.setdefault(key, event)
        if len(self.guard_events) > 100:
            self.guard_events = dict(sorted(self.guard_events.items())[-100:])

    def render_history(self):
        if self.history is None or not self.history.winfo_exists():
            return
        entries = sorted([*self.events, *self.guard_events.values()], key=lambda entry: entry[0])
        if entries == self.history_entries:
            return
        self.history_entries = entries
        top, bottom = self.history.yview()
        self.history.configure(state="normal")
        self.history.delete("1.0", "end")
        lines = [f"{stamp.isoformat(' ', timespec='milliseconds')}  【{source}】{message}"
                 for stamp, source, message in entries]
        self.history.insert("1.0", "\n".join(lines) or "暂无状态记录。")
        self.history.configure(state="disabled")
        if bottom >= .99:
            self.history.see("end")
        else:
            self.history.yview_moveto(top)

    def show_history(self):
        self.collect_guard_events()
        if self.history is not None and self.history.winfo_exists():
            self.history.winfo_toplevel().lift()
            self.render_history()
            return
        dialog = tk.Toplevel(self.app, bg=theme.BG)
        dialog.title("公网防护状态记录")
        dialog.transient(self.app)
        card = theme.Card(dialog)
        card.pack(fill="both", expand=True, padx=14, pady=14)
        self.panel.heading(card.body, "clock", "公网防护时间线")
        self.history = scrolledtext.ScrolledText(card.body, width=80, height=16, wrap="word", font=theme.FONT)
        self.history_entries = None
        self.history.pack(fill="both", expand=True)
        self.panel.button(card.body, "关闭", "back", dialog.destroy).pack(anchor="e", pady=(8, 0))
        dialog.bind("<Escape>", lambda _: dialog.destroy())
        self.render_history()
        self.history.see("end")

    def render(self, title, reading):
        state, reason, tone = reading
        if title == "TUN 本机状态":
            self.tun_issue = tone == "bad"
        pill, label = self.rows[title]
        pill.set(state, tone)
        label.configure(text=reason)
        self.states[title] = state

    def observe_reading(self, title, reading):
        state, reason, _ = reading
        # Domestic counters change on traffic, even when the observed state is unchanged.
        signature = state if title == "国内公网直连" else (state, reason)
        if self.observed_readings.get(title) != signature:
            self.observed_readings[title] = signature
            self.event(f"{title} · {state}。{reason}", source="本机检查")

    def refresh(self, *, recheck=False):
        if self.polling or self.working:
            return
        self.polling = True
        last = self.last
        if recheck:
            self.feedback("正在核对本机代理进程、TUN 路由和 AgentRoute。")
            self.event("重新检查 TUN", source="用户操作")
        self.panel.auxiliary("protection", ("poll", (self.generation, recheck)),
                             lambda: tunnel_guard.observe(last))

    def remember(self, record, *, force=False):
        previous = self.last
        self.last = record
        live = self.last_live_policy
        if force or not live or any(record.get(k) != live.get(k) for k in POLICY_FIELDS):
            self.event(policy_evidence(record, live), source="WFP 规则读回", when=record["checked"])
        self.last_live_policy = record
        if not force and previous and all(record.get(key) == previous.get(key) for key in POLICY_FIELDS):
            return
        try:
            tunnel_guard.save_last_record(record)
        except OSError:
            self.event("无法保存本次规则读回。界面仍显示可用的现场读数。")

    def show_observation(self, observed):
        self.collect_guard_events()
        prior = self.states.get("TUN 本机状态")
        recovered = (prior and prior not in ("路由就绪", "本机配置正常")
                     and observed.tunnel[0] in ("路由就绪", "本机配置正常"))
        if recovered and self.last and self.last.get("mode") == "tun":
            self.event("本机隧道已恢复，3 秒后再次只读核验系统放行。", source="本机检查")
            self.app.after(3000, self.refresh)
        self.last_checked.configure(text=f"最近一次检测 {datetime.now():%H:%M:%S}")
        if observed.record:
            self.remember(observed.record, force=self.readback_unavailable)
        elif not self.readback_unavailable:
            self.event("未能读取当前规则。" + observed.policy[1], source="规则核验")
        self.readback_unavailable = observed.record is None
        self.render("全机规则", observed.policy)
        self.render("TUN 本机状态", observed.tunnel)
        self.observe_reading("TUN 本机状态", observed.tunnel)
        self.observe_reading("Claude 固定路由", observed.claude)
        self.observe_reading("国内公网直连", observed.domestic)
        self.panel.live.update_check("target", f"防护 · {observed.policy[0]}", observed.policy[2])
        if not self.claude_checking:
            locked = self.last and self.last["mode"] == "lock"
            if locked or observed.claude[0] != "已读到规则":
                self.claude_sample = None
            if self.claude_sample and self.claude_sample[0] != self.panel.route_generation:
                self.claude_sample = None
            if locked:
                self.render("Claude 固定出口", ("暂停检测", "核验系统规则，确认是否已解除公网锁定后再复测。", "quiet"))
            else:
                self.render("Claude 固定出口", self.claude_sample[1] if self.claude_sample else observed.claude)
        domestic = observed.domestic
        if domestic[0] == "未启用" and self.domestic_enable_error:
            domestic = ("启用未通过", self.domestic_enable_error, "warn")
        elif domestic[0] == "未启用" and not self.can_enable_domestic():
            domestic = ("未启用", "先启用 TUN 防护并应用 AgentRoute，再开启国内直连。", "quiet")
        elif domestic[0] == "已暂停":
            domestic = (domestic[0], f"{domestic[1]}。可点「重新检查 TUN」复测，或关闭国内直连以恢复原分流。", domestic[2])
        self.render("国内公网直连", domestic)
        waiting = observed.policy[0] in ("公网已熔断", "等待恢复", "正在重试")
        self.panel.notify("tun-protection", waiting or observed.policy[2] == "bad",
                          "公网防护需要处理", observed.policy[1] if waiting else "查看 Windows 规则状态和熔断记录。",
                          threshold=2 if waiting else 1, action=self.panel.open_protection)
        self.panel.notify("domestic-direct", observed.domestic[0] == "已暂停", "国内公网直连暂停",
                          "打开公网防护可查看原因或关闭国内直连。", threshold=2, action=self.panel.open_protection)
        self.set_controls()
        self.render_history()

    def feedback(self, message, *, error=False):
        self.info.configure(text=message, fg="#a51b36" if error else theme.MUTED)

    def tun_ready(self):
        return self.states.get("TUN 本机状态") in ("路由就绪", "本机配置正常")

    def can_enable_tun(self):
        return self.tun_ready() and (not self.last or self.last["mode"] == "off")

    def can_recheck_tun(self):
        return self.last and self.last["mode"] == "tun"

    def can_enable_domestic(self):
        return (self.tun_ready() and self.last and self.last["mode"] == "tun"
                and self.states.get("全机规则") not in ("公网已熔断", "等待恢复", "正在重试", "上次公网已熔断")
                and self.states.get("Claude 固定出口") in ("已读到规则", "实测通过", "未通过", "检测中"))

    def show_recovery_notice(self, mode):
        message = ""
        state = self.states.get("全机规则")
        if mode == "lock":
            message = ("全机锁定正在阻断公网。" if state == "公网已锁定" else "上次核验显示全机锁定。")
            message += " 解除防护可恢复公网连接。"
        elif mode == "incomplete":
            message = "全机规则需要处理。可先核验系统规则，或点「解除全机防护」清除助手的规则。"
        elif mode == "tun":
            if state == "守护已放行" and not self.tun_issue:
                pass
            elif self.states.get("TUN 本机状态") == "网卡已变化":
                message = ("TUN 网卡已重建，点「重新登记 TUN」核对并更新登记。"
                           if self.last.get("processBound") and not self.last.get("upstream")
                           else "TUN 网卡已重建，请先点「核验系统规则」确认当前登记。")
            elif state in ("公网已熔断", "等待恢复", "正在重试"):
                message = self.rows["全机规则"][1].cget("text")
            elif state in ("上次公网已熔断", "防护状态异常"):
                message = "上游放行需要核验。点「核验系统规则」读取 Windows 当前状态。"
            elif self.tun_issue:
                message = "本机 TUN 配置异常。请核对进程、网卡和 Windows 防护规则。"
        offer_restore = bool(message) and (mode in ("lock", "incomplete") or state == "公网已熔断")
        if offer_restore and not self.recovery_button.winfo_manager():
            self.recovery_button.pack(side="right", before=self.block_notice, padx=(8, 0))
        elif not offer_restore and self.recovery_button.winfo_manager():
            self.recovery_button.pack_forget()
        self.block_notice.configure(text=message)
        if message and not self.recovery.winfo_manager():
            self.recovery.pack(fill="x", before=self.table, pady=(0, 8))
        elif not message and self.recovery.winfo_manager():
            self.recovery.pack_forget()

    def set_controls(self):
        mode = self.last["mode"] if self.last else "off"
        installed = mode != "off"
        tun_installed = mode == "tun"
        recovery_label = "关闭 TUN 防护" if tun_installed else "解除全机防护"
        for button in (self.stop_tun_button, self.recovery_button):
            button.configure(text=recovery_label)
        if installed and not self.stop_tun_button.winfo_manager():
            self.stop_tun_button.pack(fill="x", before=self.report_button, pady=(0, 4))
        elif not installed and self.stop_tun_button.winfo_manager():
            self.stop_tun_button.pack_forget()
        self.show_recovery_notice(mode)
        legacy = tun_installed and not self.last.get("strict")
        if legacy and not self.upgrade_tun_button.winfo_manager():
            self.upgrade_tun_button.pack(fill="x", before=self.stop_tun_button, pady=(0, 4))
        elif not legacy and self.upgrade_tun_button.winfo_manager():
            self.upgrade_tun_button.pack_forget()
        rebind = (tun_installed and self.last.get("strict") and self.last.get("processBound")
                  and (self.states.get("全机规则") == "等待恢复" or
                       not self.last.get("upstream") and self.states.get("全机规则") != "守护已放行"))
        if rebind and not self.rebind_tun_button.winfo_manager():
            self.rebind_tun_button.pack(fill="x", before=self.stop_tun_button, pady=(0, 4))
        elif not rebind and self.rebind_tun_button.winfo_manager():
            self.rebind_tun_button.pack_forget()
        self.tun_button.configure(text="启用 TUN 防护" if self.can_enable_tun()
                                  else "重新检查 TUN" if self.can_recheck_tun()
                                  else "重试 TUN 检查" if self.states.get("TUN 本机状态") == "TUN 核验超时"
                                  else "查看 TUN 设置")
        domestic_state = self.states.get("国内公网直连", "未启用")
        domestic_active = domestic_state not in ("未启用", "启用未通过")
        self.domestic_button.configure(text="关闭国内直连" if domestic_active else
                                       "重试国内直连" if domestic_state == "启用未通过" else "开启国内直连")
        if domestic_active and not self.test_domestic_button.winfo_manager():
            self.test_domestic_button.pack(fill="x", before=self.domestic_button, pady=(0, 4))
        elif not domestic_active and self.test_domestic_button.winfo_manager():
            self.test_domestic_button.pack_forget()
        available = (
            (self.tun_button, True), (self.report_button, True), (self.stop_tun_button, installed),
            (self.recovery_button, installed),
            (self.upgrade_tun_button, legacy),
            (self.rebind_tun_button, rebind),
            (self.refresh_guard_button, tun_installed and self.last.get("processBound") and
             self.states.get("全机规则") not in ("公网已熔断", "等待恢复", "上次公网已熔断")),
            (self.lock_button, not installed), (self.restore_button, True),
            (self.claude_button, not self.claude_checking and self.states.get("Claude 固定出口")
             in ("已读到规则", "实测通过", "暂未核验", "未通过", "线路已变化")),
            (self.domestic_button, domestic_active or self.can_enable_domestic()),
            (self.test_domestic_button, domestic_active and not self.domestic_checking
             and self.states.get("国内公网直连") != "已暂停"),
        )
        for control, enabled in available:
            control.state(["!disabled"] if enabled and not self.working else ["disabled"])

    def toggle_domestic(self):
        available = self.states.get("国内公网直连", "未启用") in ("未启用", "启用未通过")
        self.apply("cn-enable" if available else "cn-disable")

    def check_domestic(self):
        if self.working or self.domestic_checking:
            return
        self.domestic_checking = True
        self.event("实测国内站点", source="用户操作")
        self.set_controls()
        self.feedback("正在通过当前 v2rayN 实测百度和腾讯。")
        self.panel.auxiliary("protection", ("cn-test", self.generation), domestic_direct.verify_sites)

    def apply(self, mode, *, exit_after=False):
        if self.working or self.panel.busy or self.panel.installing_app is not None:
            self.feedback("正在处理其他操作。完成后可重试。", error=True)
            return
        confirmation = {
            "tun-enable": "启用后，关闭 v2rayN 的 TUN 会断开公网，局域网仍可用。可通过「关闭 TUN 防护」恢复。",
            "tun-upgrade": "先核对当前 TUN 并验证新规则，再移除旧规则。升级后关闭 TUN 会断开公网，局域网仍可用。",
            "tun-refresh": "核对当前代理和登记网卡后，替换运行中的守护。切换时保留公网阻断，网络会短暂中断。若启动失败，需重新登记 TUN。继续吗？",
            "tun-rebind": "重新核验当前 v2rayN、代理内核和 TUN 路由。重新登记期间持续阻断物理网卡公网绕行。",
            "tun-lock": "本机公网将保持阻断，直到解除全机防护。规则保留局域网例外。",
            "cn-enable": "本机 TUN、AgentRoute 和防护规则通过核验后，允许经核验的国内 IPv4 HTTPS 使用本地宽带。本机 TUN 或防护规则失效时，撤销临时直连放行。",
        }.get(mode)
        if confirmation and not messagebox.askyesno("确认公网防护", confirmation, parent=self.app):
            self.event(f"取消{ACTIONS[mode]}", source="用户操作")
            return
        self.collect_guard_events()
        self.event(f"请求{ACTIONS[mode]}", source="用户操作")
        self.generation += 1
        self.working = True
        self.panel.dismiss_close()
        self.set_controls()
        self.panel.refresh_controls()
        self.feedback({
            "tun-report": "正在读取 Windows 防护规则。若出现授权提示，请确认。",
            "tun-enable": "正在核对 TUN、代理出口和允许出站的地址。",
            "tun-upgrade": "正在核对 TUN 并升级 Windows 防护。若出现授权提示，请确认。",
            "tun-refresh": "正在核对登记网卡并更新守护，请稍候…",
            "tun-rebind": "正在核对并重新登记 TUN。若出现授权提示，请确认。",
            "cn-enable": "正在核对国内直连条件。v2rayN 重载后会再次检查 TUN 本机状态。",
        }.get(mode, "正在处理。若出现 Windows 授权提示，请确认。"))
        self.panel.auxiliary("protection", (mode, exit_after), lambda: diagnostics.run_change(mode))

    def check_claude(self):
        if self.working or self.claude_checking:
            return
        if self.last and self.last["mode"] == "lock":
            self.feedback("请先核验系统规则并确认公网锁定已解除，再复测 Claude。")
            return
        self.claude_checking = True
        self.event("复测 Claude 固定出口", source="用户操作")
        self.set_controls()
        self.render("Claude 固定出口", ("检测中", "正在核对规则样本和固定线路连通性。", "blue"))
        self.panel.auxiliary("protection", ("claude", self.panel.route_generation), tunnel_guard.claude_exit)

    def result(self, operation, context, data, error):
        if operation == "cn-test":
            self.domestic_checking = False
            self.set_controls()
            if context == self.generation:
                detail = f"国内站点实测未完成。{error}" if error else data
                self.feedback(detail, error=bool(error))
                self.event(detail, source="出口诊断")
                self.refresh()
            return
        if operation == "poll":
            self.polling = False
            generation, recheck = context
            if generation == self.generation:
                if error:
                    self.feedback(f"检测未完成。{error}", error=True)
                    self.event(f"检测未完成。{error}", source="本机检查")
                else:
                    self.show_observation(data)
                    if recheck:
                        self.feedback(data.tunnel[1], error=data.tunnel[2] == "bad")
            elif not self.working:
                self.refresh()
            return
        if operation == "claude":
            self.claude_checking = False
            self.set_controls()
            if context != self.panel.route_generation:
                self.render("Claude 固定出口", ("线路已变化", "请在当前线路重新检测。", "warn"))
                self.event("检测期间线路变化，已丢弃旧线路结果。", source="出口诊断")
                return
            if self.last and self.last["mode"] == "lock":
                return
            time_label = f"{datetime.now():%H:%M:%S}"
            state, detail, tone = ("未通过", f"{error} 检查固定线路并复测。", "bad") if error else data
            reading = state, f"{time_label} · {detail}", tone
            if not self.claude_sample or self.claude_sample[0] != context:
                self.panel.notice.update("fixed-exit-probe", False)
            self.claude_sample = (context, reading)
            self.render("Claude 固定出口", reading)
            self.event(f"Claude 固定出口 · {state}。{detail}", source="出口诊断")
            self.panel.notify("fixed-exit-probe", bool(error), "Claude 固定出口连续两次探测失败",
                              "查看原因并复测固定出口。", threshold=2, action=self.panel.open_protection)
            return

        self.working = False
        self.set_controls()
        self.panel.refresh_controls()
        try:
            if not error:
                tunnel_guard.validate_record(data)
                if operation == "tun-restore" and data["mode"] != "off":
                    raise ValueError("系统尚未确认规则已解除。")
        except (ValueError, TypeError, KeyError) as problem:
            error = str(problem)
        if error:
            self.feedback(f"操作未完成。{error}", error=True)
            self.event(f"{ACTIONS[operation]}未完成 · {error}", source="操作结果")
            if operation == "cn-enable":
                self.domestic_enable_error = f"{error} 可先点「重新检查 TUN」，再重试国内直连。"
            if context:
                messagebox.showwarning("未能解除全机防护", f"{error}\nCC Assistant 仍在运行，可重试。",
                                       parent=self.app)
        else:
            if operation in ("cn-enable", "cn-disable", "tun-restore"):
                self.domestic_enable_error = ""
            was_tun = self.last and self.last["mode"] == "tun"
            self.remember(data, force=True)
            policy = tunnel_guard.policy_reading(data, live=True)
            self.render("全机规则", policy)
            self.panel.live.update_check("target", f"防护 · {policy[0]}", policy[2])
            message = {
                "tun-enable": "TUN 防护已开启。系统已确认安装完成。",
                "tun-upgrade": "熔断已升级。现在可关闭 v2rayN 的 TUN 并复测公网访问。",
                "tun-refresh": "已更新 TUN 守护。Windows 已确认放行，公网可用性可在本机环境检测中复测。",
                "tun-rebind": "TUN 已重新登记，Windows 已确认恢复放行。",
                "tun-restore": "TUN 防护已关闭。" if was_tun else "系统已确认解除全机防护。",
                "cn-enable": data.get("domesticSample") or "国内直连已启用。点「实测国内站点」核对访问。",
                "cn-disable": "已关闭国内直连，已恢复 AgentRoute 配置。",
            }.get(operation, f"已回读系统规则 · {data['checked'].replace('T', ' ')}")
            if data.get("dropEvidence"):
                message = f"{policy[0]}。{data['dropEvidence']}"
            restore_warning = data.get("domesticRestoreWarning")
            if restore_warning:
                message = f"公网防护已解除，国内 v2rayN 配置待恢复。{restore_warning}"
            self.feedback(message, error=bool(restore_warning))
            self.event(message, source="操作结果")
            if context and not restore_warning:
                self.panel.close()
                return
        self.refresh()
        self.set_controls()

    def has_exit_protection(self):
        return self.last is not None and self.last["mode"] in ("lock", "tun", "incomplete")

    def close_message(self):
        if self.has_exit_protection():
            return "退出后，已安装的全机防护继续生效。可先解除防护再退出。"
        return "最小化到托盘会继续检测。退出会关闭助手。"
