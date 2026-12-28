"""Claude and browser maintenance dialog shared by all desktop platforms."""
from queue import Empty, Queue
from threading import Thread
import os
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import agent_maintenance as maintenance
import claude_sources


def open_window(parent, browser_url, changed=None, *, show_sources=False, facts=None):
    existing = getattr(parent, "_maintenance_window", None)
    if existing is not None and existing.winfo_exists():
        existing.deiconify()
        existing.lift()
        if show_sources:
            existing.open_sources()
        return
    win = tk.Toplevel(parent)
    parent._maintenance_window = win
    win.title("Claude 与浏览器维护")
    win.geometry("750x690")
    win.minsize(620, 570)
    frame = ttk.Frame(win, padding=14)
    frame.pack(expand=True, fill="both")
    tabs = ttk.Notebook(frame)
    tabs.pack(expand=True, fill="both")
    claude = ttk.Frame(tabs, padding=12)
    browser = ttk.Frame(tabs, padding=12)
    tabs.add(claude, text="Claude 环境")
    tabs.add(browser, text="浏览器配置与缓存")
    status = tk.StringVar(value="正在检测…")
    ttk.Label(frame, textvariable=status, wraplength=610).pack(anchor="w", pady=(8, 0))
    busy = False
    buttons = []
    available_actions = {}
    checked = {}
    detected = []
    installs = []
    profiles = []
    env_names = []
    errors = Queue()
    backup = tk.BooleanVar(value=False)
    journal = tk.StringVar()
    recovery_actions = []

    def button(parent, label, action):
        widget = ttk.Button(parent, text=label, command=action)
        widget.pack(side="left", padx=(0, 6))
        buttons.append(widget)
        return widget

    def task(fn, then, hint):
        nonlocal busy
        if busy:
            return
        busy = True
        for tab in tabs.tabs():
            if tab != tabs.select():
                tabs.tab(tab, state="disabled")
        status.set(hint)
        for widget in buttons:
            widget.state(["disabled"])
        def worker():
            try:
                errors.put((True, fn()))
            except Exception as exc:
                errors.put((False, str(exc)))
        def poll():
            nonlocal busy
            try:
                ok, value = errors.get_nowait()
            except Empty:
                win.after(80, poll)
                return
            busy = False
            for tab in tabs.tabs():
                tabs.tab(tab, state="normal")
            for widget in buttons:
                widget.state(["!disabled"] if available_actions.get(widget, True) else ["disabled"])
            if ok:
                then(value)
            elif os.name == "nt":
                refresh_record()
                status.set("操作未完成 · " + value)
            else:
                status.set("操作未完成 · " + value)
        Thread(target=worker, daemon=True).start()
        win.after(80, poll)

    sources = ttk.Frame(tabs, padding=12)
    tabs.insert(1, sources, text="Claude 配置来源")
    def open_sources():
        if busy:
            win.after(200, open_sources)
        else:
            tabs.select(sources)
    win.open_sources = open_sources
    ttk.Label(sources, text="只读对比代理、时区和隐私设置。选择项目目录可检查项目覆盖项、钩子和 MCP 清单。",
              wraplength=620).pack(anchor="w")
    project = tk.StringVar()
    source_box = ttk.Frame(sources)
    source_box.pack(fill="both", expand=True, pady=8)
    source_text = tk.Text(source_box, wrap="word", state="disabled")
    source_scroll = ttk.Scrollbar(source_box, command=source_text.yview)
    source_text.configure(yscrollcommand=source_scroll.set)
    source_scroll.pack(side="right", fill="y")
    source_text.pack(fill="both", expand=True)
    source_bar = ttk.Frame(sources)
    source_bar.pack(fill="x")

    def scan_sources(notice=""):
        selected = project.get()
        snapshot = dict(facts or {})
        def display_report(value):
            source_text.configure(state="normal")
            source_text.delete("1.0", "end")
            source_text.insert("1.0", value)
            source_text.configure(state="disabled")
            status.set(notice or ("配置来源已读取。选择项目目录可一并核对项目覆盖项。" if not selected else "已核对用户设置及所选项目的配置来源。"))
        task(lambda: claude_sources.report(selected, snapshot), display_report, "正在读取本地配置来源…")

    def choose_project():
        selected = filedialog.askdirectory(title="选择 Claude Code 使用的项目目录", parent=win, mustexist=True)
        if selected:
            project.set(selected)
            scan_sources()

    button(source_bar, "重新核验来源", scan_sources)
    button(source_bar, "选择项目目录", choose_project)

    if os.name == "nt":
        import claude_privacy

        def preview_privacy(restore):
            def confirm(change):
                title = "撤销隐私设置" if restore else "停用遥测和错误报告"
                rows = [f"{key} → " + (("恢复为空" if existed else "移除") if restore else "1")
                        for key, existed in change.fields]
                summary = "\n".join(rows) or "原值已恢复，仅清除撤销记录。"
                message = (f"仅修改 Claude Code 用户设置\n{change.path}\n\n{summary}\n\n"
                           "项目和组织设置可能覆盖用户设置。停用遥测也会影响功能标记获取及部分版本的远程控制。"
                           "不修改自动更新。保存会重新排版 JSON，重启 Claude Code 后生效。")
                status.set("已生成预览，尚未修改。")
                if messagebox.askyesno(title, message, parent=win, default=messagebox.NO):
                    task(lambda: claude_privacy.apply(change),
                         lambda _: scan_sources("操作完成，请重启 Claude Code。"), "正在保存并核验用户设置…")

            task(lambda: claude_privacy.prepare(restore), confirm, "正在预览用户设置变更…")

        privacy_bar = ttk.Frame(sources)
        privacy_bar.pack(fill="x", pady=(8, 0))
        button(privacy_bar, "停用遥测和错误报告…", lambda: preview_privacy(False))
        button(privacy_bar, "撤销隐私设置…", lambda: preview_privacy(True))

    def close():
        if busy:
            status.set("操作进行中，完成后可关闭此窗口。")
        else:
            win.destroy()
    win.protocol("WM_DELETE_WINDOW", close)
    ttk.Label(claude, text="选择要清理的数据").pack(anchor="w")
    choices = ttk.Frame(claude)
    choices.pack(fill="x", pady=(4, 5))
    paths = tk.Text(claude, height=8, wrap="word", state="disabled")
    paths.pack(fill="both", expand=True)
    def show_paths(text):
        paths.configure(state="normal")
        paths.delete("1.0", "end")
        paths.insert("1.0", text)
        paths.configure(state="disabled")

    def refresh_record():
        if os.name != "nt":
            return
        import claude_recovery
        try:
            line, available = claude_recovery.summary()
        except Exception:
            line, available = "上次清理记录无法读取，请检查本地存储。", False
        journal.set(line)
        for widget in recovery_actions:
            available_actions[widget] = available
            widget.state(["!disabled"] if available and not busy else ["disabled"])

    def recovery_controls(page):
        if os.name != "nt":
            return
        import claude_recovery
        ttk.Separator(page).pack(fill="x", pady=(6, 3))
        ttk.Checkbutton(page, text="删除设置前加密备份常用偏好（仅支持部分开关与主题，不含登录、会话和密钥）",
                        variable=backup).pack(anchor="w")
        row = ttk.Frame(page)
        row.pack(fill="x", pady=(4, 0))
        def act(restore):
            title = "恢复偏好" if restore else "删除偏好备份"
            detail = ("只补回默认目录中已备份的偏好。遇到冲突会停止，无法恢复程序、登录或会话。"
                      if restore else "仅删除助手保存的偏好备份，操作不可撤销。")
            if messagebox.askyesno(title, detail, parent=win, default="no"):
                def finished(msg):
                    tabs._loaded_basic = False
                    if tabs.select() == str(full):
                        rescan()
                    else:
                        scan(msg or "已删除偏好备份。")
                    refresh_record()
                task(claude_recovery.restore if restore else claude_recovery.discard, finished, "正在处理偏好备份…")
        recovery_actions.append(button(row, "恢复偏好…", lambda: act(True)))
        recovery_actions.append(button(row, "删除备份…", lambda: act(False)))
        ttk.Label(row, textvariable=journal, wraplength=345).pack(side="left", padx=4)

    def preview(items):
        return "\n".join(str(i.path) for i in items)
    def remove_items(items, done):
        if not items:
            status.set("所选范围没有可清理的项目。")
            return
        save = backup.get() and any(i.group == maintenance.SETTINGS for i in items)
        note = "仅备份支持的偏好。" if save else "不备份。"
        if messagebox.askyesno("确认清理", note + "将永久删除以下项目及其内容：\n\n" + preview(items),
                               icon="warning", parent=win, default="no"):
            def completed(result):
                count, failures = result
                refresh_record()
                if failures:
                    messagebox.showwarning("部分项目未清理", "\n".join(failures), parent=win)
                done(f"已清理 {count} 项，失败 {len(failures)} 项。")
            task(lambda: maintenance.clean_selected(items, save), completed, "正在清理所选项目…")
    bar = ttk.Frame(claude)
    bar.pack(fill="x", pady=7)
    button(bar, "重新检测", lambda: scan())
    button(bar, "清理所选项目", lambda: remove_items([i for i in detected if checked[i.group].get()], scan))
    env_label = ttk.Label(claude, wraplength=620)
    env_label.pack(anchor="w")
    if os.name == "nt":
        def reset_env():
            names = list(env_names)
            if not names:
                status.set("当前用户未登记可清理的 Claude 环境变量。")
            elif messagebox.askyesno("清除用户环境变量", "将移除以下当前用户变量。新启动的终端会采用新环境。\n\n" +
                                      "\n".join(names), icon="warning", parent=win):
                task(lambda: maintenance.reset_environment(names), scan, "正在移除用户环境变量…")
        envbar = ttk.Frame(claude)
        envbar.pack(fill="x", pady=3)
        button(envbar, "清除已检测的用户变量", reset_env)
    ttk.Separator(claude).pack(fill="x", pady=7)
    ttk.Label(claude, text="卸载 Claude Code").pack(anchor="w")
    installbar = ttk.Frame(claude)
    installbar.pack(fill="x", pady=4)
    install_box = ttk.Combobox(installbar, state="readonly", width=28)
    install_box.pack(side="left", padx=(0, 6))
    def uninstall():
        idx = install_box.current()
        if idx < 0 or idx >= len(installs):
            status.set("尚未识别到可卸载的 Claude Code 安装。")
            return
        item = installs[idx]
        if messagebox.askyesno("确认卸载 Claude Code", f"将卸载 {item.name} 安装的 Claude Code。会话历史与个人设置可单独清理。",
                               parent=win, icon="warning"):
            def done(msg):
                if changed:
                    changed()
                scan(msg)
            def remove():
                maintenance.require_idle()
                return maintenance.uninstall(item)
            task(remove, done, "正在卸载并复查…")
    uninstall_button = button(installbar, "卸载选中版本", uninstall)
    recovery_controls(claude)

    ttk.Label(browser, text="选择浏览器和配置档").pack(anchor="w")
    profile_box = ttk.Combobox(browser, state="readonly")
    profile_box.pack(fill="x", pady=8)
    browser_tip = ttk.Label(browser, wraplength=595)
    browser_tip.pack(fill="x", pady=5)
    def profile():
        idx = profile_box.current()
        return profiles[idx] if 0 <= idx < len(profiles) else None
    def profile_info(*args):
        p = profile()
        browser_tip.configure(text=(f"配置位置：{p.root / p.directory}" if p else "未找到受支持的浏览器。"))
    profile_box.bind("<<ComboboxSelected>>", profile_info)
    ttk.Label(browser, text="独立配置 A / B 各自保存登录状态。检测页显示当前配置的真实浏览器指纹，包括语言、时区、平台和屏幕参数。",
              wraplength=595).pack(anchor="w", pady=8)
    def launch():
        p = profile()
        if p:
            try:
                p.launch(browser_url())
                status.set("已请求打开 " + p.label + "，指纹读数见本机检测页。")
            except (OSError, ValueError, RuntimeError) as exc:
                status.set(str(exc))
    def clean_browser():
        p = profile()
        if p:
            remove_items([i for i in maintenance.inventory(p) if i.group == maintenance.BROWSER], status.set)
    browserbar = ttk.Frame(browser)
    browserbar.pack(fill="x", pady=5)
    launch_button = button(browserbar, "打开此配置并检测指纹", launch)
    clear_button = button(browserbar, "清理此配置的缓存", clean_browser)
    ttk.Label(browser, text="清理范围为网页缓存、代码缓存和 GPU 缓存。Cookie、密码和书签会保留。",
              wraplength=595).pack(anchor="w", pady=6)

    def scan(message=""):
        previous = profile_box.get()
        def read():
            notices = list(claude_sources.tool_markers())
            try:
                notices += ["请先退出 · " + p for p in maintenance.running_claude()]
            except (RuntimeError, OSError):
                notices.append("进程状态未核验，清理前将重新检测。")
            return maintenance.inventory(), maintenance.installations(), maintenance.browsers(), maintenance.user_environment(), notices
        def render(result):
            found, (packages, issues), available, registry, notices = result
            refresh_record()
            detected[:] = found
            installs[:] = packages
            profiles[:] = available
            env_names[:] = registry
            for widget in choices.winfo_children():
                widget.destroy()
            checked.clear()
            for idx, group in enumerate(dict.fromkeys(i.group for i in found)):
                var = tk.BooleanVar(value=group == maintenance.CACHE)
                checked[group] = var
                ttk.Checkbutton(choices, text=group, variable=var).grid(row=idx//2, column=idx%2, sticky="w", padx=(0, 8))
            rows = [f"{i.group} · {i.path}" for i in found] or ["常用位置未发现可清理的数据。"]
            show_paths("\n".join(notices + rows))
            present = sorted(set(registry) | {k for k in maintenance.ENV_KEYS if k in os.environ})
            env_text = "已检测的环境变量：" + ("、".join(present) or "无")
            if os.environ.get("CLAUDE_CONFIG_DIR"):
                env_text += "。自定义配置目录仅检测，不参与清理。"
            env_label.configure(text=env_text)
            install_box.configure(values=[i.name for i in packages])
            if packages:
                install_box.current(0)
            else:
                install_box.set("安装状态待核验" if issues else "未识别到受支持的安装")
            labels = [p.label for p in available]
            profile_box.configure(values=labels)
            if labels:
                profile_box.current(labels.index(previous) if previous in labels else 0)
            else:
                profile_box.set("")
            profile_info()
            for widget, enabled in ((uninstall_button, bool(packages)), (launch_button, bool(available)), (clear_button, bool(available))):
                available_actions[widget] = enabled
                widget.state(["!disabled"] if enabled else ["disabled"])
            status.set(" ".join(filter(None, (message, f"检测到 {len(found)} 项 Claude 数据。", "；".join(issues)))))
        task(read, render, "正在检测当前用户的 Claude 安装、数据和浏览器配置…")
    if os.name == "nt":
        import claude_cleanup
        full = ttk.Frame(tabs, padding=12)
        tabs.insert(0, full, text="完整清理 Claude")
        tabs.select(full)
        ttk.Label(full, text="卸载 Claude 桌面版和 Claude Code，清理当前 Windows 用户的安装环境。",
                  wraplength=600).pack(anchor="w")
        ttk.Label(full, text="范围包括用户配置、会话、登录信息、插件、缓存、识别到的凭据和用户变量。"
                  "请先保存仅存在于 Cowork 中的文件并退出 Claude。项目源码、其他用户和系统策略不在此范围内。",
                  wraplength=605).pack(anchor="w", pady=(4, 8))
        box = ttk.Frame(full)
        box.pack(fill="both", expand=True)
        listing = tk.Text(box, height=10, wrap="word", state="disabled")
        scroll = ttk.Scrollbar(box, command=listing.yview)
        scroll.pack(side="right", fill="y")
        listing.configure(yscrollcommand=scroll.set)
        listing.pack(fill="both", expand=True)
        def display(value):
            listing.configure(state="normal")
            listing.delete("1.0", "end")
            listing.insert("1.0", value)
            listing.configure(state="disabled")
        plan = None
        def apply_audit(result, *, after=False, failures=()):
            nonlocal plan
            plan = result
            refresh_record()
            entries = result.entries()
            display(result.report() + ("\n\n" + "\n".join(failures) if failures else ""))
            runnable = bool(entries) and not result.processes and not any(s.startswith("进程核验未完成") for s in result.issues)
            available_actions[clear_all] = runnable
            clear_all.state(["!disabled"] if runnable else ["disabled"])
            if not entries and not result.issues and not result.processes and not failures:
                status.set("清理后已复查，核查范围内无残留。" if after else "核查范围内无残留。")
            else:
                status.set(("清理后复查" if after else "检测结果") +
                           f" · {len(entries)} 项可处理，{len(result.processes)} 个运行进程，"
                           f"{len(result.issues) + len(failures)} 项需核对。")
        def rescan():
            nonlocal plan
            plan = None
            available_actions[clear_all] = False
            display("正在核对桌面版、CLI、用户目录、安装登记、进程、环境变量和 Windows 凭据…")
            task(claude_cleanup.audit, apply_audit, "正在检测 Claude 完整安装环境…")
        def clear_environment():
            approved = plan
            if approved is None:
                return
            save = backup.get() and any(i.relative.as_posix() == ".claude" for i in approved.files)
            note = "仅加密备份支持的偏好。" if save else "不备份。"
            if not messagebox.askyesno("永久清理当前用户的 Claude 环境",
                    note + f"将卸载清单中的程序并永久删除所列用户数据，共 {len(approved.entries())} 项。"
                    "包括其中的登录状态、会话、插件、个人配置及 Cowork 本地文件。确认已备份并继续？",
                    parent=win, icon="warning", default="no"):
                return
            def done(result):
                tabs._loaded_basic = False
                findings, failures = result
                apply_audit(findings, after=True, failures=failures)
                if changed:
                    changed()
            task(lambda: claude_cleanup.execute(approved, save), done, "正在卸载、清理并重新核验…")
        fullbar = ttk.Frame(full)
        fullbar.pack(fill="x", pady=(8, 0))
        button(fullbar, "重新检测完整环境", rescan)
        clear_all = button(fullbar, "完整清理并复查", clear_environment)
        available_actions[clear_all] = False
        clear_all.state(["disabled"])
        recovery_controls(full)
        refresh_record()
    else:
        full = None
        plan = None

    def switch_tab(event=None):
        nonlocal plan
        if busy:
            return
        if full is not None and tabs.select() == str(full):
            if plan is None:
                rescan()
        elif tabs.select() == str(sources):
            plan = None
            scan_sources()
        else:
            plan = None
            if not getattr(tabs, "_loaded_basic", False):
                tabs._loaded_basic = True
                scan()
    tabs.bind("<<NotebookTabChanged>>", switch_tab)
    if show_sources:
        win.open_sources()
    elif full is not None:
        rescan()
    else:
        tabs._loaded_basic = True
        scan()
