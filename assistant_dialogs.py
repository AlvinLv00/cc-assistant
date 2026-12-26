"""Secondary windows; all worker callbacks are delivered by Panel.consume on Tk's thread."""
from datetime import datetime
import os
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk

import app_updates
import dashboard_theme as theme
import health_report
import local_records
import route_review


def window(panel, title):
    dialog = tk.Toplevel(panel.app, bg=theme.BG)
    dialog.title(title)
    dialog.transient(panel.app)
    dialog.bind("<Escape>", lambda _: dialog.destroy())
    frame = ttk.Frame(dialog, padding=16)
    frame.pack(fill="both", expand=True, padx=8, pady=8)
    ttk.Label(frame, text=title, font=(theme.FONT[0], 14, "bold")).pack(anchor="w")
    status = ttk.Label(frame, wraplength=570)
    status.pack(fill="x", pady=8)
    actions = ttk.Frame(frame)
    actions.pack(side="bottom", fill="x", pady=(10, 0))
    ttk.Button(actions, text="关闭", command=dialog.destroy).pack(side="right")
    body = scrolledtext.ScrolledText(frame, width=72, height=17, wrap="word", relief="flat",
                                    bg="#f3f7fc", fg=theme.TEXT, padx=12, pady=10, font=theme.FONT)
    body.pack(fill="both", expand=True)
    def show(text):
        body.configure(state="normal")
        body.delete("1.0", "end")
        body.insert("1.0", text)
        body.configure(state="disabled")
    return dialog, status, actions, show


def task(panel, dialog, action, finish, *, scoped=True):
    panel.auxiliary("dialog-result", (dialog, panel.route_generation if scoped else None, finish), action)


def diagnostic(panel):
    dialog, status, actions, show = window(panel, "网络诊断")
    status.configure(text="用 IPinfo 测量代理线路，慢速网络可能需要两分钟。不会更改防护或切换节点。")
    show("正在检查网关、DNS、代理入口和出站链路…")
    context = (panel.exit_rows, panel.privacy, (panel.dns_browser[1], panel.dns_baseline[1]))
    def finish(data, error):
        if error:
            show(error)
            return
        show(data)
        def export():
            path = filedialog.asksaveasfilename(parent=dialog, defaultextension=".txt",
                    initialfile=f"CC-network-{datetime.now():%Y%m%d-%H%M%S}.txt")
            if path:
                try:
                    with open(path, "w", encoding="utf-8-sig") as stream:
                        stream.write(data)
                    status.configure(text="脱敏报告已保存到本机。")
                except OSError:
                    status.configure(text="未保存成功，请选择可写入的目录。")
        panel.button(actions, "导出脱敏报告", "copy", export).pack(side="left")
        status.configure(text="浏览器与固定出口使用本次线路的最近读数。诊断结果不参与熔断。")
    task(panel, dialog, lambda: health_report.diagnose(context), finish)


def history(panel):
    dialog, status, actions, show = window(panel, "出口变化记录")
    status.configure(text="仅保留最近 7 天的变化，最多显示 500 条。地址按网段脱敏，同网段内也可识别变化。")
    def refresh(clear=False):
        if clear and not messagebox.askyesno("清空记录", "删除这台电脑上的出口变化历史？", parent=dialog):
            return
        task(panel, dialog, lambda: local_records.history(clear),
             lambda data, error: show(error or data or "暂无变化记录。"), scoped=False)
    panel.button(actions, "清空历史", "back", lambda: refresh(True)).pack(side="left")
    refresh()


def preview(panel):
    dialog, status, actions, show = window(panel, "下发前预览")
    status.configure(text="使用当前 v2rayN 路由在内存中模拟合并。提醒项供核对，未更改任何配置。")
    show("正在比对规则…")
    def finish(data, error):
        if error:
            show(error)
            return
        text, token = data
        show(text)
        generation = panel.route_generation
        def apply():
            if generation != panel.route_generation or panel.busy or panel.protection.working:
                status.configure(text="线路或任务状态已变化，请重新预览。")
                return
            dialog.destroy()
            panel.change("install", token)
        panel.button(actions, "确认下发", "play", apply, primary=True).pack(side="left")
    task(panel, dialog, route_review.preview, finish)


def rollback(panel):
    def finish(item, error):
        if error:
            messagebox.showwarning("恢复规则快照", error, parent=panel.app)
            return
        stamp, token = item
        if messagebox.askyesno("恢复规则快照", f"恢复至 {stamp} 下发前的 AgentRoute 规则？\n"
                               "仅恢复规则，保留当前节点、固定出口和 Windows 防护。", parent=panel.app):
            panel.change("restore-snapshot", token)
    task(panel, panel.app, route_review.review_snapshot, finish)


def updates(panel):
    dialog, status, actions, show = window(panel, "助手版本")
    status.configure(text=f"当前 v{theme.APP_VERSION}    正在读取 GitHub 正式版…")
    show("仅手动检查。可选择历史版本下载，原程序会保留。")
    def loaded(items, error):
        if error:
            show("读取失败，请稍后重试。\n" + error)
            status.configure(text=f"当前 v{theme.APP_VERSION}")
            return
        chooser = ttk.Combobox(actions, values=["v"+item.version for item in items], width=12, state="readonly")
        chooser.pack(side="left")
        chooser.current(0)
        def select(event=None):
            item = items[chooser.current()]
            status.configure(text=f"当前 v{theme.APP_VERSION}    最新可校验版本 v{items[0].version}    下载后需手动启动")
            show(f"v{item.version}    {item.size / 1048576:.1f} MB\nSHA-256\n{item.digest}\n\n{item.notes}")
        chooser.bind("<<ComboboxSelected>>", select)
        select()
        def download():
            item = items[chooser.current()]
            status.configure(text="下载并核对 GitHub 发布的 SHA-256…")
            button.configure(state="disabled")
            chooser.configure(state="disabled")
            def finish(path, error):
                button.configure(state="normal")
                chooser.configure(state="readonly")
                if error:
                    status.configure(text="未完成下载。" + error)
                    return
                status.configure(text="校验通过，已保留原版本。退出当前助手后可手动运行所选版本。")
                show(f"{path}\n\nSHA-256\n{item.digest}\n\n{item.notes}")
                os.startfile(path.parent)
            task(panel, dialog, lambda: app_updates.download(item), finish, scoped=False)
        button = panel.button(actions, "下载所选版本并校验", "refresh", download)
        button.pack(side="left", padx=8)
    task(panel, dialog, app_updates.releases, loaded, scoped=False)


def profiles(parent, fields, mode, data):
    dialog = tk.Toplevel(parent)
    dialog.title("家宽档案")
    dialog.transient(parent)
    box = ttk.Frame(dialog, padding=16)
    box.pack(fill="both", expand=True)
    ttk.Label(box, text="档案名").grid(row=0, column=0, sticky="w")
    name = ttk.Combobox(box, width=28)
    name.grid(row=0, column=1, sticky="ew")
    name.set(fields["name"].get())
    ttk.Label(box, text="到期日（可选）").grid(row=1, column=0, sticky="w")
    expiry = ttk.Entry(box)
    expiry.grid(row=1, column=1, sticky="ew", pady=8)
    status = ttk.Label(box, text="日期格式 YYYY-MM-DD。到期前 3 天提醒。档案仅供当前 Windows 用户使用。载入后请核对并手动应用。", wraplength=360)
    status.grid(row=2, column=0, columnspan=2, sticky="ew", pady=6)
    def run(action):
        try:
            items = local_records.profiles()
            key = name.get().strip()
            if action in ("load", "select"):
                item = items[key]
                expiry.delete(0, "end")
                expiry.insert(0, item["expiry"])
                if action == "load":
                    for field, entry in fields.items():
                        entry.delete(0, "end")
                        entry.insert(0, item["node"][field])
                    mode.set(item["node"]["mode"])
                    dialog.destroy()
                    return
            elif action in ("save", "delete"):
                if action == "delete" and key not in items:
                    raise ValueError("请先选择档案。")
                if key in items and not messagebox.askyesno("家宽档案", "删除已选档案？" if action=="delete"
                                                           else "用当前表单覆盖该档案？", parent=dialog):
                    return
                local_records.store_profile(key, data() if action == "save" else None,
                                            expiry.get().strip() if action == "save" else "")
                status.configure(text="已保存当前表单。" if action == "save" else "已删除档案。")
                items = local_records.profiles()
            name.configure(values=sorted(items))
        except ValueError as exc:
            status.configure(text=str(exc))
        except Exception:
            status.configure(text="无法读取该档案，请检查选择和 Windows 用户。")
    name.bind("<<ComboboxSelected>>", lambda _: run("select"))
    bar = ttk.Frame(box)
    bar.grid(row=3, column=0, columnspan=2)
    for label, action in (("载入表单", "load"), ("保存当前表单", "save"), ("删除档案", "delete")):
        ttk.Button(bar, text=label, command=lambda op=action: run(op)).pack(side="left", padx=3)
    run("list")
