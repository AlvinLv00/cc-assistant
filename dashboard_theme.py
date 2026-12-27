"""Native Tk surfaces for the CC Assistant dashboard."""

from datetime import datetime
import math
from pathlib import Path
import re
import sys
import tkinter as tk
from tkinter import font as tkfont, messagebox, ttk

import ipinfo_result


BG = "#eef3f6"
PAPER = "#ffffff"
LINE = "#cddae1"
TEXT = "#18334a"
MUTED = "#50677a"
ACCENT = "#08745e"
HEADER = "#183b52"
HEADER_TEXT = "#d8e8f7"
FONT = ({"win32": "Microsoft YaHei UI", "darwin": "PingFang SC"}.get(sys.platform, "Noto Sans CJK SC"), 10)
APP_NAME = "CC Assistant"
APP_VERSION = "1.5.65"
APP_AUTHOR = "AlvinLv"
TAGLINE = "网络 · 路由 · 环境检测助手"
ICONS = {"route": "\ue968", "shield": "\ue72e", "pulse": "\ue9d9", "globe": "\ue774",
         "tools": "\ue90f", "windows": "\ue782", "stack": "\ue8a9", "display": "\ue7f4",
         "link": "\ue71b", "file": "\ue8a5", "refresh": "\ue72c", "clock": "\ue917",
         "region": "\ue707", "cpu": "\ue964", "info": "\ue946", "play": "\ue768",
         "back": "\ue72b", "target": "\ue7c8", "copy": "\ue8c8", "video": "\ue8a7",
         "database": "\ue958", "location": "\ue81d"}
SYMBOLS = ("route", "shield", "play", "refresh", "back", "display", "globe", "database",
           "video", "copy", "location", "target")
ASSETS = Path(__file__).resolve().parent


def rounded(canvas, left, top, right, bottom, radius, **style):
    radius = max(1, min(radius, (right-left)/2, (bottom-top)/2))
    return canvas.create_polygon(
        left+radius, top, right-radius, top, right, top, right, top+radius,
        right, bottom-radius, right, bottom, right-radius, bottom, left+radius, bottom,
        left, bottom, left, bottom-radius, left, top+radius, left, top,
        smooth=True, splinesteps=18, **style,
    )


def blend(start, end, fraction):
    channels = zip(bytes.fromhex(start[1:]), bytes.fromhex(end[1:]))
    return "#" + "".join(f"{round(a + (b-a)*fraction):02x}" for a, b in channels)


def icon(parent, name, *, background=PAPER, size=13, color="#136188"):
    if name == "windows":
        mark = tk.Canvas(parent, width=size+3, height=size+3, bg=background, highlightthickness=0)
        d = (size+2)//2
        for x, y in ((0, 0), (0, d), (d, 0), (d, d)):
            mark.create_rectangle(x, y, x+d-1, y+d-1, fill="#159ad8", outline="")
        return mark
    return tk.Label(parent, text=ICONS[name], font=("Segoe MDL2 Assets", size),
                    bg=background, fg=color, padx=0, pady=0, borderwidth=0)


def load_symbols(app):
    strip = tk.PhotoImage(master=app, file=ASSETS/"cc-symbols.png")
    symbols = {}
    for index, name in enumerate(SYMBOLS):
        for tone in (0, 1):
            image = tk.PhotoImage(master=app, width=18, height=18)
            image.tk.call(str(image), "copy", str(strip), "-from", index*18, tone*18, (index+1)*18, (tone+1)*18)
            symbols[name, bool(tone)] = image
    return symbols


class Card(ttk.Frame):
    def __init__(self, parent, *, fill=PAPER, variant="normal"):
        super().__init__(parent)
        self.fill = fill
        self.variant = variant
        self.surface = tk.Canvas(self, bg=parent["bg"], highlightthickness=0, takefocus=False)
        self.surface.place(relwidth=1, relheight=1)
        self.body = tk.Frame(self, bg=fill)
        inset = 14 if variant == "normal" else 10
        self.body.pack(fill="both", expand=True, padx=inset, pady=(inset, inset+3))
        self.surface.bind("<Configure>", self.paint)

    def paint(self, event):
        if event.width < 6 or event.height < 6:
            return
        self.surface.delete("surface")
        w, h = event.width, event.height
        rounded(self.surface, 1, 2, w-1, h-1, 11, fill="#e1e9ed", outline="", tags="surface")
        rounded(self.surface, 0, 0, w-1, h-3, 11, fill=self.fill, outline=LINE, tags="surface")


class Pill(tk.Canvas):
    PALETTE = {
        "good": ("#ddf4e7", "#086346", "✓"),
        "warn": ("#fff0dd", "#9a440d", "●"),
        "bad": ("#fde9ed", "#a51b36", "×"),
        "quiet": ("#e8eef6", "#465e76", "●"),
        "blue": ("#e2f0ff", "#0b5b9d", "●"),
    }

    def __init__(self, parent, background=PAPER):
        super().__init__(parent, bg=background, height=24, highlightthickness=0, takefocus=False)
        self.type = tkfont.Font(root=self, font=(FONT[0], 9, "bold"))
        self.set("待检查", "quiet")

    def set(self, text, tone):
        fill, color, mark = self.PALETTE[tone]
        content = f"{mark}  {text}"
        width = self.type.measure(content) + 20
        self.configure(width=width)
        self.delete("all")
        rounded(self, 0, 1, width, 23, 10, fill=fill, outline="")
        self.create_text(10, 12, text=content, fill=color, anchor="w", font=self.type)


class ExitMetrics(tk.Frame):
    """Two keyboard-accessible badges sharing the evidence for one exit."""
    def __init__(self, parent, score):
        super().__init__(parent, bg=PAPER)
        self.checks = ()
        self.score_button = self._badge()
        self.progress_button = self._badge()
        self.set_score(score)

    def set_score(self, score):
        self._set(self.score_button, f"IP 匹配 {score}" if score is not None else "IP 待评分",
                  ipinfo_result.score_tone(score))

    def _badge(self):
        button = tk.Button(self, command=self.details, font=(FONT[0], 9, "bold"), cursor="hand2",
                           relief="flat", borderwidth=0, padx=7, pady=2, highlightthickness=1)
        button.pack(side="left", padx=(3, 0))
        return button

    @staticmethod
    def _set(button, title, tone):
        fill, color, _ = Pill.PALETTE[tone]
        if tone == "warn":
            fill, color = "#fff3c4", "#785600"
        button.configure(text=title, bg=fill, fg=color, activebackground=fill, activeforeground=color,
                         highlightbackground=fill, highlightcolor=ACCENT)

    def update_checks(self, checks):
        self.checks = tuple(checks)
        self._set(self.progress_button, *ipinfo_result.progress(self.checks))

    def details(self):
        states = {"match": "已优化", "mismatch": "待优化"}
        lines = [f"{name}　{states.get(state, '待核验')}" for name, state in self.checks]
        messagebox.showinfo("IP 匹配与优化明细",
            "IP 匹配只衡量出口与海外住宅线路目标的匹配程度。网速和稳定性可通过「网络诊断」实测。分数不包括独享性、IP 信誉或历史滥用情况。"
            "\n中国大陆出口为 0 分。其他已识别地区按 IPinfo 网络类型计分：住宅代理标记 100、ISP 90、移动 75、"
            "企业／教育／政府 60、机房 40。缺少地区或类型时待评分。ISP 分类无法确认家庭宽带。"
            "\n\n环境优化项\n" + "\n".join(lines), parent=self.winfo_toplevel())


class Header(tk.Canvas):
    def __init__(self, parent):
        super().__init__(parent, height=92, bg=HEADER, highlightthickness=0)
        self.status = ("正在检测", "本地入口待确认", "线路待确认", "路由待确认")
        self.checks = {}
        self.logo = tk.PhotoImage(master=self, file=ASSETS/"cc-mark.png")
        self.chip_font = tkfont.Font(root=self, font=(FONT[0], 9))
        self.title_font = tkfont.Font(root=self, font=(FONT[0], 22, "bold"))
        self.tagline_font = tkfont.Font(root=self, font=(FONT[0], 9))
        self.divider = 119 + max(self.title_font.measure(APP_NAME), self.tagline_font.measure(TAGLINE))
        self.bind("<Configure>", lambda _: self.paint())

    def update_status(self, service, mode, routing):
        words = service.split(maxsplit=1)
        separate = len(words) > 1 and re.search(r":\d+$", words[-1])
        self.status = (words[0] if separate else service, words[1] if separate else "入口待确认", mode, routing)
        self.paint()

    def update_check(self, key, value, tone="quiet"):
        reading = (value, tone)
        if self.checks.get(key) != reading:
            self.checks[key] = reading
            self.paint()

    def paint(self):
        w, h = self.winfo_width(), self.winfo_height()
        if w < 70 or h < 40:
            return
        self.delete("all")
        for y in range(h):
            color = blend("#20485d", "#142e43", y/max(1,h-1))
            self.create_line(0, y, w, y, fill=color)
        for factor, color in ((.79, "#21485c"), (.89, "#24596a")):
            self.create_polygon(w*factor, h+8, w*.92, h*.51, w*1.02, h*.27,
                                w+8, h+8, smooth=True, fill=color, outline="")
        self.create_image(24, 16, anchor="nw", image=self.logo)
        self.create_text(95, 32, text=APP_NAME, fill="white", font=self.title_font, anchor="w")
        self.create_text(96, 59, text=TAGLINE, fill=HEADER_TEXT, font=self.tagline_font, anchor="w")
        self.create_line(self.divider, 20, self.divider, 64, fill="#4b647e")
        start = self.divider + 19
        x, row = start, 0
        chips = []
        entries = [(glyph, value, "good" if index == 0 and value == "监听正常" else "quiet")
                   for index, (glyph, value) in enumerate(zip(("pulse", "display", "route", "shield"), self.status))]
        if "shield" in self.checks:
            entries[3] = ("shield", *self.checks["shield"])
        entries.extend((glyph, *self.checks[glyph]) for glyph in ("target", "globe", "database") if glyph in self.checks)
        entries.append(("clock", datetime.now().strftime("%H:%M:%S"), "quiet"))
        for glyph, value, tone in entries:
            length = min(275, max(66, w-start-20), self.chip_font.measure(value) + 43)
            if x != start and x + length > w-20:
                x, row = start, row+1
            while self.chip_font.measure(value) > length-41 and len(value) > 2:
                value = value.removesuffix("…")[:-1] + "…"
            chips.append((x, row, length, glyph, value, tone))
            x += length + 7
        height = max(92, 37+30*row)
        if int(self.cget("height")) != height:
            self.configure(height=height)
        top = max(5, (h-25-30*row)//2)
        for x, row, length, glyph, value, tone in chips:
            y = top + 30*row
            fill = {"good": "#204b58", "bad": "#663644", "warn": "#624531"}.get(tone, "#294763")
            icon = ICONS[glyph] if sys.platform == "win32" else "•"
            icon_font = ("Segoe MDL2 Assets", 10) if sys.platform == "win32" else self.chip_font
            rounded(self, x, y, x+length, y+25, 12, fill=fill, outline="#45637c")
            self.create_text(x+12, y+12, text=icon, anchor="w", font=icon_font,
                             fill="#83f3ad" if tone == "good" else HEADER_TEXT)
            self.create_text(x+31, y+12, text=value, anchor="w", font=self.chip_font, fill="white")


def button_image(app, top, bottom, outline, radius=8):
    size = 24
    image = tk.PhotoImage(master=app, width=size, height=size)
    for y in range(size):
        distance = max(0, radius - min(y + .5, size - y - .5))
        inset = round(radius - math.sqrt(radius**2 - distance**2))
        image.put(outline, to=(inset, y, size-inset, y+1))
        if 0 < y < size-1 and inset < size//2 - 2:
            ratio = .5 if 8 <= y < 16 else y/(size-1)
            fill = blend(top, bottom, ratio)
            image.put(fill, to=(inset+1, y, size-inset-1, y+1))
    return image


def install_button_styles(app, style):
    variants = {
        "Clear": ("#ffffff", "#f4f8fa", "#c4d3dc", TEXT),
        "Green": ("#087c64", "#066752", "#096c58", "#ffffff"),
    }
    images = []
    for name, (top, bottom, outline, foreground) in variants.items():
        normal = button_image(app, top, bottom, outline)
        active = button_image(app, blend(top, bottom, .27), bottom, outline)
        disabled = button_image(app, "#f3f7fb", "#e8f0f8", "#d2deeb")
        images.extend((normal, active, disabled))
        style.element_create(name+".surface", "image", normal, ("disabled", disabled),
                             ("pressed", active), ("active", active), sticky="nsew", border=8, padding=0)
        style_name = "TButton" if name == "Clear" else "Primary.TButton"
        style.layout(style_name, [(name+".surface", {"sticky":"nsew", "children":[
            ("Button.focus", {"sticky":"nsew", "children":[("Button.padding", {"sticky":"nsew", "children":[
                ("Button.label", {"sticky":"nsew"})]})]})]})])
        style.configure(style_name, foreground=foreground, padding=(11, 7), font=FONT, anchor="center", width=0)
        style.map(style_name, foreground=[("disabled", "#65778b")])
    style.layout("ActiveNav.TButton", style.layout("Primary.TButton"))
    style.layout("Nav.TButton", style.layout("TButton"))
    for name in ("Nav.TButton", "ActiveNav.TButton"):
        style.configure(name, font=(FONT[0], 12, "bold"), padding=(12, 9),
                        foreground="white" if name.startswith("Active") else TEXT)
    for name, color in (("CatalogLink.TButton", ACCENT), ("CatalogSecondary.TButton", MUTED)):
        style.layout(name, [("Button.focus", {"sticky":"nsew", "children":[
            ("Button.padding", {"sticky":"nsew", "children":[("Button.label", {"sticky":"w"})]})]})])
        style.configure(name, foreground=color, background=PAPER, padding=(4, 5), width=0, anchor="w",
                        font=(FONT[0], 10, "bold" if color == ACCENT else "normal"))
        style.map(name, foreground=[("active", "#004637")], background=[("active", "#e6f3ee")])
    style.layout("ToolGroup.TRadiobutton", [("Radiobutton.focus", {"sticky":"nsew", "children":[
        ("Radiobutton.padding", {"sticky":"nsew", "children":[("Radiobutton.label", {"sticky":"nsew"})]})]})])
    style.configure("ToolGroup.TRadiobutton", font=(FONT[0], 10, "bold"), background="#eff4f6",
                    foreground=MUTED, padding=(12, 5))
    style.map("ToolGroup.TRadiobutton", foreground=[("selected", "#075b47")],
              background=[("selected", "#d6ede5"), ("active", "#e2ecee")])
    return images


class ScrollBody(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=BG)
        self.viewport = tk.Canvas(self, bg=BG, highlightthickness=0, yscrollincrement=24, takefocus=False)
        self.viewport.pack(side="left", fill="both", expand=True)
        self.scrollbar = ttk.Scrollbar(self, orient="vertical", command=self.viewport.yview)
        self.viewport.configure(yscrollcommand=self.scrollbar.set)
        self.content = tk.Frame(self.viewport, bg=BG)
        self.item = self.viewport.create_window(0, 0, window=self.content, anchor="nw")
        self.viewport.bind("<Configure>", self.resize)
        self.content.bind("<Configure>", self.update_scroll)
        self.winfo_toplevel().bind("<MouseWheel>", self.scroll, add="+")
        if sys.platform == "linux":
            self.winfo_toplevel().bind("<Button-4>", self.scroll, add="+")
            self.winfo_toplevel().bind("<Button-5>", self.scroll, add="+")
        for traversal in ("<<NextWindow>>", "<<PrevWindow>>"):
            self.winfo_toplevel().bind(traversal, self.reveal_after_traversal, add="+")

    def resize(self, event):
        self.viewport.itemconfigure(self.item, width=event.width)
        self.update_scroll()

    def update_scroll(self, _event=None):
        height = self.content.winfo_reqheight()
        visible = self.viewport.winfo_height()
        self.viewport.configure(scrollregion=(0, 0, self.viewport.winfo_width(), height))
        if height > visible + 2:
            if not self.scrollbar.winfo_manager():
                self.scrollbar.pack(side="right", fill="y")
        elif self.scrollbar.winfo_manager():
            self.scrollbar.pack_forget()
            self.viewport.yview_moveto(0)

    def scroll(self, event):
        if str(event.widget).startswith(str(self.viewport)) and self.scrollbar.winfo_manager():
            if event.num in (4, 5):
                step = -1 if event.num == 4 else 1
            else:
                step = -int(event.delta / (1 if sys.platform == "darwin" else 120))
            self.viewport.yview_scroll(step, "units")

    def reveal_after_traversal(self, _event):
        # Tk moves focus after this binding. Mouse focus must leave the click target in place.
        self.after_idle(self.reveal_keyboard_focus)

    def reveal_keyboard_focus(self):
        widget = self.focus_get()
        if not widget or not str(widget).startswith(str(self.viewport)) or not self.scrollbar.winfo_manager():
            return
        top = widget.winfo_rooty() - self.viewport.winfo_rooty()
        bottom = top + widget.winfo_height()
        visible = self.viewport.winfo_height()
        if top < 0 or bottom > visible:
            shift = top - 4 if top < 0 else bottom - visible + 4
            step = int(self.viewport.cget("yscrollincrement"))
            units = math.ceil(abs(shift) / step)
            self.viewport.yview_scroll(-units if shift < 0 else units, "units")


def wrap_buttons(frame, buttons):
    def place(event=None):
        width = event.width if event else frame.winfo_width()
        if width < 50:
            return
        y, used, row_height = 0, 0, 0
        for button in buttons:
            size = button.winfo_reqwidth()
            height = button.winfo_reqheight()
            if used + size > width and used:
                y, used, row_height = y+row_height+6, 0, 0
            button.place(x=used, y=y)
            used += size+7
            row_height = max(row_height, height)
        height = y+row_height+1
        if int(frame["height"]) != height:
            frame.configure(height=height)

    frame.bind("<Configure>", place)
    frame.after_idle(place)
