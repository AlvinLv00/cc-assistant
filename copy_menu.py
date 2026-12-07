"""Native context menu for read-only desktop readings."""

import tkinter as tk


class CopyMenu:
    def __init__(self, root):
        self.root = root
        self.menu = tk.Menu(root, tearoff=False)

    def bind(self, widget, getter=None):
        if getter is None:
            getter = lambda: widget.cget("text")
        widget.bind("<Button-3>", lambda event: self.show(event, getter), add="+")
        if self.root.tk.call("tk", "windowingsystem") == "aqua":
            for sequence in ("<Button-2>", "<Control-Button-1>"):
                widget.bind(sequence, lambda event: self.show(event, getter), add="+")

    def show(self, event, getter):
        value = str(getter()).strip()
        if not value:
            return
        self.menu.delete(0, "end")
        self.menu.add_command(label="复制", command=lambda: self.copy(value))
        try:
            self.menu.tk_popup(event.x_root, event.y_root)
        finally:
            self.menu.grab_release()
        return "break"

    def copy(self, value):
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
