import tkinter as tk
from tkinter import ttk
import unittest

from dashboard_theme import ScrollBody


class ScrollFocusTests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.addCleanup(self.root.destroy)
        self.root.geometry("420x320")
        self.body = ScrollBody(self.root)
        self.body.pack(fill="both", expand=True)
        self.previous = ttk.Button(self.body.content, text="Previous")
        self.previous.pack(anchor="w")
        self.gap = tk.Frame(self.body.content)
        self.gap.pack(fill="x")
        self.clicks = []
        self.target = ttk.Button(self.body.content, text="Apply", command=lambda: self.clicks.append(1))
        self.target.pack(anchor="w")
        tk.Frame(self.body.content, height=350).pack(fill="x")
        self.root.update()
        self.gap.configure(height=self.body.viewport.winfo_height() - self.previous.winfo_height()
                           - self.target.winfo_height() // 2)
        self.body.viewport.yview_moveto(0)
        self.previous.focus_force()
        self.root.update()
        top = self.target.winfo_rooty() - self.body.viewport.winfo_rooty()
        self.assertLess(top, self.body.viewport.winfo_height())
        self.assertGreater(top + self.target.winfo_height(), self.body.viewport.winfo_height())

    def test_first_mouse_click_stays_on_partly_visible_button(self):
        before = self.target.winfo_rooty()
        self.target.event_generate("<Enter>", x=10, y=3)
        self.target.event_generate("<ButtonPress-1>", x=10, y=3)
        self.root.update()
        self.assertEqual(self.target.winfo_rooty(), before)
        self.target.event_generate("<ButtonRelease-1>", x=10, y=3)
        self.root.update()
        self.assertEqual(self.clicks, [1])

    def test_keyboard_traversal_reveals_button(self):
        # The target still needs revealing when only its last pixel is clipped.
        self.gap.configure(height=self.body.viewport.winfo_height() - self.previous.winfo_height()
                           - self.target.winfo_height() + 1)
        self.root.update()
        self.previous.event_generate("<<NextWindow>>")
        self.root.update()
        self.assertEqual(self.root.focus_get(), self.target)
        top = self.target.winfo_rooty() - self.body.viewport.winfo_rooty()
        self.assertGreaterEqual(top, 0)
        self.assertLessEqual(top + self.target.winfo_height(), self.body.viewport.winfo_height())


if __name__ == "__main__":
    unittest.main()
