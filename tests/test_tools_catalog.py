import tkinter as tk
from tkinter import ttk
import unittest
from unittest.mock import patch

import tools_catalog
import tools_ui


class CatalogTests(unittest.TestCase):
    def test_all_visible_rows_have_official_icons_and_matching_actions(self):
        root = tk.Tk()
        self.addCleanup(root.destroy)
        root.geometry("805x700")
        parent = tk.Frame(root)
        parent.pack(fill="both", expand=True)
        tools_ui.catalog(parent)

        def descendants(widget):
            for child in widget.winfo_children():
                yield child
                yield from descendants(child)

        widgets = list(descendants(parent))
        chooser = next(w for w in widgets if isinstance(w, ttk.Combobox))
        tabs = {str(w.cget("text")): w for w in widgets if isinstance(w, ttk.Radiobutton)}
        self.assertFalse(any(isinstance(w, ttk.Treeview) for w in widgets))
        self.assertFalse(any(str(w.cget("text")) == "配置家宽出口" for w in widgets if "text" in w.keys()))
        with patch.object(tools_ui.webbrowser, "open") as browser, patch.object(parent, "clipboard_clear"), \
                patch.object(parent, "clipboard_append") as clipboard:
            for group, tools in tools_catalog.GROUPS.items():
                tabs[group].invoke()
                for system in tools_catalog.PLATFORMS:
                    chooser.set(system)
                    chooser.event_generate("<<ComboboxSelected>>")
                    root.update()
                    links = [w for w in descendants(parent) if isinstance(w, ttk.Button)
                             and str(w.cget("text")) == "官方下载 ↗"]
                    self.assertEqual(len(links), len(tools))
                    for link, tool in zip(links, tools):
                        row = list(descendants(link.master))
                        self.assertTrue(tool.name[0].isupper(), tool.name)
                        self.assertIn(tool.name, [str(w.cget("text")) for w in row if "text" in w.keys()])
                        self.assertTrue(any(isinstance(w, ttk.Label) and w.cget("image") for w in row))
                        link.invoke()
                        browser.assert_called_with(tool.url)
                        copy = [w for w in row if isinstance(w, ttk.Button) and w.cget("text") == "复制安装命令"]
                        self.assertEqual(bool(copy), system in tool.commands)
                        if copy:
                            copy[0].invoke()
                            clipboard.assert_called_with(tool.commands[system])
