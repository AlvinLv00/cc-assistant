import tkinter as tk
from tkinter import ttk
from datetime import datetime
import unittest
from unittest.mock import patch

import panel
import windows_tray


class WindowCloseTests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.addCleanup(self.cleanup_window)
        with patch("protection_ui.tunnel_guard.load_last_record", return_value=None):
            self.panel = panel.Panel(self.root, autostart=False)
        self.root.update()

    def cleanup_window(self):
        try:
            active = self.root.winfo_exists()
        except tk.TclError:
            return
        if active:
            for callback in self.root.tk.splitlist(self.root.tk.call("after", "info")):
                self.root.after_cancel(callback)
            self.root.destroy()

    def open_close_dialog(self):
        self.root.tk.eval(self.root.protocol("WM_DELETE_WINDOW"))
        self.root.update()
        dialog = self.panel.close_dialog
        return {button.cget("text"): button for button in dialog.winfo_children()[1].winfo_children()
                if isinstance(button, ttk.Button)}

    def test_close_offers_tray_exit_and_cancel(self):
        for record in (None, {"mode": "off"}):
            self.panel.protection.last = record
            labels = self.open_close_dialog()
            self.assertEqual(set(labels), {"最小化到托盘", "退出", "取消"})
            labels["取消"].invoke()
        labels = self.open_close_dialog()
        with patch.object(self.panel, "close") as close, patch.object(self.panel.protection, "apply") as apply:
            labels["退出"].invoke()
            close.assert_called_once()
            apply.assert_not_called()
        self.assertTrue(self.root.winfo_viewable())

    def test_known_protection_offers_both_exit_actions(self):
        for mode in ("tun", "lock", "incomplete"):
            self.panel.protection.last = {"mode": mode}
            labels = self.open_close_dialog()
            self.assertEqual(set(labels), {"最小化到托盘", "保留防护并退出", "解除全机防护并退出", "取消"})
            labels["取消"].invoke()

    def test_release_and_exit_waits_for_successful_rule_readback(self):
        controls = self.panel.protection
        with patch.object(self.panel, "close") as close, patch.object(self.panel, "auxiliary") as queue, patch(
            "protection_ui.messagebox.showwarning"
        ) as warning, patch("protection_ui.tunnel_guard.save_last_record"):
            self.panel.release_and_exit()
            self.assertTrue(controls.working)
            close.assert_not_called()
            operation = queue.call_args.args[1]
            self.assertEqual(operation, ("tun-restore", True))
            controls.result(*operation, None, "已取消 Windows 管理员权限确认。")
            self.assertFalse(controls.working)
            close.assert_not_called()
            warning.assert_called_once()
            self.panel.release_and_exit()
            cleared = {"mode": "off", "luid": 0, "checked": datetime.now().isoformat(timespec="seconds")}
            controls.result(*operation, cleared, None)
            close.assert_called_once()
        self.root.update_idletasks()

    def test_tray_restore_and_registration_failure(self):
        with patch.object(panel, "WindowsTray") as tray:
            self.panel.minimize_to_tray()
            self.assertEqual(self.root.state(), "withdrawn")
            self.panel.restore_from_tray()
            self.root.update()
            self.assertEqual(self.root.state(), "normal")
            tray.return_value.close.assert_called_once()
            tray.return_value.show.side_effect = OSError("shell unavailable")
            with patch.object(panel.messagebox, "showerror"):
                self.panel.minimize_to_tray()
            self.assertTrue(self.root.winfo_viewable())

    def test_tray_menu_tracks_the_current_protection_state(self):
        tray = windows_tray.WindowsTray.__new__(windows_tray.WindowsTray)
        tray.visible = True
        tray.data = windows_tray.IconData(window=1)
        tray.has_exit_protection = self.panel.protection.has_exit_protection
        with (
            patch.object(windows_tray, "popup_menu", return_value=1),
            patch.object(windows_tray, "append_menu") as append,
            patch.object(windows_tray, "track_menu", return_value=0),
            patch.object(windows_tray, "cursor_position"),
            patch.object(windows_tray, "foreground"),
            patch.object(windows_tray, "post_message"),
            patch.object(windows_tray, "destroy_menu"),
            patch.object(windows_tray, "notify_icon"),
        ):
            tray.menu()
            self.assertEqual([call.args[-1] for call in append.call_args_list], ["打开 CC Assistant", "退出"])
            append.reset_mock()
            self.panel.protection.last = {"mode": "tun"}
            tray.menu()
            self.assertEqual([call.args[-1] for call in append.call_args_list],
                             ["打开 CC Assistant", "保留防护并退出", "解除全机防护并退出"])
