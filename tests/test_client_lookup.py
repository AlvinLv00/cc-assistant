from pathlib import Path
from queue import Queue
import os
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

import diagnostics
import oneclick
import panel
import proxy_inventory
import windows_processes as win


class ClientLookupTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows process snapshot")
    def test_native_snapshot_includes_own_process(self):
        name = Path(sys.executable).name.casefold()
        with patch.object(oneclick, "powershell", side_effect=AssertionError):
            for _ in range(4):
                # Other Python workers can exit between the snapshot and the session check.
                own = [(pid, exe) for pid, exe in win._snapshot({name}) if pid == os.getpid()]
                self.assertEqual(len(own), 1)
                with patch.object(win, "_snapshot", return_value=own) as snapshot:
                    self.assertEqual(win.session_processes({name.upper()}), own)
                    snapshot.assert_called_once_with({name})
            proxy_inventory.running_clients()

    def test_session_access_denied_is_retried_and_never_implies_direct(self):
        client = Path("client/v2rayN.exe")
        with (patch.object(win, "_snapshot", return_value=[(31, client.name)]),
              patch.object(win, "_session", side_effect=[2, PermissionError(), 2, 2]) as session,
              patch.object(oneclick, "process_path", return_value=client),
              patch.object(oneclick, "selected_client", return_value=None),
              patch.object(oneclick.time, "sleep"),
              patch.object(diagnostics, "probe_windows_exit") as direct):
            self.assertEqual(oneclick.current_app(), (client, 31))
            session.side_effect = [2, PermissionError(), 2, PermissionError()]
            with self.assertRaises(oneclick.ClientLookupError):
                diagnostics.probe_exits()
            direct.assert_not_called()

    def test_current_session_and_selected_instance(self):
        candidates = [(1, "v2rayN.exe"), (2, "v2rayN.exe"), (3, "v2rayN.exe")]
        paths = {1: Path("旧/v2rayN.exe"), 2: Path("新/v2rayN.exe")}
        with (patch.object(win, "_snapshot", return_value=candidates),
              patch.object(win, "_session", side_effect=lambda pid: 7 if pid == 3 else 2),
              patch.object(oneclick, "process_path", side_effect=paths.__getitem__),
              patch.object(oneclick, "powershell", side_effect=AssertionError),
              patch.object(oneclick, "selected_client", return_value=None) as selected):
            with self.assertRaisesRegex(ValueError, "多个"):
                oneclick.current_app()
            selected.return_value = paths[2]
            self.assertEqual(oneclick.current_app(), (paths[2], 2))

    def test_transient_lookup_retries_once_without_powershell(self):
        path = Path("client/v2rayN.exe")
        with (patch.object(win, "session_processes", side_effect=[OSError(), [(17, path.name)]]) as lookup,
              patch.object(oneclick, "process_path", return_value=path),
              patch.object(oneclick, "selected_client", return_value=None),
              patch.object(oneclick.time, "sleep"),
              patch.object(oneclick, "powershell", side_effect=AssertionError)):
            self.assertEqual(oneclick.running_client(), (path, 17))
            self.assertEqual(lookup.call_count, 2)

    def test_uncertain_snapshot_never_uses_direct_or_reports_exit(self):
        with (patch.object(oneclick.time, "sleep"),
              patch.object(diagnostics, "probe_windows_exit") as direct,
              patch.object(oneclick, "_client_snapshot", side_effect=OSError("detail")) as lookup):
            with self.assertRaisesRegex(oneclick.ClientLookupError, "暂时无法读取"):
                diagnostics.probe_exits()
            self.assertIsNone(diagnostics.live_state())
            lookup.side_effect = [OSError(), []]
            with self.assertRaises(oneclick.ClientLookupError):
                diagnostics.probe_exits()
            direct.assert_not_called()

    def test_process_path_unreadable_and_reused_pid(self):
        with (patch.object(win, "session_processes", return_value=[(19, "v2rayN.exe")]),
              patch.object(oneclick, "selected_client", return_value=None),
              patch.object(oneclick.time, "sleep"),
              patch.object(oneclick, "process_path", side_effect=PermissionError) as path):
            with self.assertRaises(PermissionError):
                oneclick.running_client()
            path.side_effect = None
            path.return_value = Path("other.exe")
            with self.assertRaises(oneclick.ClientLookupError):
                oneclick.running_client()

    def test_lookup_failure_is_pending_and_resamples_only_once(self):
        view = Mock(results=Queue(), browser=None, route_generation=5, ip_request_generation=5,
                    ip_retry_generation=None, environment={"exitCountry":"US"})
        for expected in (None, 5):
            view.ip_request_generation = 5
            failure = Mock(side_effect=oneclick.ClientLookupError("请稍后重新检测"))
            panel.Panel.auxiliary(view, "ip", 5, failure)
            item = view.results.get(timeout=2)
            view.results.put(item)
            panel.Panel.consume(view)
            view.public_state.set.assert_called_with("待核验", "warn")
            self.assertEqual(view.ip_request_generation, expected)
            self.assertNotIn("exitCountry", view.environment)
        view.notify.assert_not_called()
        view.protection.apply.assert_not_called()

    def test_subprocess_timeout_never_displays_command_text(self):
        view = Mock(results=Queue())
        failure = Mock(side_effect=subprocess.TimeoutExpired(["powershell.exe", "sensitive-arg"], 9))
        panel.Panel.auxiliary(view, "ip", 1, failure)
        name, result, error = view.results.get(timeout=2)
        self.assertEqual((name, result), ("ip", (1, None)))
        self.assertIn("超时", error)
        self.assertNotIn("powershell", error)
        self.assertNotIn("sensitive", error)
