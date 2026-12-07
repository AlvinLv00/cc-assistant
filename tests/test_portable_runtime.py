from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from queue import Queue
import socketserver
import tempfile
from threading import Thread
import time
import tkinter as tk
import unittest
from unittest.mock import Mock, patch

import mac_network_events
import portable_panel
import portable_runtime as runtime
import proxy_profiles


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "core.yaml"
        self.expected = runtime.domain_rules()
        target = "fixed"
        self.rules = [{"type": {"DOMAIN": "Domain", "DOMAIN-SUFFIX": "DomainSuffix"}[kind],
                       "payload": host, "proxy": target} for kind, host in self.expected]
        self.config = {"rules": proxy_profiles.build_rules(runtime.CLASH, target),
                       "proxies": [{"name": target, "type": "socks5"}], "secret": "private-token"}
        self.requests = []
        self.replies = {"/rules": (200, {"rules": self.rules}),
                        "/connections": (200, {"connections": None})}

    def serve(self, unix=False):
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                owner.requests.append((self.path, self.headers.get("Authorization")))
                status, data = owner.replies[self.path]
                self.send_response(status)
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())

            def log_message(self, *args):
                pass

        if unix:
            endpoint = str(self.path.with_suffix(".sock"))
            server = socketserver.UnixStreamServer(endpoint, Handler)
            self.config["external-controller-unix"] = endpoint
        else:
            server = HTTPServer(("127.0.0.1", 0), Handler)
            self.config["external-controller"] = "127.0.0.1:" + str(server.server_port)
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)

    def read(self):
        self.path.write_text(json.dumps(self.config), encoding="utf-8")
        return runtime.inspect_config(self.path)

    def test_exact_rule_prefix_and_actual_connection_egress(self):
        self.serve()
        self.replies["/connections"] = (200, {"connections": [
            {"metadata": {"host": "api.anthropic.com", "process": "Claude"},
             "rule": "DomainSuffix", "rulePayload": "anthropic.com", "chains": ["fixed"]},
            {"metadata": {"host": "openai.com"}, "rule": "Match", "chains": ["DIRECT", "fixed"]},
            {"metadata": {"processPath": "/Applications/Codex.app/Contents/MacOS/Codex"}, "chains": []},
            {"metadata": {"host": "claude.ai.example.org", "process": "my-codex-test"}, "chains": ["secret-node"]},
        ]})
        saved, loaded, observed = self.read()
        self.assertIn(f"文件首部 {len(self.config['rules'])} 条固定规则 → fixed", saved)
        self.assertIn("已加载", loaded)
        self.assertIn("固定节点一致 1", observed)
        self.assertIn("DIRECT 1", observed)
        self.assertIn("出口未知 1", observed)
        self.assertIn("DomainSuffix anthropic.com", observed)
        self.assertNotIn("secret-node", observed)
        self.assertEqual(self.requests, [("/rules", "Bearer private-token"), ("/connections", "Bearer private-token")])

    def test_precedence_disabled_and_other_target_do_not_confirm_load(self):
        for rows in ([{"type": "Match", "payload": "", "proxy": "DIRECT"}] + self.rules,
                     [dict(self.rules[0], extra={"disabled": True})] + self.rules[1:],
                     [dict(self.rules[0], proxy="other")] + self.rules[1:]):
            self.assertIn("不一致", runtime.loaded_rules(rows, self.expected, "fixed"))
        swapped = [self.rules[1], self.rules[0]] + self.rules[2:]
        self.assertIn("不一致", runtime.loaded_rules(swapped, self.expected, "fixed"))
        self.assertIsNone(runtime.saved_rules({"rules": self.config["rules"]}, self.expected))

    def test_failure_and_empty_snapshot_are_independent_and_secret_is_private(self):
        self.serve()
        self.replies["/rules"] = (401, {"message": "private-token"})
        saved, loaded, observed = self.read()
        self.assertIn("文件首部", saved)
        self.assertIn("拒绝访问", loaded)
        self.assertIn("未见", observed)
        self.assertNotIn("private-token", str((saved, loaded, observed)))
        self.replies["/rules"] = (200, {"rules": self.rules})
        self.replies["/connections"] = (200, {})
        _, loaded, observed = self.read()
        self.assertIn("已加载", loaded)
        self.assertIn("未核验", observed)
        self.assertNotIn("private-token", repr(runtime.loopback_controller("127.0.0.1:9", "private-token")))

    def test_local_transport_only_and_multiple_candidates_require_selection(self):
        for addr in ("example.org:99", "192.168.1.4:99", "0.0.0.0:99", "127.0.0.1:99/path",
                     "user@127.0.0.1:99", "http://127.0.0.1:99", "127.0.0.1:65536"):
            self.assertIsNone(runtime.loopback_controller(addr, "token"))
        self.assertEqual(runtime.loopback_controller("localhost:9", "").host, "127.0.0.1")
        self.assertEqual(runtime.loopback_controller("[::1]:9", "").host, "::1")
        with patch.object(runtime, "discover_configs", return_value=[self.path, self.path.with_suffix(".yml")]):
            self.assertIn("多个", runtime.inspect_config()[0])
        with patch.object(runtime, "controller_items") as fetch:
            self.config["external-controller"] = "192.168.1.4:99"
            self.assertIn("未发现", self.read()[1])
            fetch.assert_not_called()

    def test_unix_socket_never_sends_tcp_secret(self):
        with patch.object(runtime, "UnixHTTPConnection") as factory:
            response = factory.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = b'{"connections":null}'
            runtime.controller_items(runtime.Controller("/test.sock", secret="private-token"), "connections")
            factory.return_value.request.assert_called_once_with(
                "GET", "/connections", headers={"Accept": "application/json"})
            factory.return_value.close.assert_called_once()

    @unittest.skipUnless(hasattr(socketserver, "UnixStreamServer"), "Unix domain sockets required")
    def test_live_unix_endpoint(self):
        self.serve(unix=True)
        self.assertIn("已加载", self.read()[1])
        self.assertEqual(self.requests, [("/rules", None), ("/connections", None)])


class NotificationTests(unittest.TestCase):
    def test_portable_window_auto_probes_ip_and_manual_refresh_adds_dns(self):
        try:
            root = tk.Tk()
        except tk.TclError as error:
            self.skipTest(f"Tk display unavailable: {error}")
        root.withdraw()
        with (patch.object(portable_panel, "running_clients", return_value=["Fixture"]),
              patch.object(runtime, "inspect_config", return_value=("已读文件", "已读规则", "无连接")),
              patch.object(portable_panel.diagnostics, "probe_egress", return_value=None) as ip,
              patch.object(portable_panel.browser_privacy, "background_dns_evidence", return_value=(None, [])) as dns):
            app = portable_panel.PortablePanel(root)
            self.addCleanup(app.close)

            def wait_for(condition):
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    root.update()
                    if condition():
                        return
                    time.sleep(.02)
                self.fail("Timed out waiting for the portable panel")

            wait_for(lambda: app.saved.cget("text") == "已读文件")
            wait_for(lambda: ip.called and not app.pending)
            self.assertIn("未测得", app.public.cget("text"))
            self.assertIn("尚未检测", app.dns.cget("text"))
            ip.assert_called_once()
            dns.assert_not_called()
            app.refresh()
            wait_for(lambda: not app.pending)
            self.assertEqual(ip.call_count, 2)
            dns.assert_called_once()

    def test_initial_notifications_burst_and_shutdown(self):
        library = Mock()
        changes = {}

        def register(_name, pointer):
            token = len(changes) + 1
            changes[token] = True
            pointer._obj.value = token
            return 0

        def check(token, pointer):
            pointer._obj.value = changes[token]
            changes[token] = False
            return 0

        library.notify_register_check.side_effect = register
        library.notify_check.side_effect = check
        root = Mock()
        callbacks = {}

        def after(ms, action):
            token = object()
            callbacks[token] = (ms, action)
            return token

        root.after.side_effect = after
        root.after_cancel.side_effect = callbacks.pop
        changed = Mock()
        events = mac_network_events.MacNetworkEvents(root, changed, Mock(), library)

        def fire(token):
            callbacks.pop(token)[1]()

        fire(events.poll_id)
        self.assertIsNone(events.refresh_id)
        changes[1] = True
        fire(events.poll_id)
        first = events.refresh_id
        changes[3] = True
        fire(events.poll_id)
        self.assertNotIn(first, callbacks)
        changed.assert_not_called()
        fire(events.refresh_id)
        changed.assert_called_once()
        self.assertIn("唤醒", changed.call_args.args[0])
        changes[2] = True
        fire(events.poll_id)
        events.close()
        self.assertFalse(callbacks)
        self.assertEqual(library.notify_cancel.call_count, 3)

    def test_event_discards_stale_result_and_resamples_latest_route(self):
        app = Mock()
        app.browser = None
        app.generation = 4
        app.pending = {'ip': 4}
        app.resample = set()
        app.browser_report = {"sample": "old"}
        app.queue = Queue()
        portable_panel.PortablePanel.network_changed(app, "系统唤醒")
        app.refresh.assert_called_once_with("系统唤醒", include_dns=False)
        portable_panel.PortablePanel.request_sample(app, "ip")
        portable_panel.PortablePanel.request_sample(app, "ip")
        self.assertEqual(app.generation, 5)
        self.assertFalse(app.browser_report)
        app.queue.put(("ip", (4, ("old sample",))))
        portable_panel.PortablePanel.consume(app)
        app.request_sample.assert_called_once_with('ip')
        app.update_exit_metrics.assert_not_called()
        app.public.configure.assert_called_once()


if __name__ == "__main__":
    unittest.main()
