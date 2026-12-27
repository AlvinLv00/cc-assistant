"""Local Windows facts and a loopback-only browser measurement session."""

import ctypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from queue import Queue
import secrets
from threading import Event, Thread
import subprocess
import sys

if sys.platform == "win32":
    import winreg

import oneclick
import browser_privacy


WINDOWS_FIELDS = ("systemZone", "systemLanguage", "region", "systemLocation", "systemCpu")
BROWSER_FIELDS = ("browserZone", "browserLanguage", "platform", "browserCpu", "browserVersion", "browserLocation")


def read_registry(root, path, name):
    try:
        with winreg.OpenKey(root, path) as handle:
            return winreg.QueryValueEx(handle, name)[0]
    except OSError:
        return None


def windows_environment():
    user, machine = winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE
    international = r"Control Panel\International"
    zone = read_registry(machine, r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation", "TimeZoneKeyName")
    languages = read_registry(user, international + r"\User Profile", "Languages")
    language = languages[0] if isinstance(languages, list) and languages else None
    region = read_registry(user, international + r"\Geo", "Name")
    if not region:
        api = ctypes.windll.kernel32
        buffer = ctypes.create_unicode_buffer(86)
        if api.GetUserDefaultGeoName(buffer, len(buffer)):
            region = buffer.value
    location = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location"
    policy = read_registry(machine, r"SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors", "DisableLocation")
    user_setting = read_registry(user, location, "Value")
    machine_setting = read_registry(machine, location, "Value")
    if policy == 1 or "Deny" in (user_setting, machine_setting):
        location_setting = "关闭或禁止（设置）"
    elif user_setting == "Allow" and machine_setting == "Allow":
        location_setting = "允许（设置）"
    elif user_setting == "Allow":
        location_setting = "允许（用户设置）"
    else:
        location_setting = "未验证"
    return {
        "systemZone": zone, "systemLanguage": language, "region": region,
        "systemLocation": location_setting, "systemCpu": str(os.cpu_count() or ""),
    }


class BrowserSession:
    def __init__(self):
        self.results = Queue()
        self.dns_results = Queue()
        self.network_results = Queue()
        self.opened = Event()
        self.dns = browser_privacy.DnsTests()
        token = secrets.token_urlsafe(24)
        path = f"/{token}/"
        page = (oneclick.HERE / "browser-check.html").read_text(encoding="utf-8").replace("__NONCE__", token)
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def respond(self, status, content=b"", kind="text/plain; charset=utf-8"):
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(content)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header(
                    "Content-Security-Policy",
                    f"default-src 'none'; script-src 'nonce-{token}'; style-src 'nonce-{token}'; "
                    "connect-src 'self' https://ipinfo.io https://v6.ipinfo.io https://*.t.dnsleak.dev; "
                    "frame-ancestors 'none'; base-uri 'none'",
                )
                try:
                    self.end_headers()
                    self.wfile.write(content)
                except (BrokenPipeError, ConnectionAbortedError, ConnectionResetError):
                    pass

            def do_GET(self):
                if self.path != path or self.headers.get("Host") != owner.host:
                    self.respond(404)
                    return
                owner.opened.set()
                self.respond(200, page.encode("utf-8"), "text/html; charset=utf-8")

            def do_POST(self):
                action = self.path.removeprefix(path) if self.path.startswith(path) else ""
                if (action not in ("ready", "result", "dns-start", "dns-result", "dns-observation", "network-observation")
                        or self.headers.get("Host") != owner.host
                        or self.headers.get("Origin") != owner.origin
                        or self.headers.get_content_type() != "application/json"):
                    self.respond(403)
                    return
                try:
                    size = int(self.headers.get("Content-Length", "0"))
                    if not 1 <= size <= 8192:
                        raise ValueError("bad length")
                    payload = json.loads(self.rfile.read(size))
                    if not isinstance(payload, dict):
                        raise ValueError("bad payload")
                except (ValueError, UnicodeError):
                    self.respond(400)
                    return
                if action == "ready":
                    ready = browser_privacy.browser_probe_ready()
                    self.respond(200, json.dumps({"ready": ready}).encode(), "application/json")
                    return
                if action in ("dns-start", "dns-result"):
                    try:
                        if action == "dns-start":
                            data = owner.dns.start()
                        else:
                            data = owner.dns.result(payload.get("id"))
                        self.respond(200, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json")
                    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError):
                        self.respond(502)
                    return
                if action == "dns-observation":
                    network_dns = browser_privacy.browser_dns(payload.get("dns"))
                    owner.dns_results.put((network_dns, browser_privacy.browser_resolvers(payload.get("dns"))))
                    self.respond(200, json.dumps(network_dns, ensure_ascii=False).encode("utf-8"), "application/json")
                    return
                if action == "network-observation":
                    kind = payload.get("kind")
                    field = {"ip": "浏览器公网 IP", "webrtc": "WebRTC 实测"}.get(kind) if isinstance(kind, str) else None
                    if not field:
                        self.respond(400)
                        return
                    observation = browser_privacy.readings(payload)[field]
                    owner.network_results.put({field: observation})
                    self.respond(200, json.dumps(observation, ensure_ascii=False).encode("utf-8"), "application/json")
                    return
                facts = {
                    key: value.strip()[:120]
                    for key in BROWSER_FIELDS
                    if isinstance(value := payload.get(key), str)
                }
                network = browser_privacy.readings(payload)
                owner.results.put((facts, network))
                self.respond(200, json.dumps(network, ensure_ascii=False).encode("utf-8"), "application/json")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.host = f"127.0.0.1:{self.server.server_port}"
        self.origin = f"http://{self.host}"
        self.url = self.origin + path
        Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
