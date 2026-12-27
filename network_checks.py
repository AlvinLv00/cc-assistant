"""Read the active Windows proxy settings and classify Xray's configured DNS."""

from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import ipaddress
from fnmatch import fnmatchcase
import re
import sys
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY = 4
WINHTTP_FLAG_SECURE = 0x00800000
WINHTTP_OPTION_REDIRECT_POLICY = 88
WINHTTP_QUERY_STATUS_CODE = 0x20000000 | 19  # Query the numeric status.
MAX_EXIT_RESPONSE = 512 * 1024


class RejectRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def system_https(url, *, limit=7, accept=None):
    if sys.platform == "win32":
        return windows_https(url, limit=limit, accept=accept)
    target = urlsplit(url)
    if target.scheme != "https" or not target.hostname or target.username or target.password or target.port not in (None, 443):
        raise ValueError("公网检测地址无效。")
    headers = {"User-Agent": "CC-Assistant/2.0"}
    if accept:
        headers["Accept"] = accept
    try:
        with build_opener(RejectRedirects()).open(Request(url, headers=headers), timeout=limit) as response:
            data = response.read(MAX_EXIT_RESPONSE + 1)
    except OSError as error:
        raise RuntimeError("系统网络请求未完成。") from error
    if len(data) > MAX_EXIT_RESPONSE:
        raise ValueError("公网检测服务返回的数据超过限制。")
    return data


def windows_https(url, *, limit=7, accept=None):
    """Read an HTTPS endpoint through the current Windows network settings."""
    target = urlsplit(url)
    if (target.scheme != "https" or not target.hostname or target.username or target.password
            or target.port not in (None, 443)):
        raise ValueError("公网检测地址无效。")

    library = ctypes.WinDLL("winhttp", use_last_error=True)
    handle, string, dword = wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD
    pointer = ctypes.c_void_p
    signatures = {
        "Open": (handle, string, dword, string, string, dword),
        "Connect": (handle, handle, string, ctypes.c_ushort, dword),
        "OpenRequest": (handle, handle, string, string, string, string, pointer, dword),
        "SetTimeouts": (wintypes.BOOL, handle, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int),
        "SetOption": (wintypes.BOOL, handle, dword, pointer, dword),
        "SendRequest": (wintypes.BOOL, handle, string, dword, pointer, dword, dword, ctypes.c_size_t),
        "ReceiveResponse": (wintypes.BOOL, handle, pointer),
        "QueryHeaders": (wintypes.BOOL, handle, dword, string, pointer, ctypes.POINTER(dword), ctypes.POINTER(dword)),
        "ReadData": (wintypes.BOOL, handle, pointer, dword, ctypes.POINTER(dword)),
        "CloseHandle": (wintypes.BOOL, handle),
    }
    api = {}
    for name, (result, *args) in signatures.items():
        function = getattr(library, f"WinHttp{name}")
        function.restype = result
        function.argtypes = args
        api[name] = function

    def call(name, *args):
        result = api[name](*args)
        if not result:
            error = ctypes.get_last_error()
            detail = "连接超时" if error == 12002 else f"Windows 网络请求失败（{error}）"
            raise RuntimeError(detail)
        return result

    with ExitStack() as resources:
        session = call("Open", "CC-Assistant/2.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, None, None, 0)
        resources.callback(api["CloseHandle"], session)
        timeout = limit * 1000
        call("SetTimeouts", session, timeout, timeout, timeout, timeout)
        connection = call("Connect", session, target.hostname, 443, 0)
        resources.callback(api["CloseHandle"], connection)
        path = target.path or "/"
        if target.query:
            path += "?" + target.query
        request = call("OpenRequest", connection, "GET", path, None, None, None, WINHTTP_FLAG_SECURE)
        resources.callback(api["CloseHandle"], request)
        no_redirects = dword(0)
        call("SetOption", request, WINHTTP_OPTION_REDIRECT_POLICY, ctypes.byref(no_redirects), ctypes.sizeof(no_redirects))
        headers = f"Accept: {accept}\r\n" if accept else ""
        call("SendRequest", request, headers or None, len(headers), None, 0, 0, 0)
        call("ReceiveResponse", request, None)
        status, size = dword(), dword(ctypes.sizeof(dword))
        call("QueryHeaders", request, WINHTTP_QUERY_STATUS_CODE, None, ctypes.byref(status), ctypes.byref(size), None)
        if status.value != 200:
            raise RuntimeError(f"检测服务返回 HTTP {status.value}")
        buffer, read = ctypes.create_string_buffer(8192), dword()
        body = bytearray()
        while len(body) < MAX_EXIT_RESPONSE:
            call("ReadData", request, buffer, len(buffer), ctypes.byref(read))
            if not read.value:
                return bytes(body)
            body.extend(buffer[:read.value])
    raise ValueError("公网检测服务返回的数据超过限制。")


class UserProxyConfig(ctypes.Structure):
    _fields_ = [
        ("auto_detect", wintypes.BOOL), ("pac", ctypes.c_void_p),
        ("proxy", ctypes.c_void_p), ("bypass", ctypes.c_void_p),
    ]


def windows_proxy(config, protected=()):
    query = ctypes.WinDLL("winhttp", use_last_error=True).WinHttpGetIEProxyConfigForCurrentUser
    query.argtypes = [ctypes.POINTER(UserProxyConfig)]
    query.restype = wintypes.BOOL
    free = ctypes.WinDLL("kernel32", use_last_error=True).GlobalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    result = UserProxyConfig()
    try:
        if not query(ctypes.byref(result)):
            return "未验证", "无法读取当前 Windows 连接的代理设置。", "warn"
        proxy = ctypes.wstring_at(result.proxy) if result.proxy else ""
        bypass = ctypes.wstring_at(result.bypass) if result.bypass else ""
        return describe_system_proxy(config, proxy, bool(result.pac), bool(result.auto_detect), bypass, protected)
    finally:
        for pointer in (result.pac, result.proxy, result.bypass):
            if pointer:
                free(pointer)


def loopback_endpoint(value):
    try:
        endpoint = urlsplit(value if "://" in value else f"//{value}")
        host = endpoint.hostname or ""
        if endpoint.username or endpoint.password or endpoint.scheme not in ("", "http"):
            return None
        if host == "localhost" or ipaddress.ip_address(host).is_loopback:
            return host, endpoint.port
    except ValueError:
        pass
    return None


def proxy_exceptions(bypass, protected):
    """Check representative HTTPS hosts locally. Do not expose private bypass entries."""
    hosts = {name.lower().rstrip(".") for name in protected}
    matched = set()
    for token in re.split(r"[;,\s]+", bypass.lower()):
        if not token or token.startswith("<"):
            continue
        pattern = token.removeprefix("https://").removesuffix(":443").rstrip(".")
        if pattern.startswith("."):
            pattern = "*" + pattern
        if re.fullmatch(r"[a-z0-9.*-]{1,255}", pattern):
            matched.update(host for host in hosts if fnmatchcase(host, pattern))
    return matched


def describe_system_proxy(config, proxy, pac, auto_detect, bypass="", protected=()):
    if proxy.strip() and (hits := proxy_exceptions(bypass, protected)):
        return ("代理例外", f"系统例外匹配 {len(hits)} 个检测域名，可能绕过手动代理。请检查 Windows 代理例外和 TUN。", "bad")
    if pac or auto_detect:
        options = "、".join(name for active, name in ((pac, "PAC 脚本"), (auto_detect, "自动发现")) if active)
        return "PAC / 自动", f"Windows 已启用{options}。实际 URL 的代理判定待验证。", "quiet"
    if not proxy.strip():
        return "未设置", "当前连接没有 Windows 手动代理。TUN 和应用独立代理需单独查看。", "quiet"

    entries = {}
    for part in proxy.split(";"):
        key, separator, value = part.partition("=")
        if separator:
            entries[key.strip().casefold()] = value.strip()
    if entries:
        endpoints = {loopback_endpoint(entries[key]) or entries[key] for key in ("http", "https") if key in entries}
        if len(endpoints) != 1 or not {"http", "https"} <= entries.keys():
            return "分协议", "HTTP 和 HTTPS 的配置不同。请核对实际使用的应用。", "warn"
        endpoint = loopback_endpoint(entries["http"])
    else:
        endpoint = loopback_endpoint(proxy.strip())
    if endpoint is None:
        return "其他代理", "当前手动代理地址和端口不匹配 v2rayN 的本地 HTTP 入站。", "warn"

    host, port = endpoint
    listeners = {host, "", None}
    if host == "localhost":
        listeners.update({"127.0.0.1", "::1", "0.0.0.0", "::"})
    else:
        listeners.add("::" if ":" in host else "0.0.0.0")
    for listener in config.get("inbounds") or []:
        if (port is not None and str(listener.get("port")) == str(port)
                and listener.get("listen") in listeners
                and listener.get("protocol") in ("mixed", "http")):
            if listener.get("tag") == "socks2":
                return "专用入口", f"Windows 代理指向 v2rayN 的第二入口（{port}）。", "quiet"
            return "v2rayN", f"Windows 代理指向运行配置中的本地入口（{port}）。", "quiet"
    return "其他代理", "当前手动代理地址和端口不匹配 v2rayN 的本地 HTTP 入站。", "warn"


def describe_dns(config):
    servers = (config.get("dns") or {}).get("servers") or []
    labels = set()
    for item in servers:
        value = item.get("address", "") if isinstance(item, dict) else item
        if not isinstance(value, str) or not value:
            continue
        mode = value.split("://", 1)[0].casefold()
        if mode in ("localhost", "local", "system"):
            labels.add("系统 DNS")
        elif mode == "https":
            labels.add("经路由 DoH")
        elif mode == "https+local":
            labels.add("本机直连 DoH")
        elif mode == "fakedns":
            labels.add("FakeDNS")
        elif mode in ("tcp+local", "quic+local", "h2c+local"):
            labels.add("本机直连 DNS")
        else:
            labels.add("其他解析器")
    if not labels:
        return "未声明", "运行配置未声明 Xray 解析器。请在实际应用或浏览器中做 DNS 检测。", "quiet"
    summary = "、".join(sorted(labels))
    return "已读取", f"{summary}。解析路径待验证。", "quiet"
