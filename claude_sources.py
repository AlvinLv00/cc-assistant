"""Read-only provenance of the Claude CLI launchers and network/auth settings."""
import json
import os
from pathlib import Path
import re
import stat
import sys
from urllib.parse import urlsplit


NETWORK_KEYS = {
    "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
    "NODE_TLS_REJECT_UNAUTHORIZED", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING", "DISABLE_AUTOUPDATER", "DO_NOT_TRACK",
}


def bypasses_domains(value, domains):
    for item in re.split(r"[\s,]+", value.strip().lower()):
        host = item.split(":", 1)[0].strip(".")
        if host == "*":
            return True
        host = host.removeprefix("*.")
        if not host:
            continue
        for pattern in domains:
            kind, _, target = pattern.partition(":")
            if (target == host or target.endswith("." + host)
                    or kind == "domain" and host.endswith("." + target)):
                return True
    return False


SOURCE_KEYS = NETWORK_KEYS | {"TZ", "CLAUDE_CONFIG_DIR"}


def describe_value(name, value):
    if not isinstance(value, str):
        return "值的格式需核对"
    if name in ("DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING") and value:
        return "已配置停用（非空值，包括 0 和 false）"
    if not value.strip():
        return "设置为空"
    if name == "TZ":
        return value if valid_zone(value) else "非标准时区（值已隐藏）"
    if name == "NODE_TLS_REJECT_UNAUTHORIZED" and value == "0":
        return "警告 · Node TLS 证书校验被禁用，请移除此覆盖项"
    if name == "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC" and value == "1":
        return "注意 · 批量关闭非必要流量也会影响自动更新"
    if name == "NO_PROXY":
        entries = [s.split(":", 1)[0].lstrip(".").rstrip(".")
                   for s in re.split(r"[\s,]+", value.strip().lower())]
        if "*" in entries:
            return "含全局通配符，Claude Code 可能跳过应用代理"
        import oneclick
        try:
            domains = next(row["domain"] for row in oneclick.routing_rules(lan_values=[])
                           if row["remarks"] == oneclick.CLAUDE_RULE)
        except (KeyError, ValueError, OSError, StopIteration):
            return "专项清单不可读，代理例外待核验"
        if bypasses_domains(value, domains):
            return "包含 Claude 服务域名，相关请求可能跳过应用代理"
    if name in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "ANTHROPIC_BASE_URL"}:
        try:
            url = urlsplit(value)
            if name != "ANTHROPIC_BASE_URL" and url.scheme.startswith("socks"):
                return "Claude Code 不支持 SOCKS 代理地址，请核对 HTTP 代理入口"
            if url.hostname in {"localhost", "127.0.0.1", "::1"}:
                return f"本机端口 {url.port}" if url.port else "本机地址"
            if name == "ANTHROPIC_BASE_URL" and url.scheme == "http":
                return "警告 · 远程 API 使用明文 HTTP，请核对 HTTPS 地址"
            if name == "ANTHROPIC_BASE_URL" and url.scheme == "https" and url.hostname == "api.anthropic.com":
                return "Anthropic API 主机"
        except ValueError:
            pass
        return "已指定地址（已隐藏）"
    return "已设置（值已隐藏）"


def proxy_order(mapping):
    ordered = ("https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY")
    return [key for key in ordered if key in mapping.keys() and isinstance(mapping[key], str)
            and mapping[key].strip()]


def env_rows(mapping):
    rows = [f"  {name}　{describe_value(name.upper(), value)}"
            for name, value in sorted(mapping.items()) if name.upper() in SOURCE_KEYS]
    order = proxy_order(dict(mapping))
    if order:
        rows.append(f"  本来源首选 {order[0]}（仅按本组变量判断，终端与项目合并后可能不同）")
    return rows


LIMIT = 1024 * 1024


def user_settings():
    dirname = os.environ.get("CLAUDE_CONFIG_DIR")
    return (Path(dirname).expanduser() if dirname else Path.home() / ".claude") / "settings.json"


def unique_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def read_config(path):
    if not path.is_absolute() or path.drive.startswith("\\\\") or ".." in path.parts:
        raise ValueError("仅支持本地绝对路径")
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("路径含链接或重定向，已跳过")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("非独立普通文件，已跳过")
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise ValueError("文件超过 1 MiB，未核验")
    try:
        config = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_fields)
        if not isinstance(config, dict) or not isinstance(config.get("env", {}), dict):
            raise ValueError
        json.dumps(config, allow_nan=False)
    except (ValueError, RecursionError):
        raise ValueError("解析失败，请检查 JSON 格式、重复字段及 env 类型") from None
    return config, data


def review_rows(config):
    rows = []
    permissions = config.get("permissions", {})
    if isinstance(permissions, dict):
        if permissions.get("defaultMode") == "bypassPermissions":
            rows.append("  警告 · 默认跳过权限确认，建议改回 default")
        allow = permissions.get("allow", [])
        if isinstance(allow, list) and any(rule in ("*", "Bash", "Bash(*)", "PowerShell", "PowerShell(*)") for rule in allow):
            rows.append("  请核对 · 存在宽泛的命令授权，建议缩小 permissions.allow 范围")
    elif "permissions" in config:
        rows.append("  permissions 格式异常，未核验")
    if config.get("enableAllProjectMcpServers") is True:
        rows.append("  请核对 · 已允许所有项目 MCP 服务，建议逐项审批")
    if config.get("hooks"):
        rows.append("  请核对 · 存在自动执行的 hooks，请检查来源和权限。助手未执行任何钩子")
    if config.get("apiKeyHelper"):
        rows.append("  apiKeyHelper　已指定凭据命令（内容已隐藏）")
    return rows


def file_rows(path, sources=None, label=None):
    try:
        config, _ = read_config(path)
        if path.name == ".mcp.json":
            servers = config.get("mcpServers")
            if not isinstance(servers, dict) or not all(isinstance(s, dict) for s in servers.values()):
                return ["  MCP 服务清单格式异常，未核验"]
            commands = sum("command" in s for s in servers.values())
            urls = sum("url" in s for s in servers.values())
            rows = [f"  声明 {len(servers)} 个 MCP 服务，含命令 {commands} 个，含网址 {urls} 个。请逐项核对来源，未启动或连接"]
            explicit = 0
            for server in servers.values():
                env = server.get("env", {})
                if not isinstance(env, dict):
                    rows.append("  MCP 环境配置格式异常，未核验")
                elif any(k.upper() in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY") for k in env):
                    explicit += 1
            if commands or explicit:
                rows.append(f"  {explicit} 个服务单独声明了代理或例外。子进程是否继承代理需单独核验。")
            return rows
        if sources is not None:
            sources.append((label, config.get("env", {})))
        rows = env_rows(config.get("env", {}))
        rows.extend(review_rows(config))
        return rows or ["  未发现本次核对的设置项"]
    except FileNotFoundError:
        return ["  未找到此文件"]
    except ValueError as exc:
        return ["  " + str(exc)]
    except OSError:
        return ["  无法读取，请核对文件权限"]


def path_launchers(environ):
    # Inspect external commands in PATH order. Never execute the discovered file.
    suffixes = [""]
    if os.name == "nt":
        suffixes = [s.lower() for s in environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";")
                    if s.lower() in {".com", ".exe", ".cmd", ".bat", ".ps1"}]
    found = []
    seen = set()
    for folder in environ.get("PATH", "").split(os.pathsep):
        directory = Path(folder.strip('"'))
        if not directory.is_absolute() or directory.drive.startswith("\\\\"):
            continue
        for suffix in suffixes:
            candidate = directory / ("claude" + suffix)
            if candidate in seen:
                continue
            if candidate.is_file() and os.access(candidate, os.X_OK):
                seen.add(candidate)
                found.append(candidate)
    return found


def valid_zone(value):
    return isinstance(value, str) and bool(re.fullmatch(
        r"(?:UTC|GMT|(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific|Etc)"
        r"(?:/[A-Za-z0-9_+-]{1,40}){1,2})", value))


def registered_sources():
    if os.name != "nt":
        return
    import winreg
    for label, hive, subkey in (
            ("Windows 系统变量", winreg.HKEY_LOCAL_MACHINE,
             r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
            ("Windows 用户变量", winreg.HKEY_CURRENT_USER, "Environment")):
        try:
            with winreg.OpenKey(hive, subkey) as key:
                values = {}
                for name in sorted(SOURCE_KEYS):
                    try:
                        values[name] = winreg.QueryValueEx(key, name)[0]
                    except FileNotFoundError:
                        continue
                yield label, values
        except FileNotFoundError:
            continue
        except OSError:
            yield label, None


def conflict_rows(sources, facts):
    seen = {}
    for label, mapping in sources:
        for name, value in mapping.items():
            key = name.upper()
            if key in SOURCE_KEYS and isinstance(value, str):
                seen.setdefault(key, {}).setdefault(value, []).append(label)
    rows = []
    for name, values in sorted(seen.items()):
        if len(values) > 1:
            labels = " / ".join("、".join(group) for group in values.values())
            rows.append(f"  请核对 · {name} 在不同来源取值不同（{labels}）")
    system = facts.get("systemZone")
    if sys.platform == "darwin" and not system:
        try:
            system = os.readlink("/etc/localtime").partition("/zoneinfo/")[2]
        except OSError:
            pass
    browser = facts.get("browserZone")
    zones = set(seen.get("TZ", {}))
    if system or browser or zones:
        rows.append(f"  系统时区 {system or '未读取'} · 浏览器 {browser if valid_zone(browser) else '未实测'}")
        if not zones:
            rows.append("  已读来源未发现独立 TZ。")
        windows_zones = {}
        if os.name == "nt":
            from environment_settings import REGIONS
            windows_zones = {zone: region.windows_zone for region in REGIONS
                             for zone in (region.browser_zone, *region.browser_zone_aliases)}
        for zone in sorted(zones):
            if not valid_zone(zone):
                continue
            compared = windows_zones.get(zone) if os.name == "nt" else zone
            if system and compared and system != compared:
                rows.append(f"  请核对 · TZ {zone} 与系统时区设置不同")
            if valid_zone(browser) and browser != zone and not (
                    compared and windows_zones.get(browser) == compared):
                rows.append(f"  请核对 · TZ {zone} 与浏览器时区名称不同")
    return rows


def tool_markers():
    # Presence only. Never traverse profiles, load shell hooks or inspect logins.
    try:
        home = Path.home()
    except RuntimeError:
        yield "未能定位用户主目录"
        return
    for name in (".ccacc", ".ccacc-shell", ".claude/accounts", ".cc-switch"):
        path = home / name
        try:
            for part in (*reversed(path.parents), path):
                info = part.lstat()
                if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    raise ValueError
        except FileNotFoundError:
            continue
        except (OSError, ValueError):
            yield f"~/{name} 路径无法安全核验"
        else:
            yield f"~/{name} 存在，可能有独立配置或备份"


def report(project=None, facts=None):
    env = os.environ
    launchers = path_launchers(env)
    lines = ["Claude Code 启动路径"]
    if launchers:
        lines += [f"  {'PATH 首选' if i == 0 else '其他入口'}　{path}" for i, path in enumerate(launchers)]
    else:
        lines.append("  当前 PATH 未发现可用启动文件")
    sources = [("助手进程", env)]
    for label, values in registered_sources():
        if values is None:
            lines += ["", label, "  无法读取，未核验"]
        elif values:
            lines += ["", label, *env_rows(values)]
            sources.append((label, values))
    lines += ["", "助手进程继承的环境"] + (env_rows(env) or ["  未发现所查变量"])
    dirname = env.get("CLAUDE_CONFIG_DIR")
    paths = [("用户设置" + ("（CLAUDE_CONFIG_DIR）" if dirname else ""), user_settings())]
    if sys.platform == "darwin":
        paths.append(("macOS 管理设置", Path("/Library/Application Support/ClaudeCode/managed-settings.json")))
    elif os.name == "nt" and env.get("ProgramFiles"):
        paths.append(("Windows 管理设置", Path(env["ProgramFiles"]) / "ClaudeCode/managed-settings.json"))
    if project:
        paths += [("项目设置", Path(project) / ".claude/settings.json"),
                  ("项目个人设置", Path(project) / ".claude/settings.local.json"),
                  ("项目 MCP 清单", Path(project) / ".mcp.json")]
    for label, path in paths:
        lines += ["", f"{label}　{path}"]
        if not path.is_absolute() or path.drive.startswith("\\\\"):
            lines.append("  路径为相对或网络位置，未核验")
        else:
            lines += file_rows(path, sources, label)
    checks = conflict_rows(sources, facts or {})
    markers = list(tool_markers())
    if markers:
        checks += ["  发现第三方工具或多配置目录痕迹，仅检查路径，无法据此确认谁改过配置。",
                   *("  " + row for row in markers)]
    lines = ["配置差异与时区", *(checks or ["  已读来源未发现同名变量冲突。"]), "", *lines]
    lines += ["", "这里列出各来源的设置。终端、启动参数和组织托管设置可能不同。",
              "环境变量修改后请重新启动 Claude Code。跳过应用代理时仍可能由系统 TUN 接管。"]
    return "\n".join(lines)

