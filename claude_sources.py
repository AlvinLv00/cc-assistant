"""Read-only provenance of the Claude CLI launchers and network/auth settings."""
import json
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit


NETWORK_KEYS = {
    "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
}


def describe_value(name, value):
    if not isinstance(value, str):
        return "值的格式需核对"
    if not value.strip():
        return "设置为空"
    if name == "NO_PROXY":
        entries = [s.split(":", 1)[0].lstrip(".").rstrip(".")
                   for s in re.split(r"[\s,]+", value.strip().lower())]
        if "*" in entries:
            return "含全局通配符，Claude Code 可能跳过应用代理"
        if any(host == suffix or host.endswith("." + suffix)
               for suffix in entries if suffix for host in ("api.anthropic.com", "platform.claude.com", "claude.ai")):
            return "包含 Claude 服务域名，相关请求可能跳过应用代理"
    if name in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "ANTHROPIC_BASE_URL"}:
        try:
            url = urlsplit(value)
            if name != "ANTHROPIC_BASE_URL" and url.scheme.startswith("socks"):
                return "Claude Code 不支持 SOCKS 代理地址，请核对 HTTP 代理入口"
            if url.hostname in {"localhost", "127.0.0.1", "::1"}:
                return f"本机端口 {url.port}" if url.port else "本机地址"
            if name == "ANTHROPIC_BASE_URL" and url.hostname == "api.anthropic.com":
                return "Anthropic API 主机"
        except ValueError:
            pass
        return "已指定地址（已隐藏）"
    return "已设置（值已隐藏）"


def env_rows(mapping):
    return [f"  {name}　{describe_value(name.upper(), value)}"
            for name, value in sorted(mapping.items())
            if name.upper() in NETWORK_KEYS]


def file_rows(path):
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            return ["  非普通文件，未核验"]
        with path.open("rb") as stream:
            data = stream.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            return ["  文件超过 1 MiB，未核验"]
        config = json.loads(data.decode("utf-8-sig"))
        if not isinstance(config, dict) or not isinstance(config.get("env", {}), dict):
            return ["  设置或 env 字段格式异常"]
        rows = env_rows(config.get("env", {}))
        if config.get("apiKeyHelper"):
            rows.append("  apiKeyHelper　已指定凭据命令（内容已隐藏）")
        return rows or ["  未发现所查网络或认证设置"]
    except FileNotFoundError:
        return ["  未找到此文件"]
    except (UnicodeError, ValueError, RecursionError):
        return ["  解析失败，请检查 JSON 格式"]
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


def report(project=None):
    env = os.environ
    launchers = path_launchers(env)
    lines = ["Claude Code 启动路径"]
    if launchers:
        lines += [f"  {'PATH 首选' if i == 0 else '其他入口'}　{path}" for i, path in enumerate(launchers)]
    else:
        lines.append("  当前 PATH 未发现可用启动文件")
    lines += ["", "助手进程继承的环境"] + (env_rows(env) or ["  未发现所查变量"])
    dirname = env.get("CLAUDE_CONFIG_DIR")
    user_dir = Path(dirname).expanduser() if dirname else Path.home() / ".claude"
    paths = [("用户设置" + ("（CLAUDE_CONFIG_DIR）" if dirname else ""), user_dir / "settings.json")]
    if project:
        paths += [("项目设置", Path(project) / ".claude/settings.json"),
                  ("项目个人设置", Path(project) / ".claude/settings.local.json")]
    for label, path in paths:
        lines += ["", f"{label}　{path}"]
        if not path.is_absolute() or path.drive.startswith("\\\\"):
            lines.append("  路径为相对或网络位置，未核验")
        else:
            lines += file_rows(path)
    lines += ["", "这里列出各来源的设置。终端、启动参数和组织托管设置可能不同。",
              "环境变量修改后请重新启动 Claude Code。跳过应用代理时仍可能由系统 TUN 接管。"]
    return "\n".join(lines)

