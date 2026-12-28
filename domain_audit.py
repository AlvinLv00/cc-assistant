"""Offline Xray sample catalogue and privacy-preserving access log parsing."""

import re
from urllib.parse import urlsplit


# https://code.claude.com/docs/en/{network-config,desktop} reviewed 2026-12-17.
# Use concrete subdomains to catch higher-priority exceptions. Synthetic labels
# stand in for wildcard origins. Never request these hosts over the network.
CORE = {
    "登录和 API": ("claude.ai", "claude.com", "anthropic.com", "api.anthropic.com",
                  "platform.claude.com", "sso.claude.com"),
    "网页和桌面": ("a.claude.ai", "assets.claude.ai", "s-cdn.anthropic.com",
                   "assets-proxy.anthropic.com", "claude.app"),
    "更新和文档": ("downloads.claude.ai", "code.claude.com"),
    "遥测与错误上报": ("statsig.anthropic.com", "http-intake.logs.us5.datadoghq.com",
                      "browser-intake-us5-datadoghq.com", "o1158394.ingest.us.sentry.io"),
    "扩展和内容": ("mcp-proxy.anthropic.com", "bridge.claudeusercontent.com",
                   "sample.frame.claudeusercontent.com", "sample.claudemcpcontent.com",
                   "sample.livepreview.claude.ai", "sample.livepreview.claude.app"),
}
SHARED = {
    "登录页面依赖": ("hcaptcha.com", "js.hcaptcha.com", "challenges.cloudflare.com"),
    "插件和安装": ("storage.googleapis.com", "registry.npmjs.org", "github.com",
                   "api.github.com", "raw.githubusercontent.com", "formulae.brew.sh"),
    "内容字体和脚本": ("fonts.googleapis.com", "fonts.gstatic.com", "cdnjs.cloudflare.com",
                       "cdn.jsdelivr.net", "cdn.tailwindcss.com", "code.jquery.com", "unpkg.com", "cdn.plot.ly"),
}
# User-supplied review list, not a claim of ownership or an instruction to reroute shared services.
REVIEW = {
    "产品与扩展": ("claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com", "clau.de",
                "claude.gg", "anthropic.app", "claude.codes", "claudemcpclient.com", "claudemcpcontent.com",
                "modelcontextprotocol.io"),
    "内容与认证": ("servd-anthropic-website.b-cdn.net", "anthropic.com.cdn.cloudflare.net",
                "anthropic.auth0.com", "anthropic-com.ghost.io"),
    "身份核验": ("withpersona.com", "frompersona.com"),
    "验证组件": ("challenges.cloudflare.com", "hcaptcha.com", "recaptcha.net", "arkoselabs.com", "funcaptcha.com"),
    "共享分析与监控": ("sift.com", "siftscience.com", "statsig.com", "statsigapi.net", "featuregates.org",
                     "beyondwickedmapping.org", "growthbook.io", "sentry.io", "datadoghq.com",
                     "browser-intake-datadoghq.com", "browser-intake-us5-datadoghq.com", "segment.io", "segment.com"),
    "客服与其他依赖": ("intercom.io", "intercomcdn.com", "intercomassets.com", "cdn.usefathom.com",
                     "usefathom.com", "workos.com", "maps.googleapis.com"),
}
REVIEW_HOSTS = tuple(host for group in REVIEW.values() for host in group)
PAYMENTS = ("stripe.com", "stripe.network", "stripecdn.com", "stripe.dev", "r.stripe.com")
# Client destinations only. Test literal IP routing in the isolated blackhole configuration.
INBOUND_SAMPLES = ("160.79.104.1", "153.61.224.1", "2607:6bc0::1")

CORE_HOSTS = tuple(host for group in CORE.values() for host in group)
SHARED_HOSTS = tuple(host for group in SHARED.values() for host in group)


def covered(host, entries):
    for item in entries:
        kind, _, name = item.partition(":")
        if host == name or (kind == "domain" and host.endswith("." + name)):
            return True
    return False


def report(matches, fixed, protocols, inbound, extra=()):
    def label(host):
        tag = matches.get(host)
        if not tag or tag not in protocols:
            return "未核验"
        if protocols[tag] in {"blackhole", "block"}:
            return "阻断"
        if protocols[tag] in {"freedom", "direct"}:
            return "直连"
        if tag == fixed:
            return "固定出口"
        return "当前代理" if tag == "proxy" else "其他出口"

    primary = CORE_HOSTS + tuple(extra)
    wrong = [h for h in primary if label(h) != "固定出口"]
    blocked = [h for h in SHARED_HOSTS if label(h) == "阻断"]
    unknown = [h for h in SHARED_HOSTS if label(h) == "未核验"]
    lines = [f"专项样本命中固定出口 {len(primary) - len(wrong)}/{len(primary)}"
             f"　共享依赖阻断 {len(blocked)}/{len(SHARED_HOSTS)}　共享待核验 {len(unknown)} 项",
             f"本地模拟 {inbound} 入站 TCP/443，未访问网站。sample 代表动态子域。"]
    if not fixed:
        lines.append("未识别当前 Claude 专项规则。请核对 AgentRoute 是否已载入。")
    elif wrong:
        lines.append("专项样本需核对　" + "、".join(wrong[:5]) + (" 等" if len(wrong) > 5 else ""))
    if blocked:
        lines.append("共享依赖受阻　" + "、".join(blocked))
    lines.append("共享服务供多个网站使用，按需核对。规则命中不能证明应用已联网。")
    for group, hosts in (CORE | SHARED | {"其他专项规则和本机增补": extra}).items():
        if not hosts:
            continue
        lines.append(f"\n{group}")
        lines.extend(f"  {label(host)}　{host}" for host in hosts)
    lines.append(f"\n扩展核验 · {len(REVIEW_HOSTS)} 个域名 · 按列出的主机名模拟，不推断所有子域或归属")
    for title, group in REVIEW.items():
        lines.append(title)
        lines.extend(f"  {label(host)}　{host}" for host in group)
    lines.append("\n支付服务 · 共享域名，单独显示")
    lines.extend(f"  {label(host)}　{host}" for host in PAYMENTS)
    lines.append("\nClaude 服务入口 · 仅检查 IP 目标，不含全机防火墙")
    for host in INBOUND_SAMPLES:
        expected = "阻断" if ":" in host else "固定出口"
        status = label(host)
        lines.append(f"  {status}　{host}" + ("" if status == expected else f"　预期{expected}，请核对已载入规则"))
    return "\n".join(lines)


_ACCESS = re.compile(
    r"\b(?:accepted|rejected) (?:(tcp|udp):)?(\S+) \[([^\s\]]+) (?:->|>>) ([^\]\r\n]+)\]"
)
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def access_entry(line):
    """Only return a validated DNS hostname, transport and route, never a URL."""
    match = _ACCESS.search(line)
    if not match:
        return None
    transport, destination, inbound, outbound = match.groups()
    try:
        target = urlsplit(destination if destination.startswith(("//", "http://", "https://"))
                          else "//" + destination)
        host = (target.hostname or "").removesuffix(".")
        if target.port == 0 or (target.port is None and not target.scheme):
            return None
    except ValueError:
        return None
    if (len(host) > 253 or "." not in host or host.rsplit(".", 1)[1].isdigit()
            or not all(_LABEL.fullmatch(part) for part in host.split("."))):
        return None
    return host, transport, inbound, outbound
