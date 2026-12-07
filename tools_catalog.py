"""Official release links for supported desktop platforms."""

import sys
from dataclasses import dataclass, field


PLATFORMS = ("Windows", "macOS", "Linux")
NAMES = {"win32": "Windows", "darwin": "macOS", "linux": "Linux"}
TOOLS = (
    ("V2rayN", "桌面代理客户端。支持 Xray、Sing-box、订阅和链式代理。", "https://github.com/2dust/v2rayN/releases"),
    ("Clash Verge Rev", "基于 Mihomo 的桌面客户端，支持 Clash YAML 配置。", "https://github.com/clash-verge-rev/clash-verge-rev/releases"),
    ("Clash Party / Mihomo Party", "Mihomo 桌面客户端，管理配置和策略组。", "https://github.com/mihomo-party-org/clash-party/releases"),
    ("Mihomo", "Clash 兼容内核，适合命令行或由图形客户端管理。", "https://github.com/MetaCubeX/mihomo/releases"),
    ("FlClash", "跨平台 Clash 客户端，支持订阅与策略切换。", "https://github.com/Vialibrex/FlClash/releases"),
    ("Sing-box", "通用代理内核，使用独立的 JSON 路由配置。", "https://github.com/SagerNet/sing-box/releases"),
    ("Xray-core", "代理内核，使用 Xray JSON 可管理固定出站与路由。", "https://github.com/XTLS/Xray-core/releases"),
)
PACKAGES = {
    "Windows": "选择 Windows 安装包，注意 x64 或 ARM64。",
    "macOS": "选择 macOS 安装包。Apple 芯片用 arm64，Intel 用 x64。",
    "Linux": "按发行版和架构选择 AppImage、DEB、RPM 或其他发布包。",
}
DOWNLOAD = {"Windows": "Windows 下载", "macOS": "macOS 下载", "Linux": "Linux 下载"}


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    url: str
    packages: dict = field(default_factory=dict)
    commands: dict = field(default_factory=dict)


AGENT_TOOLS = (
    Tool("Orca", "在独立的 Git 工作树中并行运行编程 Agent，集中查看终端和代码改动。",
         "https://orca.dev/download",
         {"Windows": "Windows x64 或 ARM64 安装程序", "macOS": "Apple Silicon 或 Intel DMG", "Linux": "AppImage"},
         {"macOS": "brew install --cask stablyai/orca/orca"}),
    Tool("Paseo", "从桌面、浏览器或手机接入自己的开发机，继续同一个 Agent 会话。",
         "https://paseo.sh/download",
         {"Windows": "Windows x64 或 ARM64 安装程序", "macOS": "macOS 13+ · Apple Silicon 或 Intel",
          "Linux": "AppImage、DEB 或 RPM"}, {"macOS": "brew install --cask paseo"}),
    Tool("Multica", "在共享任务面板中给 Claude Code、Codex 等编程 Agent 分派任务并查看进度。",
         "https://multica.ai/download",
         {"Windows": "x64 或 ARM64 EXE", "macOS": "Apple Silicon 或 Intel DMG",
          "Linux": "x64 或 ARM64，支持 AppImage、DEB 和 RPM"}),
    Tool("Herdr", "按项目整理终端与编程 Agent，在侧栏查看运行中的会话。",
         "https://herdr.dev/download/",
         {"Windows": "Windows x86_64 · PowerShell 安装", "macOS": "Apple Silicon · DMG",
          "Linux": "x86_64 或 ARM64 · 终端安装"},
         {"Windows": 'powershell -c "irm https://releases.herdr.dev/app/install.ps1 | iex"',
          "macOS": "curl -fsSL https://releases.herdr.dev/app/install.sh | sh",
          "Linux": "curl -fsSL https://releases.herdr.dev/app/install.sh | sh"}),
    Tool("Magpie", "管理模型服务与订阅，为 Claude Code、Codex 等客户端指定使用的模型。",
         "https://github.com/yetone/magpie/releases/latest",
         {"Windows": "Windows 10+ · x64 或 ARM64", "macOS": "macOS 12+ · Apple Silicon 或 Intel",
          "Linux": "x86_64 或 ARM64 · 需要 GTK 3 和 WebKitGTK 4.1"},
         {"macOS": "curl -fsSL https://usemagpie.ai/install.sh | sh",
          "Linux": "curl -fsSL https://usemagpie.ai/install.sh | sh"}),
    Tool("CC Switch", "保存并切换 Claude Code、Codex 等工具的服务商配置。",
         "https://github.com/farion1231/cc-switch/releases/latest",
         {"Windows": "Windows 10+ · MSI 安装包或便携 ZIP", "macOS": "通用 DMG · Apple Silicon 与 Intel",
          "Linux": "DEB、RPM 或 AppImage · 需要 glibc 2.35+ 和 WebKitGTK 4.1"},
         {"macOS": "brew install --cask cc-switch"}),
)
ICON_FILES = {
    "Orca": "orca", "Paseo": "paseo", "Multica": "multica", "Herdr": "herdr", "Magpie": "magpie",
    "CC Switch": "switch", "V2rayN": "v2rayn", "Clash Verge Rev": "verge",
    "Clash Party / Mihomo Party": "party", "Mihomo": "mihomo", "FlClash": "flclash",
    "Sing-box": "sing-box", "Xray-core": "xray",
}
GROUPS = {"Agent 工具": AGENT_TOOLS, "代理工具": tuple(Tool(*entry) for entry in TOOLS)}


def current_platform():
    return NAMES.get(sys.platform, "Linux")
