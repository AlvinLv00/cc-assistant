# AgentRoute 熔断与更新

## 规则清单

[routing.json](routing.json) 内含随包交付的规则，按顺序命中。

| 规则组 | 动作 |
| --- | --- |
| 桌面专用入口的 TCP、UDP | TCP 只走固定节点；UDP 阻断 |
| WebRTC 端口、WebRTC 域名、UDP/443 | 阻断；UDP/443 沿用原设置 |
| Claude、GPT、Antigravity、Gemini、Meta Muse | 各自域名列表匹配同一个固定出站，固定出站失败即报错 |
| 内网 IP、内网域名 | 直连 |
| Google、Gmail 和网页资源 | 走当前活动代理，优先于通用地理分类。 |
| 国内域名、国内 IP 和上游直连类别 | 按 1.5.30 的分流规则直连。 |
| 广告和上游阻断类别 | 依照原有分类阻断。 |
| 其他海外网站与通用 AI 分类 | 走当前活动代理。五组专项规则优先。 |

v2rayN 下发时保留节点、订阅和用户例外。专用入口、WebRTC 防护和五组专项规则最先处理。旧配置中的全量代理兜底移到国内和内网分流之后，具体的用户例外仍优先于普通分流。Clash / Mihomo、sing-box 和独立 Xray 文件下发会在所选配置顶部加入五组专项规则，然后保留该配置的原有规则。Clash / Mihomo 实际使用时需处于规则模式。其他客户端的原生语法、资源校验和运行态仍需逐一核对。

### 内网域名（Windows v2rayN）

在「路由出口 → 公司内网直连」每行填写一个主机名。默认只匹配该主机。填 `domain:office.example.com` 可包含其子域名。不要添加公共平台、云服务或共享域名。已有规则覆盖私有地址、常见内网后缀、国内分类、.cn 和中文中国域名。使用 AsIs，不会为判断内网而主动向公共 DNS 查询公司域名。公司自己的 DNS 或 VPN 仍需能解析该主机。

清单保存在本机 `%LOCALAPPDATA%\V2rayNRouteAssistant\lan-domains.json`。保存或清空后点击「下发 AgentRoute」应用。下发会将域名写入本机客户端配置，分享配置、快照和备份时请注意隐私。与五组专项域名及 Google 服务规则重叠的输入会被拒绝。下发后运行隔离的 Xray 模拟，核对内网、国内、Google 和专项样本，失败会尝试回滚。模拟不代表实际网站或代理一定可用。

「国内公网直连」单独处理全机 TUN 防护下的国内 HTTPS，需要时手动开启。添加域名不改变 Windows 防火墙。专用入口和已熔断的应用不能因内网清单而直连。

已有 v2rayN 配置需重新下发，才能恢复国内直连分类并加载 Google 代理规则。AgentRoute 公共数据继续按既有流程校验和更新。内置清单含 Claude 28 条、GPT 9 条、Antigravity 11 条、Gemini 22 条和 Meta Muse 3 条，`34.8.0.0/16` 已按约定排除。 [AgentRoute 上游索引](https://raw.githubusercontent.com/ryuu-restart/agent-route/release/index.json)

## 新域名如何处理

当前后缀规则已覆盖对应域名的新子域名。新增独立域名可以通过「路由出口 → AgentRoute 规则 → 编辑增补清单」添加。`full:` 精确匹配单个域名，`domain:` 匹配域名及其子域名。建议共享供应商使用经核对的精确域名。以下是格式示例，添加你已核实的域名后保存。已有固定 SOCKS5 的配置会保留原绑定。需要换线时，请在家宽出口设置中明确替换。

```json
{
  "claude": ["full:claude-login.example.com"],
  "gpt": ["full:gpt-login.example.com"],
  "antigravity": [],
  "gemini": [],
  "muse": []
}
```

增补会与内置列表合并并去重。无效格式会阻止下发，原运行配置继续有效。删除增补条目并重新下发可以撤回。AgentRoute 规则库可在助手手动更新，专项域名增补由本机维护。

「核验专项域名」使用当前 v2rayN 生成的 Xray 配置，在临时实例中把所有出站替换为 blackhole，保留原始标签和路由顺序。测试仅模拟本地 SOCKS 或 mixed 入站的 TCP/443 请求。结果不能代表 TUN、UDP、真实网页请求或远端服务器可用性。详见[域名审查与验收](Claude域名审查.md)。

「查看近期拒绝」从 Xray 访问日志末尾 64 KiB 读取明确命中阻断出站的域名。按当前专项清单内外分组，各显示最近 20 个域名及次数。历史记录可能早于本次配置，不能单凭日志判断应用归属。未启用日志、只记录 IP、TLS 超时或 Windows 过滤层拒绝都可能没有可识别的域名。开启通知后，周期检测仍只提示桌面专用入口新出现的清单外域名拒绝。

OpenAI 官方清单包含共享认证、支付、客服和安全验证域名。Claude Code 也支持代理访问自定义服务。应用及其网络子进程使用专用回环入口时，全部外网请求走固定出站，因此服务新增域名也能从同一路径访问。共享浏览器、系统 DNS 和未验证子进程应单独核对。 [OpenAI 网络域名与 WebSocket](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps) · [Claude Code 代理配置](https://code.claude.com/docs/en/network-config#proxy-configuration)

## 核对 WebRTC 和遥测出口

全局 TUN 接管流量后，由客户端规则决定出站。浏览器 HTTPS、WebRTC 的 STUN/TURN 和遥测请求可能命中不同规则。v2rayN 的 AgentRoute 阻断进入 Xray 且命中已知端口或域名的 STUN/TURN。便携版下发只写入专项域名规则，STUN/TURN 由对应客户端配置处理。

在同一浏览器配置档打开「浏览器实测并同步」，比较同一地址族的 HTTPS 地址与 WebRTC 候选。浏览器实测页使用独立的 HTTPS 探测域名和一台 STUN 服务器。要核对 Claude 本身，请同时查该站请求在客户端的实际命中和出站。候选不同只证明本次样本走了不同路径。若候选与未经代理的宽带地址一致，再排查 UDP 是否绕过 TUN。无候选时仍需看客户端日志或抓包，区分被阻断、超时和浏览器策略。 [RFC 8828](https://www.rfc-editor.org/rfc/rfc8828.html)

需要保留 WebRTC 时，在拟用的固定代理链上独立核实 UDP 和 WebRTC 出口，再决定是否为已识别的 STUN/TURN 目的地设置例外。共享服务器会收到其他网站和应用的连接，域名或端口规则会一并影响这些连接。

内置固定规则按官方说明补齐 Claude Code 的两个 Datadog 遥测主机、社区清单中的 Claude Sentry 主机，以及 ChatGPT 的两个 Sentry 主机和一个 Datadog 主机。共享供应商按完整主机名匹配。旧配置需重新下发或在专项增补清单中补上准确域名。 [Claude Code 网络配置](https://code.claude.com/docs/en/network-config) · [ChatGPT 网络要求](https://help.openai.com/en/articles/9247338-network-recommendations-for-chatgpt-errors-on-web-and-apps)

## 全机防护与固定出口

Windows 试用入口在「路由出口 → 公网防护」，默认关闭。需要管理员权限和可用的 Windows 基础筛选引擎（BFE）。助手直接使用 WFP。 [微软 WFP 基础](https://learn.microsoft.com/en-us/windows/win32/fwp/basic-operation) · [WFP 权限](https://learn.microsoft.com/en-us/windows/win32/fwp/access-control)

在「路由出口」先下发 AgentRoute，再按需使用「Windows 公网防护」。使用「核验系统规则」读取 Windows 规则及最近核验时间。「全机规则」一行会显示「TUN 防护已开启」和「关闭 TUN 防护」。状态依据上次读回时会标明核验时间。在 TUN 未就绪时从该行查看设置步骤。状态记录和手动锁定位于「防护高级操作」。

| 操作 | 执行结果 |
| --- | --- |
| 启用 TUN 防护 | 核对 Xray TUN 或 sing-box TUN → Xray与系统路由，并读回 Windows 防护规则。后台仅在登记的 TUN 网卡和路由就绪时放行代理第一跳。关闭 TUN 后自动收回放行，系统规则保留局域网。 |
| 升级熔断 | 旧版规则存在时可用。开启 v2rayN 的 TUN 后，助手会先安装新规则并核验 TUN，再撤销旧版规则。失败时尝试恢复旧版规则并给出原因。 |
| 全机锁定 | 阻断本机所有 IPv4 / IPv6 公网出站，包括代理上游。网络图标可能显示无 Internet。 |
| 解除全机防护 | 离线移除助手的全机规则。自动恢复联网仍取决于当前网络和代理。 |
| 复测 Claude | 本机隔离模拟专项样本，再经固定出站请求 IPinfo。不会主动访问 Claude。 |

两种全机策略都为回环、私有网段、链路本地地址、常用设备发现和启用时物理网卡的直连子网保留例外。直连子网例外只适用于对应网卡。开启 TUN 后，客户端也要允许局域网绕过隧道。换网后可重新核验，使用特殊网段的局域网需要重新登记。已有防火墙规则仍可能拦截其自身限制的流量。

已安装的策略独立于助手窗口运行。登记的 TUN 消失时，规则阻止物理网卡接管普通公网流量。相同 TUN 和上游恢复后可恢复通信。更换 TUN 或上游需要重新登记。手动全机锁定须手动解除。本机状态与公网可达性分别核验。Windows 内核实际放行、断网、开机阶段、IPv6 和 UDP 需要管理员隔离环境实测。此版本无 BFE 启动前防护，也无独立服务在每次重连前执行 DNS 和健康检查。

后台会刷新已登记的代理前置域名。系统 DNS 无法返回可用结果时，后台可通过已登记物理网卡，向该网卡配置的私有 IPv4 DNS 服务器查询前置域名。该 DNS 服务器可以看到前置域名。得到有效公网地址后，后台按原有进程和端口更新放行规则。两条解析路径都失败时保留上次规则并自动重试，恢复经过可在「查看状态记录」查看。

「Claude 固定出口」仍由 AgentRoute 控制。固定线路故障时匹配请求失败。其他流量仍按当前线路和全机模式处理。从「桌面端熔断」撤销应用级阻断，从「路由出口」回滚固定分流。

检测到全机防护时，从窗口右上角或托盘菜单点「保留防护并退出」，已安装的全机规则继续生效。点「解除全机防护并退出」，助手在系统读回确认全机规则已清除后关闭。权限确认取消或操作失败时保留窗口并显示原因。

如无法打开面板，可在管理员 PowerShell 中切换到 EXE 所在目录，执行离线恢复。

```powershell
Start-Process -FilePath '.\CC Assistant 1.5.34.exe' -ArgumentList '--operation','tun-restore' -Wait
```

## 国内公网直连

启用全机 TUN 防护后，可单独开启「国内公网直连」。该试用功能在 AgentRoute 国内规则处加入受保护的本地出站。后台针对已核验的国内 IPv4 TCP/443 连接临时放行。系统路由、防护规则与运行文件发生异常时暂停。五组专项固定路由优先于国内直连规则。范围、恢复方法和管理员手动验收步骤见 [Windows 公网防护手动验收](Windows%20公网防护手动验收.md)。
