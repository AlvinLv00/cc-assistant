# CC Assistant 1.5.62 专项域名审查

2026-12-17 · Windows 与 v2rayN / Xray

## 如何看结果

已有配置先到「路由出口 → 下发 AgentRoute」查看变更并确认。只更新规则库不会替换固定域名。下发后在「路由出口 → 规则维护与客户端 → 查看 AgentRoute 规则」打开核验窗口。

| 项目 | 能确认什么 | 发现异常时 |
| --- | --- | --- |
| 规则清单 | 随包模板和本机增补 | 保存增补后重新打开窗口，核对模板与实际运行配置是否一致 |
| 核验专项域名 | 本机 Xray 为五组样本选择哪个出站，另列 Claude 遥测及共享依赖 | 未识别专项时先确认客户端是否启用 AgentRoute。部分样本异常时检查清单和优先规则 |
| 查看近期拒绝 | 最近记录中哪些域名进入了阻断出站 | 对照应用出现故障的时间。页面卡顿或超时本身不能证明被规则拦截 |
| 复测 Claude | 固定线路能否取得 IPinfo 响应 | 核对代理链路。检测站超时无法单独证明 Claude 服务异常 |

## 覆盖与取舍

1. [Desktop 官方网络清单](https://code.claude.com/docs/en/desktop#network-access-requirements)列出六组主域及子域，内置后缀均覆盖。[Xray 的后缀匹配](https://github.com/XTLS/Xray-docs-next/blob/main/docs/en/config/routing.md)包含主域且按标签边界匹配。旧版单测根域不能发现优先级更高的子域例外。新版增加登录、静态资源、更新、连接器、浏览器桥接和动态预览等具体样本。
2. 23 个核心样本加上与 28 条 Claude 内置规则对应的主机，去重后为 44 个。用户增补会改变分母。动态生成的主机使用 sample 占位。API 事件和 Statsig 由 anthropic.com 后缀覆盖。对官方列出的两个 Datadog 入口及社区记录的 o1158394.ingest.us.sentry.io 分别精确匹配。不会开启或关闭应用遥测。自定义 OTLP 采集器、企业网关及未来新增主机需另行核对。
3. [Claude Code 官方网络说明](https://code.claude.com/docs/en/network-config#network-access-requirements)还涉及共享登录组件、安装源、字体和脚本。另测 17 个代表性主机，不把公共服务统一绑定至某条线路。可选字体不可用可能使用替代字体，脚本缺失可能导致部分内容不显示。自定义 MCP、企业网关和云厂商地址需要按部署单独审查。
4. [V2Fly](https://github.com/v2fly/domain-list-community/blob/master/data/anthropic)和[MetaCubeX](https://github.com/MetaCubeX/meta-rules-dat/blob/meta/geo/geosite/anthropic.list)的列表包含品牌站、CDN 和遥测。两份内容高度重合。[blackmatrix7](https://github.com/blackmatrix7/ios_rule_script/blob/master/rule/Clash/Claude/Claude.list)的简表仅有三项。社区收录不能证明域名为应用运行必需。未自动纳入未经确认的站点或共享 IP 网段。
5. [Anthropic 开发容器防火墙](https://github.com/anthropics/claude-code/blob/main/.devcontainer/init-firewall.sh)限定特定容器的网络访问。Windows 整机还承载浏览器、企业应用和系统更新，不照搬容器的默认拒绝策略。
6. [Xray HTTP 入站](https://github.com/XTLS/Xray-core/blob/main/proxy/http/server.go)会把 URL 交给[访问日志](https://github.com/XTLS/Xray-core/blob/main/common/log/access.go)。新版识别 CONNECT 形式、完整 HTTP(S) URL、TCP、UDP 和普通主机端口。只展示校验过的主机名及计数，不展示请求路径、查询参数、用户信息或原始日志。
7. [Claude Code 代理说明](https://code.claude.com/docs/en/network-config#proxy-configuration)要求使用 HTTP(S) 代理。助手提示不受支持的 SOCKS 地址和可能绕过应用代理的 NO_PROXY。来源报告并不读取其他进程的运行环境，组织托管设置、启动参数和远端环境可能另行生效。
8. [Mihomo 规则](https://wiki.metacubex.one/en/config/rules/)按顺序匹配。Clash / Mihomo、sing-box 和独立 Xray 文件核对会检查已保存规则、目标是否可选和当前模板。文件一致仍需客户端实际加载。

## 新增服务的范围

| 服务 | 跟随固定出口 | 仍按普通分流处理 |
| --- | --- | --- |
| [Google Antigravity](https://antigravity.google/docs/business/networking/) | 产品站、Business AI Code、Cloud Code 和专属更新主机 | Google 账号、通用存储、通用 Vertex AI 等共用服务 |
| [Gemini Code Assist](https://docs.cloud.google.com/gemini/docs/codeassist/set-up-gemini) 与 [Gemini API](https://ai.google.dev/gemini-api/docs/) | Gemini 网页、AI Studio、生成式 API、代码助手和 Workspace 的 Gemini 专用接口，参考 [V2Fly 清单](https://github.com/v2fly/domain-list-community/blob/master/data/google-deepmind) | Gmail 收件箱、普通搜索、通用静态资源 |
| [Meta Muse](https://www.meta.com/help/superintelligence/1331373868832401/) 和 [Meta Model API](https://dev.meta.ai/docs/overview) | muse.ai 和 meta.ai 含子域，另有 ai.meta.com | Facebook、Instagram、其他 meta.com 主机 |

Cloud Code 由 Antigravity 和 Gemini 共同使用，归入前者一次。规则按主机名匹配，其他应用使用相同主机时也会走固定出口。用户自定义例外可能影响普通分流。

## 本机隔离验收

使用本机 Xray、地理库和随包 AgentRoute 数据，在临时目录模拟 TCP/443。所有出站均替换为本地阻断出站，仅比较所选标签。未切换工作机活动代理，未修改系统防火墙。

| 用例 | 观察到的选择 |
| --- | --- |
| 默认专项 | Claude 44/44、OpenAI 15/15、Antigravity 11/11、Gemini 22/22、Meta Muse 6/6 命中固定出站 |
| 共享依赖 | 17/17 命中当前代理，0 项阻断 |
| 普通分流 | Gmail、Google 登录、Facebook、Instagram 等样本走当前代理，百度和腾讯样本直连 |
| 临时增加优先阻断 | 能定位具体 Sentry 主机、api.meta.ai 和 cdn.jsdelivr.net，Claude 43/44、Meta Muse 5/6、共享阻断 1/17 |
| 相似域名 | 未将其他 Sentry 租户、无关的 Datadog 主机或 notmuse.ai 纳入固定出口 |

没有进行账号登录、真实网页加载、远端代理稳定性测试或 Windows 断网演练。上述样本仅代表此次版本和本机地理库，其他设备上的规则和命中结果可能不同。
