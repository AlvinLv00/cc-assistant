# Claude Code 配置核验与撤销

Windows 助手在「路由出口 → Claude 专项防护」展示只读快照。启动或点击「检查当前配置」会刷新，使用应用时也可点「重新核验」。此项不请求 Claude 服务，不安装规则。

* 在「应用熔断」配置专用入口，核对所选原生 EXE 后手动启用。应用升级更换路径后需要重新核验。阻断规则限制所选程序的非回环连接，无法区分其他本机代理。外部浏览器、共享 Node、WSL 和其他子进程需单独确认。
* 「运行中连接」只统计当时可见的原生 Claude TCP 连接。非回环连接可能经过 TUN。没有连接时显示无样本。即使入口匹配，也不能推断最终公网 IP、UDP 和后续连接。
* 「CLI 代理与隐私」检查助手继承的环境和 Claude Code 用户设置。其他终端、项目和受管配置可能不同。在「CLI 配置来源」可选择项目核对覆盖项。需要终端使用专用入口时，可在「应用熔断」复制命令到准备启动 Claude Code 的 PowerShell 中。

在「Agent 环境 → Claude 与浏览器维护 → Claude 配置来源」查看。打开页面只读取本机配置。选中项目根目录后，助手还会核对该项目的设置和 MCP 清单。切换目录不会运行项目脚本或连接 MCP 服务。

## 1.5.68 的配置和清理检查

- 「Claude 配置来源」对比助手继承的环境、Windows 用户与系统变量、Claude Code 设置和选定项目。只列出值不同的来源，不推断另一个终端最终采用了哪个值。时区差异仅供核对。macOS 额外读取可用的本机时区与管理设置文件。
- 工具目录只检查是否存在，不读取账号备份、执行启动脚本或切换账号。完整清理在发现 `~/.claude/accounts` 时会保留其所在的 `.claude` 目录，单项清理仍可单独选择其他数据。
- 清理前先退出桌面版和 CLI。未能核验进程时会暂停。Windows 会检查当前会话中的原生进程和可识别的 npm CLI。其他会话、容器和自定义脚本可能无法识别。
- Windows 清理前可勾选「删除设置前加密备份常用偏好」。默认关闭。仅保留默认目录内 settings.json、settings.local.json 中受支持的布尔偏好、主题和部分隐私开关。已有备份不会被自动替换。此功能不能恢复应用、登录、会话、Hooks、插件、代理、授权或项目文件。
- Windows 使用当前用户的 DPAPI 保护偏好和最近一次清理记录。恢复前检查冲突，恢复后重新读取文件。中断后在「Agent 环境」查看提示，进入维护重新检测，程序不会自行继续删除。恢复偏好后可手动删除备份。
- 「Claude 专项防护」分别列出网页端检测页、CLI 配置、原生应用、辅助程序和子进程。升级后检查新路径。辅助程序按安装位置辨认，需手动选择，不会仅凭同名就限制共享程序。检测页读数不能证明 Claude 会话实际出口。
- 家宽卡片只把本次运行中同一绑定最近 5 分钟内的成功样本标为实测通过。随后失败或超时会取消绿色状态。旧绑定的地址不会当成当前实测，标记变化不触发路由或防火墙修改。

## 如何看结果

| 提示 | 建议 |
| --- | --- |
| TLS 校验被禁用、远程 API 使用明文 HTTP | 确认设置来自哪个文件或进程环境，核对服务地址与证书后移除不必要的覆盖项。 |
| 默认跳过权限确认、宽泛命令授权 | 检查 permissions.defaultMode 和 permissions.allow，优先采用默认确认和必要的单项授权。 |
| hooks、apiKeyHelper、项目 MCP | 先确认配置来源。数字代表声明项数量，不代表已运行或有恶意。助手不展示命令、令牌或服务 URL。 |
| 未核验或解析失败 | 检查路径、权限、标准 JSON 格式及重复字段。超过 1 MiB、含链接或重定向的配置会跳过。 |

助手分别列出自身进程环境、用户 settings.json、项目 .claude/settings.json、.claude/settings.local.json 和 .mcp.json。这里只检查列出的常见设置，无法推断另一个终端、启动参数、插件、组织托管策略合并后的全部行为。详见 [Claude Code 设置范围](https://code.claude.com/docs/en/settings) 和 [安全说明](https://code.claude.com/docs/en/security)。

## Windows 隐私选项

1. 点「停用遥测和错误报告…」，核对预览中的用户文件路径和字段。助手尊重 CLAUDE_CONFIG_DIR，仅更新已存在的用户设置文件。项目文件不会被写入。
2. 确认后，仅对缺失或为空的 DISABLE_TELEMETRY、DISABLE_ERROR_REPORTING 写入字符串 1。已存在的非空值会保留。文件会重新排版。重启 Claude Code 后再检查。
3. 点「撤销隐私设置…」仅还原助手改动的字段。用户级加密记录只保存这些字段及 env 是否原本存在，不保存完整配置。撤销前请保留助手的本地记录。若字段被外部改动，助手会停止覆盖。

按 [官方环境变量说明](https://code.claude.com/docs/en/env-vars) 和 [数据使用说明](https://code.claude.com/docs/en/data-usage)，这两个开关以非空值停用相应上报，包括字符串 0 和 false。停用遥测还会影响功能标记获取，可能导致远程控制不可用。这里不改自动更新、代理、TUN 或分流，也不承诺关闭所有联网行为。

## 设计参考

- [LiteLoaderCC](https://github.com/LiteLoaderCC/LiteloaderCC) 提醒了恢复客户端后仍可能保留用户设置的问题。助手将撤销记录与具体用户设置路径关联，不修改 Claude 客户端。
- [CC Switch](https://github.com/farion1231/cc-switch) 的配置管理和 [AgentShield](https://github.com/affaan-m/agentshield) 的权限、钩子及 MCP 检查提供了核验思路。助手只做本地静态检查，不安装第三方扫描器。
- [ECC](https://github.com/affaan-m/ECC) 和 [Sandbox Runtime](https://github.com/anthropics/sandbox-runtime) 涉及更完整的开发流程和隔离能力。本版未安装额外插件或系统级沙箱。
