# Windows 公网防护手动验收

适用于 CC Assistant 1.5.34 和配置结构兼容的 v2rayN。支持 Xray 自带 TUN，以及 sing-box 提供 TUN、Xray 提供代理出站的组合。使用 sing-box 作为代理主核心的配置仍待支持。全机防护和国内公网直连均需手动启用及管理员授权。建议使用另一台机器的本地控制台做断网和恢复验收，经过公网的远程桌面可能随熔断中断。

## 启用和恢复

1. 在 v2rayN 选定住宅 SOCKS5 或「前置代理 → SOCKS5 住宅出口」。在助手的「代理规则」点「下发 AgentRoute」，确认当前客户端使用 AgentRoute - Xray。打开 v2rayN 的 Settings → Option settings → Tun mode settings，开启 Auto route。保留 Legacy TUN protection 会用 sing-box TUN，关闭它会用 Xray TUN。保存后重新打开 Enable Tun。确认「Claude 固定出口」复测通过。
2. 在助手进入「路由出口 → 公网防护」。若「全机规则」显示旧版防护，先开启 v2rayN 的 TUN，再点「全机规则」一行的「升级熔断」。首次安装可直接点「启用 TUN 防护」。助手核对本机进程、TUN 网卡和路由，写入后读回 Windows 规则。安装失败时撤回本次新增规则。启用成功后按需开启国内直连并读回站点结果。
3. 如需恢复，可直接点「全机规则」一行的「关闭 TUN 防护」。助手会依次停止国内直连、恢复其附加规则和专用回环节点、撤销全机规则。若只想停用国内直连，可点「关闭国内直连」。
4. 国内直连显示「已暂停」表示临时放行已收回。查看具体原因。TUN 本机状态只检查进程、网卡、IPv4 路由和 AgentRoute 配置。出口可用性可另行手动实测。运行配置或国内 IP 数据变化后，关闭国内直连并重新开启。重启 Windows 后全机阻断规则仍保留，动态上游放行和国内直连后台需在助手中重新启用。若登记的 TUN 网卡已变化，也需关闭 TUN 防护并重新启用。
5. 规则下发和 AgentRoute 回滚前先关闭国内直连。国内直连备份保存在该 v2rayN 目录的 `agentroute\backup-domestic-*` 下。备份包含节点和订阅数据，请仅在本机保存。
6. 从旧版升级时，先关闭再开启国内直连，以启动新版后台。新版后台存放在 `Program Files\CC Assistant Runtime` 下，便于在主程序退出后运行。

「检查当前配置」分别核对数据库里的活动路由和 Xray 中的固定出站。若助手已确认载入而 v2rayN 下拉框仍显示旧名称，可在方便时退出并重开 v2rayN 刷新菜单，再检查当前配置。

点击右上角或托盘的「解除全机防护并退出」会先停止国内直连并恢复代理配置，再解除全机规则。若代理配置回滚遇到问题，助手会显示待处理项。确认全机规则已解除后，可以从助手重试「关闭国内直连」。客户端若未运行，助手可恢复它的数据库，下次启动时读取。

窗口无法打开时，在管理员 PowerShell 中切换到新版 EXE 所在目录。下面的命令先停止国内临时放行，再移除助手的全机规则。执行完毕后重新打开助手核验。

```powershell
Start-Process -FilePath '.\CC Assistant 1.5.34.exe' -ArgumentList '--operation','tun-restore' -Wait
```

## 国内公网直连实测

在「国内公网直连」一行点「实测国内站点」。助手通过当前 v2rayN 请求百度和腾讯，核对 HTTPS 响应与该站点的出站读数，分别报告直连、固定代理、路径待确认或失败。每次开启国内直连时会自动实测一次。浏览器的实际连接可能与样本所用 TLS 客户端的路径不同。

先用能直连的局域网设备做对照，例如路由器管理页或 NAS。选择两个已知位于国内、可以访问的 HTTPS 站点。用 PowerShell 跑下面的样本可以固定为 IPv4 和 TCP，不受浏览器 HTTP/3 干扰。网站可能给 HEAD 请求返回 30x 或 405，出现 HTTP 响应仍说明 TLS 连接已建立。

```powershell
curl.exe --noproxy "*" -4 --http1.1 -I --max-time 12 https://www.baidu.com/
curl.exe --noproxy "*" -4 --http1.1 -I --max-time 12 https://www.qq.com/
```

1. 样本成功后刷新「国内公网直连」读数，核对已建立的直连数是否增加。该计数表示后台建立过 TCP 并发送了握手字节。
2. 核对实际出站可用 Wireshark 在 Wi‑Fi 或以太网物理网卡上抓取，按 curl 或 DNS 查到的目标 IP 和 `tcp.dstport == 443` 过滤。正常时能看到去往国内目标 IP 的连接。更强的核验是使用自己控制的国内 HTTPS 服务，核对服务端日志的来源 IP 是否为本地宽带出口。
3. 在本机环境检测查看普通出口与固定出口，复测 Claude 再用实际浏览器或桌面应用打开 Claude、ChatGPT。固定线路应显示预期的住宅出口。核对物理网卡时，这类流量应连接已登记的代理第一跳。
4. 保留 Wi‑Fi 或以太网，只关闭 v2rayN 的 TUN，保留代理进程、监听端口和系统代理设置。持续重复国内和海外公网请求，同时刷新路由器或 NAS。点击「核验系统规则」，应看到「公网已熔断」。再用下方命令验收直连与本机代理两种路径。局域网继续可用。
5. 保持 TUN 网卡存在，单独使通用代理上游不可达，用同样方式复测。若可以独立切断固定住宅出口，再做一次相反测试。此时通用 TUN 正常的话，国内直连应继续可用，Claude/GPT 失败。
6. 重新开启相同 TUN。若运行配置和网卡仍与此次登记一致，后台 HTTPS 样本通过后恢复。若状态显示配置或网卡已变化，关闭国内直连后重新应用，重新核对公网和局域网。

```powershell
# TUN 关闭时，下面两个公网请求都应失败。将 10808 换成 v2rayN 当前 SOCKS 或 mixed 端口。
curl.exe --noproxy "*" -4 -I --max-time 8 https://1.1.1.1/
curl.exe -4 --noproxy localhost --proxy socks5h://127.0.0.1:10808 -I --max-time 8 https://claude.ai/
```

试用功能覆盖目标 IP 命中已加载的 AgentRoute 国内 IPv4 段、有可识别 TLS SNI 的 TCP/443。命中国内通道但无法核对地址或域名的连接，例如包含 ECH 扩展的 TLS 请求，会转到已配置的固定代理，界面会显示最近原因。IPv6、UDP/QUIC、ECH 和明文 HTTP 均未验证为宽带直连。一次样本成功只代表该次请求。

## 上一版及本版仍需 Windows 管理员实测的项目

| 项目 | 验收方式 |
| --- | --- |
| WFP 实际安装、局域网放行和普通公网阻断 | 点「核验系统规则」读回规则，再执行上述国内、海外和局域网对照。分别测 Wi‑Fi 和以太网，至少覆盖路由器、NAS，以及实际使用的局域网发现功能。 |
| 新连接和已建立连接的熔断 | 在受控国内 HTTPS 服务上建立持续下载，同时检查物理网卡抓包。关闭 TUN、断开代理上游、退出后台直连进程分别测一次。记录从故障到既有传输停止的时间及是否仍能新建连接。 |
| 后台进程退出、恢复和手动全机锁定 | 先测试退出助手但保留防护，再确认后台进程停止或 Windows 重启后国内直连已暂停。手动锁定测试应从没有其他全机规则的状态启用。确认公网和代理第一跳均不可访问，局域网正常，并测试托盘及命令行离线解除。 |
| IPv6、UDP、DNS 和 WebRTC | IPv6 使用已知支持 IPv6 的 HTTPS 目标，或用 `curl.exe -6`。UDP 用实际 QUIC 应用或受控接收端加物理网卡抓包。DNS、WebRTC 用同一日常浏览器配置档执行助手实测和下面的外部复核页。 |
| 登录前和重启 | 只在有本机操作权限的设备测试。启用防护并重启，启动后先核验全机规则，再恢复 TUN。Windows 筛选引擎启动前的保护尚未实现。要观察这一时段的真实出站，需从路由器或独立设备抓包。 |
| 版本与客户端 | 7.25.6 的规则生成及回滚可用隔离配置验证。7.25.5、其他客户端、实际 TUN 以及单节点和前置加住宅 SOCKS5 两类实网，应按上面步骤各跑一次。Windows 全机防护及国内直连暂无 macOS 和 Linux 对应实现。 |
| 手动规则更新和离线退出 | 点「更新规则库」并核对规则是否重载。更新 IP 数据后按界面重新登记国内直连。分别测试取消管理员确认、解除国内直连、解除全机防护并退出。解除成功后再比对节点、订阅和自定义规则。 |

浏览器复核使用同一配置档逐项打开。 [IPinfo 公网 IP](https://ipinfo.io/what-is-my-ip) · [BrowserLeaks DNS](https://browserleaks.com/dns) · [BrowserLeaks WebRTC](https://browserleaks.com/webrtc)

专门测试后台退出时，在管理员 PowerShell 中用下面命令定位带 `cn-serve` 参数的进程，确认是这次启动的组件，再按其 PID 停止。随后确认助手保留全机规则且国内直连显示「已暂停」。

```powershell
Get-CimInstance Win32_Process -Filter "Name = 'cc-wfp-guard.exe'" |
    Where-Object { $_.CommandLine -match 'cn-serve' } |
    Select-Object ProcessId, CommandLine
# 将示例值替换为上方确认的国内直连进程 ID
# Stop-Process -Id 12345
```

后台通过本机进程、路由和防护规则判断是否暂停国内直连，故障发现存在时间差。退出后台进程会结束它的 WFP 动态会话。DNS 路径、共享 IP 上的其他既有进程连接、现有数据流重授权及真实阻断延迟，以实测为准。 [微软 WFP 动态会话](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)
