# Windows 自动更新

打开「本机环境检测 → Windows 自动更新」。点击「关闭自动更新」会请求确认和管理员授权。助手将当前电脑的自动更新策略设为关闭，保留手动检查更新的入口。关闭后请定期从「系统更新设置」手动安装安全补丁。此操作不会停止服务、取消已开始的更新或更改 Microsoft Store 应用更新设置。

## 命令行

在下载目录打开 PowerShell，执行以下命令可直接关闭。命令行不再显示助手的确认框，需要提权时 Windows 仍会显示 UAC。

```powershell
Start-Process -FilePath '.\CC.Assistant.1.5.67.exe' -ArgumentList '--operation','windows-update-disable' -Wait -PassThru -WindowStyle Hidden | Select-Object ExitCode
```

要恢复助手修改前的状态，点击「恢复原设置」，或运行以下命令。

```powershell
Start-Process -FilePath '.\CC.Assistant.1.5.67.exe' -ArgumentList '--operation','windows-update-restore' -Wait -PassThru -WindowStyle Hidden | Select-Object ExitCode
```

退出码 0 表示操作已完成或无需更改。非零时请在助手内刷新状态，检查权限和已有策略。通过助手内置更新器下载的文件名含空格，请按实际文件名运行。

## 范围与恢复

助手仅在原值不存在且没有检测到冲突策略时写入 [Microsoft 文档中的 NoAutoUpdate 策略](https://learn.microsoft.com/zh-cn/windows/deployment/update/waas-wu-settings)。状态反映注册表读回结果。具体生效时间由 Windows 决定，组织管理策略可能覆盖本地设置。

「恢复原设置」和「一键恢复助手改动」仅撤销助手创建且仍匹配记录的值。原本就存在的策略不会被接管。家庭版等未确认支持的系统仅提供系统设置入口。
