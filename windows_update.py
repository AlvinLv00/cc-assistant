"""Manage only the local Windows Automatic Updates policy created by this app."""
from dataclasses import dataclass
import winreg


ROOT = winreg.HKEY_LOCAL_MACHINE
WU = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
AU = WU + r"\AU"
MDM = r"SOFTWARE\Microsoft\PolicyManager\current\device\Update"
VERSION = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
BACKUP = r"SOFTWARE\CC Assistant\WindowsUpdate"
POLICY = "NoAutoUpdate"
MARKER = "CreatedNoAutoUpdateV1"
DISABLED = (1, winreg.REG_DWORD)


@dataclass(frozen=True)
class Status:
    title: str
    detail: str
    tone: str
    action: str = ""


def read(path, name):
    try:
        with winreg.OpenKey(ROOT, path, 0, winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY) as key:
            return winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        return None


def write(path, name, value):
    access = winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
    if value is None:
        with winreg.OpenKey(ROOT, path, 0, access) as key:
            winreg.DeleteValue(key, name)
    else:
        with winreg.CreateKeyEx(ROOT, path, 0, access) as key:
            winreg.SetValueEx(key, name, 0, value[1], value[0])
    if read(path, name) != value:
        raise RuntimeError("Windows 更新策略回读不一致，请刷新状态。")


def managed():
    return any(read(path, key) is not None for path, key in (
        (WU, "WUServer"), (WU, "DisableWindowsUpdateAccess"), (AU, "UseWUServer"),
        (AU, "AUOptions"), (MDM, "AllowAutoUpdate_ProviderSet"), (MDM, "AllowAutoUpdate_WinningProvider")))


def recorded():
    return read(BACKUP, MARKER) is not None


def status():
    try:
        current = read(AU, POLICY)
        saved = read(BACKUP, MARKER)
        if saved is not None and (saved != DISABLED or current not in (None, DISABLED)):
            return Status("策略已变化", "当前值与助手记录不一致，已保留现有设置。", "warn")
        if saved and current is None:
            return Status("已还原", "原策略已不存在，可清除助手的恢复记录。", "quiet", "restore")
        if current == DISABLED and not saved:
            return Status("已有关闭策略", "原有策略由其他来源设置，助手不会接管。请手动安装安全更新。", "warn")
        if managed():
            return Status("已有管理策略", "检测到其他 Windows 更新策略，请在原管理渠道调整。", "warn")
        if saved:
            return Status("已设置关闭", "已读回助手写入的策略。请定期手动检查并安装安全补丁。", "warn", "restore")
        if current is not None:
            return Status("已有更新策略", "自动更新已由其他来源配置，助手不会覆盖。", "quiet")
        edition = read(VERSION, "EditionID")
        if not edition or not str(edition[0]).startswith(("Professional", "Enterprise", "Education", "Server", "IoTEnterprise")):
            return Status("适用性待确认", "当前 Windows 版本请通过系统设置管理更新。", "quiet")
        return Status("未设置关闭", "关闭后需手动安装安全更新。此项影响整台电脑。", "blue", "disable")
    except OSError:
        return Status("读取失败", "无法读取 Windows 更新策略，请检查系统权限。", "warn")


def change(disable):
    import desktop_guard
    with desktop_guard._mutation_lock():
        if not disable and not recorded():
            return "无需恢复，未发现助手写入的更新策略。"
        state = status()
        if state.action != ("disable" if disable else "restore"):
            if disable and state.title in ("已设置关闭", "已有关闭策略"):
                return state.detail
            raise RuntimeError(state.detail)
        if disable:
            # Only an absent value can be replaced. Record that fact machine-wide
            # so an elevated worker using another administrator account can undo it.
            if read(AU, POLICY) is not None or managed():
                raise RuntimeError("更新策略刚刚发生变化，已取消操作。")
            write(AU, POLICY, DISABLED)
            try:
                write(BACKUP, MARKER, DISABLED)
            except (OSError, RuntimeError):
                if read(AU, POLICY) == DISABLED and not managed():
                    write(AU, POLICY, None)
                raise
            return "关闭策略已写入并核验。系统刷新策略后生效，已开始的更新可能继续。"
        current = read(AU, POLICY)
        if current == DISABLED and not managed():
            write(AU, POLICY, None)
        elif current is not None:
            raise RuntimeError("更新策略已变化，未覆盖现有设置。")
        write(BACKUP, MARKER, None)
        return "已撤销助手写入的策略。后续更新由 Windows 管理。"
