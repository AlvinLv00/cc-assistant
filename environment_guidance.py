"""Status and next steps for the environment readings shown in CC Assistant."""

from dataclasses import dataclass

from environment_settings import language_key


@dataclass(frozen=True)
class Reading:
    value: str
    status: str
    expected: str = ""


@dataclass(frozen=True)
class Action:
    label: str
    kind: str
    value: str = ""


EXIT_FIELDS = ("exitCountry", "exitZone")
WINDOWS_REGIONAL_FIELDS = ("systemZone", "systemLanguage", "region")
DATE_SETTINGS = Action("打开 Windows 时区", "settings", "ms-settings:dateandtime")
REGION_SETTINGS = Action("打开 Windows 语言和区域", "settings", "ms-settings:regionlanguage")
LOCATION_SETTINGS = Action("打开 Windows 定位", "settings", "ms-settings:privacy-location")
SYSTEM_ABOUT = Action("打开 Windows 系统信息", "settings", "ms-settings:about")
APPLY_PRESET = Action("一键应用地区配置", "apply")
COPY_TEST = Action("复制检测地址", "browser")
COPY_CURRENT_TEST = Action("复制当前检测地址", "browser-current")
WINDOWS_LOCATION_HELP = "https://support.microsoft.com/en-us/windows/privacy/windows-location-service-and-privacy"


def reading(key, facts, target=None, windows=None):
    value = facts.get(key)
    if key == "browserLocation":
        labels = {"denied": "已拒绝", "prompt": "询问", "granted": "已允许"}
        status = {"denied": "match", "prompt": "mismatch", "granted": "mismatch"}
        return Reading(labels.get(value, "未验证"), status.get(value, "unverified"), "已拒绝")
    if key == "systemLocation":
        status = {"关闭或禁止（设置）": "match", "允许（设置）": "mismatch", "允许（用户设置）": "mismatch"}
        return Reading(value or "未验证", status.get(value, "unverified"), "关闭定位服务")

    expected = {} if target is None else {
        "exitCountry": target.country, "exitZone": target.browser_zone,
        "browserZone": target.browser_zone, "systemZone": target.windows_zone,
        "browserLanguage": target.language, "systemLanguage": target.language,
        "region": target.country,
    }
    planned = expected.get(key, "")
    browser_english = key == "browserLanguage" and language_key(planned).partition("-")[0] == "en"
    if browser_english:
        planned = "英语（任意地区）"
    if not value or value == "未验证":
        cpu = facts.get("systemCpu") if key == "browserCpu" else None
        return Reading(f"Windows {cpu}，浏览器待测" if cpu else "未验证", "unverified", planned)
    if key == "browserCpu" and (cpu := facts.get("systemCpu")):
        value = f"{value}（Windows {cpu}）"
    if not planned:
        return Reading(value, "info")

    if key in ("exitZone", "browserZone"):
        matches = target.matches_browser_zone(value)
    elif browser_english:
        matches = language_key(value).partition("-")[0] == "en"
    elif key.endswith("Language"):
        matches = language_key(value) == language_key(planned)
    else:
        matches = value == planned
    if key == "region" and windows and (culture := windows.get("culture")):
        matches = matches and language_key(culture) == language_key(target.language)
        value = f"{value} / {culture}"
        planned = f"{planned} / {target.language}"
    return Reading(value, "match" if matches else "mismatch", planned)


def browser_family(version):
    version = (version or "").casefold()
    if version.startswith(("microsoft edge", "edg/")):
        return "edge"
    if version.startswith("firefox/"):
        return "firefox"
    if version.startswith(("google chrome", "chrome/", "chromium")):
        return "chrome"
    return ""


BROWSER_LANGUAGE = {
    "chrome": (
        "在 Chrome 当前配置档打开「设置 → 语言」。添加目标语言，再将它移到首选语言列表顶部。",
        "chrome://settings/languages",
        "https://support.google.com/chrome/answer/173424?co=GENIE.Platform%3DDesktop&hl=zh-Hans",
    ),
    "edge": (
        "在 Edge 当前配置档打开「设置 → 语言」。添加目标语言，再将它移到首选语言列表顶部。",
        "edge://settings/languages", "https://support.microsoft.com/en-us/edge/use-microsoft-edge-in-another-language",
    ),
    "firefox": (
        "在 Firefox 当前配置档打开「设置 → 常规 → 语言」。在网页首选语言旁点「选择」，添加目标语言并上移到首位。",
        "about:preferences#general", "https://support.mozilla.org/en-US/kb/choose-display-languages-multilingual-web-pages",
    ),
    "": (
        "在实际使用的浏览器配置档里打开设置，搜索「首选语言」或「网页语言」，添加目标语言并移到首位。",
        "", "",
    ),
}
BROWSER_LOCATION = {
    "chrome": (
        "在检测页点地址栏左侧的站点信息，进入「网站设置」，将「位置信息」设为「阻止」。"
        "也可以在「设置 → 隐私和安全 → 网站设置 → 位置信息」中调整该配置档所有网站的默认权限。",
        "chrome://settings/content/location",
        "https://support.google.com/chrome/answer/142065?co=GENIE.Platform%3DDesktop&hl=zh-Hans",
    ),
    "edge": (
        "在检测页点地址栏左侧的站点信息，进入「此站点的权限」，将「位置」设为「阻止」。"
        "也可以在「设置 → 隐私、搜索和服务 → 网站权限 → 所有权限 → 位置」中调整该配置档所有网站的默认权限。",
        "edge://settings/privacy/sitePermissions/allPermissions/location",
        "https://support.microsoft.com/en-us/edge/location-and-privacy-in-microsoft-edge",
    ),
    "firefox": (
        "在检测页按 Ctrl+I 打开页面信息，在「权限」里将「访问您的位置」改为「阻止」。"
        "也可以在「设置 → 隐私与安全 → 权限 → 位置」调整此配置档允许或阻止的位置请求。",
        "about:preferences#privacy", "https://support.mozilla.org/en-US/kb/does-firefox-share-my-location-websites",
    ),
    "": (
        "在检测页打开地址栏左侧的站点权限，将定位或位置信息改为「阻止」。也可在该配置档的设置里搜索「定位权限」。",
        "", "",
    ),
}


def guidance(key, facts, target, has_browser):
    if key in EXIT_FIELDS:
        detail = "出口国家由 IP 地理库估算。" if key == "exitCountry" else "出口时区由 IP 地理库估算。"
        return (
            f"助手通过配置的代理发出检测请求。配置了 Claude 固定线路时，这里显示固定线路。其他情况下显示当前线路。{detail}"
            "\n\n确认 v2rayN 已选用目标出口节点，链式代理请核对最后一跳。切换后到「路由出口」重新检测，再点「检测公网出口」。"
            "若 IP 与节点相符但地理信息有误，可向线路商核对地理库记录。",
            (Action("打开路由出口", "routing"), Action("重测线路出口", "probe")),
        )
    if key in WINDOWS_REGIONAL_FIELDS:
        paths = {
            "systemZone": "打开「设置 → 时间和语言 → 日期和时间」，如自动时区已开启，先关闭它，再选目标时区。",
            "systemLanguage": "打开「设置 → 时间和语言 → 语言和区域」，添加目标语言并将其移到首选语言列表顶部。",
            "region": "打开「设置 → 时间和语言 → 语言和区域」，选择目标国家或地区及对应的区域格式。",
        }
        preset = ("一键操作会备份并应用所选地区的 Windows 时区、首选语言、国家或地区和区域格式。"
                  if target else "在本机环境检测页选择目标地区后，可一键应用并备份 Windows 地区配置。")
        return (f"{paths[key]}完成后刷新 Windows 读数。\n\n{preset}",
                (DATE_SETTINGS if key == "systemZone" else REGION_SETTINGS, APPLY_PRESET))
    if key == "systemLocation":
        return (
            "打开「设置 → 隐私和安全性 → 位置」，关闭「定位服务」。Windows 10 中进入「设置 → 隐私 → 位置」。"
            "若设备受组织管理，请联系管理员。变更后刷新 Windows 读数，同时在浏览器配置档中检查检测页的定位权限。",
            (LOCATION_SETTINGS, Action("官方帮助", "help", WINDOWS_LOCATION_HELP)),
        )
    if key == "browserZone":
        return (
            "先在 Windows 改为目标时区，再退出并重新打开实际使用的浏览器配置档。也可在当前检测页点「重新检测」。"
            "如果读数仍不同，检查该配置档是否开着开发者工具的时区覆盖，或使用了会改写时区的扩展。"
            + ("\n\n一键操作也会备份并应用所选地区的其余 Windows 地区设置。" if target
               else "\n\n选择目标地区后可一键备份并应用 Windows 地区配置。"),
            (DATE_SETTINGS, APPLY_PRESET, COPY_TEST),
        )
    if key in ("browserLanguage", "browserLocation"):
        family = browser_family(facts.get("browserVersion"))
        instructions, address, help_url = (BROWSER_LANGUAGE if key == "browserLanguage" else BROWSER_LOCATION)[family]
        actions = []
        if address:
            actions.extend((Action("复制浏览器设置地址", "copy", address), Action("官方帮助", "help", help_url)))
        if key == "browserLanguage":
            prefix = "请使用刚才实测的配置档。若尚未实测，先在 Chrome 或 Edge 用头像切换，或在 Firefox 通过 about:profiles 选择日常配置档。"
            follow_up = "改完后点检测页的「重新检测」。若网页语言仍旧，退出浏览器后用同一个配置档再测。"
            actions.append(COPY_TEST)
        else:
            prefix = "请在实际使用的浏览器配置档里打开检测页。"
            follow_up = "变更后在原检测页点「重新检测」。每次新建检测地址的端口可能变化，按站点保存的权限只适用于当前地址。检测页仅读取权限状态。"
            actions.append(COPY_CURRENT_TEST if has_browser else COPY_TEST)
        return f"{prefix}\n\n{instructions}\n\n{follow_up}", tuple(actions)
    if key == "platform":
        return (
            "这里显示网页从浏览器读到的平台信息。需要核对时，打开 Windows 的「系统 → 系统信息」，"
            "再用日常配置档打开检测页重测。浏览器可能只报告通用平台名称。",
            (SYSTEM_ABOUT, COPY_TEST),
        )
    if key == "browserVersion":
        return (
            "用检测页所在的浏览器打开「关于」核对版本。Chrome 和 Edge 从菜单进入「帮助」，Firefox 进入「帮助 → 关于 Firefox」。"
            "如果在那里完成了更新，重启浏览器后用同一个配置档再测。",
            (COPY_TEST,),
        )
    if key == "browserCpu":
        return (
            "在 Windows 按 Ctrl+Shift+Esc，进入「任务管理器 → 性能 → CPU」，查看「逻辑处理器」。"
            "浏览器可能报告较少的可用逻辑 CPU。用日常配置档重测可核对实际网页读数。",
            (COPY_TEST,),
        )
    raise KeyError(key)
