"""Apply and restore explicitly selected Windows regional preferences."""

from dataclasses import asdict, dataclass
import json
import os
import re
import subprocess
import time
import winreg

import environment_check
import oneclick


@dataclass(frozen=True)
class Region:
    name: str
    country: str
    language: str
    geo: int
    windows_zone: str
    browser_zone: str
    browser_zone_aliases: tuple[str, ...] = ()

    def matches_browser_zone(self, zone):
        return zone == self.browser_zone or zone in self.browser_zone_aliases


REGIONS = (
    Region("美国西部", "US", "en-US", 244, "Pacific Standard Time", "America/Los_Angeles"),
    Region("美国山地", "US", "en-US", 244, "Mountain Standard Time", "America/Denver"),
    Region("美国中部", "US", "en-US", 244, "Central Standard Time", "America/Chicago"),
    Region("美国东部", "US", "en-US", 244, "Eastern Standard Time", "America/New_York"),
    Region("加拿大东部", "CA", "en-CA", 39, "Eastern Standard Time", "America/Toronto"),
    Region("加拿大西部", "CA", "en-CA", 39, "Pacific Standard Time", "America/Vancouver"),
    Region("英国", "GB", "en-GB", 242, "GMT Standard Time", "Europe/London"),
    Region("德国", "DE", "de-DE", 94, "W. Europe Standard Time", "Europe/Berlin"),
    Region("法国", "FR", "fr-FR", 84, "Romance Standard Time", "Europe/Paris"),
    Region("日本", "JP", "ja-JP", 122, "Tokyo Standard Time", "Asia/Tokyo"),
    Region("韩国", "KR", "ko-KR", 134, "Korea Standard Time", "Asia/Seoul"),
    Region("新加坡", "SG", "en-SG", 215, "Singapore Standard Time", "Asia/Singapore"),
    Region("马来西亚", "MY", "en-MY", 167, "Singapore Standard Time", "Asia/Kuala_Lumpur",
           ("Asia/Kuching", "Asia/Singapore")),
    Region("澳大利亚东部", "AU", "en-AU", 12, "AUS Eastern Standard Time", "Australia/Sydney"),
    Region("中国大陆", "CN", "zh-CN", 45, "China Standard Time", "Asia/Shanghai"),
    Region("中国香港", "HK", "zh-HK", 104, "China Standard Time", "Asia/Hong_Kong"),
    Region("中国台湾", "TW", "zh-TW", 237, "Taipei Standard Time", "Asia/Taipei"),
)
PRESETS = {region.name: region for region in REGIONS}


def preset_for_exit(country, zone):
    return next((region for region in REGIONS if region.country == country and region.matches_browser_zone(zone)), None)


def apply_for_exit(probe):
    _, _, country, zone = probe()
    target = preset_for_exit(country, zone)
    if target is None:
        raise ValueError("实测出口的国家和时区没有匹配的预设。请选择你要设置的地区。")
    return target.name, country, zone, apply(target.name)

READ = r"""
$international = 'HKCU:\Control Panel\International'
$key = Get-Item -LiteralPath $international
$format = @{}
foreach ($name in $key.GetValueNames()) {
    $value = $key.GetValue($name)
    if ($name -cmatch '^[is][A-Z0-9]' -and $value -is [string]) { $format[$name] = $value }
}
$ordered = @(foreach ($language in (Get-WinUserLanguageList)) {
    @{ tag=$language.LanguageTag; tips=@($language.InputMethodTips);
       spell=$language.Spellchecking; handwriting=$language.Handwriting }
})
@{ zone=(Get-TimeZone).Id; culture=(Get-Culture).Name; geo=(Get-WinHomeLocation).GeoId;
   languages=$ordered; format=$format } | ConvertTo-Json -Depth 5 -Compress
"""

APPLY = r"""
$target = ConvertFrom-Json $env:AR_ENV_TARGET
$fields = ConvertFrom-Json $env:AR_ENV_FIELDS
if ($fields -contains 'zone') { Set-TimeZone -Id $target.windows_zone }
function Normalize($tag) { $tag -replace '(?i)^zh-(Hans|Hant)-','zh-' }
if ($fields -contains 'languages') {
    $list = Get-WinUserLanguageList
    $choice = $list | Where-Object { (Normalize $_.LanguageTag) -eq (Normalize $target.language) } | Select-Object -First 1
    if ($null -eq $choice) { $choice = (New-WinUserLanguageList -Language $target.language)[0] }
    else { $null = $list.Remove($choice) }
    $list.Insert(0, $choice)
    Set-WinUserLanguageList -LanguageList $list -Force
}
if ($fields -contains 'geo') { Set-WinHomeLocation -GeoId $target.geo }
if ($fields -contains 'culture') { Set-Culture -CultureInfo $target.language }
"""

RESTORE = r"""
$original = ConvertFrom-Json $env:AR_ENV_ORIGINAL
$fields = ConvertFrom-Json $env:AR_ENV_FIELDS
if ($fields -contains 'zone' -and (Get-TimeZone).Id -ne $original.zone) { Set-TimeZone -Id $original.zone }
if ($fields -contains 'languages') {
    $list = New-WinUserLanguageList -Language $original.languages[0].tag
    $list.Clear()
    foreach ($saved in $original.languages) {
        $language = (New-WinUserLanguageList -Language $saved.tag)[0]
        $language.InputMethodTips.Clear()
        foreach ($tip in $saved.tips) { $language.InputMethodTips.Add($tip) }
        $language.Spellchecking = $saved.spell
        $language.Handwriting = $saved.handwriting
        $list.Add($language)
    }
    Set-WinUserLanguageList -LanguageList $list -Force
}
if ($fields -contains 'geo' -and (Get-WinHomeLocation).GeoId -ne $original.geo) { Set-WinHomeLocation -GeoId $original.geo }
if ($fields -contains 'culture') {
    if ((Get-Culture).Name -ne $original.culture) { Set-Culture -CultureInfo $original.culture }
    foreach ($property in $original.format.PSObject.Properties) {
        if ($property.Name -cmatch '^[is][A-Z0-9]') {
            Set-ItemProperty -LiteralPath 'HKCU:\Control Panel\International' -Name $property.Name -Value $property.Value
        }
    }
}
"""


def backup_path():
    return oneclick.settings_directory() / "environment-backup.json"


def preview_settings(facts):
    user = winreg.HKEY_CURRENT_USER
    international = r"Control Panel\International"
    read = environment_check.read_registry
    nation = read(user, international + r"\Geo", "Nation")
    language = windows_text(facts.get("systemLanguage"))
    return {
        "zone": facts.get("systemZone"),
        "languages": [{"tag": language}] if language else [],
        "geo": int(nation) if str(nation).isdigit() else None,
        "culture": windows_text(read(user, international, "LocaleName")),
    }


def windows_text(value):
    if isinstance(value, list) and len(value) == 1:
        value = value[0]
    return value.strip() if isinstance(value, str) else ""


def read_settings():
    state = json.loads(oneclick.powershell(READ, timeout=25))
    if not isinstance(state, dict):
        raise ValueError("Windows 设置读数格式无法识别。")
    for key, label in (("zone", "时区"), ("culture", "地区格式")):
        state[key] = windows_text(state.get(key))
        if not state[key]:
            raise ValueError(f"无法确认 Windows {label}读数。")
    languages = state.get("languages")
    if not isinstance(languages, list) or not languages or any(
        not isinstance(item, dict) or not windows_text(item.get("tag")) for item in languages
    ):
        raise ValueError("无法确认 Windows 首选语言列表。")
    for item in languages:
        item["tag"] = windows_text(item["tag"])
    if type(state.get("geo")) is not int or not isinstance(state.get("format"), dict):
        raise ValueError("无法确认 Windows 地区或自定义格式读数。")
    return state


def language_key(tag):
    return re.sub(r"^zh-(hans|hant)-", "zh-", windows_text(tag).casefold())


def differences(state, target):
    values = (
        ("zone", state["zone"] != target.windows_zone),
        ("languages", not state["languages"] or language_key(state["languages"][0]["tag"]) != language_key(target.language)),
        ("geo", state["geo"] != target.geo),
        ("culture", language_key(state["culture"] or "") != language_key(target.language)),
    )
    return [key for key, changed in values if changed]


def save_backup(original, fields):
    path = backup_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps({"original": original, "fields": fields}, ensure_ascii=True), encoding="utf-8")
    os.replace(temporary, path)


def restore_fields(original, fields):
    for attempt in range(4):
        current = read_settings()
        needed = [field for field in fields if current[field] != original[field]
                  or (field == "culture" and current["format"] != original["format"])]
        if not needed:
            return
        if attempt == 3:
            break
        oneclick.powershell(RESTORE, AR_ENV_ORIGINAL=json.dumps(original), AR_ENV_FIELDS=json.dumps(needed))
        # Windows can finish applying the previous language or culture after the cmdlet returns.
        time.sleep(attempt + 1)
    labels = {"languages": "首选语言", "zone": "时区", "culture": "区域格式", "geo": "地区"}
    raise RuntimeError(f"Windows 尚未恢复{'、'.join(labels[field] for field in needed)}。已保留备份，可再次恢复。")


def apply(name):
    target = PRESETS[name]
    try:
        original = read_settings()
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        raise RuntimeError("未能备份 Windows 设置，尚未修改。" + error_detail(error)) from error
    fields = differences(original, target)
    if not fields:
        return "Windows 设置已与所选地区一致。"
    path = backup_path()
    prior_backup = path.read_bytes() if path.is_file() else None
    save_backup(original, fields)
    try:
        oneclick.powershell(APPLY, AR_ENV_TARGET=json.dumps(asdict(target)), AR_ENV_FIELDS=json.dumps(fields))
        if differences(read_settings(), target):
            raise RuntimeError("部分设置未通过回读。")
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        try:
            restore_fields(original, fields)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            raise RuntimeError("环境设置未完成，部分项目待回滚。请使用「恢复环境」。" + error_detail(error)) from error
        if prior_backup is None:
            path.unlink(missing_ok=True)
        else:
            temporary = path.with_suffix(".tmp")
            temporary.write_bytes(prior_backup)
            os.replace(temporary, path)
        raise RuntimeError("Windows 设置未完成，已恢复应用前的设置。" + error_detail(error)) from error
    return "已设置并回读 Windows。请在日常配置档复测浏览器。"


def error_detail(error):
    if isinstance(error, subprocess.TimeoutExpired):
        return "Windows 命令超时。"
    return str(error).splitlines()[0][:240] if str(error) else ""


def restore():
    path = backup_path()
    if not path.is_file():
        raise ValueError("暂无环境设置备份。")
    backup = json.loads(path.read_bytes())
    restore_fields(backup["original"], backup["fields"])
    path.unlink()
    return "Windows 环境已恢复，请在原配置档复测。"
