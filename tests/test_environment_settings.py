import copy
from dataclasses import asdict
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import environment_settings as settings


class EnvironmentSettingsTests(unittest.TestCase):
    def test_restore_rechecks_all_owned_fields_and_retries_only_drift(self):
        original = {"zone": "China Standard Time", "languages": [{"tag": "zh-CN"}],
                    "culture": "zh-CN", "format": {"sTime": ":"}}
        changed = dict(original, zone="Pacific Standard Time", languages=[{"tag": "en-US"}], culture="en-US")
        pending = dict(changed, zone=original["zone"])
        with patch.object(settings, "read_settings", side_effect=[changed, pending, original]), patch.object(
            settings.oneclick, "powershell"
        ) as write:
            settings.restore_fields(original, ["zone", "languages", "culture"])
        self.assertEqual([json.loads(call.kwargs["AR_ENV_FIELDS"]) for call in write.call_args_list],
                         [["zone", "languages", "culture"], ["languages", "culture"]])

    def test_real_powershell_serializes_and_restores_multiple_language_records(self):
        # Real WinUserLanguage objects with writes confined to this PowerShell process.
        fixture = r"""
$script:fixture = New-WinUserLanguageList -Language 'ja-JP'
$script:fixture.Add('en-US')
$script:fixture.Add('zh-CN')
$script:fixture[1].InputMethodTips.Add('0409:00010409')
function Get-WinUserLanguageList { return ,$script:fixture }
function Set-WinUserLanguageList($LanguageList, [switch]$Force) { $script:fixture = $LanguageList }
"""
        command = (
            fixture + "$before = & {\n" + settings.READ + "\n}\n"
            + settings.APPLY + "$after = & {\n" + settings.READ + "\n}\n"
            + "$env:AR_ENV_ORIGINAL = $before\n" + settings.RESTORE
            + "$restored = & {\n" + settings.READ + "\n}\n"
            + "@{before=$before; after=$after; restored=$restored} | ConvertTo-Json -Compress"
        )
        response = json.loads(settings.oneclick.powershell(
            command, AR_ENV_TARGET=json.dumps(asdict(settings.PRESETS["美国西部"])),
            AR_ENV_FIELDS=json.dumps(["languages"]),
        ))
        before, after, restored = (json.loads(response[key])["languages"] for key in ("before", "after", "restored"))
        self.assertEqual([settings.language_key(item["tag"]) for item in before], ["ja-jp", "en-us", "zh-cn"])
        self.assertEqual(after, [before[1], before[0], before[2]])
        self.assertIn("0409:00010409", after[0]["tips"])
        self.assertEqual(restored, before)

    def test_apply_and_restore_with_list_valued_locale_readback(self):
        target = settings.PRESETS["美国西部"]
        original = {"zone": "China Standard Time", "geo": 45, "culture": "zh-CN",
                    "languages": [{"tag": "en-US", "tips": [], "spell": True, "handwriting": False}],
                    "format": {"sShortDate": "yyyy/M/d"}}
        current = copy.deepcopy(original)

        def powershell(script, **kwargs):
            if script == settings.READ:
                snapshot = copy.deepcopy(current)
                snapshot["culture"] = [snapshot["culture"]]
                snapshot["languages"][0]["tag"] = [snapshot["languages"][0]["tag"]]
                return json.dumps(snapshot)
            if script == settings.APPLY:
                self.assertEqual(json.loads(kwargs["AR_ENV_FIELDS"]), ["zone", "geo", "culture"])
                current.update(zone=target.windows_zone, geo=target.geo, culture=target.language)
                return ""
            if script == settings.RESTORE:
                current.update(json.loads(kwargs["AR_ENV_ORIGINAL"]))
                return ""
            self.fail("Unexpected Windows command")

        with (tempfile.TemporaryDirectory() as directory,
              patch.object(settings, "backup_path", return_value=Path(directory) / "backup.json"),
              patch.object(settings.oneclick, "powershell", side_effect=powershell),
              patch.object(settings, "preview_settings", return_value={**original, "culture": ["zh-CN"]})):
            self.assertIn("已设置", settings.apply(target.name))
            self.assertEqual(current["zone"], target.windows_zone)
            self.assertEqual(current["geo"], target.geo)
            self.assertEqual(json.loads(settings.backup_path().read_bytes())["original"], original)
            self.assertIn("已恢复", settings.restore())
            self.assertEqual(current, original)

    def test_rejects_ambiguous_culture_before_writing_any_setting(self):
        snapshot = {"zone": "China Standard Time", "geo": 45, "culture": ["zh-CN", "en-US"],
                    "languages": [{"tag": "en-US"}], "format": {}}
        with patch.object(settings.oneclick, "powershell", return_value=json.dumps(snapshot)) as powershell:
            with self.assertRaisesRegex(ValueError, "地区格式"):
                settings.read_settings()
        self.assertEqual(powershell.call_count, 1)
