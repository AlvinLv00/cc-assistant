import unittest

from ipinfo_result import exit_status, progress, score_tone, suitability


class ExitCountryTests(unittest.TestCase):
    def test_mainland_warning_takes_priority_on_any_measured_route(self):
        for readings in (["CN"], ["US", "cn"], ["CN", None], ["", "CN"]):
            with self.subTest(readings=readings):
                self.assertEqual(exit_status(readings), ("中国大陆出口", "bad"))

    def test_unknown_and_failed_measurements_remain_distinguishable(self):
        self.assertEqual(exit_status([""]), ("地区未验证", "warn"))
        self.assertEqual(exit_status([None]), ("未测得", "bad"))
        self.assertEqual(exit_status(["US", None]), ("部分失败", "bad"))
        self.assertEqual(exit_status(["SG", "US"]), ("已测得", "good"))

    def test_route_specific_suitability(self):
        for country, kind, score, tone in [
            ("CN", "ISP 网络（是否家庭宽带未确认）", 0, "bad"),
            ("US", "住宅代理（IPinfo 标记）", 100, "good"),
            ("US", "ISP 网络（是否家庭宽带未确认）", 90, "good"),
            ("SG", "移动网络", 75, "warn"), ("US", "机房/云主机", 40, "bad"),
            ("US", "未识别", None, "quiet"), ("", "机房/云主机", None, "quiet"),
        ]:
            with self.subTest(country=country, kind=kind):
                value = suitability(country, f"IP 估算位置 · 地区\n出口类型 · {kind} · AS123")
                self.assertEqual((value, score_tone(value)), (score, tone))

    def test_only_confirmed_matches_count(self):
        for states, expected in [
            (["info", "unverified"], ("已优化 0/2", "quiet")),
            (["match", "unverified"], ("已优化 1/2", "warn")),
            (["match", "mismatch"], ("已优化 1/2", "bad")),
            (["match", "match"], ("已优化 2/2", "good")),
        ]:
            self.assertEqual(progress(list(enumerate(states))), expected)
