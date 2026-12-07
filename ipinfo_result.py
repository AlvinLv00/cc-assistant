"""Read public IPinfo self-lookup fields without running page scripts."""

from html.parser import HTMLParser
import re


PAGE = "https://ipinfo.io/what-is-my-ip"
FAMILIES = {4: "https://ipinfo.io/json", 6: "https://v6.ipinfo.io/json"}


def exit_status(countries):
    """A missing measurement is None; a measured address can have an unknown country."""
    codes = [country.strip().upper() if country is not None else None for country in countries]
    if "CN" in codes:
        return "中国大陆出口", "bad"
    if not codes or all(code is None for code in codes):
        return "未测得", "bad"
    if None in codes:
        return "部分失败", "bad"
    if any(not re.fullmatch(r"[A-Z]{2}", code) for code in codes):
        return "地区未验证", "warn"
    return "已测得", "good"


class ResultPage(HTMLParser):
    def __init__(self):
        super().__init__()
        self.fields = {}
        self.section = ""
        self.row = None
        self.cell = None
        self.flag = None
        self.heading = None

    def handle_starttag(self, tag, attrs):
        if tag == "h1" and "ip" not in self.fields:
            self.heading = []
        elif tag == "section":
            self.section = dict(attrs).get("id", "")
        elif tag == "tr" and self.section in {"summary", "geolocation"}:
            self.row = []
        elif tag == "td" and self.row is not None:
            self.cell = []
        elif tag == "a" and self.section == "geolocation" and self.cell is not None:
            match = re.fullmatch(r"/countries/([A-Za-z]{2})/?", dict(attrs).get("href", ""))
            if match:
                self.fields["country_code"] = match[1].upper()
        elif tag == "li" and self.section == "anonymization":
            self.flag = []

    def handle_data(self, data):
        for parts in (self.heading, self.cell, self.flag):
            if parts is not None:
                parts.append(data)

    def handle_endtag(self, tag):
        if tag == "h1" and self.heading is not None:
            self.fields["ip"] = "".join(self.heading).strip()
            self.heading = None
        elif tag == "td" and self.cell is not None:
            self.row.append(" ".join(" ".join(self.cell).split())[:160])
            self.cell = None
        elif tag == "tr" and self.row is not None:
            if len(self.row) == 2:
                name, value = self.row
                self.fields.setdefault(name.casefold(), value)
            self.row = None
        elif tag == "li" and self.flag is not None:
            label = " ".join(" ".join(self.flag).casefold().split())
            if label in {"residential proxy detected", "hosting detected"}:
                self.fields[label] = True
            self.flag = None
        elif tag == "section":
            self.section = ""


def parse(body):
    reader = ResultPage()
    reader.feed(body.decode("utf-8", errors="replace"))
    reader.close()
    return reader.fields


def connection_type(data):
    kind = str(data.get("as type", "")).casefold()
    if data.get("residential proxy detected") is True:
        return "住宅代理（IPinfo 标记）"
    if data.get("hosting detected") is True or kind in {"hosting", "cloud"}:
        return "机房/云主机"
    if kind == "isp":
        return "ISP 网络（是否家庭宽带未确认）"
    return {"business": "企业网络", "education": "教育网络", "government": "政府网络",
            "mobile": "移动网络"}.get(kind, "未识别")


# Same network classifications displayed in the exit card. No extra probe is issued.
def suitability(country, summary):
    country = (country or "").upper()
    if country == "CN":
        return 0
    if not re.fullmatch("[A-Z]{2}", country):
        return None
    kind = next((line.split(" · ")[1] for line in summary.splitlines() if line.startswith("出口类型 · ")), "")
    return {"住宅代理（IPinfo 标记）": 100, "ISP 网络（是否家庭宽带未确认）": 90,
            "移动网络": 75, "企业网络": 60, "教育网络": 60, "政府网络": 60,
            "机房/云主机": 40}.get(kind)


def score_tone(score):
    if score is None:
        return "quiet"
    return "good" if score >= 90 else "warn" if score >= 60 else "bad"


def progress(checks):
    states = [state for _, state in checks]
    passed = states.count("match")
    if states and passed == len(states):
        tone = "good"
    elif "mismatch" in states:
        tone = "bad"
    else:
        tone = "warn" if passed else "quiet"
    return f"已优化 {passed}/{len(states)}", tone
