"""Manual release downloads. Validate the GitHub asset digest before keeping any executable."""
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

import oneclick

REPO = "AlvinLv00/cc-assistant"
BASE = f"https://github.com/{REPO}/releases/download/"
MAX_SIZE = 256 * 1024 * 1024


@dataclass(frozen=True)
class Release:
    version: str
    notes: str
    url: str
    digest: str
    size: int


def parse(item):
    tag = item["tag_name"]
    if item.get("draft") or item.get("prerelease") or not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        return None
    for asset in item["assets"]:
        name = asset["name"]
        if not re.fullmatch(r"CC[. ]Assistant[. ]" + re.escape(tag[1:]) + r"\.exe", name, re.I):
            continue
        url = BASE + tag + "/" + name.replace(" ", "%20")
        if asset["browser_download_url"] != url:
            continue
        digest = asset.get("digest") or ""
        if re.fullmatch(r"sha256:[a-f0-9]{64}", digest) and 0 < asset["size"] <= MAX_SIZE:
            return Release(tag[1:], (item.get("body") or "无更新说明")[:6000], url, digest[7:], asset["size"])


def fetch(url):
    response = urlopen(Request(url, headers={"User-Agent": "CC-Assistant"}), timeout=25)
    target = urlsplit(response.geturl())
    if target.scheme != "https" or target.hostname not in (
            "github.com", "api.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"):
        response.close()
        raise ValueError("未接受此下载来源。")
    return closing(response)


def releases():
    with fetch(f"https://api.github.com/repos/{REPO}/releases?per_page=20") as response:
        data = json.loads(response.read(2**21))
    items = [release for item in data if (release := parse(item))]
    if not items:
        raise ValueError("没有提供有效 SHA-256 的正式版安装包。")
    return sorted(items, key=lambda item: tuple(map(int, item.version.split("."))), reverse=True)


def verified(path, release):
    if path.is_symlink() or path.stat().st_size != release.size:
        return False
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest() == release.digest


def download(release):
    folder = oneclick.settings_directory() / "versions" / release.version
    folder.mkdir(parents=True, exist_ok=True)
    dest = folder / f"CC Assistant {release.version}.exe"
    if dest.exists():
        if verified(dest, release):
            return dest
        raise ValueError("本机同名文件与发布摘要不符，已保留原文件并停止。")
    with tempfile.NamedTemporaryFile(dir=folder, delete=False, suffix=".part") as stream:
        partial = Path(stream.name)
    try:
        with fetch(release.url) as response, partial.open("wb") as stream:
            while chunk := response.read(256 * 1024):
                if stream.tell() + len(chunk) > release.size:
                    raise ValueError("文件超过发布大小，下载已取消。")
                stream.write(chunk)
        if not verified(partial, release):
            raise ValueError("文件大小或 SHA-256 校验失败，已丢弃。")
        os.rename(partial, dest)
        return dest
    finally:
        partial.unlink(missing_ok=True)
