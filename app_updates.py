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
from urllib.request import HTTPRedirectHandler, Request, build_opener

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


def valid_asset(release):
    version = release.version
    return (isinstance(version, str) and re.fullmatch(r"[0-9]{1,9}(\.[0-9]{1,9}){2}", version)
            and isinstance(release.url, str) and re.fullmatch(
                re.escape(BASE + "v" + version + "/") + r"(?i:CC(?:\.|%20)Assistant(?:\.|%20)" +
                re.escape(version) + r"\.exe)", release.url)
            and isinstance(release.digest, str) and re.fullmatch("[a-f0-9]{64}", release.digest)
            and type(release.size) is int and 0 < release.size <= MAX_SIZE)


def parse(item):
    if not isinstance(item, dict) or item.get("draft") or item.get("prerelease"):
        return None
    tag = item.get("tag_name")
    if not isinstance(tag, str) or not tag.startswith("v") or not isinstance(item.get("assets"), list):
        return None
    notes = item.get("body")
    for asset in item["assets"]:
        if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
            continue
        url = BASE + tag + "/" + asset["name"].replace(" ", "%20")
        digest = asset.get("digest")
        if asset.get("browser_download_url") != url or not isinstance(digest, str) or not digest.startswith("sha256:"):
            continue
        release = Release(tag[1:], notes[:6000] if isinstance(notes, str) and notes else "无更新说明",
                          url, digest[7:], asset.get("size"))
        if valid_asset(release):
            return release


def check_origin(url):
    target = urlsplit(url)
    if target.scheme != "https" or target.netloc.lower().removesuffix(":443") not in (
            "github.com", "api.github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"):
        raise ValueError("未接受此下载来源。")


class ReleaseRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_origin(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url):
    check_origin(url)
    response = build_opener(ReleaseRedirect()).open(Request(url, headers={"User-Agent": "CC-Assistant"}), timeout=25)
    try:
        check_origin(response.geturl())
    except ValueError:
        response.close()
        raise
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
    if not valid_asset(release):
        raise ValueError("安装包版本、来源或摘要无效。")
    folder = oneclick.settings_directory() / "versions" / release.version
    for directory in (folder.parent.parent, folder.parent, folder):
        if directory.is_symlink() or os.path.isjunction(directory):
            raise ValueError("下载目录被重定向，已停止。")
    folder.mkdir(parents=True, exist_ok=True)
    dest = folder / f"CC Assistant {release.version}.exe"
    if dest.exists() or dest.is_symlink():
        if verified(dest, release):
            return dest
        raise ValueError("本机同名文件与发布摘要不符，已保留原文件并停止。")
    stream = tempfile.NamedTemporaryFile(dir=folder, delete=False, suffix=".part")
    partial = Path(stream.name)
    try:
        with stream, fetch(release.url) as response:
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
