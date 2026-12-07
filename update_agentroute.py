"""Build and validate AgentRoute routing data for the Windows Xray core."""

import argparse
import hashlib
import ipaddress
import json
import logging
import msvcrt
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


BASE = "https://raw.githubusercontent.com/ryuu-restart/agent-route/release/"
ASSET = "agentroute-xray.dat"
ROUTING = Path(__file__).with_name("routing.json")
DATASETS = {
    "private": "DIRECT",
    "reject": "REJECT",
    "proxy": "PROXY",
    "direct": "DIRECT",
    "cn-ip": "DIRECT",
}
DOMAIN_TYPES = {"DOMAIN-KEYWORD": 0, "DOMAIN-SUFFIX": 2, "DOMAIN": 3}
GUARD_PORTS = {3478, 5349, *range(19302, 19310)}


def download(url):
    with urllib.request.urlopen(url, timeout=45) as response:
        return response.read()


def records(data, expected_count):
    rows = [
        line.strip().split(",")
        for line in data.decode("utf-8-sig").splitlines()
        if line.strip() and not line.lstrip().startswith(("#", "!"))
    ]
    if len(rows) != expected_count or not rows:
        raise ValueError(f"Unexpected row count: {len(rows)} (expected {expected_count})")
    return rows


def fetch_rows(item, expected_action):
    name = item["id"]
    data = item["resources"]["surge"]
    url = BASE + f"surge/{name}.list"
    if item["action"] != expected_action or data["url"] != url:
        raise ValueError(f"Unexpected rule source or action: {name}")
    content = download(url)
    if hashlib.sha256(content).hexdigest() != data["sha256"]:
        raise ValueError(f"SHA-256 mismatch: {name}")
    return records(content, data["entries"])


def varint(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def integer_field(number, value):
    return varint(number << 3) + varint(value)


def bytes_field(number, value):
    return varint(number << 3 | 2) + varint(len(value)) + value


def group(code, entries):
    body = bytes_field(1, code.upper().encode("ascii"))
    body += b"".join(bytes_field(2, entry) for entry in entries)
    return bytes_field(1, body)


def domain_entry(kind, value):
    if not value or any(char.isspace() for char in value):
        raise ValueError(f"Invalid domain expression: {value!r}")
    return integer_field(1, DOMAIN_TYPES[kind]) + bytes_field(2, value.encode())


def domain_group(name, rows):
    return group(name, (domain_entry(kind, value) for kind, value in rows))


def guard_groups(rows):
    ports = set()
    domains = []
    for kind, value in rows:
        if kind == "DEST-PORT":
            ports.add(int(value))
        elif kind == "DOMAIN-KEYWORD":
            domains.append((kind, value))
        else:
            raise ValueError(f"Unsupported guard condition: {kind}")
    if ports != GUARD_PORTS or not domains:
        raise ValueError("Upstream WebRTC guard changed. Review the local port rules before updating.")
    return domain_group("webrtc-guard", domains)


def ip_entry(row):
    if len(row) not in (2, 3) or (len(row) == 3 and row[2] != "no-resolve"):
        raise ValueError(f"Unsupported IP rule: {row}")
    network = ipaddress.ip_network(row[1])
    if row[0] != {4: "IP-CIDR", 6: "IP-CIDR6"}[network.version]:
        raise ValueError(f"Unexpected IP rule type: {row}")
    return bytes_field(1, network.network_address.packed) + integer_field(2, network.prefixlen)


def build_asset():
    index = json.loads(download(BASE + "index.json"))
    if index["schema_version"] != 1 or index["scope"] != "public_routing_data_only":
        raise ValueError("Unsupported AgentRoute index")
    release = datetime.fromisoformat(index["generated_at_utc"])
    age = (datetime.now(timezone.utc) - release).total_seconds()
    if not -300 <= age <= min(index["max_source_age_seconds"], 172800):
        raise ValueError(f"Release timestamp is outside the freshness window: {release.isoformat()}")
    datasets = {item["id"]: item for item in index["datasets"]}
    guard, = (item for item in index["protections"] if item["id"] == "webrtc-guard")

    chunks = []
    for name, action in DATASETS.items():
        rows = fetch_rows(datasets[name], action)
        if name == "cn-ip":
            chunks.append(group(name, map(ip_entry, rows)))
        else:
            chunks.append(domain_group(name, rows))
        logging.info("%s: %d entries, SHA-256 verified", name, len(rows))
    rows = fetch_rows(guard, "REJECT")
    chunks.append(guard_groups(rows))
    logging.info("webrtc-guard: %d entries, SHA-256 verified", len(rows))
    if json.loads(download(BASE + "index.json")) != index:
        raise ValueError("The AgentRoute release changed during download. Retry.")
    logging.info("AgentRoute release: %s", release.isoformat())
    return b"".join(chunks)


def check_core(executable, directory):
    rules = json.loads(ROUTING.read_text(encoding="utf-8-sig"))
    outbounds = sorted({rule["outboundTag"] for rule in rules})
    config = {
        "outbounds": [{"tag": tag, "protocol": "blackhole"} for tag in outbounds],
        "routing": {"domainStrategy": "AsIs", "rules": []},
    }
    for item in rules:
        rule = {key: value for key, value in item.items() if key not in {"enabled", "remarks"}}
        config["routing"]["rules"].append({"type": "field", **rule})
    probe = directory / "probe.json"
    probe.write_text(json.dumps(config), encoding="utf-8")
    env = os.environ.copy()
    env["XRAY_LOCATION_ASSET"] = str(directory)
    result = subprocess.run(
        [str(executable), "run", "-test", "-c", str(probe)],
        cwd=directory, env=env, capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=90, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if result.returncode:
        raise ValueError(f"Xray rejected the staged rules:\n{result.stdout}\n{result.stderr}")
    logging.info("Xray configuration check passed")


def replace_asset(source, dest):
    # Create the file in its destination directory so the rename keeps the right Windows ACL.
    with tempfile.NamedTemporaryFile(prefix=".agentroute-", suffix=".tmp", dir=dest.parent, delete=False) as handle:
        staged = Path(handle.name)
    try:
        shutil.copy2(source, staged)
        os.replace(staged, dest)
    finally:
        staged.unlink(missing_ok=True)


def update(root, output):
    bin_dir = root / "bin"
    executable = bin_dir / "xray" / "xray.exe"
    if not executable.is_file():
        raise ValueError(f"Xray executable not found: {executable}")
    dest = output / ASSET
    with (output / f".{ASSET}.lock").open("a+b") as lock:
        lock.seek(0)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        content = build_asset()
        if dest.is_file() and dest.read_bytes() == content:
            logging.info("Existing rules match the current release: %s", dest)
            return
        with tempfile.TemporaryDirectory(prefix=".agentroute-", dir=output) as path:
            candidate = Path(path)
            for asset in ("geoip.dat", "geosite.dat"):
                shutil.copyfile(bin_dir / asset, candidate / asset)
            staged = candidate / ASSET
            staged.write_bytes(content)
            check_core(executable, candidate)
            if dest.is_file():
                replace_asset(dest, dest.with_suffix(".dat.bak"))
            replace_asset(staged, dest)
        logging.info("Installed %s (SHA-256 %s)", dest, hashlib.sha256(content).hexdigest())
        logging.info("The running core will load it on the next restart.")


def main(args=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True, help="Directory containing v2rayN.exe")
    parser.add_argument("--output", type=Path, help="Alternate output directory for staging or testing")
    parser.add_argument("--log", type=Path, help="Append a timestamped log to this file")
    args = parser.parse_args(args)
    handlers = [logging.StreamHandler()] if sys.stderr is not None else []
    if args.log:
        handlers.append(logging.FileHandler(args.log, encoding="utf-8"))
    logging.basicConfig(format="%(asctime)s %(levelname)s %(message)s",
                        level=logging.INFO, handlers=handlers)
    try:
        root = args.root.resolve()
        output = args.output.resolve() if args.output else root / "bin"
        update(root, output)
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        logging.error("%s", error)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
