"""Build a versioned Windows release. Signing, when requested, must verify successfully."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys

SOURCE = Path(__file__).resolve().parents[1]
GUARD = SOURCE / "packaging/wfp_guard"


def run(args, cwd=SOURCE):
    subprocess.run(args, cwd=cwd, check=True)


def sign(path, thumbprint):
    if thumbprint:
        if not re.fullmatch("[0-9a-fA-F]{40}", thumbprint):
            raise ValueError("Invalid signing certificate thumbprint")
        tool = os.environ.get("SIGNTOOL", "signtool.exe")
        run([tool, "sign", "/sha1", thumbprint, "/fd", "SHA256", "/tr",
             "http://timestamp.digicert.com", "/td", "SHA256", str(path)])
        run([tool, "verify", "/pa", str(path)])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=SOURCE / "dist")
    parser.add_argument("--work", type=Path, default=SOURCE / "build")
    opts = parser.parse_args()
    work = opts.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    code = (SOURCE / "dashboard_theme.py").read_text(encoding="utf-8-sig")
    version = re.search(r'^APP_VERSION = "(\d+\.\d+\.\d+)"', code, re.M)[1]
    title = "CC Assistant " + version
    dest = opts.output.resolve() / title
    dest.mkdir(parents=True, exist_ok=True)
    template = (SOURCE / "packaging/windows_version.txt").read_text()
    full = version + ".0"
    info = work / "version.txt"
    info.write_text(template.replace("VERSION_PARTS", full.replace(".", ", ")).replace("VERSION_STRING", full))
    guard = work / "cc-wfp-guard.exe"
    run(["go", "build", "-trimpath", "-buildvcs=false", "-o", str(guard), "."], GUARD)
    cert = os.getenv("CC_SIGN_THUMBPRINT")
    sign(guard, cert)
    args = [sys.executable, "-m", "PyInstaller", "--onefile", "--windowed", "--noupx", "--noconfirm",
            "--name", title, "--distpath", str(dest), "--workpath", str(work), "--specpath", str(work),
            "--version-file", str(info), "--icon", str(SOURCE / "cc-assistant.ico")]
    files = ["routing.json", "agentroute-xray.dat", "browser-check.html", "cc-mark.png", "cc-symbols.png",
             "cc-assistant.ico", "packaging/WFP-LICENSES.txt", guard]
    for name in [*files, "tool-icons"]:
        args.extend(["--add-data", str(SOURCE / name) + os.pathsep + ("tool-icons" if name == "tool-icons" else ".")])
    run([*args, str(SOURCE / "assistant_exe.py")])
    exe = dest / (title + ".exe")
    sign(exe, cert)
    run([str(exe), "--help"])
    with exe.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    (dest / "SHA256SUMS.txt").write_text(f"{digest}  {exe.name}\n", encoding="ascii")
    print("Authenticode verified" if cert else "Unsigned build", digest)


if __name__ == "__main__":
    main()
