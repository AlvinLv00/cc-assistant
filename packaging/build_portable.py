"""Build the Go Linux launchers and the universal macOS installer."""

import argparse
import importlib.util
import os
from pathlib import Path
import plistlib
import shutil
import struct
import subprocess
import tempfile


PACKAGING = Path(__file__).resolve().parent
SOURCE = PACKAGING.parent
APP_FILES = (
    "agent_maintenance.py", "claude_sources.py", "maintenance_ui.py", "assistant_exe.py", "browser_privacy.py", "browser-check.html", "cc-mark.png", "cc-symbols.png", "copy_menu.py",
    "dashboard_theme.py", "diagnostics.py", "domain_audit.py", "environment_check.py", "ipinfo_result.py", "network_checks.py",
    "oneclick.py", "portable_panel.py", "portable_runtime.py", "mac_network_events.py", "proxy_inventory.py", "proxy_profiles.py", "proxy_profile_ui.py",
    "residential.py", "routing.json", "tools_catalog.py", "tools_ui.py", "update_agentroute.py",
)


def execute(command, cwd, env=None):
    subprocess.run(command, cwd=cwd, env=env, check=True)


def universal(first, second, out):
    slices = [item.read_bytes() for item in (first, second)]
    alignment = 14
    boundary = 1 << alignment
    output = bytearray(boundary)
    struct.pack_into(">II", output, 0, 0xCAFEBABE, len(slices))
    for index, payload in enumerate(slices):
        magic, cpu, subtype = struct.unpack_from("<III", payload)
        if magic != 0xFEEDFACF or cpu != (0x01000007, 0x0100000C)[index]:
            raise ValueError("A thin macOS launcher has an unexpected architecture.")
        offset = (len(output) + boundary - 1) & ~(boundary - 1)
        output.extend(b"\0" * (offset - len(output)))
        struct.pack_into(">IIIII", output, 8 + index * 20, cpu, subtype, offset, len(payload), alignment)
        output.extend(payload)
    out.write_bytes(output)


def build(destination, version):
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="cc-assistant-portable-") as temp:
        stage = Path(temp)
        app = stage / "app"
        app.mkdir()
        shutil.copy2(PACKAGING / "launcher" / "main.go", stage / "main.go")
        for file in APP_FILES:
            shutil.copy2(SOURCE / file, app / file)
        shutil.copytree(SOURCE / "tool-icons", app / "tool-icons")
        yaml_origin = Path(importlib.util.find_spec("yaml").origin).parent
        shutil.copytree(yaml_origin, app / "yaml", ignore=shutil.ignore_patterns("__pycache__", "*.pyd", "*.so"))
        license_file = next(yaml_origin.parent.glob("pyyaml-*.dist-info/licenses/LICENSE"), None)
        if license_file is None:
            raise RuntimeError("The PyYAML distribution license is missing.")
        shutil.copyfile(license_file, app / "PyYAML-LICENSE.txt")

        def compile_go(platform, arch, path):
            env = {**os.environ, "CGO_ENABLED": "0", "GOOS": platform, "GOARCH": arch}
            execute(["go", "build", "-p", "3", "-trimpath", "-ldflags", f"-s -w -X main.version={version}",
                     "-o", str(path), "main.go"], stage, env)

        for arch in ("amd64", "arm64"):
            compile_go("linux", arch, destination / f"cc-assistant-linux-{arch}")
            compile_go("darwin", arch, stage / f"mac-{arch}")
        local_exe = stage / ("local-check.exe" if os.name == "nt" else "local-check")
        execute(["go", "build", "-p", "3", "-o", str(local_exe), "main.go"], stage)
        execute([str(local_exe), "--verify"], stage)

        pkgroot = stage / "payload"
        contents = pkgroot / "CC Assistant.app" / "Contents"
        (contents / "MacOS").mkdir(parents=True)
        launcher = contents / "MacOS" / "CC Assistant"
        universal(stage / "mac-amd64", stage / "mac-arm64", launcher)
        launcher.chmod(0o755)
        plist = {"CFBundleIdentifier": "com.alvinlv.ccassistant", "CFBundleDisplayName": "CC Assistant",
                 "CFBundleName": "CC Assistant", "CFBundleExecutable": "CC Assistant", "CFBundlePackageType": "APPL",
                 "CFBundleVersion": version, "CFBundleShortVersionString": version, "LSMinimumSystemVersion": "12.0",
                 "NSHighResolutionCapable": True}
        with (contents / "Info.plist").open("wb") as output:
            plistlib.dump(plist, output)
        macpkg = stage / "macpkg"
        macpkg.mkdir()
        shutil.copy2(PACKAGING / "macpkg" / "main.go", macpkg / "main.go")
        (macpkg / "go.mod").write_text("module cc-assistant-package\n\ngo 1.27.1\n\n"
                                       "require github.com/deploymenttheory/go-macos-pkg v0.7.3\n", encoding="utf-8")
        execute(["go", "mod", "tidy"], macpkg)
        execute(["go", "run", "-p", "3", ".", str(destination / f"CC Assistant {version}.pkg"),
                 str(pkgroot), version], macpkg)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("destination", type=Path)
    parser.add_argument("version")
    options = parser.parse_args()
    build(options.destination, options.version)
