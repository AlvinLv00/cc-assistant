"""Single-executable entry point for the GUI and its native workers."""

import argparse
import ctypes
from pathlib import Path
import sys


def main():
    if sys.platform != "win32":
        import portable_panel

        portable_panel.main()
        return 0
    import oneclick
    import panel

    # External Windows programs use their normal DLL lookup directories.
    if oneclick.FROZEN:
        ctypes.windll.kernel32.SetDllDirectoryW(None)

    parser = argparse.ArgumentParser()
    commands = parser.add_mutually_exclusive_group()
    commands.add_argument("--operation", choices=oneclick.ACTIONS)
    commands.add_argument("--scheduled", type=Path)
    commands.add_argument("--startup", action="store_true")
    parser.add_argument("--elevated", action="store_true")
    parser.add_argument("--receipt", type=Path)
    args = parser.parse_args()
    if args.operation:
        return oneclick.action_main(args.operation, args.elevated, args.receipt)
    if args.scheduled:
        try:
            oneclick.update_from_root(args.scheduled.resolve())
        except (OSError, ValueError, RuntimeError):
            return 1
        return 0
    panel.main(startup=args.startup)
    return 0


if __name__ == "__main__":
    sys.exit(main())
