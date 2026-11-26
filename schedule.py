#!/usr/bin/env python3
"""Print the crontab entry for Disk Watchdog. Paste it into crontab -e."""

import argparse
import os
from pathlib import Path
import shlex
import sys

from watchdog import DEFAULT_DIR, read_config, scope_path


def cron_fields(cadence_hours):
    minutes = round(cadence_hours * 60)
    if cadence_hours == minutes / 60 and minutes > 0:
        if minutes == 1:
            return "* * * * *"
        if minutes < 60 and 60 % minutes == 0:
            return f"*/{minutes} * * * *"
        hours, remainder = divmod(minutes, 60)
        if remainder == 0 and 24 % hours == 0:
            if hours == 24:
                return "0 0 * * *"
            return "0 * * * *" if hours == 1 else f"0 */{hours} * * *"
    raise ValueError(
        "cadence_hours must be a whole-minute interval dividing one hour "
        "or a whole-hour interval dividing one day for a single crontab entry"
    )


def cron_command(argv):
    command = shlex.join(argv)
    if "\n" in command or "\r" in command:
        raise ValueError("crontab paths cannot contain a line break")
    # shlex puts literal backslashes inside single quotes. Reopen those quotes
    # after each backslash so Apple's cron cannot collapse adjacent escapes.
    command = command.replace("\\", "\\''").replace("%", "\\%") + " >/dev/null"
    if len(os.fsencode(command)) >= 1000:
        raise ValueError("command exceeds the macOS crontab limit of 999 bytes")
    return command


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", metavar="FILE", help="override DISK_WATCHDOG_CONFIG or the default")
    args = parser.parse_args()
    try:
        path = scope_path(args.config or os.environ.get("DISK_WATCHDOG_CONFIG")
                          or str(DEFAULT_DIR / "config.json"))
        _, config = read_config(path)
        fields = cron_fields(config["cadence_hours"])
        argv = [sys.executable, str(Path(__file__).resolve().with_name("watchdog.py")),
                "--config", str(path), "run"]
        print(f"{fields} {cron_command(argv)}")
    except (OSError, ValueError, TypeError, OverflowError, RuntimeError) as error:
        print(f"schedule: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
