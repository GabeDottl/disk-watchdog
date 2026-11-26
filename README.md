![Disk Watchdog](assets/banner.jpg)

# Disk Watchdog

Find what keeps filling your Mac, then reclaim space from the exact build and cache folders you approve. Disk Watchdog records free space, folder growth, and what it removed on each run. A fresh install starts with an empty approval list.

## Set up and run

Requires macOS, Python 3.10 or newer, and the system `lsof` tool. From this checkout:

```sh
python3 watchdog.py setup --cadence-hours 0.25 --min-free-gb 20 \
  --cache-age-hours 24 --build-age-hours 2 --report-retention-days 3 \
  --inventory-root "$HOME/Library/Caches" --inventory-root "$HOME/code" \
  --watch "$HOME/code/my-project"
python3 watchdog.py scan
python3 watchdog.py report
```

Add more `--inventory-root` options to cover other locations. Add `--watch` for folders you want to measure on every pass. `scan --deep` spends more time looking for candidates. The inventory includes hidden generated directories such as `.next-preview`, `.cache`, and `.build`, and identifies linked Git worktrees for manual review. Run `scan` again later in the same mode, then use `report` to compare allocated bytes. Partial scans can surface candidates, and growth requires two comparable, complete measurements of a path.

Verify that an existing, recognized build or cache directory is disposable, then approve its exact path. Replace the example path with yours:

```sh
python3 watchdog.py approve "$HOME/code/my-project/.next" build
python3 watchdog.py run
```

`run` permanently removes eligible approved paths even when free space is healthy. It checks ownership, modification and metadata change times, process commands, and open files. It records skips and failures alongside deletions. Remove the entry from `approvals` before repurposing a path, and leave active previews, releases, rollback copies, and shared concurrent workspaces unapproved.

## Run it on a schedule

Print a cron entry using your setup cadence:

```sh
python3 schedule.py
crontab -e
```

Paste the printed line into your crontab. One cron entry supports whole-minute intervals that divide an hour, or whole-hour intervals that divide a day. If you already use a scheduler, run `watchdog.py --config FILE run` through it and keep a single schedule. Use `watchdog.py sample` to record a measurement without running cleanup or hooks.

## Investigate persistent low space

After cleanup, Disk Watchdog remeasures free space on the volume containing its state directory. If it is still below the threshold, one incident stays open until space recovers. Find the investigator summary by opening the `incident_path` from `report`. With no external commands configured, the workflow stays local.

To request an advisory investigation and a local macOS notification, add these two keys to the config file printed by `setup`. Use the actual absolute paths on your machine:

```json
{
  "investigator_command": ["/path/to/python3", "/path/to/adapters.py", "codex", "--executable", "/path/to/codex"],
  "notify_command": ["/path/to/python3", "/path/to/adapters.py", "notify"]
}
```

Use `claude` and the Claude Code binary for that provider. The adapters use the installed CLI's authentication and send aggregate storage measurements for analysis. For a different harness, supply your own [command adapter](docs/operating-model.md).

## Keep state private

Configuration and logs default to `~/Library/Application Support/Disk Watchdog/`. Setup accepts `--state-dir` and the CLI accepts `--config FILE` before the command. Keep both outside the checkout. Generated incident reports expire after three days by default. Disk history and deletion receipts remain available.

[MIT license](LICENSE)
