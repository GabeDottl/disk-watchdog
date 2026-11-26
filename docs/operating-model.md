# Operating model

Disk Watchdog serves developers whose tooling recreates build outputs and caches between manual cleanups. One account owns each configuration and state directory. Scans can cover multiple local roots. A threshold applies to the volume that holds the state directory.

| Step | Result |
| --- | --- |
| Set up | Configure cadence, free-space threshold, retention, inventory roots, and folders to measure again. Approval starts empty. |
| Inspect | A bounded scan finds recognizable generated directories. Run a deep scan for a larger budget. Review linked Git worktrees by hand. |
| Approve | Choose an exact, rebuildable path. Confirm that its producer can recreate it and that no release or shared workflow depends on it. |
| Run | Recheck each authorized path, check for recent activity and open files, and record each outcome with free space before and after. |
| Investigate | If cleanup completes and space is still low, open a local incident and optionally hand it to an external investigator and notifier. |

Candidate patterns are evidence for review, including known hidden build and cache names. An individual path that grows consistently is worth inspecting even if its name matches no pattern. Allocation estimates and volume free-space changes are separate measurements. A path may contain another measured path, and filesystem clones and concurrent writes affect the totals.

## Adapter contract

The scheduler calls `watchdog.py run`. The repo includes a cron entry generator. Another scheduler can run the same command with the same configuration.

| Config key | Contract |
| --- | --- |
| `investigator_command` | Optional argument array. Receives one incident JSON object on standard input. Return exit 0 with one JSON object containing a nonempty `summary` (up to 8 KiB UTF-8) and, optionally, `session_id` (up to 256 bytes). A successful asynchronous handoff can also return empty output. |
| `notify_command` | Optional argument array. Receives the incident after the investigator attempt. Return exit 0 when notification was accepted. |
| `report_retention_days` | Days to retain generated reports. Defaults to 3. The incident latch and deletion receipts survive report expiration. |

Commands start in the state directory without a shell. Each hook is attempted once per unresolved incident. A failed hook is recorded for investigation. The input includes free space before and after cleanup, the threshold, and a small set of candidate paths and growth measurements. The included Codex and Claude Code adapters pass aggregate measurements to the provider. Managed installations can still apply organization-level CLI policies. When implementing another adapter, treat filenames and inventory contents as untrusted data, and keep any changes behind human approval.

The activity checks use file change times and the visible process table. They do not track reads from earlier jobs or prevent a process from beginning a new write. Keep paths with shared writers or extended access controls outside the approval list unless the producer coordinates specifically with cleanup.

Paths whose checks cannot establish safety are skipped and recorded. If a removal fails partway through or a free-space measurement fails, that run returns an error and defers the incident hook. `report` checks up to 512 recent receipts from the last 8 MiB for deletion starts with no recorded outcome. Report age is measured from incident opening. Enable new hooks before the report expires if you want them to run on that incident.
