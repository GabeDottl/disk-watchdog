#!/usr/bin/env python3
"""Send low-disk evidence to a local investigator CLI or post a macOS notification."""

import argparse
from collections import Counter
from datetime import datetime
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile

from watchdog import GB, json_line, report


SUMMARY_LIMIT = 2_000
INVESTIGATION_TIMEOUT = 150
PROMPT = (
    "Investigate why disk space is still below the threshold after an approved cleanup. "
    "Use only the numeric evidence below. Do not use tools, inspect files, execute commands, "
    "or change the system. Identify what the measurements support, what is uncertain, "
    "and the local evidence the operator can inspect next. Directory allocations can overlap "
    "and differ from reclaimed volume space. Recommend only inspection or prevention. "
    "Do not suggest deleting files or adding cleanup approvals. Refer to candidates only "
    "by their ranking or category. Give one plain-text summary in the requested JSON object, "
    f"at most {SUMMARY_LIMIT} characters.\n\nEvidence JSON:\n"
)
OUTPUT_SCHEMA = {
    "type": "object",
    "properties": {"summary": {"type": "string"}},
    "required": ["summary"],
    "additionalProperties": False,
}
INCIDENT_MEASURES = ("free_before_bytes", "free_after_bytes", "min_free_bytes")
CLEANUP_STATUSES = ("deleted", "partial", "unsafe", "missing", "recent", "in_use")


class AdapterError(Exception):
    pass


def integer(value):
    # JSON booleans and strings cannot stand in for measurements.
    if type(value) is not int or not -(2**63) <= value < 2**63:
        raise AdapterError("invalid watchdog measurement")
    return value


def incident_input():
    data = sys.stdin.read(64 * 1024 + 1)
    if len(data) > 64 * 1024:
        raise AdapterError("incident JSON is too large")
    incident = json.loads(data)
    if not isinstance(incident, dict) or incident.get("version") != 1:
        raise AdapterError("expected a version 1 watchdog incident")
    for field in INCIDENT_MEASURES:
        if integer(incident.get(field)) < 0:
            raise AdapterError("invalid watchdog measurement")
    return incident


def candidate_category(row):
    value = row.get("category")
    return value if value in ("build", "cache") else "unknown"


def investigation_evidence(incident):
    # The hook runs from the state directory. Never open a path supplied on stdin.
    local = report(Path.cwd())
    current = local["latest_sample"] or {}
    candidates = current.get("candidates", [])
    by_path = {row["path"]: row for row in candidates}
    evidence = {field: incident[field] for field in INCIDENT_MEASURES}
    evidence["free_history"] = [
        {"measured_at": datetime.fromisoformat(row["timestamp"]).isoformat(),
         "free_bytes": integer(row["free_bytes"])}
        for row in local["free_history"][-8:]
    ]
    evidence["largest_candidates"] = [
        {"category": candidate_category(row), "allocated_bytes": integer(row["allocated_bytes"]),
         "partial": bool(row["partial"])}
        for row in candidates[:8]
    ]
    evidence["largest_growth"] = [
        {"category": candidate_category(by_path.get(row["path"], {})),
         "delta_bytes": integer(row["delta_bytes"])}
        for row in local["growth"][:8] if row["delta_bytes"] > 0
    ]
    run = local["latest_run"]
    if run and run["id"] == incident.get("run_id"):
        statuses = Counter(row["status"] for row in run.get("targets", []))
        evidence["cleanup"] = {
            "deleted_allocated_bytes": integer(run["deleted_allocated_bytes"]),
            "target_counts": {status: statuses[status] for status in CLEANUP_STATUSES
                              if statuses[status]},
        }
    return evidence


def invoke(argv, timeout, *, input_text=None, cwd=None, capture=False):
    # A CLI may start helpers. Reap the whole invocation on a watchdog timeout.
    with subprocess.Popen(
        argv, stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
        encoding="utf-8", cwd=cwd, start_new_session=True,
        stdout=subprocess.PIPE if capture else subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    ) as process:
        try:
            stdout, _ = process.communicate(input_text, timeout=timeout)
        except (subprocess.TimeoutExpired, KeyboardInterrupt):
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise
        if process.returncode != 0:
            raise AdapterError(f"command failed with exit {process.returncode}")
        return stdout


def investigate(provider, executable, evidence):
    prompt = PROMPT + json_line(evidence)
    # An alternate CLI workspace prevents accidental discovery of watchdog files
    # and checkout-specific instructions during provider initialization.
    with tempfile.TemporaryDirectory(prefix="disk-watchdog-investigate-", dir="/tmp") as temp:
        directory = Path(temp)
        if provider == "codex":
            schema = directory / "output.schema.json"
            schema.write_text(json_line(OUTPUT_SCHEMA), encoding="utf-8")
            response = directory / "response.json"
            invoke([
                executable, "-a", "never", "exec", "--sandbox", "read-only",
                "--skip-git-repo-check", "--ephemeral", "--ignore-user-config", "--ignore-rules",
                "--disable", "shell_tool", "--disable", "unified_exec", "--disable", "plugins",
                "--disable", "hooks", "-c", 'web_search="disabled"', "-c", "project_doc_max_bytes=0",
                "--output-schema", str(schema), "--output-last-message", str(response), "-",
            ], INVESTIGATION_TIMEOUT, cwd=directory, input_text=prompt)
            with response.open(encoding="utf-8") as handle:
                result = json.loads(handle.read(64 * 1024 + 1))
        else:
            stdout = invoke([
                executable, "--print", "--safe-mode", "--restricted", "--strict-mcp-config",
                "--tools", "", "--permission-mode", "plan", "--no-session-persistence",
                "--output-format", "json", "--json-schema", json_line(OUTPUT_SCHEMA).strip(),
            ], INVESTIGATION_TIMEOUT, cwd=directory, input_text=prompt, capture=True)
            envelope = json.loads(stdout)
            if not isinstance(envelope, dict) or envelope.get("is_error") is not False:
                raise AdapterError("Claude Code reported an unsuccessful result")
            result = envelope.get("structured_output")
    if not isinstance(result, dict) or not isinstance(result.get("summary"), str):
        raise AdapterError("provider did not return a structured summary")
    summary = result["summary"].strip()
    if not summary or len(summary) > SUMMARY_LIMIT:
        raise AdapterError(f"provider summary must contain 1 to {SUMMARY_LIMIT} characters")
    return summary


def notify(executable, incident):
    free = incident["free_after_bytes"] / GB
    threshold = incident["min_free_bytes"] / GB
    message = f"{free:.2f} GB free, below the {threshold:.2f} GB threshold. Open the local report."
    invoke([
        executable, "-e", "on run argv",
        "-e", 'display notification (item 1 of argv) with title "Disk Watchdog"',
        "-e", "end run", "--", message,
    ], 8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adapter", choices=("codex", "claude", "notify"))
    parser.add_argument("--executable", metavar="PATH", help="absolute path to the CLI")
    args = parser.parse_args()
    try:
        if args.adapter == "notify" and sys.platform != "darwin":
            raise AdapterError("the built-in notifier requires macOS")
        binary = "osascript" if args.adapter == "notify" else args.adapter
        if args.executable and not Path(args.executable).is_absolute():
            raise AdapterError("--executable must be an absolute path")
        executable = shutil.which(args.executable or binary)
        if not executable:
            raise AdapterError(f"{binary} was not found; set the hook PATH or use --executable")
        executable = str(Path(executable).absolute())
        incident = incident_input()
        if args.adapter == "notify":
            notify(executable, incident)
        else:
            summary = investigate(args.adapter, executable, investigation_evidence(incident))
            print(json_line({"summary": summary}), end="")
    except AdapterError as error:
        parser.exit(1, f"{args.adapter}: {error}\n")
    except subprocess.TimeoutExpired:
        parser.exit(1, f"{args.adapter}: command timed out\n")
    except (KeyError, TypeError, ValueError, OSError):
        parser.exit(1, f"{args.adapter}: unable to read watchdog evidence or provider output\n")


if __name__ == "__main__":
    main()
