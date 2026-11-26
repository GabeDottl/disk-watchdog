from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import watchdog


CLI = Path(__file__).with_name("watchdog.py")


class WatchdogTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.config = self.root / "config.json"
        self.state = self.root / "state"
        self.project = self.root / "project"
        self.project.mkdir()

    def cli(self, *args, success=True, status=0):
        result = subprocess.run(
            [sys.executable, str(CLI), "--config", str(self.config), *map(str, args)],
            capture_output=True, text=True, timeout=30,
        )
        if success:
            self.assertEqual(result.returncode, status, result.stderr)
            return json.loads(result.stdout)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        return result

    def setup_watchdog(self, *args):
        self.cli("setup", "--state-dir", self.state, "--inventory-root", self.project, *args)

    def test_sample_scan_and_growth(self):
        build = self.project / ".next"
        self.setup_watchdog("--watch", self.project, "--watch", build)
        build.mkdir()
        for name in (".next-personal-preview", ".next-prod-previous", ".not-a-build"):
            (self.project / name).mkdir()
        worktree = self.project / ".worktree"
        worktree.mkdir()
        (worktree / ".git").write_text("gitdir: /some/worktrees/fixture\n")
        (self.project / "link").symlink_to(self.root, target_is_directory=True)
        sample = self.cli("sample")
        self.assertIsInstance(sample["free_bytes"], int)
        self.assertTrue(build.exists())
        self.assertFalse((self.state / "runs.jsonl").exists())
        (build / "out").write_bytes(b"x" * 131072)
        scan = self.cli("scan")
        candidates = {row["path"]: row["category"] for row in scan["candidates"]}
        self.assertEqual(candidates[str(build)], "build")
        self.assertEqual(candidates[str(self.project / ".next-personal-preview")], "build")
        self.assertEqual(candidates[str(self.project / ".next-prod-previous")], "build")
        self.assertNotIn(str(self.project / ".not-a-build"), candidates)
        self.assertEqual(candidates[str(worktree)], "worktree")
        report = self.cli("report")
        rates = {row["path"]: row["delta_bytes"] for row in report["growth"]}
        self.assertGreater(rates[str(self.project)], 0)
        self.assertGreater(rates[str(build)], 0)
        self.assertEqual(sum(row["path"] == str(build) for row in report["growth"]), 1)
        self.assertEqual(self.cli("scan", "--deep")["mode"], "deep")

    def test_run_rechecks_approval_age_open_handles_and_symlinks(self):
        self.setup_watchdog("--min-free-gb", 0)
        approved = self.project / ".build"
        candidate_only = self.project / ".next"
        approved.mkdir()
        candidate_only.mkdir()
        artifact = approved / "out"
        artifact.write_text("generated")
        self.cli("approve", approved, "build", "--age-hours", 24)
        self.assertEqual(self.cli("run")["targets"][0]["status"], "recent")
        self.cli("approve", approved, "build", "--age-hours", 0)
        with artifact.open():
            self.assertEqual(self.cli("run")["targets"][0]["status"], "in_use")
        link = approved / "other"
        link.symlink_to(candidate_only, target_is_directory=True)
        self.assertEqual(self.cli("run")["targets"][0]["status"], "unsafe")
        link.unlink()
        run = self.cli("run")
        self.assertEqual(run["targets"][0]["status"], "deleted")
        self.assertFalse(approved.exists())
        self.assertTrue(candidate_only.exists())
        self.assertIsInstance(run["free_after_bytes"], int)
        receipt = self.state / "receipts.jsonl"
        self.assertEqual([json.loads(line)["status"] for line in receipt.read_text().splitlines()],
                         ["recent", "in_use", "unsafe", "started", "deleted"])
        self.cli("approve", self.root, "build", success=False)

    def test_review_only_worktree_even_if_approved_path_is_reused(self):
        self.setup_watchdog()
        build = self.project / ".build"
        build.mkdir()
        self.cli("approve", build, "build", "--age-hours", 0)
        (build / ".git").mkdir()
        self.assertEqual(self.cli("run")["targets"][0]["status"], "unsafe")
        self.assertTrue((build / ".git").is_dir())

    def test_fails_closed_for_unicode_alias_of_protected_path(self):
        self.setup_watchdog()
        locked = self.project / "Caf\u00e9"
        locked.mkdir()
        (locked / ".build").mkdir()
        alias = self.project / "Cafe\u0301" / ".build"
        config = json.loads(self.config.read_text())
        config["protected_paths"] = [str(locked)]
        self.config.write_text(json.dumps(config))
        result = self.cli("approve", alias, "build", success=False)
        self.assertIn("protected path", result.stderr)

    def test_removal_refuses_a_parent_renamed_after_open(self):
        self.setup_watchdog()
        build = self.project / ".build"
        build.mkdir()
        (build / "out").write_text("generated")
        _, config = watchdog.read_config(self.config)
        tree, _ = watchdog.inspect_target(build, config)
        moved = self.root / "moved"
        real_stat = os.stat

        def move_on_first_target_stat(name, *args, **kwargs):
            if name == build.name and not moved.exists():
                self.project.rename(moved)
            return real_stat(name, *args, **kwargs)

        removed = []
        with patch.object(watchdog.os, "stat", side_effect=move_on_first_target_stat):
            with self.assertRaises((watchdog.Unsafe, FileNotFoundError)):
                watchdog.remove_verified(build, tree.entries, removed)
        self.assertEqual(removed, [])
        self.assertTrue((moved / build.name / "out").is_file())

    def test_run_refuses_approved_target_after_parent_becomes_shared(self):
        self.setup_watchdog("--min-free-gb", 0)
        build = self.project / ".build"
        build.mkdir()
        artifact = build / "output"
        artifact.write_text("generated")
        self.cli("approve", build, "build", "--age-hours", 0)
        self.project.chmod(0o777)
        target = self.cli("run")["targets"][0]
        self.assertEqual(target["status"], "unsafe")
        self.assertIn("unsafe writable", target["reason"])
        self.assertTrue(artifact.exists())

    def test_hooks_are_independent_and_run_at_most_once_per_incident(self):
        self.setup_watchdog("--min-free-gb", 999999)
        hooks = self.root / "hook.py"
        events = self.root / "events"
        hooks.write_text(
            "import json, pathlib, sys\n"
            "assert sys.argv[3] == '; literal'\n"
            "payload = json.load(sys.stdin)\n"
            "assert pathlib.Path(payload['incident_path']).is_file()\n"
            "with open(sys.argv[1], 'a') as f: f.write(sys.argv[2] + '\\n')\n"
            "sys.exit(sys.argv[2] == 'investigator')\n"
        )
        config = json.loads(self.config.read_text())
        for kind in ("investigator", "notify"):
            config[kind + "_command"] = [sys.executable, str(hooks), str(events), kind, "; literal"]
        self.config.write_text(json.dumps(config))
        self.cli("sample")
        self.assertFalse(events.exists())
        first = self.cli("run", status=2)["incident"]
        self.assertEqual(first["hooks"]["investigator"]["status"], "failed")
        self.assertEqual(first["hooks"]["notify"]["status"], "succeeded")
        self.assertEqual(self.cli("run")["incident"]["id"], first["id"])
        self.assertEqual(events.read_text().splitlines(), ["investigator", "notify"])
        config["min_free_gb"] = 0
        self.config.write_text(json.dumps(config))
        self.assertIsNone(self.cli("run")["incident"])
        config["min_free_gb"] = 999999
        self.config.write_text(json.dumps(config))
        self.assertNotEqual(self.cli("run", status=2)["incident"]["id"], first["id"])


    def test_scheduled_run_captures_findings_and_expires_reports_only(self):
        self.setup_watchdog("--min-free-gb", 999999, "--report-retention-days", 3)
        hooks = self.root / "hook.py"
        hooks.write_text(
            "import json, pathlib, sys\n"
            "payload = json.load(sys.stdin)\n"
            "assert pathlib.Path(payload['samples_path']).is_file()\n"
            "if sys.argv[1] == 'investigate':\n"
            "    print(json.dumps({'summary': 'No qualifying cleanup', 'session_id': 'fixture'}))\n"
            "else:\n"
            "    report = json.loads(pathlib.Path(payload['incident_path']).read_text())\n"
            "    assert payload['evidence'] == report['evidence']\n"
            "    assert report['evidence']['session_id'] == 'fixture'\n"
        )
        config = json.loads(self.config.read_text())
        config["investigator_command"] = [sys.executable, str(hooks), "investigate"]
        config["notify_command"] = [sys.executable, str(hooks), "notify"]
        self.config.write_text(json.dumps(config))
        build = self.project / ".build"
        build.mkdir()
        first = self.cli("run")
        report = Path(first["incident"]["incident_path"])
        details = json.loads(report.read_text())
        self.assertEqual(details["evidence"]["summary"], "No qualifying cleanup")
        self.assertEqual(self.cli("report")["incident"]["incident_path"], str(report))
        self.assertEqual(first["incident"]["hooks"]["notify"]["status"], "succeeded")
        self.assertEqual(details["candidates"][0]["path"], str(build))
        aged = (datetime.now(timezone.utc) - timedelta(days=4)).isoformat()
        details["opened_at"] = aged
        report.write_text(json.dumps(details))
        unrelated_id = "a" * 32
        unrelated = self.state / ("incident-" + unrelated_id + ".json")
        unrelated.write_text(json.dumps({"version": 1, "id": unrelated_id, "opened_at": aged}))
        old_id = first["incident"]["id"]
        next_run = self.cli("run")
        self.assertEqual(next_run["incident"]["id"], old_id)
        self.assertIsNone(next_run["incident"]["incident_path"])
        self.assertTrue(next_run["incident"]["report_expired"])
        self.assertFalse(report.exists())
        self.assertIsNone(self.cli("report")["incident"]["incident_path"])
        self.assertTrue(unrelated.is_file())
        self.assertEqual(len((self.state / "samples.jsonl").read_text().splitlines()), 2)
        self.assertTrue((self.state / "runs.jsonl").is_file())
        self.assertNotIn("evidence", json.loads((self.state / "incident.json").read_text()))
        config["min_free_gb"] = 0
        self.config.write_text(json.dumps(config))
        self.assertIsNone(self.cli("run")["incident"])
        self.assertFalse(report.exists())

    def test_growth_omits_shared_link_candidates_and_recovers_an_interrupted_log(self):
        self.setup_watchdog()
        first = self.project / ".next"
        second = self.project / ".build"
        first.mkdir()
        item = first / "out"
        item.write_bytes(b"x" * 131072)
        self.cli("scan")
        ledger = self.state / "samples.jsonl"
        with ledger.open("ab") as handle:
            handle.write(b'{"version":1,')
        self.assertEqual(self.cli("report")["history_errors"]["samples"], 1)
        second.mkdir()
        os.link(item, second / "copy")
        scan = self.cli("scan")
        self.assertTrue(all(row["partial"] for row in scan["candidates"]))
        report = self.cli("report")
        self.assertEqual(report["history_errors"]["samples"], 1)
        self.assertNotIn(str(first), {row["path"] for row in report["growth"]})

    def test_watch_budget_is_independent_and_partial_cleanup_defers_incident(self):
        watched = self.project / "watch"
        watched.mkdir()
        for index in range(10):
            (watched / str(index)).touch()
        self.setup_watchdog("--watch", watched, "--min-free-gb", 999999)
        _, config = watchdog.read_config(self.config)
        self.state.mkdir()
        with patch.dict(watchdog.BUDGETS, {"bounded": (2, 14)}):
            sampled = watchdog.scan(config)
        measurements = {row["path"]: row for row in sampled["roots"]}
        self.assertTrue(measurements[str(self.project)]["partial"])
        self.assertFalse(measurements[str(watched)]["partial"])

        build = self.project / ".build"
        build.mkdir()
        (build / "out").write_text("generated")
        self.cli("approve", build, "build", "--age-hours", 0)
        _, config = watchdog.read_config(self.config)

        with patch.object(watchdog, "free_bytes", side_effect=OSError("fixture measurement failure")):
            unmeasured = watchdog.run_cleanup(config)
        self.assertEqual(unmeasured["incident_deferred"], "initial_scan_failed")
        self.assertEqual(self.cli("report")["latest_run"]["status"], "attention")
        self.assertTrue((build / "out").exists())

        def simulate_partial(path, entries, removed):
            file = path / "out"
            file.unlink()
            removed.append(file)
            raise OSError("fixture interruption")

        with patch.object(watchdog, "activity", return_value=None), patch.object(
            watchdog, "remove_verified", side_effect=simulate_partial
        ):
            run = watchdog.run_cleanup(config)
        self.assertTrue(build.is_dir())
        self.assertEqual(run["status"], "attention")
        self.assertEqual(run["targets"][0]["status"], "partial")
        self.assertEqual(run["incident_deferred"], "partial_cleanup")
        self.assertFalse((self.state / "incident.json").exists())
        stored = self.cli("report")["latest_run"]
        self.assertEqual(stored["id"], run["id"])
        self.assertEqual(stored["incident_deferred"], "partial_cleanup")

    def test_config_permissions_and_symlinks_fail_closed(self):
        self.setup_watchdog()
        self.config.chmod(0o662)
        self.assertIn("locally owned", self.cli("run", success=False).stderr)
        self.config.chmod(0o600)
        self.project.chmod(0o777)
        old_config = self.config
        self.config = self.project / "config.json"
        self.config.write_bytes(old_config.read_bytes())
        self.config.chmod(0o600)
        self.assertIn("unsafe writable", self.cli("sample", success=False).stderr)
        self.assertFalse(self.state.exists())
        self.config = self.root / "config-link.json"
        self.config.symlink_to(old_config)
        self.cli("sample", success=False)
        self.cli("setup", success=False)
        self.assertFalse(self.state.exists())
        self.config = old_config
        self.cli("sample")

    def test_report_exposes_recent_deletion_if_completion_receipt_is_missing(self):
        self.setup_watchdog()
        self.cli("sample")
        receipt = self.state / "receipts.jsonl"
        row = {"run_id": "c" * 32, "path": str(self.project / ".build"), "status": "started"}
        watchdog.append_json(receipt, row)
        self.assertEqual(self.cli("report")["interrupted_cleanup"], [{**row, "status": "unknown"}])
        watchdog.append_json(receipt, {**row, "status": "deleted"})
        self.assertEqual(self.cli("report")["interrupted_cleanup"], [])
        build = self.project / ".build"
        build.mkdir()
        self.cli("approve", build, "build", "--age-hours", 0)
        _, config = watchdog.read_config(self.config)
        with patch.object(watchdog, "clean_target", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                watchdog.run_cleanup(config)
        self.assertEqual(self.cli("report")["latest_run"]["status"], "attention")

    def test_hook_added_after_open_uses_this_runs_receipt(self):
        self.setup_watchdog("--min-free-gb", 999999)
        opening = self.cli("run")
        raw = json.loads(self.config.read_text())
        raw["investigator_command"] = [sys.executable, "-c",
            "import json, pathlib, sys; payload = json.load(sys.stdin); "
            "latest = json.loads(pathlib.Path(payload['runs_path']).read_text().splitlines()[-1]); "
            "assert latest['id'] == payload['run_id']"]
        self.config.write_text(json.dumps(raw))
        current = self.cli("run")
        self.assertEqual(opening["incident"]["id"], current["incident"]["id"])
        self.assertEqual(current["incident"]["hooks"]["investigator"],
                         {"run_id": current["id"], "status": "succeeded", "returncode": 0})
        artifact = Path(current["incident"]["incident_path"])
        self.assertEqual(json.loads(artifact.read_text())["run_id"], opening["id"])

    def test_malformed_investigator_output_is_a_scheduler_failure(self):
        self.setup_watchdog("--min-free-gb", 999999)
        config = json.loads(self.config.read_text())
        config["investigator_command"] = [sys.executable, "-c", "print('not JSON')"]
        config["notify_command"] = [sys.executable, "-c", "import sys; sys.stdin.read()"]
        self.config.write_text(json.dumps(config))
        proc = subprocess.run([sys.executable, str(CLI), "--config", str(self.config), "run"],
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("need attention", proc.stderr)
        self.assertNotIn(str(self.root), proc.stderr)
        run = json.loads(proc.stdout)
        self.assertEqual(run["incident"]["hooks"]["investigator"]["status"], "failed")
        self.assertEqual(run["incident"]["hooks"]["notify"]["status"], "succeeded")
        self.assertEqual(self.cli("report")["latest_run"]["status"], "attention")
        self.assertEqual(self.cli("run")["incident"]["id"], run["incident"]["id"])


if __name__ == "__main__":
    unittest.main()
