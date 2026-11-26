import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest


CHECKOUT = Path(__file__).resolve().parent


class ScheduleTest(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name).resolve()

    def generate(self, config, cadence, *, use_env=False):
        config.write_text(json.dumps({
            "version": 1,
            "state_dir": str(self.root / "state"),
            "cadence_hours": cadence,
            "inventory_roots": [],
            "min_free_gb": 0,
        }))
        env_config = config if use_env else self.root / "unused.json"
        return subprocess.run(
            [sys.executable, str(CHECKOUT / "schedule.py"),
             *([] if use_env else ["--config", str(config)])],
            cwd=self.root, env=os.environ | {"DISK_WATCHDOG_CONFIG": str(env_config)},
            capture_output=True, text=True, timeout=10,
        )

    def test_prints_crontab_entry_and_runs_with_quoted_config_path(self):
        config = self.root / "config space ' $(dummy) \\\\%.json"
        result = self.generate(config, 4, use_env=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        expected_path = rf"'{self.root}/config space '" + '''"'"''' + r"' $(dummy) \''\''\%.json'"
        self.assertEqual(result.stdout, (
            f"0 */4 * * * {shlex.quote(sys.executable)} "
            f"{shlex.quote(str(CHECKOUT / 'watchdog.py'))} --config {expected_path} run >/dev/null\n"
        ))
        self.assertFalse((self.root / "state").exists(), "printing must not run the watchdog")

        # macOS cron unescapes both \% and \\ before passing the command to sh.
        cron_command = result.stdout.rstrip("\n").split(maxsplit=5)[5]
        command, *stdin = re.split(r"(?<!\\)%", cron_command, maxsplit=1)
        self.assertFalse(stdin, "the full command must precede any cron stdin")
        command = re.sub(r"\\([\\%])", r"\1", command)
        run = subprocess.run(["/bin/sh", "-c", command], cwd=self.root,
                             env={"PATH": "/usr/bin:/bin"}, capture_output=True,
                             text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout, "")
        receipt = self.root / "state" / "runs.jsonl"
        self.assertEqual(json.loads(receipt.read_text())["status"], "ok")

    def test_accepts_only_exact_cadences_representable_by_one_entry(self):
        config = self.root / "config.json"
        for cadence, fields in (
            (1 / 60, "* * * * *"), (1 / 3, "*/20 * * * *"),
            (0.25, "*/15 * * * *"), (1, "0 * * * *"),
            (6, "0 */6 * * *"), (24, "0 0 * * *"),
            (0.01, None), (0.15, None), (1.5, None), (5, None), (48, None),
        ):
            with self.subTest(cadence_hours=cadence):
                result = self.generate(config, cadence)
                if fields:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertTrue(result.stdout.startswith(fields + " "), result.stdout)
                else:
                    self.assertNotEqual(result.returncode, 0, result.stdout)
                    self.assertEqual(result.stdout, "")
                    self.assertIn("cadence_hours", result.stderr)

    def test_rejects_paths_that_would_break_the_crontab_entry(self):
        long_dir = self.root / ("%" * 240)
        long_dir.mkdir()
        for config, error in (
            (self.root / "config\nsecond line.json", "line break"),
            (long_dir / ("%" * 240), "999 bytes"),
        ):
            with self.subTest(error=error):
                result = self.generate(config, 4)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertEqual(result.stdout, "")
                self.assertIn(error, result.stderr)


if __name__ == "__main__":
    unittest.main()
