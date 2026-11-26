import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from adapters import invoke


ADAPTERS = Path(__file__).with_name("adapters.py")
FIXTURE = """\
import json
from pathlib import Path
import stat
import sys

args = sys.argv[1:]
assert not stat.S_IMODE(Path.cwd().stat().st_mode) & 0o077, 'provider cwd is private'
assert Path.cwd() != Path(sys.argv[0]).parent, 'provider cwd is isolated from incident files'
prompt, data = sys.stdin.read().split('Evidence JSON:\\n')
assert 'Do not use tools' in prompt
assert 'SECRET' not in data
payload = json.loads(data)
assert payload['free_after_bytes'] == 1_000_000_000, payload
assert payload['cleanup']['deleted_allocated_bytes'] == 2_000_000_000, payload
assert payload['free_history'][0]['free_bytes'] == 500_000_000, payload
assert payload['largest_candidates'][0]['allocated_bytes'] == 90_000_000, payload
result = {'summary': 'Inspect the largest build candidates.'}
if args[0] == '-a':
    assert args[:3] == ['-a', 'never', 'exec'], args
    assert args[args.index('--sandbox') + 1] == 'read-only', args
    assert '--ignore-user-config' in args and '--ephemeral' in args, args
    assert args[-1] == '-', args
    result_path = Path(args[args.index('--output-last-message') + 1])
    result_path.write_text(json.dumps(result))
    print('provider progress')
else:
    assert args[args.index('--tools') + 1] == '', args
    assert args[args.index('--permission-mode') + 1] == 'plan', args
    assert '--safe-mode' in args and '--strict-mcp-config' in args, args
    json.loads(args[args.index('--json-schema') + 1])
    print(json.dumps({'is_error': False, 'structured_output': result}))
"""


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.state = Path(self.directory.name).resolve()
        self.payload = {
            "version": 1,
            "id": "a" * 32,
            "run_id": "b" * 32,
            "incident_path": str(self.state / "SECRET.json"),
            "free_before_bytes": 500_000_000,
            "free_after_bytes": 1_000_000_000,
            "min_free_bytes": 3_000_000_000,
        }

    def write_row(self, filename, row):
        (self.state / filename).write_text(json.dumps(row) + "\n", encoding="utf-8")

    def invoke(self, provider, fixture, payload=None):
        executable = self.state / "fixture"
        executable.write_text(f"#!{sys.executable}\n" + fixture, encoding="utf-8")
        executable.chmod(0o700)
        return subprocess.run(
            [sys.executable, str(ADAPTERS), provider, "--executable", str(executable)],
            cwd=self.state, input=json.dumps(payload or self.payload), capture_output=True,
            encoding="utf-8", timeout=10,
        )

    def test_investigators_return_advice_from_bounded_numeric_evidence(self):
        self.write_row("samples.jsonl", {
            "timestamp": "2026-11-26T10:00:00+00:00", "mode": "bounded",
            "free_bytes": 500_000_000, "roots": [], "partial": False,
            "candidates": [{"path": "/SECRET", "category": "build", "partial": False,
                            "allocated_bytes": 90_000_000}],
        })
        self.write_row("runs.jsonl", {
            "id": self.payload["run_id"], "deleted_allocated_bytes": 2_000_000_000,
            "targets": [{"status": "deleted", "path": "/SECRET", "reason": "SECRET"}],
        })
        for provider in ("codex", "claude"):
            with self.subTest(provider=provider):
                result = self.invoke(provider, FIXTURE)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {
                    "summary": "Inspect the largest build candidates.",
                })
                self.assertEqual(result.stderr, "")

    def test_reports_provider_failure_without_exposing_cli_output(self):
        result = self.invoke("claude", 'import sys\nprint("SECRET", file=sys.stderr)\nsys.exit(7)\n')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")
        self.assertIn("exit 7", result.stderr)
        self.assertNotIn("SECRET", result.stderr)

    def test_rejects_missing_and_oversized_provider_summary(self):
        for summary in (None, "x" * 2_001):
            with self.subTest(summary_length=len(summary or "")):
                envelope = json.dumps({"is_error": False, "structured_output": {"summary": summary}})
                result = self.invoke("claude", f"print({envelope!r})\n")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertIn("summary", result.stderr)

    def test_timeout_reaps_cli_and_its_helper_process(self):
        pids = self.state / "pids"
        code = (
            "import os, subprocess, sys, time\n"
            "from pathlib import Path\n"
            "helper = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "Path(sys.argv[1]).write_text(f'{os.getpid()} {helper.pid}')\n"
            "time.sleep(30)\n"
        )
        with self.assertRaises(subprocess.TimeoutExpired):
            invoke([sys.executable, "-c", code, str(pids)], 1)
        for pid in pids.read_text().split():
            status = subprocess.run(["ps", "-o", "stat=", "-p", pid], capture_output=True, text=True)
            self.assertTrue(not status.stdout.strip() or status.stdout.strip().startswith("Z"),
                            f"PID {pid} survived timeout: {status.stdout}")

    @unittest.skipUnless(sys.platform == "darwin", "osascript notifications are macOS only")
    def test_notification_only_passes_numeric_evidence_to_osascript(self):
        result = self.invoke("notify", """
import sys
args = sys.argv[1:]
assert 'display notification' in ' '.join(args[:-2]), args
assert args[-2:] == ['--', '1.00 GB free, below the 3.00 GB threshold. Open the local report.'], args
""")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
