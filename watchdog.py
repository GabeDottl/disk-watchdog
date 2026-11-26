#!/usr/bin/env python3
"""Measure disk usage and remove explicitly approved rebuildable directories."""

import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import fcntl
from functools import lru_cache
import hashlib
import json
import math
import os
from pathlib import Path
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import uuid


HOME = Path.home().resolve()
DEFAULT_DIR = HOME / "Library/Application Support/Disk Watchdog"
CHECKOUT = Path(__file__).resolve().parent
OPEN_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
BUILD_NAMES = {".build", ".next", ".nuxt", ".svelte-kit", ".venv", ".vite",
               "build", "dist", "node_modules", "target"}
CACHE_NAMES = {".cache", ".pytest_cache", ".mypy_cache", ".ruff_cache",
               "__pycache__", "cache", "caches", "deriveddata"}
OS_TREES = tuple(map(Path, ("/System", "/Library", "/Applications", "/usr", "/bin",
                           "/sbin", "/dev", "/private/etc", "/private/var/db")))
PRIVATE_NAMES = {".git", ".trash", ".trashes", ".ssh", ".gnupg", ".codex",
                 ".claude", ".clawsy", ".docker", ".config"}
PRIVATE_TREES = tuple(HOME / part for part in (
    "Library/Application Support", "Library/Containers", "Library/Group Containers",
    "Library/CloudStorage", "Library/Mobile Documents", "Library/Keychains",
    "Library/Mail", "Library/Messages", "Applications", "Desktop", "Documents",
    "Downloads", "Movies", "Music", "Pictures",
))
BUDGETS = {"bounded": (15_000, 14), "deep": (300_000, 64), "cleanup": (200_000, 64)}
WATCH_BUDGETS = {"bounded": (800_000, 250_000, 64), "deep": (1_200_000, 400_000, 64)}
GB = 1_000_000_000
HOOK_TIMEOUT = 180
HOOK_OUTPUT_BYTES = 32 * 1024
SUMMARY_BYTES = 8 * 1024


class Unsafe(ValueError):
    pass


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def json_line(data):
    return json.dumps(data, separators=(",", ":"), allow_nan=False) + "\n"


@lru_cache(maxsize=8192)
def normalized_part(part):
    return unicodedata.normalize("NFD", part.casefold())


def path_key(path):
    return tuple(normalized_part(part) for part in path.parts)


def under(path, root):
    # APFS can resolve canonically equivalent spellings to the same entry.
    return path_key(path)[:len(root.parts)] == path_key(root)


def absolute(value):
    path = Path(value).expanduser()
    if not path.is_absolute() or ".." in path.parts or path.anchor != "/":
        raise ValueError(f"expected an absolute path without '..': {value}")
    return path


def canonical_alias(path):
    for alias, actual in (("/tmp", "/private/tmp"), ("/var", "/private/var")):
        prefix = Path(alias)
        if prefix in (path, *path.parents) and prefix.is_symlink():
            return Path(actual) / path.relative_to(prefix)
    return path


def scope_path(value):
    return canonical_alias(absolute(value))


def protection(config, explicit_watch):
    roots = (*OS_TREES, *config["protected_paths"], config["state_dir"], config["config_path"])
    if not explicit_watch:
        roots += PRIVATE_TREES
    return tuple(path_key(root) for root in roots), {".git"} if explicit_watch else PRIVATE_NAMES


def protected(path, rules):
    roots, names = rules
    key = path_key(path)
    return any(part in names for part in key) or any(key[:len(root)] == root for root in roots)


def category(path):
    cache_roots = (HOME / "Library/Caches", HOME / ".cache")
    if any(path_key(path) == path_key(root) for root in cache_roots):
        return None
    name = path.name.casefold()
    if name in BUILD_NAMES or (name.startswith(".next-") and len(name) > len(".next-")):
        return "build"
    if name in CACHE_NAMES or any(under(path, root) for root in cache_roots):
        return "cache"
    return None


def defaults():
    return {
        "version": 1,
        "state_dir": os.environ.get("DISK_WATCHDOG_STATE_DIR", str(DEFAULT_DIR / "state")),
        "cadence_hours": 4,
        "min_free_gb": 25,
        "cache_age_hours": 168,
        "build_age_hours": 336,
        "report_retention_days": 3,
        "inventory_roots": [str(HOME / "Library/Caches"), str(HOME / "code")],
        "watch_paths": [],
        "protected_paths": [],
        "approvals": [],
        "investigator_command": [],
        "notify_command": [],
    }


def checked_number(value, name, minimum=0):
    if type(value) not in (int, float) or not math.isfinite(value) or not minimum <= value <= GB:
        raise ValueError(f"{name} must be a finite number between {minimum} and {GB}")
    return value


def read_config(path):
    path = scope_path(path)
    with open_parent(path, secure=True) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, encoding="utf-8") as handle:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o022):
            raise ValueError("config must be a locally owned, unshared regular file")
        raw = json.load(handle)
    if not isinstance(raw, dict) or type(raw.get("version")) is not int or raw["version"] != 1:
        raise ValueError("configuration must use version 1")
    options = defaults()
    unknown = raw.keys() - options.keys()
    if unknown:
        raise ValueError(f"unknown configuration keys: {', '.join(sorted(unknown))}")
    config = options | raw
    config["config_path"] = path
    config["state_dir"] = scope_path(config["state_dir"])
    if any(under(path, CHECKOUT) for path in (config["state_dir"], config["config_path"])):
        raise ValueError("configuration and state must be outside this checkout")
    for key in ("cadence_hours", "min_free_gb", "cache_age_hours", "build_age_hours", "report_retention_days"):
        checked_number(config[key], key, 0.001 if key in ("cadence_hours", "report_retention_days") else 0)
    for key in ("inventory_roots", "watch_paths", "protected_paths"):
        values = config[key]
        if not isinstance(values, list) or len(values) > 32:
            raise ValueError(f"{key} must be a list of at most 32 paths")
        normalized = [scope_path(value) for value in values]
        if key == "protected_paths":
            normalized.extend([path.resolve() for path in normalized])
        config[key] = list(dict.fromkeys(normalized))
    for key in ("investigator_command", "notify_command"):
        argv = config[key]
        if not isinstance(argv, list) or any(
            not isinstance(arg, str) or "\x00" in arg for arg in argv
        ) or (argv and not Path(argv[0]).is_absolute()):
            raise ValueError(f"{key} must be an argv array with an absolute executable path")
    rows = config["approvals"]
    if not isinstance(rows, list) or len(rows) > 128:
        raise ValueError("approvals must be a list of at most 128 entries")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"path", "category", "age_hours", "approved_at"}:
            raise ValueError("invalid approval entry")
        target = path_key(scope_path(row["path"]))
        if target in seen or row["category"] not in ("cache", "build"):
            raise ValueError("duplicate approval path or unknown approval category")
        if row["age_hours"] is not None:
            checked_number(row["age_hours"], "approval age_hours")
        if not isinstance(row["approved_at"], str) or not row["approved_at"]:
            raise ValueError("approval timestamp is required")
        seen.add(target)
    return raw, config


def write_json(path, data):
    with open_parent(path, secure=True) as parent:
        name = ".watchdog-" + uuid.uuid4().hex
        fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600,
                     dir_fd=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(json_line(data))
                handle.flush()
                os.fsync(fd)
            os.replace(name, path.name, src_dir_fd=parent, dst_dir_fd=parent)
        finally:
            try:
                os.unlink(name, dir_fd=parent)
            except FileNotFoundError:
                pass


def append_json(path, data):
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_APPEND | os.O_CREAT | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as handle:
        info = os.fstat(handle.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o022):
            raise ValueError(f"state file must be a locally owned, unshared regular file: {path}")
        if info.st_size and os.pread(fd, 1, info.st_size - 1) != b"\n":
            handle.write("\n")
        handle.write(json_line(data))
        handle.flush()
        os.fsync(handle.fileno())


@contextmanager
def state_lock(state):
    with open_parent(state / "lock", secure=True, create=True) as parent:
        info = os.fstat(parent)
        if info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError("state directory must be owned by the current user and private to write")
        fd = os.open("lock", os.O_RDWR | os.O_NOFOLLOW | os.O_CREAT | os.O_NONBLOCK,
                     0o600, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.geteuid() or info.st_mode & 0o022):
                raise ValueError("state lock must be a locally owned, unshared regular file")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError("another watchdog command holds the state lock") from None
            yield
        finally:
            os.close(fd)


@contextmanager
def open_parent(path, chain=None, *, secure=False, create=False):
    with ExitStack() as stack:
        fd = os.open("/", OPEN_DIR)
        stack.callback(os.close, fd)
        for index, part in enumerate(path.parts[1:-1], 1):
            info = os.fstat(fd) if secure else None
            if secure and (info.st_uid not in (0, os.geteuid())
                           or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
                raise Unsafe(f"unsafe writable or foreign-owned parent: {Path(*path.parts[:index])}")
            try:
                child = os.open(part, OPEN_DIR, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                child = os.open(part, OPEN_DIR, dir_fd=fd)
            stack.callback(os.close, child)
            if secure and info.st_mode & 0o022 and os.fstat(child).st_uid != os.geteuid():
                raise Unsafe("a shared sticky directory must lead to a locally owned directory")
            if chain is not None:
                chain.append((fd, part, identity(os.fstat(child))))
            fd = child
        if secure:
            info = os.fstat(fd)
            if (info.st_uid not in (0, os.geteuid())
                    or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
                raise Unsafe(f"unsafe writable or foreign-owned parent: {path.parent}")
        yield fd


def identity(info):
    return info.st_dev, info.st_ino


def fingerprint(info):
    return (*identity(info), info.st_mode, info.st_uid, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns, getattr(info, "st_flags", 0))


class Tree:
    def __init__(self, config, mode, explicit_watch=False):
        self.rules = protection(config, explicit_watch)
        self.remaining, self.depth = BUDGETS[mode]
        self.entries = {} if mode == "cleanup" else None
        self.seen_links = set()
        self.hardlink_count = 0
        self.candidates = []
        self.excluded = 0
        self.newest = 0
        self.top_complete = True
        self.measured_root = False
        self.device = None
        self.limits = set()

    def reject(self, message):
        if self.entries is not None:
            raise Unsafe(message)
        self.excluded += 1

    def measure(self, fd, name, path, device, depth, info=None):
        if self.remaining <= 0 or depth > self.depth:
            self.reject("tree exceeds inspection limits")
            self.limits.add("entry_budget" if self.remaining <= 0 else "depth_limit")
            return 0, False
        self.remaining -= 1
        if protected(path, self.rules):
            self.reject("contains a protected path")
            return 0, True
        try:
            if info is None:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            return self.entry(fd, name, path, device, depth, info)
        except OSError as error:
            self.reject(f"cannot inspect {path}: {error.strerror}")
            self.limits.add("inspection_error")
            return 0, False

    def entry(self, fd, name, path, device, depth, info):
        mode = info.st_mode
        if info.st_dev != device or stat.S_ISLNK(mode):
            self.reject("contains a mount or symlink")
            return 0, True
        if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
            self.reject("contains a special file")
            return 0, True
        if depth == 0:
            self.measured_root = True
            self.device = device
        if self.entries is not None:
            if (info.st_uid != os.geteuid() or mode & 0o022
                    or (stat.S_ISREG(mode) and info.st_nlink != 1)):
                raise Unsafe("contains shared, writable-by-others, or foreign-owned entries")
            self.entries[path] = fingerprint(info)
            self.newest = max(self.newest, info.st_mtime_ns, info.st_ctime_ns)
        size = info.st_blocks * 512
        if stat.S_ISREG(mode):
            if info.st_nlink > 1:
                self.hardlink_count += 1
                key = identity(info)
                if key in self.seen_links:
                    return 0, True
                self.seen_links.add(key)
            return size, True
        child = os.open(name, OPEN_DIR, dir_fd=fd)
        try:
            if fingerprint(os.fstat(child)) != fingerprint(info):
                self.reject("directory changed during inspection")
                self.limits.add("changed_during_scan")
                return 0, False
            complete = True
            hardlinks_before = self.hardlink_count
            marker = category(path)
            if self.entries is None:
                try:
                    git = os.stat(".git", dir_fd=child, follow_symlinks=False)
                    if stat.S_ISREG(git.st_mode):
                        marker = "worktree"
                    elif stat.S_ISDIR(git.st_mode):
                        marker = None
                except FileNotFoundError:
                    pass
            with os.scandir(child) as iterator:
                for item in iterator:
                    if self.remaining <= 0 or depth >= self.depth:
                        self.reject("tree exceeds inspection limits")
                        self.limits.add("entry_budget" if self.remaining <= 0 else "depth_limit")
                        complete = False
                        break
                    amount, covered = self.measure(child, item.name, path / item.name,
                                                   device, depth + 1)
                    size += amount
                    complete = covered and complete
            if fingerprint(os.fstat(child)) != fingerprint(info):
                self.reject("directory changed during inspection")
                self.limits.add("changed_during_scan")
                complete = False
            if marker and self.entries is None:
                shared = self.hardlink_count != hardlinks_before
                self.candidates.append({"path": str(path), "category": marker,
                                        "allocated_bytes": size, "partial": not complete or shared,
                                        "hardlink_attribution": "shared" if shared else None,
                                        "device": device})
            return size, complete
        finally:
            os.close(child)

    def inventory(self, path):
        if protected(path, self.rules):
            return {"path": str(path), "allocated_bytes": None, "partial": True,
                    "excluded": 1, "error": "protected path"}
        try:
            with open_parent(path) as parent:
                info = os.stat(path.name or ".", dir_fd=parent, follow_symlinks=False)
                size, complete = self.measure(parent, path.name or ".", path, info.st_dev, 0, info)
        except OSError as error:
            return {"path": str(path), "allocated_bytes": None, "partial": True,
                    "excluded": self.excluded, "error": error.strerror}
        return {"path": str(path), "allocated_bytes": size if self.measured_root else None,
                "partial": not complete or not self.measured_root, "excluded": self.excluded,
                "device": self.device, "limits": sorted(self.limits)}


def free_bytes(config):
    return shutil.disk_usage(config["state_dir"]).free


def scan(config, deep=False):
    mode = "deep" if deep else "bounded"
    roots, candidates = [], {}
    scopes = dict.fromkeys([*config["inventory_roots"], *config["watch_paths"]])
    watches = set(config["watch_paths"])
    discovery_count = sum(path not in watches for path in scopes)
    allowance = BUDGETS[mode][0] // max(discovery_count, 1)
    watch_total, watch_max, watch_depth = WATCH_BUDGETS[mode]
    watch_allowance = min(watch_max, watch_total // max(len(watches), 1))
    for path in scopes:
        watch = path in watches
        tree = Tree(config, mode, explicit_watch=watch)
        tree.remaining = watch_allowance if watch else allowance
        if watch:
            tree.depth = watch_depth
        row = tree.inventory(path)
        row["watch"] = watch
        row["visited_entries"] = (watch_allowance if watch else allowance) - tree.remaining
        roots.append(row)
        for entry in tree.candidates:
            old = candidates.get(entry["path"])
            if old is None or (old["partial"] and not entry["partial"]):
                candidates[entry["path"]] = entry
    ranked = sorted(candidates.values(), key=lambda row: (-row["allocated_bytes"], row["path"]))
    policy_fields = {
        key: [str(path) for path in config[key]]
        for key in ("protected_paths", "inventory_roots", "watch_paths")
    }
    policy_fields.update(state_dir=str(config["state_dir"]), config_path=str(config["config_path"]))
    policy = hashlib.sha256(json_line(policy_fields).encode("ascii")).hexdigest()
    sample = {
        "inventory_policy": policy,
        "version": 1, "timestamp": timestamp(), "mode": mode, "free_bytes": free_bytes(config),
        "min_free_bytes": int(config["min_free_gb"] * GB), "roots": roots,
        "partial": any(row["partial"] for row in roots), "candidates": ranked[:100],
        "candidate_count": len(ranked),
    }
    append_json(config["state_dir"] / "samples.jsonl", sample)
    return sample


def validate_target(path, requested, config):
    if (protected(path, protection(config, False))
            or any(under(root, path) for root in (
                HOME, CHECKOUT, config["state_dir"], config["config_path"],
                *config["protected_paths"],
            ))):
        raise Unsafe("protected path or ancestor of a protected location")
    if category(path) != requested:
        raise Unsafe(f"path is outside the recognized {requested} directories")
    if any(char in str(path) for char in ("\n", "\r")):
        raise Unsafe("approval paths cannot contain line breaks")


def inspect_target(path, config):
    with open_parent(path, secure=True) as parent:
        info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or info.st_dev != os.fstat(parent).st_dev:
            raise Unsafe("target must be a directory on its parent's filesystem")
        tree = Tree(config, "cleanup")
        size, _ = tree.measure(parent, path.name, path, info.st_dev, 0, info)
    return tree, size


def activity(path):
    lsof = next((command for command in ("/usr/sbin/lsof", "/usr/bin/lsof")
                 if Path(command).is_file()), None)
    if lsof is None:
        raise Unsafe("lsof unavailable")
    names = [str(path)]
    if sys.platform == "darwin":
        names.append("/System/Volumes/Data" + str(path))
        for part in ("/tmp", "/var"):
            prefix = "/private" + part
            if str(path).startswith(prefix + "/"):
                names.append(str(path)[len("/private"):])
    try:
        processes = subprocess.run(["/bin/ps", "-axww", "-o", "pid=", "-o", "command="],
                                   capture_output=True, timeout=10)
        if processes.returncode or processes.stderr:
            raise Unsafe("process command check failed")
        for row in processes.stdout.splitlines():
            pid, _, command = row.strip().partition(b" ")
            if pid != str(os.getpid()).encode() and any(
                os.fsencode(name).lower() in command.lower() for name in names
            ):
                return "process command references target"
        handles = subprocess.run([lsof, "-nP", "-Fp", "+D", str(path)],
                                 capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Unsafe(f"activity check unavailable: {error}") from error
    if handles.stderr or handles.returncode not in (0, 1):
        raise Unsafe("open-handle check failed")
    if handles.stdout:
        return "open file or working directory found by lsof"
    if handles.returncode != 1:
        raise Unsafe("unexpected open-handle check result")
    return None


def remove_verified(path, entries, removed):
    children = {}
    for entry in entries:
        if entry != path:
            children.setdefault(entry.parent, []).append(entry)

    def remove(fd, entry, ancestors):
        expected = entries[entry]
        info = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
        if fingerprint(info) != expected:
            raise Unsafe(f"entry changed before removal: {entry}")
        if stat.S_ISDIR(info.st_mode):
            child = os.open(entry.name, OPEN_DIR, dir_fd=fd)
            try:
                if fingerprint(os.fstat(child)) != expected:
                    raise Unsafe(f"directory changed before removal: {entry}")
                chain = [*ancestors, (fd, entry.name, identity(info))]
                for item in children.get(entry, ()):
                    remove(child, item, chain)
            finally:
                os.close(child)
        # Ensure every still-open parent is still reachable under the approved path.
        for ancestor_fd, name, expected_identity in ancestors:
            if identity(os.stat(name, dir_fd=ancestor_fd, follow_symlinks=False)) != expected_identity:
                raise Unsafe("approved directory moved during removal")
        current = os.stat(entry.name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            if identity(current) != identity(info):
                raise Unsafe(f"directory replaced before removal: {entry}")
            os.rmdir(entry.name, dir_fd=fd)
        else:
            if fingerprint(current) != expected:
                raise Unsafe(f"file changed before removal: {entry}")
            os.unlink(entry.name, dir_fd=fd)
        removed.append(entry)

    ancestors = []
    with open_parent(path, ancestors, secure=True) as parent:
        remove(parent, path, ancestors)


def clean_target(approval, config, run_id):
    path = scope_path(approval["path"])
    age = approval["age_hours"]
    if age is None:
        age = config[approval["category"] + "_age_hours"]
    row = {"run_id": run_id, **approval, "path": str(path), "effective_age_hours": age,
           "allocated_bytes": None, "removed_entries": 0}
    removed = []
    receipt = config["state_dir"] / "receipts.jsonl"
    try:
        validate_target(path, approval["category"], config)
        tree, row["allocated_bytes"] = inspect_target(path, config)
        row["latest_change_ns"] = tree.newest
        if tree.newest > time.time_ns() - age * 3_600_000_000_000:
            row["status"] = "recent"
        else:
            problem = activity(path)
            if problem:
                row.update(status="in_use", reason=problem)
            else:
                rechecked, _ = inspect_target(path, config)
                if tree.entries != rechecked.entries:
                    raise Unsafe("tree changed during activity checks")
                row["activity_check"] = "clear"
                append_json(receipt, {**row, "status": "started", "timestamp": timestamp()})
                remove_verified(path, tree.entries, removed)
                row.update(status="deleted", removed_entries=len(removed))
    except FileNotFoundError as error:
        status = "missing" if row["allocated_bytes"] is None else "unsafe"
        row.update(status="partial" if removed else status,
                   removed_entries=len(removed), reason=str(error))
    except (OSError, Unsafe) as error:
        row.update(status="partial" if removed else "unsafe",
                   removed_entries=len(removed), reason=str(error))
    append_json(receipt, {**row, "timestamp": timestamp()})
    return row


def read_json_if_present(path):
    try:
        with path.open(encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return None


def valid_id(value):
    return (isinstance(value, str) and len(value) == 32
            and all(char in "0123456789abcdef" for char in value))


def expire_reports(config):
    state = config["state_dir"]
    cutoff = time.time() - config["report_retention_days"] * 86400
    expired = 0
    for path in state.glob("incident-*.json"):
        incident_id = path.stem.removeprefix("incident-")
        if not valid_id(incident_id):
            continue
        try:
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_uid != os.geteuid() or info.st_size > 128 * 1024):
                continue
            report = read_json_if_present(path)
            if (not isinstance(report, dict) or report.get("version") != 1
                    or report.get("kind") != "disk-watchdog-incident" or report.get("id") != incident_id
                    or report.get("incident_path") != str(path) or not valid_id(report.get("run_id"))):
                continue
            opened = datetime.fromisoformat(report["opened_at"])
            if opened.tzinfo is None or opened.timestamp() > cutoff:
                continue
            if fingerprint(path.lstat()) == fingerprint(info):
                path.unlink()
                expired += 1
        except (FileNotFoundError, KeyError, ValueError, TypeError, OverflowError):
            continue
    return expired


def invoke_hook(argv, payload, state, investigator):
    deadline = time.monotonic() + HOOK_TIMEOUT
    encoded = json_line(payload).encode("ascii")
    if len(encoded) > 64 * 1024:
        raise ValueError("hook input exceeded 64 KiB")
    with tempfile.TemporaryFile() as argument:
        argument.write(encoded)
        argument.seek(0)
        with subprocess.Popen(
            argv, stdin=argument, stdout=subprocess.PIPE if investigator else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, cwd=state, start_new_session=True,
        ) as process:
            try:
                result = bytearray()
                if investigator:
                    with selectors.DefaultSelector() as waiting:
                        waiting.register(process.stdout, selectors.EVENT_READ)
                        while True:
                            if not waiting.select(max(0, deadline - time.monotonic())):
                                raise ValueError("hook timed out")
                            chunk = os.read(process.stdout.fileno(), 8192)
                            if not chunk:
                                break
                            result.extend(chunk)
                            if len(result) > HOOK_OUTPUT_BYTES:
                                raise ValueError("investigator output exceeded 32 KiB")
                returncode = process.wait(timeout=max(0, deadline - time.monotonic()))
            except (ValueError, OSError, subprocess.TimeoutExpired):
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                raise
    if returncode:
        return {"status": "failed", "returncode": returncode}, None
    evidence = None
    if result.strip():
        try:
            raw = json.loads(result)
            summary = raw.get("summary")
            session = raw.get("session_id")
            if (not isinstance(summary, str) or not summary.strip()
                    or len(summary.encode("utf-8")) > SUMMARY_BYTES
                    or (session is not None and (not isinstance(session, str)
                                                 or not session.strip()
                                                 or len(session.encode("utf-8")) > 256))):
                raise ValueError
        except (AttributeError, ValueError, RecursionError):
            raise ValueError("investigator must emit a JSON object with a bounded summary and session ID") from None
        evidence = {"summary": summary}
        if session is not None:
            evidence["session_id"] = session
    return {"status": "succeeded", "returncode": 0}, evidence


def compact_rows(rows):
    kept = []
    budget = 6 * 1024
    for row in rows[:8]:
        size = len(json_line(row))
        if size <= budget:
            kept.append(row)
            budget -= size
    return kept


def update_incident(config, run, sample):
    state = config["state_dir"]
    latch = state / "incident.json"
    incident = read_json_if_present(latch)
    if incident is not None and (not isinstance(incident, dict) or not valid_id(incident.get("id"))):
        raise ValueError("invalid incident ID in state")
    below = run["free_after_bytes"] < sample["min_free_bytes"]
    if not below and (incident is None or incident.get("resolved_at")):
        return None
    opening = below and (incident is None or incident.get("resolved_at"))
    if opening:
        incident = {
            "version": 1, "id": uuid.uuid4().hex, "opened_at": run["timestamp"],
            "resolved_at": None, "hooks": {},
        }
    artifact = state / ("incident-" + incident["id"] + ".json")
    hook_keys = ("investigator", "notify")
    pending = [key for key in hook_keys if config[key + "_command"] and key not in incident["hooks"]]
    measurements = {}
    if opening or below and pending:
        measurements = {
            "run_id": run["id"], "free_before_bytes": run["free_before_bytes"],
            "free_after_bytes": run["free_after_bytes"], "min_free_bytes": sample["min_free_bytes"],
            "candidates": compact_rows(sample["candidates"]), "growth": compact_rows(report(state, 2)["growth"]),
        }
    if opening:
        details = {
            **incident, **measurements, "kind": "disk-watchdog-incident",
            "incident_path": str(artifact), "samples_path": str(state / "samples.jsonl"),
            "runs_path": str(state / "runs.jsonl"),
        }
        write_json(artifact, details)
        write_json(latch, incident)
    else:
        details = read_json_if_present(artifact)
        if details is not None:
            durable = details.get("hooks", {})
            for key, outcome in durable.items():
                if (incident["hooks"].get(key, {}).get("status") == "attempted"
                        and outcome.get("status") in ("succeeded", "failed")):
                    incident["hooks"][key] = outcome
    if not below:
        incident["resolved_at"] = run["timestamp"]
        write_json(latch, incident)
        if details is not None:
            write_json(artifact, {**details, **incident})
        return None
    if details is not None:
        for key in pending:
            argv = config[key + "_command"]
            # Claim dispatch before invoking an external side effect.
            incident["hooks"][key] = {"status": "attempted"}
            write_json(latch, incident)
            try:
                payload = {**details, **incident, **measurements}
                outcome, evidence = invoke_hook(argv, payload, state, key == "investigator")
                if evidence is not None:
                    details["evidence"] = evidence
            except (OSError, ValueError, subprocess.TimeoutExpired) as error:
                outcome = {"status": "failed", "reason": str(error)}
            outcome["run_id"] = run["id"]
            incident["hooks"][key] = outcome
            if outcome["status"] == "failed":
                run["errors"].append({"type": "hook_failure", "hook": key, **outcome})
            write_json(artifact, {**details, **incident})
            write_json(latch, incident)
    return {**incident, "incident_path": str(artifact) if details is not None else None,
            "report_expired": details is None}


def run_cleanup(config):
    state = config["state_dir"]
    run_id = uuid.uuid4().hex
    targets = sorted(config["approvals"], key=lambda row: row["path"])
    run = {"version": 1, "id": run_id, "timestamp": timestamp(), "targets": [], "errors": []}
    try:
        sample = scan(config)
    except OSError as error:
        run.update(status="attention", free_before_bytes=None, free_after_bytes=None,
                   free_delta_bytes=None, deleted_allocated_bytes=0, incident=None,
                   incident_deferred="initial_scan_failed")
        run["errors"].append({"type": "initial_scan_failed", "reason": str(error)})
        append_json(state / "runs.jsonl", run)
        return run
    before = run["free_before_bytes"] = sample["free_bytes"]
    try:
        for row in targets:
            target = clean_target(row, config, run_id)
            run["targets"].append(target)
            if target["status"] == "partial":
                run["errors"].append({"type": "partial_cleanup", "path": target["path"]})
    except (OSError, ValueError) as error:
        run["errors"].append({"type": "cleanup_aborted", "reason": str(error)})
    except BaseException:
        run["errors"].append({"type": "cleanup_aborted"})
        raise
    finally:
        try:
            run["free_after_bytes"] = free_bytes(config)
            run["free_delta_bytes"] = run["free_after_bytes"] - before
        except OSError as error:
            run["free_after_bytes"] = run["free_delta_bytes"] = None
            run["errors"].append({"type": "free_measurement_failed", "reason": str(error)})
        run["deleted_allocated_bytes"] = sum(
            row["allocated_bytes"] for row in run["targets"] if row["status"] == "deleted"
        )
        run["status"] = "attention" if run["errors"] else "ok"
        if run["errors"]:
            run["incident_deferred"] = run["errors"][-1]["type"]
        # An investigator can read the measured receipt even if dispatch never returns.
        append_json(state / "runs.jsonl", run)
    prior_error_count = len(run["errors"])
    run["incident"] = None
    try:
        run["reports_expired"] = expire_reports(config)
        if not run["errors"]:
            run["incident"] = update_incident(config, run, sample)
    except (OSError, ValueError) as error:
        run["errors"].append({"type": "incident_error", "reason": str(error)})
    if len(run["errors"]) > prior_error_count:
        run["status"] = "attention"
        append_json(state / "runs.jsonl", {**run, "phase": "incident_outcome"})
    return run


def recent_rows(path, limit):
    # JSONL readers have a bounded tail even if a scheduled job has run for years.
    try:
        with path.open("rb") as handle:
            end = handle.seek(0, os.SEEK_END)
            start = max(0, end - 8 * 1024 * 1024)
            handle.seek(start)
            if start:
                handle.readline(8 * 1024 * 1024)
            lines = handle.read(8 * 1024 * 1024).splitlines()
    except FileNotFoundError:
        return [], 0
    rows, invalid = [], 0
    for line in reversed(lines):
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("JSONL record must be an object")
        except (ValueError, RecursionError):
            invalid += 1
            continue
        rows.append(row)
        if len(rows) == limit:
            break
    return list(reversed(rows)), invalid


def report(state, limit=31):
    samples, invalid_samples = recent_rows(state / "samples.jsonl", limit)
    growth = []
    if samples:
        current = samples[-1]
        previous = next((row for row in reversed(samples[:-1])
                         if row["mode"] == current["mode"]
                         and row.get("inventory_policy") == current.get("inventory_policy")), None)
        if previous:
            prior = {row["path"]: row for row in [*previous["candidates"], *previous["roots"]]}
            latest = {row["path"]: row for row in [*current["candidates"], *current["roots"]]}
            for path, row in latest.items():
                old = prior.get(path)
                if (old and not (row["partial"] or old["partial"])
                        and row.get("watch") == old.get("watch")
                        and row.get("device") == old.get("device")):
                    growth.append({"path": row["path"], "from": previous["timestamp"],
                                   "to": current["timestamp"],
                                   "delta_bytes": row["allocated_bytes"] - old["allocated_bytes"]})
    run, invalid_runs = recent_rows(state / "runs.jsonl", 1)
    receipts, invalid_receipts = recent_rows(state / "receipts.jsonl", 512)
    receipts = {(row.get("run_id"), row.get("path")): row for row in receipts}
    unknown = [{**row, "status": "unknown"} for row in receipts.values() if row.get("status") == "started"]
    incident = read_json_if_present(state / "incident.json")
    if isinstance(incident, dict) and valid_id(incident.get("id")):
        artifact = state / ("incident-" + incident["id"] + ".json")
        incident["incident_path"] = str(artifact) if artifact.is_file() else None
        incident["report_expired"] = incident["incident_path"] is None
    return {
        "latest_sample": samples[-1] if samples else None,
        "free_history": [{k: row[k] for k in ("timestamp", "free_bytes")} for row in samples],
        "growth": sorted(growth, key=lambda row: (-row["delta_bytes"], row["path"])),
        "latest_run": run[0] if run else None,
        "history_errors": {"samples": invalid_samples, "runs": invalid_runs, "receipts": invalid_receipts},
        "interrupted_cleanup": unknown,
        "incident": incident,
    }


def command_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", metavar="FILE", help="override DISK_WATCHDOG_CONFIG or the default")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, help_text):
        return commands.add_parser(name, help=help_text, description=help_text)

    init = command("setup", "Create a JSON configuration with no cleanup approvals.")
    init.add_argument("--state-dir", metavar="PATH")
    init.add_argument("--cadence-hours", type=float, help="suggested scheduler interval")
    init.add_argument("--min-free-gb", type=float, help="decimal gigabytes needed after cleanup")
    init.add_argument("--cache-age-hours", type=float, help="default cache inactivity age")
    init.add_argument("--build-age-hours", type=float, help="default build inactivity age")
    init.add_argument("--report-retention-days", type=float, help="age at which incident reports expire")
    init.add_argument("--inventory-root", action="append", dest="inventory_roots", metavar="PATH",
                      help="repeat to override the default discovery roots")
    init.add_argument("--watch", action="append", dest="watch_paths", metavar="PATH",
                      help="repeat to track exact files or directories over time")
    inventory = command("scan", "Record and print a file inventory and free-space sample.")
    inventory.add_argument("--deep", action="store_true", help="use a higher traversal budget")
    command("sample", "Record a bounded scan and print one compact JSON summary. No cleanup or hooks.")
    approve = command("approve", "Approve one exact rebuildable directory for recurring cleanup.")
    approve.add_argument("path")
    approve.add_argument("category", choices=("cache", "build"))
    approve.add_argument("--age-hours", type=float, help="override the configured inactivity age")
    run = command("run", "Clean only approved inactive paths, measure free space and handle low space.")
    run.epilog = ("Approve only directories that can stay inactive during cleanup. "
                  "Activity checks and filesystem rechecks cannot exclude concurrent writers. "
                  "Use private directories with no extended ACL grants.")
    command("report", "Print the latest inventory, comparable growth, run and incident as JSON.")
    return parser


def setup(path, args):
    if under(path, CHECKOUT):
        raise ValueError("configuration must be outside this checkout")
    raw = defaults()
    raw.update({key: value for key, value in vars(args).items() if key in raw and value is not None})
    raw["state_dir"] = str(scope_path(raw["state_dir"]))
    if under(Path(raw["state_dir"]), CHECKOUT):
        raise ValueError("state must be outside this checkout")
    for key in ("cadence_hours", "min_free_gb", "cache_age_hours", "build_age_hours", "report_retention_days"):
        checked_number(raw[key], key, 0.001 if key in ("cadence_hours", "report_retention_days") else 0)
    for key in ("inventory_roots", "watch_paths"):
        if len(raw[key]) > 32:
            raise ValueError(f"{key} must contain at most 32 paths")
        raw[key] = [str(scope_path(value)) for value in raw[key]]
    with open_parent(path, secure=True, create=True) as parent:
        fd = os.open(path.name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(raw, indent=2) + "\n")
    return {"config_path": str(path), "state_dir": raw["state_dir"]}


def main():
    args = command_parser().parse_args()
    path = None
    try:
        path = scope_path(args.config or os.environ.get("DISK_WATCHDOG_CONFIG")
                          or str(DEFAULT_DIR / "config.json"))
        if args.command == "setup":
            result = setup(path, args)
        elif args.command == "report":
            _, config = read_config(path)
            result = report(config["state_dir"])
        else:
            _, config = read_config(path)
            with state_lock(config["state_dir"]):
                locked_state = config["state_dir"]
                raw, config = read_config(path)
                if config["state_dir"] != locked_state:
                    raise ValueError("state directory changed while acquiring the lock")
                if args.command == "approve":
                    target = scope_path(args.path)
                    validate_target(target, args.category, config)
                    inspect_target(target, config)
                    if args.age_hours is not None:
                        checked_number(args.age_hours, "age_hours")
                    result = {"path": str(target), "category": args.category,
                              "age_hours": args.age_hours, "approved_at": timestamp()}
                    approvals = [row for row in config["approvals"]
                                 if path_key(scope_path(row["path"])) != path_key(target)]
                    if len(approvals) >= 128:
                        raise ValueError("configuration already contains 128 approvals")
                    raw["approvals"] = [*approvals, result]
                    write_json(path, raw)
                elif args.command == "run":
                    result = run_cleanup(config)
                elif args.command == "sample":
                    sample = scan(config)
                    result = {key: sample[key] for key in (
                        "version", "timestamp", "mode", "free_bytes", "min_free_bytes",
                        "partial", "candidate_count",
                    )}
                    result["sample_path"] = str(config["state_dir"] / "samples.jsonl")
                else:
                    result = scan(config, args.deep)
        sys.stdout.write(json_line(result))
        if args.command == "run" and result["status"] == "attention":
            print("watchdog: cleanup or incident hooks need attention. Run watchdog.py report.",
                  file=sys.stderr)
            return 2
    except (OSError, ValueError, TypeError, OverflowError, RuntimeError) as error:
        detail = str(error)
        if isinstance(error, FileNotFoundError) and error.filename == str(path):
            detail = f"no configuration at {path}; run setup first"
        print(f"watchdog: {detail}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
