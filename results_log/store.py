"""The results store the dashboard reads: data/results/runs.jsonl, one JSON line per run.

Append only. Each record is written as one complete line in a single write, under a file
lock where the platform has one, so two jobs that end together cannot interleave their
lines and a reader never sees half a record. Lines are never rewritten or removed.

DASHBOARD_RESULTS_PATH moves the file. The dashboard (ui/dashboard_metrics.py) reads the
same variable, so one setting points both at the same file.
"""
import json
import os
from pathlib import Path

try:
    import fcntl
except ImportError:          # Windows: no advisory lock; the single append write still applies
    fcntl = None

DEFAULT_PATH = Path(__file__).resolve().parents[1] / "data" / "results" / "runs.jsonl"


def results_path(path=None):
    configured = path if path is not None else os.environ.get("DASHBOARD_RESULTS_PATH")
    return Path(configured).expanduser() if configured else DEFAULT_PATH


def append_record(record, path=None):
    """Append one record as one line. Returns the file path."""
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    if "\n" in line:
        raise ValueError("a record must serialize to one line")
    data = (line + "\n").encode("utf-8")
    target = results_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
    try:
        if fcntl:
            fcntl.flock(fd, fcntl.LOCK_EX)
        written = os.write(fd, data)
        if written != len(data):
            raise OSError(f"short write to {target}: {written} of {len(data)} bytes")
        os.fsync(fd)
    finally:
        os.close(fd)                 # also releases the lock
    return target


def record_copy(run_id, path=None):
    """Where the copy of one run's record is kept: records/<id>.json next to the store."""
    return results_path(path).parent / "records" / f"{run_id}.json"


def append_once(record, path=None):
    """Append a run's record unless that run was already written. Returns True if it was appended.

    The copy records/<id>.json is created exclusively first, so two calls for the same run
    cannot both append. If the append fails, the copy is removed so a later call can retry.
    """
    copy = record_copy(record["id"], path)
    copy.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(copy, "x", encoding="utf-8") as stream:
            json.dump(record, stream, ensure_ascii=False)
    except FileExistsError:
        return False
    try:
        append_record(record, path)
    except BaseException:
        copy.unlink(missing_ok=True)
        raise
    return True
