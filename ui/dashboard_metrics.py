"""Pure readers and metric calculations for the dashboard results projection.

The dashboard consumes the versioned JSONL projection from docs/dashboard.md.
It deliberately does not import the API, scanner, patcher, or model clients.
"""

from __future__ import annotations

import json
import math
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse


DEFAULT_RESULTS_PATH = Path(__file__).resolve().parent.parent / "data" / "results" / "runs.jsonl"
VULNERABILITY_CLASSES = (
    "sql_injection",
    "xss",
    "command_injection",
    "buffer_overflow",
)
CLASS_LABELS = {
    "sql_injection": "SQL injection",
    "xss": "XSS",
    "command_injection": "Command injection",
    "buffer_overflow": "Buffer overflow",
}
CANONICAL_STATUSES = {"scanning", "patching", "validating", "accepted", "needs_human"}
TERMINAL_STATUSES = {"accepted", "needs_human"}
REQUIRED_FIELDS = {
    "schema_version", "id", "dataset_split", "cohort_id", "model_tag", "api",
    "model_config_hash", "vulnerability_class", "evaluated_attempt_number",
    "duration_seconds", "ended_at",
    "valid_output", "functional_test_pass", "attack_blocked", "scanner_execution",
    "scanner_cleared", "regression", "pr_link",
}
ATTEMPT_FIELDS = {
    "attempt_number", "timestamp", "raw_model_answer", "corrected_function",
    "diff", "validation_result",
}
VALIDATION_FIELDS = {
    "ok", "failed_step", "apply_log", "test_output", "scanner_findings", "exploit_output",
}


def results_path(path: str | Path | None = None) -> Path:
    """Resolve an explicit path or DASHBOARD_RESULTS_PATH without writing to it."""
    configured = path if path is not None else os.environ.get("DASHBOARD_RESULTS_PATH")
    return Path(configured).expanduser() if configured else DEFAULT_RESULTS_PATH


def _is_optional_text(value) -> bool:
    return value is None or isinstance(value, str)


def _is_optional_bool(value) -> bool:
    return value is None or type(value) is bool


def _valid_attempts(value) -> bool:
    if not isinstance(value, list):
        return False
    for index, attempt in enumerate(value, 1):
        if not isinstance(attempt, dict) or set(attempt) != ATTEMPT_FIELDS:
            return False
        if type(attempt["attempt_number"]) is not int or attempt["attempt_number"] != index:
            return False
        if not isinstance(attempt["timestamp"], str):
            return False
        try:
            stamp = datetime.fromisoformat(attempt["timestamp"].replace("Z", "+00:00"))
        except ValueError:
            return False
        if stamp.utcoffset() is None or stamp.utcoffset().total_seconds() != 0:
            return False
        if not _is_optional_text(attempt["raw_model_answer"]):
            return False
        if not _is_optional_text(attempt["corrected_function"]):
            return False
        if not _is_optional_text(attempt["diff"]):
            return False
        result = attempt["validation_result"]
        if result is not None:
            if not isinstance(result, dict) or set(result) != VALIDATION_FIELDS:
                return False
            if type(result["ok"]) is not bool:
                return False
            if result["failed_step"] is not None and not isinstance(result["failed_step"], str):
                return False
            if result["failed_step"] not in {None, "git_apply", "functional", "scanner", "attack"}:
                return False
            if result["ok"] != (result["failed_step"] is None):
                return False
            if not isinstance(result["apply_log"], str) or not isinstance(result["test_output"], str):
                return False
            if not isinstance(result["scanner_findings"], list) or not isinstance(result["exploit_output"], str):
                return False
    return True


def validate_record(record) -> str | None:
    """Return a short reason for an invalid schema-v1 projection, else None."""
    if not isinstance(record, dict):
        return "expected a JSON object"
    missing = REQUIRED_FIELDS - record.keys()
    if missing:
        return "missing required fields: " + ", ".join(sorted(missing))
    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        return "unsupported schema_version"
    if not isinstance(record["id"], str) or not record["id"].strip():
        return "id must be a nonempty string"
    try:
        uuid.UUID(record["id"])
    except (ValueError, AttributeError):
        return "id must be a UUID string"
    if not isinstance(record["dataset_split"], str) or record["dataset_split"] not in {
        "operational", "dev", "benchmark",
    }:
        return "unknown dataset_split"
    if record["dataset_split"] == "operational":
        if "status" not in record:
            return "operational status missing"
        if not isinstance(record["status"], str) or record["status"] not in CANONICAL_STATUSES:
            return "unknown status"
    elif "status" in record:
        return "status must be absent for evaluation records"
    vclass = record["vulnerability_class"]
    if vclass is not None and vclass not in VULNERABILITY_CLASSES:
        return "unknown vulnerability_class"
    for key in ("cohort_id", "model_tag", "api", "model_config_hash", "ended_at", "pr_link"):
        if not _is_optional_text(record[key]):
            return f"{key} must be a string or null"
    if record["cohort_id"] is not None:
        prefix = "ops-v1" if record["dataset_split"] == "operational" else "eval-v1"
        if not re.fullmatch(rf"{prefix}:[0-9a-f]{{64}}", record["cohort_id"]):
            return "cohort_id must be a versioned compatibility ID for the selected split"
    if record["model_tag"] is not None and not record["model_tag"].strip():
        return "model_tag must be nonempty when present"
    if record["api"] not in {None, "ollama", "openai"}:
        return "api must be ollama, openai, or null"
    config_hash = record["model_config_hash"]
    if config_hash is not None and not re.fullmatch(r"[0-9a-f]{64}", config_hash):
        return "model_config_hash must be a lowercase SHA-256 digest or null"
    duration = record["duration_seconds"]
    if duration is not None and (
        type(duration) not in (int, float) or duration < 0
        or (type(duration) is float and not math.isfinite(duration))
    ):
        return "duration_seconds must be a finite nonnegative number or null"
    if record["ended_at"] is not None:
        try:
            ended = datetime.fromisoformat(record["ended_at"].replace("Z", "+00:00"))
        except ValueError:
            return "ended_at is not an ISO 8601 timestamp"
        if ended.utcoffset() is None or ended.utcoffset().total_seconds() != 0:
            return "ended_at must be UTC"
    if record["pr_link"] is not None:
        try:
            parsed = urlparse(record["pr_link"])
        except ValueError:
            return "pr_link must be an absolute HTTP(S) URL without credentials"
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username or parsed.password:
            return "pr_link must be an absolute HTTP(S) URL without credentials"
    for key in ("valid_output", "functional_test_pass", "attack_blocked", "scanner_execution",
                "scanner_cleared", "regression"):
        if not _is_optional_bool(record[key]):
            return f"{key} must be a boolean or null"
    if "attempts" in record and not _valid_attempts(record["attempts"]):
        return "attempts do not match the complete ordered attempt schema"
    if "evaluated_attempt_number" in record:
        value = record["evaluated_attempt_number"]
        if value is not None and (type(value) is not int or value < 1):
            return "evaluated_attempt_number must be a positive integer or null"
        if value is not None and isinstance(record.get("attempts"), list):
            if value > len(record["attempts"]):
                return "evaluated_attempt_number does not identify an attempt"
    return None


def load_results(path: str | Path | None = None) -> tuple[list[dict], int, list[str]]:
    """Read a JSONL projection. Invalid lines are skipped and reported, never repaired."""
    source = results_path(path)
    if not source.exists():
        return [], 0, []
    records, errors = [], []
    try:
        with source.open("r", encoding="utf-8") as stream:
            for line_number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                    errors.append(f"line {line_number}: invalid JSON ({exc})")
                    continue
                reason = validate_record(record)
                if reason:
                    errors.append(f"line {line_number}: {reason}")
                else:
                    records.append(record)
    except (OSError, UnicodeError) as exc:
        return [], 1, [f"Cannot read {source}: {exc}"]
    return records, len(errors), errors


def is_eligible(record: dict) -> bool:
    """Use docs/dashboard.md eligibility: terminal operational, all assigned evaluation rows."""
    if record["dataset_split"] == "operational":
        return record.get("status") in TERMINAL_STATUSES
    return record["dataset_split"] in {"dev", "benchmark"}


def is_fix(record: dict) -> bool:
    """A fix requires all three documented signals; unknown evidence never passes."""
    return (record.get("valid_output") is True
            and record.get("functional_test_pass") is True
            and record.get("attack_blocked") is True)


def scope_records(records: list[dict], dataset_split: str, cohort_id: str) -> list[dict]:
    """Select one split and one verified cohort; never pool incompatible runs."""
    return [row for row in records
            if row["dataset_split"] == dataset_split and row["cohort_id"] == cohort_id]


def _ended_at_sort_key(value: str | None) -> datetime:
    """Normalize accepted UTC timestamp forms, including optional fractions, chronologically."""
    if value is None:
        return datetime.min.replace(tzinfo=timezone.utc)
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def _metrics(records: list[dict]) -> dict:
    eligible = [row for row in records if is_eligible(row)]
    fix_count = sum(is_fix(row) for row in eligible)
    operational_evidence_complete = all(
        row["valid_output"] is not None
        and row["functional_test_pass"] is not None
        and row["attack_blocked"] is not None
        for row in eligible
    )
    fix_rate_measurable = bool(eligible) and (
        eligible[0]["dataset_split"] != "operational" or operational_evidence_complete
    )
    fix_rate = 100.0 * fix_count / len(eligible) if fix_rate_measurable else None

    regression_rows = [row for row in eligible if row["regression"] is not None]
    regression_count = sum(row["regression"] is True for row in regression_rows)
    regression_rate = 100.0 * regression_count / len(regression_rows) if regression_rows else None

    known_histories = [row for row in eligible
                       if "attempts" in row and isinstance(row["attempts"], list)]
    known_retry_subtotal = sum(max(0, len(row["attempts"]) - 1) for row in known_histories)
    histories_known = len(known_histories) == len(eligible)
    retry_total = known_retry_subtotal if histories_known else None
    retry_average = (retry_total / len(eligible)) if histories_known and eligible else None

    fixed_rows = [row for row in eligible if is_fix(row)]
    durations = [row["duration_seconds"] for row in fixed_rows]
    if not fixed_rows:
        time_mean = time_median = None
    elif any(value is None for value in durations):
        time_mean = time_median = None
    else:
        ordered = sorted(durations)
        size = len(ordered)
        time_mean = sum(ordered) / size
        time_median = ordered[size // 2] if size % 2 else (ordered[size // 2 - 1] + ordered[size // 2]) / 2

    return {
        "eligible_runs": len(eligible), "fixes": fix_count, "fix_rate_pct": fix_rate,
        "indeterminate_outcomes": sum(
            row["valid_output"] is None or row["functional_test_pass"] is None or row["attack_blocked"] is None
            for row in eligible
        ),
        "regression_count": regression_count,
        "regression_rate_pct": regression_rate,
        "regressions_evaluable": len(regression_rows),
        "retry_total": retry_total, "retry_average": retry_average,
        "retry_history_complete": histories_known,
        "retry_histories_known": len(known_histories),
        "retry_known_subtotal": known_retry_subtotal,
        "time_per_fix_mean_seconds": time_mean,
        "time_per_fix_median_seconds": time_median,
        "fixes_with_duration": sum(value is not None for value in durations),
    }


def calculate_dashboard(records: list[dict]) -> dict:
    """Pure dashboard view model: global/per-class metrics and target-line chart data."""
    splits = {record["dataset_split"] for record in records}
    cohorts = {record["cohort_id"] for record in records}
    if len(splits) > 1 or len(cohorts) > 1:
        raise ValueError("Select exactly one dataset split and one cohort before aggregation.")
    eligible = [record for record in records if is_eligible(record)]
    overall_metrics = _metrics(records)
    per_class = {}
    for vclass in VULNERABILITY_CLASSES:
        per_class[vclass] = _metrics([row for row in eligible if row["vulnerability_class"] == vclass])
    ordered = sorted(eligible, key=lambda row: (_ended_at_sort_key(row["ended_at"]), row["id"]))
    chart, fixes_so_far = [], 0
    # Do not publish a numeric line when the overall KPI itself is not measurable.
    if overall_metrics["fix_rate_pct"] is not None:
        for index, row in enumerate(ordered, 1):
            fixes_so_far += is_fix(row)
            chart.append({
                "run": f"{index}: {row['id'][:8]}",
                "fix_rate_pct": 100.0 * fixes_so_far / index,
                "target_pct": 80.0,
            })
    return {
        "overall": overall_metrics, "per_class": per_class,
        "fix_rate_chart": chart, "runs": eligible,
        "needs_human": [row for row in eligible if row.get("status") == "needs_human"],
    }


def attempt_details(record: dict) -> list[dict]:
    """Return display-safe structured details from attempts for a selected run."""
    result = []
    for attempt in record.get("attempts") or []:
        result.append({
            "attempt_number": attempt["attempt_number"],
            "diff": attempt["diff"],
            "validation_result": attempt["validation_result"],
        })
    return result

