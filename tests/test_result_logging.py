"""P6 result logging (results_log/): schema-v1 run records for the metrics dashboard.

The record checks below follow docs/dashboard.md section 4. When the dashboard's own
validator (ui/dashboard_metrics.py) is present, every record is also checked with it.
"""
import json
import os
from pathlib import Path
import threading

import pytest

from api import main
from results_log import projection, store
from tests.test_job_validation import SQLI_01, SQLI_01_FINDING, SQLI_01_FIXED, reply, run_job
from tests.test_patch_job import FINDING, GOOD, SQL

try:
    from ui.dashboard_metrics import validate_record as dashboard_validate
except ImportError:                         # the dashboard PR is not merged yet
    dashboard_validate = None

ROOT = Path(__file__).resolve().parents[1]
FIELDS = {"schema_version", "id", "dataset_split", "cohort_id", "model_tag", "api", "model_config_hash",
          "vulnerability_class", "status", "attempts", "evaluated_attempt_number", "duration_seconds",
          "ended_at", "valid_output", "functional_test_pass", "attack_blocked", "scanner_execution",
          "scanner_cleared", "regression", "pr_link"}
ATTEMPT_KEYS = {"attempt_number", "timestamp", "raw_model_answer", "corrected_function", "diff",
                "validation_result"}
MODAL_LIKE = "https://someone--serve-model.modal.run"


def check(record):
    """The schema-v1 shape of an operational record."""
    assert set(record) == FIELDS
    assert record["schema_version"] == 1 and record["dataset_split"] == "operational"
    assert record["status"] in ("accepted", "needs_human")
    assert all(set(a) == ATTEMPT_KEYS for a in record["attempts"])
    for key in ("valid_output", "functional_test_pass", "attack_blocked", "scanner_execution",
                "scanner_cleared", "regression"):
        assert record[key] in (True, False, None), key
    assert record["cohort_id"] is None or record["cohort_id"].startswith("ops-v1:")
    if dashboard_validate:
        assert dashboard_validate(record) is None


def lines(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]


# ---------------------------------------------------------------- model identity and cohort

def config(tmp_path, tag="qwen2.5-coder:7b", api=None):
    path = tmp_path / "model.yaml"
    path.write_text(f'model:\n  tag: "{tag}"\n  temperature: 0.0\n' + (f'  api: "{api}"\n' if api else ""))
    return path


def test_a_local_model_gets_a_config_hash(tmp_path, monkeypatch):
    monkeypatch.delenv("MODEL_BASE_URL", raising=False)
    monkeypatch.delenv("MODEL_DEPLOYMENT", raising=False)
    identity, _, url = projection.model_identity(config(tmp_path))
    assert identity["model_tag"] == "qwen2.5-coder:7b" and identity["api"] == "ollama"
    assert len(identity["model_config_hash"]) == 64 and url == "http://localhost:11434"


def test_a_remote_url_is_never_hashed_or_stored(tmp_path, monkeypatch):
    monkeypatch.setenv("MODEL_BASE_URL", MODAL_LIKE)
    monkeypatch.delenv("MODEL_DEPLOYMENT", raising=False)
    identity, _, url = projection.model_identity(config(tmp_path, "Qwen/Qwen2.5-Coder-7B-Instruct", "openai"))
    assert url == MODAL_LIKE                                    # returned for the call only
    assert identity == {"model_tag": "Qwen/Qwen2.5-Coder-7B-Instruct", "api": "openai",
                        "model_config_hash": None}             # no non-secret name for the endpoint
    assert projection.operational_cohort(identity, "p5-v1", "p3") is None


def test_a_deployment_name_identifies_a_remote_model_without_its_url(tmp_path, monkeypatch):
    monkeypatch.setenv("MODEL_DEPLOYMENT", "qlora-v1")
    path = config(tmp_path, "Qwen/Qwen2.5-Coder-7B-Instruct", "openai")
    monkeypatch.setenv("MODEL_BASE_URL", MODAL_LIKE)
    first = projection.model_identity(path)[0]
    monkeypatch.setenv("MODEL_BASE_URL", MODAL_LIKE.replace("someone", "other"))
    assert projection.model_identity(path)[0] == first          # the URL is not part of the identity
    monkeypatch.setenv("MODEL_DEPLOYMENT", "rank32-v1")
    assert projection.model_identity(path)[0]["model_config_hash"] != first["model_config_hash"]
    assert MODAL_LIKE not in json.dumps(first)


def test_the_cohort_changes_with_the_prompt_or_the_validation_policy(tmp_path, monkeypatch):
    monkeypatch.delenv("MODEL_BASE_URL", raising=False)
    identity = projection.model_identity(config(tmp_path))[0]
    cohort = projection.operational_cohort(identity, "p5-v1", "p3-v1:sandbox=docker")
    assert cohort.startswith("ops-v1:") and len(cohort) == len("ops-v1:") + 64
    assert cohort == projection.operational_cohort(identity, "p5-v1", "p3-v1:sandbox=docker")
    assert cohort != projection.operational_cohort(identity, "p5-v2", "p3-v1:sandbox=docker")
    assert cohort != projection.operational_cohort(identity, "p5-v1", "p3-v1:sandbox=off")


def test_canonical_json_sorts_keys_and_writes_integral_floats_as_integers():
    assert projection.canonical({"b": 0.0, "a": [1.5, None]}) == b'{"a":[1.5,null],"b":0}'


# ---------------------------------------------------------------- outcomes from the validation result

def result(ok=True, failed=None, exploit=""):
    return {"ok": ok, "failed_step": failed, "apply_log": "", "test_output": "", "scanner_findings": [],
            "exploit_output": exploit}


@pytest.mark.parametrize("status, actionable, res, expected", [
    # valid, functional, attack, scanner ran, scanner cleared
    ("candidate_ready", False, result(), (True, True, None, True, True)),
    ("candidate_ready", False, result(exploit="attack test: passed: ..."), (True, True, True, True, True)),
    ("candidate_ready", True, result(False, "attack", "attack test: failed: ..."), (True, True, False, True, True)),
    ("candidate_ready", True, result(False, "scanner"), (True, True, None, True, False)),
    ("candidate_ready", False, result(False, "scanner"), (True, True, None, None, None)),     # scanner error
    ("candidate_ready", True, result(False, "functional"), (True, False, None, None, None)),
    ("candidate_ready", False, result(False, "functional"), (True, None, None, None, None)),  # no usable test
    ("candidate_ready", True, result(False, "git_apply"), (False, None, None, None, None)),
    ("candidate_ready", False, None, (None, None, None, None, None)),                         # validator crashed
    ("malformed_reply", False, None, (False, None, None, None, None)),
    ("model_timeout", False, None, (None, None, None, None, None)),
    ("ambiguous_target", False, None, (None, None, None, None, None)),
])
def test_outcomes_never_turn_missing_evidence_into_a_pass(status, actionable, res, expected):
    out = projection.outcomes({"generation_status": status, "validation_actionable": actionable}, res)
    assert (out["valid_output"], out["functional_test_pass"], out["attack_blocked"],
            out["scanner_execution"], out["scanner_cleared"]) == expected


# ---------------------------------------------------------------- the record of one job

def meta(status="accepted", findings=("CWE-89",), targets=("CWE-89",), generation="candidate_ready",
         identity=None):
    rec = {"attempt_number": 1, "prompt_version": "p5-v1", "generation_status": generation,
           "targets": [{"cwe": c, "rule_id": "R", "line": 1} for c in targets],
           "model_tag": "m", "api": "ollama", "model_config_hash": "a" * 64, "cohort_id": "ops-v1:" + "b" * 64}
    rec.update(identity or {})
    return {"id": "00000000-0000-4000-8000-000000000001", "status": status,
            "findings": [{"cwe": c, "rule_id": "R", "line": 1} for c in findings],
            "attempts": [{"attempt_number": 1, "timestamp": "2026-12-03T10:00:00+00:00",
                          "raw_model_answer": "x", "corrected_function": "f", "diff": "d",
                          "validation_result": result()}],
            "attempt_records": [rec]}


@pytest.mark.parametrize("job", [
    meta(status="clean", findings=()), meta(status="scanning"), meta(status="validating"),
    meta(status="rejected"), dict(meta(), findings=[]),
])
def test_only_terminal_jobs_with_a_finding_are_logged(job):
    assert projection.operational_record(job) is None


def test_a_record_has_every_schema_v1_field():
    run = projection.operational_record(meta(), duration_seconds=12.34567, ended_at="2026-12-03T10:00:13Z")
    check(run)
    assert run["vulnerability_class"] == "sql_injection" and run["duration_seconds"] == 12.346
    assert run["evaluated_attempt_number"] == 1 and run["regression"] is None and run["pr_link"] is None


def test_targets_of_different_classes_leave_the_run_unclassified():
    assert projection.operational_record(meta(targets=("CWE-89", "CWE-79")))["vulnerability_class"] is None
    assert projection.operational_record(meta(targets=("CWE-89", "CWE-89")))["vulnerability_class"] == "sql_injection"


def test_a_run_stopped_before_the_model_call_has_no_model_identity():
    run = projection.operational_record(meta(status="needs_human", generation="ambiguous_target"))
    check(run)
    assert run["model_tag"] is None and run["model_config_hash"] is None and run["evaluated_attempt_number"] is None
    assert run["cohort_id"] == "ops-v1:" + "b" * 64                # the assignment is still known


def test_attempts_with_different_models_null_the_identity():
    job = meta()
    job["attempts"].append(dict(job["attempts"][0], attempt_number=2))
    job["attempt_records"].append(dict(job["attempt_records"][0], attempt_number=2, model_config_hash="c" * 64))
    run = projection.operational_record(job)
    assert run["model_tag"] is None and run["model_config_hash"] is None and run["cohort_id"] is None


# ---------------------------------------------------------------- the store

def test_records_are_appended_as_complete_lines(tmp_path):
    path = tmp_path / "sub" / "runs.jsonl"
    store.append_record({"id": "a", "text": "line\nbreak"}, path)
    store.append_record({"id": "b"}, path)
    assert [r["id"] for r in lines(path)] == ["a", "b"]
    assert path.read_text().count("\n") == 2


def test_parallel_appends_never_interleave(tmp_path):
    path = tmp_path / "runs.jsonl"
    big = "x" * 70000                                   # larger than one pipe buffer
    threads = [threading.Thread(target=store.append_record, args=({"id": i, "pad": big}, path))
               for i in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(r["id"] for r in lines(path)) == list(range(20))


def test_append_once_writes_a_run_only_once(tmp_path):
    path = tmp_path / "runs.jsonl"
    assert store.append_once({"id": "run-1"}, path) is True
    assert store.append_once({"id": "run-1", "other": 1}, path) is False
    assert lines(path) == [{"id": "run-1"}]
    assert json.loads(store.record_copy("run-1", path).read_text()) == {"id": "run-1"}


def test_nan_is_refused_rather_than_written(tmp_path):
    with pytest.raises(ValueError):
        store.append_record({"duration_seconds": float("nan")}, tmp_path / "runs.jsonl")


def test_the_store_path_follows_the_dashboard_variable(monkeypatch, tmp_path):
    monkeypatch.setenv("DASHBOARD_RESULTS_PATH", str(tmp_path / "x.jsonl"))
    assert store.results_path() == tmp_path / "x.jsonl"
    monkeypatch.delenv("DASHBOARD_RESULTS_PATH")
    assert store.results_path() == ROOT / "data" / "results" / "runs.jsonl"


# ---------------------------------------------------------------- the API end to end (mock model)

def store_lines():
    path = store.results_path()
    return lines(path) if path.exists() else []


def test_an_accepted_job_writes_one_record(tmp_path, monkeypatch):
    job_id, job, meta_json, _ = run_job(tmp_path, monkeypatch, "source.py", SQLI_01, [SQLI_01_FINDING],
                                        {"get_user": reply(SQLI_01_FIXED)})
    assert job["status"] == "accepted"
    run, = store_lines()
    check(run)
    assert run["id"] == job_id and run["status"] == "accepted" and run["vulnerability_class"] == "sql_injection"
    assert run["attempts"] == job["attempts"]
    assert (run["valid_output"], run["functional_test_pass"], run["scanner_execution"],
            run["scanner_cleared"]) == (True, True, True, True)
    assert run["attack_blocked"] is None                   # the attack test did not run (sandbox off in tests)
    assert run["duration_seconds"] >= 0 and run["ended_at"].endswith("Z")
    assert run["model_config_hash"] and run["cohort_id"].startswith("ops-v1:")   # the mock model is local
    assert json.loads(store.record_copy(job_id).read_text()) == run       # a copy, outside the job folder
    assert "results_logged" not in meta_json and len(job) == 9            # meta.json and the response unchanged


def test_a_bad_model_reply_is_logged_as_invalid_output(tmp_path, monkeypatch):
    job_id, job, _, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD},
                                modes="malformed")
    assert job["status"] == "needs_human"
    run, = store_lines()
    check(run)
    assert run["valid_output"] is False and run["evaluated_attempt_number"] == 1


def test_a_clean_upload_writes_nothing(tmp_path, monkeypatch):
    run_job(tmp_path, monkeypatch, "page.py", SQL, [], {})
    assert store_lines() == []


def test_a_record_is_written_once_per_job(tmp_path, monkeypatch):
    job_id, _, _, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD})
    saved = main.read_meta(job_id)
    main.log_result(job_id, saved, started=0.0)
    assert len(store_lines()) == 1


def test_a_logging_failure_does_not_change_the_job(tmp_path, monkeypatch):
    def broken(record, path=None):
        raise OSError("disk full")
    monkeypatch.setattr(store, "append_record", broken)
    job_id, job, meta_json, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD})
    assert job["status"] == "accepted" and store_lines() == []
    assert not store.record_copy(job_id).exists()                        # so a later call can retry
