import json
import os

import pytest
from fastapi.testclient import TestClient

from api import main
from api.main import describe_failure
from patcher.mock_model import MALFORMED, layout, serve
from patcher.patch_service import ModelTimeoutError
from patcher.retry import build_retry_appendix

client = TestClient(main.app)

SQL = b'''import sqlite3


def get_user(conn, name):
    cur = conn.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cur.fetchall()
'''
FIXED = '''def get_user(conn, name):
    cur = conn.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchall()'''
GOOD = layout("python", FIXED, "Binds the name as a parameter instead of concatenating it into the SQL.")
FINDING = dict(file="original", line=5, cwe="CWE-89", severity="high",
               rule_id="python.sqli", language="python", owasp="A03:2021-Injection")

# assemble_candidate needs POSIX directory descriptors; run these on Linux, WSL or CI.
posix_only = pytest.mark.skipif(not hasattr(os, "O_NOFOLLOW"), reason="needs POSIX (Linux, WSL or CI)")


def run_job(tmp_path, monkeypatch, modes="good", finding=FINDING, content=SQL):
    # These tests are about the patching step: stop at the candidate, before validation
    # (tests/test_job_validation.py covers the validation that follows).
    monkeypatch.setattr(main, "run_validation", lambda job_id, meta, **kwargs: None)
    monkeypatch.setattr(main, "UPLOAD_DIR", tmp_path)
    monkeypatch.setattr(main, "scan", lambda path, language: [finding])
    with serve(modes, replies={"get_user": GOOD}) as (base_url, model):
        monkeypatch.setenv("MODEL_BASE_URL", base_url)
        job_id = client.post("/jobs", files={"file": ("page.py", content)}).json()["id"]
        job = client.get(f"/jobs/{job_id}").json()
    meta = json.loads((tmp_path / job_id / "meta.json").read_text())
    return job_id, job, meta, model


@posix_only
def test_sql_upload_ends_with_a_stored_diff_and_explanation(tmp_path, monkeypatch):
    job_id, job, meta, model = run_job(tmp_path, monkeypatch)
    assert job["status"] == main.VALIDATING
    assert "name = ?" in job["diff"] and job["diff"].startswith("---")
    assert "parameter" in job["explanation"]
    attempt, = job["attempts"]
    assert attempt["attempt_number"] == 1
    assert attempt["raw_model_answer"] == GOOD
    assert attempt["corrected_function"] == FIXED
    assert attempt["diff"] == job["diff"] and attempt["validation_result"] is None
    assert (tmp_path / job_id / "patch_attempt_1.diff").exists()
    assert (tmp_path / job_id / "original").read_bytes() == SQL        # upload untouched
    assert len(model.calls) == 1


@posix_only
def test_attempt_is_persisted_with_model_tag_and_prompt_version(tmp_path, monkeypatch):
    job_id, job, meta, _ = run_job(tmp_path, monkeypatch)
    record, = meta["attempt_records"]
    assert record["attempt_number"] == 1
    assert record["prompt_version"] == "p5-v1" and record["model_tag"]
    assert record["generation_status"] == "candidate_ready"
    assert record["explanation"] == job["explanation"]
    log = [json.loads(line) for line in (tmp_path / job_id / "generation.jsonl").read_text().splitlines()]
    assert log[0]["raw_response"] == GOOD
    assert log[0]["prompt_version"] == "p5-v1" and log[0]["model_tag"] == record["model_tag"]


def test_safe_file_stays_clean_and_calls_no_model(tmp_path, monkeypatch):
    def no_model(*args, **kwargs):
        raise AssertionError("the model must not be called for a clean file")
    monkeypatch.setattr(main, "generate_patch", no_model)
    monkeypatch.setattr(main, "UPLOAD_DIR", tmp_path)
    monkeypatch.setattr(main, "scan", lambda path, language: [])
    job_id = client.post("/jobs", files={"file": ("a.py", b"print(1)")}).json()["id"]
    job = client.get(f"/jobs/{job_id}").json()
    assert job["status"] == main.CLEAN and job["diff"] is None


@pytest.mark.parametrize("mode, code, words, raw_check", [
    ("malformed", "malformed_reply", "malformed", lambda raw: raw == MALFORMED),
    ("empty", "empty_generation", "empty", lambda raw: raw == ""),
    ("unchanged", "unchanged_function", "unchanged", lambda raw: "def get_user" in raw),
])
def test_bad_replies_end_as_needs_human_with_a_clear_message(tmp_path, monkeypatch, mode, code, words, raw_check):
    job_id, job, meta, _ = run_job(tmp_path, monkeypatch, modes=mode)
    assert job["status"] == main.NEEDS_HUMAN and job["decision"] == main.NEEDS_HUMAN
    assert len(job["attempts"]) == main.MAX_ATTEMPTS
    assert "after 3 attempts" in job["explanation"].lower()
    assert words in job["explanation"].lower() and job["diff"] is None
    assert len(job["attempts"]) == main.MAX_ATTEMPTS
    assert all(raw_check(attempt["raw_model_answer"]) and attempt["diff"] is None
               for attempt in job["attempts"])
    assert meta["error"] == code
    assert len(meta["attempt_records"]) == main.MAX_ATTEMPTS
    assert all(record["generation_status"] == code for record in meta["attempt_records"])
    assert not list((tmp_path / job_id).glob("patch_*"))


def test_model_timeout_ends_as_needs_human(tmp_path, monkeypatch):
    def slow(*args, **kwargs):
        raise ModelTimeoutError("timed out")
    monkeypatch.setattr(main, "generate_patch", slow)
    monkeypatch.setattr(main, "UPLOAD_DIR", tmp_path)
    monkeypatch.setattr(main, "scan", lambda path, language: [FINDING])
    job_id = client.post("/jobs", files={"file": ("page.py", SQL)}).json()["id"]
    job = client.get(f"/jobs/{job_id}").json()
    assert job["status"] == main.NEEDS_HUMAN and "in time" in job["explanation"]
    assert job["attempts"][0]["raw_model_answer"] is None


def test_ambiguous_target_is_reported_and_no_model_is_called(tmp_path, monkeypatch):
    _, job, meta, model = run_job(tmp_path, monkeypatch, finding=dict(FINDING, line=1))
    assert job["status"] == main.NEEDS_HUMAN and meta["error"] == "ambiguous_target"
    assert "page.py:1" in job["explanation"]
    assert model.calls == []


def test_unknown_error_gets_a_generic_message():
    code, message = describe_failure(ConnectionRefusedError("secret-host:11434"))
    assert code == "model_error" and "secret-host" not in message

@posix_only
def test_malformed_generation_retries_with_p5_feedback_then_builds_candidate(tmp_path, monkeypatch):
    job_id, job, meta, model = run_job(tmp_path, monkeypatch, modes=["malformed", "good"])
    assert job["status"] == main.VALIDATING
    assert len(job["attempts"]) == 2
    assert job["attempts"][0]["raw_model_answer"] == MALFORMED
    assert job["attempts"][0]["validation_result"] is None
    assert job["attempts"][1]["raw_model_answer"] == GOOD
    assert meta["attempt_records"][0]["generation_status"] == "malformed_reply"
    assert meta["attempt_records"][1]["retry_feedback_step"] == "p2_response_to_candidate"
    retry_user = next(message["content"] for message in model.calls[1]["messages"] if message["role"] == "user")
    assert "RETRY FEEDBACK (attempt 2; failed step: p2_response_to_candidate)" in retry_user
    assert (tmp_path / job_id / "patch_attempt_2.diff").exists()
    assert (tmp_path / job_id / "original").read_bytes() == SQL


def test_generation_retry_appendix_keeps_accented_diagnostics_within_budget():
    output = ("é" * 300 + "\n") * 4
    appendix = build_retry_appendix(2, {"ok": False, "failed_step": "functional", "test_output": output})
    assert appendix is not None
    assert len(appendix) <= 900 and len(appendix.splitlines()) <= 16
    evidence = next(line for line in appendix.splitlines() if line.startswith("test_output_tail:"))
    assert "é" in json.loads(evidence.split(": ", 1)[1])


@posix_only
def test_recoverable_generation_retry_never_publishes_transient_needs_human(tmp_path, monkeypatch):
    statuses = []
    original_write = main.write_meta

    def capture(job_id, meta):
        statuses.append(meta["status"])
        return original_write(job_id, meta)

    monkeypatch.setattr(main, "write_meta", capture)
    _, job, _, _ = run_job(tmp_path, monkeypatch, modes=["malformed", "good"])
    assert job["status"] == main.VALIDATING
    assert main.NEEDS_HUMAN not in statuses
