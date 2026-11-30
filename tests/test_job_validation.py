"""The job API end to end with the mock model: finding choice and the opt-in validation step."""
import json

import pytest
from fastapi.testclient import TestClient

from api import main
from patcher.mock_model import layout, serve
from tests.test_patch_job import FINDING, GOOD, SQL, posix_only

client = TestClient(main.app)

C_SOURCE = b'''#include <stdio.h>

void greet(const char *name) {
    char buf[32];
    sprintf(buf, "Hello %s", name);
    puts(buf);
}
'''
C_FIXED = '''void greet(const char *name) {
    char buf[32];
    snprintf(buf, sizeof(buf), "Hello %s", name);
    puts(buf);
}'''
C_REPLY = layout("c", C_FIXED, "Bounds the copy with snprintf.")
# What the scanner reports for C_SOURCE: CWE-119 on the declaration first, CWE-120 on the copy.
C_FINDINGS = [
    dict(file="original", line=4, cwe="CWE-119", severity="medium", rule_id="FF1013", language="c", owasp=None),
    dict(file="original", line=5, cwe="CWE-120", severity="high", rule_id="FF1015", language="c", owasp=None),
]


def run_job(tmp_path, monkeypatch, name, content, findings, replies, validate_patches=None):
    monkeypatch.setattr(main, "UPLOAD_DIR", tmp_path)
    monkeypatch.setattr(main, "scan", lambda path, language: findings)
    if validate_patches is None:
        monkeypatch.delenv("VALIDATE_PATCHES", raising=False)
    else:
        monkeypatch.setenv("VALIDATE_PATCHES", validate_patches)
    with serve("good", replies=replies) as (base_url, model):
        monkeypatch.setenv("MODEL_BASE_URL", base_url)
        job_id = client.post("/jobs", files={"file": (name, content)}).json()["id"]
        job = client.get(f"/jobs/{job_id}").json()
    meta = json.loads((tmp_path / job_id / "meta.json").read_text())
    return job_id, job, meta, model


def test_pick_finding_skips_a_finding_without_a_training_example():
    meta = {"filename": "source.c", "findings": C_FINDINGS}
    assert main.pick_finding(meta)["cwe"] == "CWE-120"
    assert main.pick_finding(meta)["file"] == "source.c"


def test_pick_finding_keeps_the_first_when_none_qualifies():
    meta = {"filename": "source.c", "findings": [dict(C_FINDINGS[0]), dict(C_FINDINGS[0], line=9)]}
    assert main.pick_finding(meta)["line"] == 4


@posix_only
def test_c_file_whose_first_finding_is_unsupported_reaches_the_model(tmp_path, monkeypatch):
    _, job, _, model = run_job(tmp_path, monkeypatch, "source.c", C_SOURCE, C_FINDINGS, {"greet": C_REPLY})
    assert job["status"] == main.VALIDATING and "snprintf" in job["diff"]
    assert len(model.calls) == 1
    assert job["attempts"][0]["raw_model_answer"] == C_REPLY


@posix_only
def test_validation_is_off_by_default(tmp_path, monkeypatch):
    monkeypatch.setenv("VALIDATION_STUB", "pass")
    _, job, _, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD})
    assert job["status"] == main.VALIDATING and job["attempts"][0]["validation_result"] is None


@posix_only
def test_validated_patch_is_accepted(tmp_path, monkeypatch):
    monkeypatch.setenv("VALIDATION_STUB", "pass")
    job_id, job, _, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD}, "1")
    assert job["status"] == main.ACCEPTED and job["decision"] == main.ACCEPTED
    assert "name = ?" in job["diff"] and job["explanation"]
    result = job["attempts"][0]["validation_result"]
    assert result["ok"] is True and "Applied patch page.py cleanly." in result["apply_log"]
    assert (tmp_path / job_id / "original").read_bytes() == SQL


@posix_only
def test_failed_validation_ends_as_needs_human_with_the_failed_step(tmp_path, monkeypatch):
    monkeypatch.setenv("VALIDATION_STUB", "fail:attack")
    _, job, _, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD}, "1")
    assert job["status"] == main.NEEDS_HUMAN and job["decision"] == main.NEEDS_HUMAN
    assert "failed validation at attack" in job["explanation"]
    assert job["diff"] is not None                                   # the candidate stays for review
    assert job["attempts"][0]["validation_result"]["failed_step"] == "attack"


@posix_only
def test_validator_error_ends_as_needs_human_without_a_result(tmp_path, monkeypatch):
    monkeypatch.setenv("VALIDATION_STUB", "not-a-mode")
    _, job, meta, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD}, "1")
    assert job["status"] == main.NEEDS_HUMAN and "could not run" in job["explanation"]
    assert job["attempts"][0]["validation_result"] is None and meta["error"] == "validation_error"


@posix_only
@pytest.mark.parametrize("flag", ["0", "true", ""])
def test_only_the_value_1_turns_validation_on(tmp_path, monkeypatch, flag):
    monkeypatch.setenv("VALIDATION_STUB", "pass")
    _, job, _, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD}, flag)
    assert job["status"] == main.VALIDATING
