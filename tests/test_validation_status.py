"""Job status rules for a finished validation (validation/status.py, docs/job.md sections 6 and 8)."""
import copy
import hashlib

import pytest

from patcher.reinsertion import generate_unified_diff
from validation import crash_validation, finish_validation, is_pending, runner
from tests.test_validation import (FULL, GOOD_PATCH, SOURCE, SQLI, UNFIXED_PATCH, Job,
                                   fake_scanner, scratch)   # noqa: F401  (scratch is a fixture)

DIFF = GOOD_PATCH.decode()
OK = {"ok": True, "failed_step": None, "apply_log": "", "test_output": "", "scanner_findings": [],
      "exploit_output": ""}
FAILED = dict(OK, ok=False, failed_step="functional", test_output="boom")


def details_for(diff=DIFF, feedback="", actionable=False):
    return {"patch_sha256": hashlib.sha256(diff.encode()).hexdigest(), "feedback": feedback,
            "actionable": actionable}


def validating(number=1, diff=DIFF):
    attempts = [{"attempt_number": n, "raw_model_answer": "x", "corrected_function": "y",
                 "diff": diff if n == number else "older diff", "validation_result": None,
                 "timestamp": "2026-11-29T10:00:00+00:00"} for n in range(1, number + 1)]
    return {"status": "validating", "decision": None, "diff": diff, "explanation": "candidate",
            "attempts": attempts, "attempt_records": [{"attempt_number": n} for n in range(1, number + 1)]}


def test_a_successful_result_for_the_attempts_diff_is_accepted():
    meta = validating()
    assert finish_validation(meta, 1, OK, details_for()) is True
    assert (meta["status"], meta["decision"]) == ("accepted", "accepted")
    assert meta["attempts"][0]["validation_result"] == OK
    assert meta["diff"] == DIFF                                            # the exact accepted patch
    assert meta["attempt_records"][0] == {"attempt_number": 1, "validation_feedback": "",
                                          "validation_actionable": False}


def test_a_failed_result_ends_in_needs_human_with_the_failed_step_in_the_explanation():
    meta = validating()
    feedback = "failed at functional: boom"
    assert finish_validation(meta, 1, FAILED, details_for(feedback=feedback, actionable=True)) is True
    assert (meta["status"], meta["decision"]) == ("needs_human", "needs_human")
    assert meta["explanation"] == "The patch failed validation at functional. boom"
    assert meta["attempts"][0]["validation_result"] == FAILED and meta["diff"] == DIFF
    assert meta["attempt_records"][0]["validation_feedback"] == feedback
    assert meta["attempt_records"][0]["validation_actionable"] is True


def test_a_failure_that_is_not_the_patchs_fault_says_could_not_be_validated():
    meta = validating()
    feedback = "failed at functional: no functional test available: nothing to call"
    finish_validation(meta, 1, FAILED, details_for(feedback=feedback, actionable=False))
    assert meta["explanation"] == ("The patch could not be validated at functional. "
                                   "No functional test available: nothing to call")


def test_a_long_log_is_cut_in_the_explanation_but_kept_in_the_record():
    meta = validating()
    feedback = "failed at git_apply: " + "x" * 2000
    finish_validation(meta, 1, dict(FAILED, failed_step="git_apply"), details_for(feedback=feedback, actionable=True))
    assert len(meta["explanation"]) < 600 and meta["explanation"].endswith("...")
    assert meta["attempt_records"][0]["validation_feedback"] == feedback


def test_a_replay_cannot_overwrite_the_first_result_or_change_the_job():
    meta = validating()
    finish_validation(meta, 1, FAILED, details_for(feedback="failed at functional: boom", actionable=True))
    before = copy.deepcopy(meta)
    assert finish_validation(meta, 1, OK, details_for()) is False
    assert crash_validation(meta, 1) is False
    assert meta == before and not is_pending(meta, 1)
    assert len(meta["attempts"]) == 1                                      # and it never appends an attempt


def test_a_result_for_an_older_attempt_never_moves_a_newer_candidate():
    meta = validating(number=2)
    before = copy.deepcopy(meta)
    assert finish_validation(meta, 1, OK, details_for()) is False
    assert crash_validation(meta, 1) is False
    assert meta == before and meta["status"] == "validating"
    assert is_pending(meta, 2) and not is_pending(meta, 1) and not is_pending(meta, 3)


@pytest.mark.parametrize("status", ["patching", "accepted", "needs_human", "scanning", "clean"])
def test_only_a_validating_job_can_be_finished(status):
    meta = validating()
    meta["status"] = status
    before = copy.deepcopy(meta)
    assert finish_validation(meta, 1, OK, details_for()) is False
    assert crash_validation(meta, 1) is False
    assert meta == before


@pytest.mark.parametrize("change", [
    {"diff": None}, {"diff": "another diff"}, {"attempts": []},
], ids=["no job diff", "job diff differs from the attempt", "no attempts"])
def test_acceptance_needs_the_attempts_diff_to_be_the_jobs_diff(change):
    meta = {**validating(), **change}
    assert finish_validation(meta, 1, OK, details_for()) is False
    assert meta["status"] == "validating"


def test_an_attempt_without_a_diff_cannot_be_accepted():
    meta = validating()
    meta["attempts"][0]["diff"] = None
    assert finish_validation(meta, 1, OK, details_for()) is False and meta["status"] == "validating"


def test_a_result_for_a_different_patch_file_is_never_accepted():
    meta = validating()
    assert finish_validation(meta, 1, OK, details_for(diff="some other patch")) is True
    assert (meta["status"], meta["decision"], meta["error"]) == ("needs_human", "needs_human", "patch_mismatch")
    assert meta["attempts"][0]["validation_result"] is None
    meta = validating()
    assert finish_validation(meta, 1, OK, {"feedback": "", "actionable": False}) is True   # no hash at all
    assert meta["status"] == "needs_human" and meta["attempts"][0]["validation_result"] is None


def test_a_validator_crash_keeps_the_result_null_and_ends_in_needs_human():
    meta = validating()
    assert crash_validation(meta, 1) is True
    assert (meta["status"], meta["decision"], meta["error"]) == ("needs_human", "needs_human", "validation_error")
    assert "could not run" in meta["explanation"]
    assert meta["attempts"][0]["validation_result"] is None
    assert meta["attempt_records"][0]["validation_actionable"] is False
    assert meta["diff"] == DIFF                                            # the candidate stays for review


# The card's chain on a real job folder: each bad patch fails at the right step, the upload never changes

@pytest.fixture
def job(tmp_path, scratch):    # noqa: F811
    job = Job(tmp_path / "uploads", scratch)
    job.set_meta(findings=[SQLI])
    return job


def run_chain(job, monkeypatch, patch_bytes, scanner_after):
    """validate_detailed with every required step, then publish the outcome like the API does."""
    fake_scanner(monkeypatch, while_vulnerable=[SQLI], once_fixed=scanner_after)
    patch = job.patch(patch_bytes)
    result, details = job.detailed(patch, required=FULL, target_cwe="CWE-89")      # also asserts the original is unchanged
    meta = validating(diff=patch_bytes.decode(errors="replace"))
    assert finish_validation(meta, 1, result, details) is True
    return result, details, meta


@pytest.mark.parametrize("name, patch, step, words", [
    ("garbage", b"this is not a diff\n", "git_apply", "No valid patches"),
    ("behavior change", generate_unified_diff(SOURCE, SOURCE.replace(
        b"return cur.fetchall()", b"return []").replace(b"""\"SELECT * FROM users WHERE name = '" + name + "'\")""",
        b'"SELECT * FROM users WHERE name = ?", (name,))'), "page.py"), "functional", "behaves differently"),
    ("comment only", UNFIXED_PATCH, "scanner", "CWE-89 is still reported"),
])
def test_a_bad_patch_fails_at_the_right_step_and_ends_in_needs_human(job, monkeypatch, name, patch, step, words):
    result, details, meta = run_chain(job, monkeypatch, patch, scanner_after=[SQLI])
    assert result["ok"] is False and result["failed_step"] == step
    assert words in details["feedback"] and details["feedback"].startswith(f"failed at {step}: ")
    assert (meta["status"], meta["decision"]) == ("needs_human", "needs_human")
    assert f"validation at {step}" in meta["explanation"]
    assert meta["attempts"][0]["validation_result"] == result


def test_the_good_patch_passes_every_step_and_is_accepted(job, monkeypatch):
    result, details, meta = run_chain(job, monkeypatch, GOOD_PATCH, scanner_after=[])
    assert result["ok"] is True and details["feedback"] == ""
    assert (meta["status"], meta["decision"]) == ("accepted", "accepted")
