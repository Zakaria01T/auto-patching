import re
from pathlib import Path

import pytest

from ui import job_view as jv
from ui import review_view as rv

UI_DIR = Path(__file__).resolve().parent.parent / "ui"

FINDING = {"file": "page.py", "line": 2, "cwe": "CWE-79", "severity": "medium",
           "rule_id": "python-html-concat", "language": "python", "owasp": "A03:2021-Injection"}
DIFF_1 = ("--- a/page.py\n+++ b/page.py\n@@ -1,2 +1,3 @@\n def page(name):\n"
          "-    return \"<p>\" + name + \"</p>\"\n+    from html import escape\n"
          "+    return \"<p>\" + escape(name) + \"</p>\"\n")
DIFF_2 = DIFF_1.replace("escape(name)", "escape(str(name))")


def result(ok=True, failed_step=None, apply_log="", test_output="", scanner_findings=None, exploit_output=""):
    return {"ok": ok, "failed_step": failed_step, "apply_log": apply_log, "test_output": test_output,
            "scanner_findings": scanner_findings or [], "exploit_output": exploit_output}


def attempt(number=1, diff=DIFF_1, validation_result=None, **over):
    base = {"attempt_number": number, "raw_model_answer": "raw answer", "corrected_function": "def page(): pass",
            "diff": diff, "validation_result": validation_result, "timestamp": "2026-11-23T20:00:00Z"}
    base.update(over)
    return base


def job(status="validating", attempts=None, **over):
    attempts = [attempt()] if attempts is None else attempts
    base = {"id": "e1b50c4d-77dc-4e00-9368-7b3051700218", "status": status, "language": "python",
            "filename": "page.py", "findings": [FINDING], "diff": DIFF_1, "explanation": "Because.",
            "attempts": attempts, "decision": None}
    base.update(over)
    return jv.parse_job(base)


def needs_human_job():
    """Three failed attempts: apply, functional, scanner."""
    return job("needs_human", attempts=[
        attempt(1, validation_result=result(False, "git_apply", apply_log="error: patch failed: page.py:2")),
        attempt(2, diff=DIFF_2, validation_result=result(False, "functional", test_output="AssertionError: expected <p>x</p>")),
        attempt(3, validation_result=result(False, "scanner", scanner_findings=[FINDING])),
    ], explanation="The patch failed validation at scanner.", decision="needs_human")


# --------------------------------------------------------------- status display

@pytest.mark.parametrize("status,text", [("patching", "Patching"), ("validating", "Validating"),
                                         ("accepted", "Accepted"), ("needs_human", "Needs human review")])
def test_each_of_the_four_statuses_has_its_own_badge(status, text):
    out = rv.status_badge_html(status)
    assert text in out and f"st-{status}" in out and "\n" not in out


def test_an_unknown_status_gets_a_neutral_badge_and_is_escaped():
    out = rv.status_badge_html("<b>weird</b>")
    assert "st-other" in out and "<b>" not in out


@pytest.mark.parametrize("status,current", [("patching", "Patching"), ("validating", "Validating"),
                                            ("accepted", "Accepted"), ("needs_human", "Needs human review")])
def test_tracker_highlights_the_current_status(status, current):
    out = rv.status_overview_html(job(status))
    assert re.search(rf'flow-current[^>]*>{current}<', out)
    assert "\n" not in out


def test_tracker_marks_earlier_steps_as_done():
    out = rv.status_overview_html(job("accepted"))
    assert out.count("flow-done") == 2


def test_tracker_is_absent_for_other_statuses():
    out = rv.status_overview_html(job("scanning", attempts=[]))
    assert "flow-box" not in out


# -------------------------------------------------------------- attempt counter

def test_attempt_two_of_three():
    info = rv.attempt_info(job("patching", attempts=[attempt(1), attempt(2)]))
    assert info == {"number": 2, "max": 3, "text": "Attempt 2 of 3"}
    assert "Attempt 2 of 3" in rv.status_overview_html(job("patching", attempts=[attempt(1), attempt(2)]))


def test_attempt_one_of_three():
    assert rv.attempt_info(job())["text"] == "Attempt 1 of 3"


def test_no_attempt_no_counter():
    j = job("scanning", attempts=[])
    assert rv.attempt_info(j) is None
    assert "attempt-chip" not in rv.status_overview_html(j)


def test_counter_never_says_four_of_three():
    five = [attempt(n) for n in range(1, 5)]
    assert rv.attempt_info(job("needs_human", attempts=five))["text"] == "Attempt 4 of 4"


def test_counter_uses_list_position_when_the_number_is_bad():
    assert rv.attempt_info(job(attempts=[attempt(None), attempt("x")]))["number"] == 2


# --------------------------------------------------------------- validation steps

def states(res):
    return [s["state"] for s in rv.validation_steps(res)]


def test_four_steps_in_order_with_the_names_from_the_task():
    labels = [s["label"] for s in rv.validation_steps(None)]
    assert labels == ["Apply patch", "Functional test", "Scanner re-run", "Exploit test"]


def test_no_result_means_every_step_is_waiting():
    assert states(None) == ["pending"] * 4


def test_accepted_result_exploit_test_is_not_run_when_output_is_empty():
    assert states(result()) == ["pass", "pass", "pass", "not_run"]


@pytest.mark.parametrize("output", ["blocked", "exploit succeeded: shell opened", "Traceback (most recent call last)",
                                    "debug: starting harness", "   \n"])
def test_exploit_test_is_never_passed_from_output_alone(output):
    assert states(result(exploit_output=output)) == ["pass", "pass", "pass", "not_run"]


def test_exploit_test_is_failed_only_when_the_contract_says_so():
    assert states(result(False, "attack", exploit_output="exploit succeeded"))[3] == "fail"


def test_review_never_claims_the_exploit_test_passed_for_non_empty_output():
    j = job("accepted", attempts=[attempt(1, validation_result=result(exploit_output="exploit succeeded"))])
    out = rv.validation_html(j)
    assert "step-not_run" in out and "step-pass" in out
    assert out.count("Passed") == 3 and "Not run" in out


@pytest.mark.parametrize("step,expected", [
    ("git_apply", ["fail", "skipped", "skipped", "skipped"]),
    ("functional", ["pass", "fail", "skipped", "skipped"]),
    ("scanner", ["pass", "pass", "fail", "skipped"]),
    ("attack", ["pass", "pass", "pass", "fail"]),
])
def test_failed_step_marks_earlier_pass_and_later_skipped(step, expected):
    assert states(result(False, step)) == expected


def test_unknown_failed_step_is_shown_as_unknown_not_as_passed():
    assert states(result(False, "mystery")) == ["unknown"] * 4


def test_validation_block_shows_the_steps_of_the_newest_attempt():
    out = rv.validation_html(job("validating"))
    assert "Validation steps" in out and out.count('class="step ') == 4 and "Waiting" in out


def test_validation_block_is_empty_without_a_candidate():
    assert rv.validation_html(job("patching", attempts=[attempt(1, diff=None)])) == ""


# ------------------------------------------- "Validated" only when accepted

@pytest.mark.parametrize("status", ["patching", "validating", "needs_human"])
def test_label_is_not_validated_unless_accepted(status):
    view = jv.describe_job(job(status))
    assert view["label"] == jv.LABEL_NOT_VALIDATED
    assert jv.LABEL_VALIDATED not in jv.repair_html(view).replace("Not validated", "")


def test_label_is_validated_when_accepted():
    assert jv.describe_job(job("accepted"))["label"] == jv.LABEL_VALIDATED


# ------------------------------------------------------------- human review view

def test_review_lists_every_attempt_oldest_first():
    items = rv.review_attempts(needs_human_job())
    assert [i["number"] for i in items] == [1, 2, 3]


def test_review_shows_each_attempts_diff_and_error_log():
    out = rv.review_html(needs_human_job())
    assert out.count("Attempt ") >= 3
    assert out.count('aria-label="Unified diff"') == 3
    assert "error: patch failed: page.py:2" in out
    assert "AssertionError: expected" in out
    assert "line 2: CWE-79 python-html-concat (medium)" in out


def test_review_names_the_failed_step_of_each_attempt():
    out = rv.review_html(needs_human_job())
    assert "Apply patch failed" in out and "Functional test failed" in out and "Scanner re-run failed" in out


def test_review_shows_validation_steps_per_attempt():
    assert rv.review_html(needs_human_job()).count('aria-label="Validation steps"') == 3


def test_review_is_read_only_no_buttons_forms_or_pr_link():
    out = rv.review_html(needs_human_job()).lower()
    assert "read-only" in out
    for forbidden in ("<button", "<form", "<input", "pull request", "approve", "href="):
        assert forbidden not in out


def test_review_is_one_line_so_streamlit_keeps_the_html_block():
    assert "\n" not in rv.review_html(needs_human_job())


def test_review_generation_failure_shows_model_answer_and_reason():
    j = job("needs_human", attempts=[attempt(1, diff=None, corrected_function=None,
                                             raw_model_answer="I cannot fix this")], diff=None)
    out = rv.review_html(j)
    assert "Generation failed" in out and "I cannot fix this" in out and "No diff for this attempt." in out


def test_review_validator_crash_has_no_result_but_keeps_the_diff():
    j = job("needs_human", attempts=[attempt(1)])
    out = rv.review_html(j)
    assert "No validation result" in out and 'aria-label="Unified diff"' in out


def test_review_with_no_attempts_says_so():
    out = rv.review_html(job("needs_human", attempts=[], diff=None))
    assert "No attempt was recorded for this job." in out


def test_review_handles_missing_logs():
    j = job("needs_human", attempts=[attempt(1, validation_result=result(False, "functional"))])
    assert "No log was recorded for this step." in rv.review_html(j)


def test_review_escapes_untrusted_text():
    evil = "<script>alert(1)</script>"
    j = job("needs_human", attempts=[attempt(1, diff="@@ -1 +1 @@\n-a\n+" + evil,
                                             raw_model_answer=evil,
                                             validation_result=result(False, "functional", test_output=evil))])
    out = rv.review_html(j)
    assert "<script>" not in out and "&lt;script&gt;" in out


def test_accepted_job_has_no_error_log():
    items = rv.review_attempts(job("accepted", attempts=[attempt(1, validation_result=result())]))
    assert items[0]["error_title"] is None


def test_tracker_does_not_mark_validating_done_when_generation_failed():
    j = job("needs_human", attempts=[attempt(1, diff=None, corrected_function=None)], diff=None)
    out = rv.status_overview_html(j)
    assert out.count("flow-done") == 1                 # only Patching
    assert "flow-todo flow-validating" in out


def test_tracker_marks_validating_done_when_a_candidate_failed_validation():
    out = rv.status_overview_html(needs_human_job())
    assert out.count("flow-done") == 2


def test_page_shows_the_review_for_needs_human_even_without_a_patch():
    src = (UI_DIR / "app.py").read_text(encoding="utf-8")
    lines = src.split("def draw_results")[1].split("def poll_and_render")[0].splitlines()
    indent = lambda line: len(line) - len(line.lstrip())
    repair = next(l for l in lines if l.strip() == 'if view["repair"]:')
    review = next(i for i, l in enumerate(lines) if "rv.review_html" in l)
    guard = lines[review - 1]                      # the `if status == needs_human` line
    assert 'needs_human' in guard
    assert indent(guard) == indent(repair)         # same level as the repair block, not inside it


def test_tracker_does_not_mark_validating_done_when_validation_returned_no_result():
    # P3 transport failure / malformed reply: a candidate diff exists, validation_result is null
    j = job("needs_human", attempts=[attempt(1, validation_result=None)])
    assert latest_has_diff(j)
    out = rv.status_overview_html(j)
    assert out.count("flow-done") == 1                 # only Patching
    assert "flow-todo flow-validating" in out
    assert "Waiting" in rv.validation_html(j)          # and the steps agree with the tracker


def latest_has_diff(j):
    return bool(j["attempts"][-1].get("diff"))


def test_tracker_marks_validating_done_when_a_result_came_back_even_if_it_failed():
    j = job("needs_human", attempts=[attempt(1, validation_result=result(False, "functional", test_output="x"))])
    assert rv.status_overview_html(j).count("flow-done") == 2