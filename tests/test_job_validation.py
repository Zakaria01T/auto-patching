"""The job API end to end with the mock model: finding choice and the validation that always runs."""
import json
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api import main
from patcher.mock_model import layout, serve
from validation import runner
from results_log import projection
from tests.test_patch_job import FINDING, GOOD, SQL, posix_only
from tests.test_validation import real_scanners

client = TestClient(main.app)
needs_gcc = pytest.mark.skipif(shutil.which("gcc") is None, reason="the C jobs need gcc")
CORPUS = Path(__file__).resolve().parents[1] / "corpus"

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

# The SQL job of the task card: the corpus source sqli_01. The corpus files have no import line,
# so P2 cannot tell which database driver they use (docs/job.md); a real upload has one, and so has this.
SQLI_01 = b"import sqlite3\n\n\n" + (CORPUS / "dev" / "sqli_01" / "source.py").read_bytes()
SQLI_01_FINDING = dict(FINDING, line=5)
SQLI_01_FIXED = '''def get_user(conn, username):
    query = "SELECT id, name FROM users WHERE name = ?"
    return conn.execute(query, (username,)).fetchall()'''
SQLI_01_WRONG = SQLI_01_FIXED.replace("fetchall()", "fetchall()[:0]")        # parameterized, returns nothing
SQLI_01_COMMENT = '''def get_user(conn, username):
    # reviewed: the name is checked elsewhere
    query = "SELECT id, name FROM users WHERE name = '" + username + "'"
    return conn.execute(query).fetchall()'''


def reply(function):
    return layout("python", function, "Explains the change.")


def run_job(tmp_path, monkeypatch, name, content, findings, replies, rescan=None, real_scan=False,
            modes="good", max_attempts=1):
    """rescan: what the validator's scanner step sees on the patched file (default: no findings).

    real_scan=True uses the real scanners for the upload scan and the validator's scan.
    """
    monkeypatch.setattr(main, "UPLOAD_DIR", tmp_path)
    monkeypatch.setattr(main, "MAX_ATTEMPTS", max_attempts)
    if not real_scan:
        monkeypatch.setattr(main, "scan", lambda path, language: findings)
        monkeypatch.setattr(runner, "scan", rescan or (lambda path, language: []))
    with serve(modes, replies=replies) as (base_url, model):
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
    monkeypatch.setattr(main, "run_validation", lambda job_id, meta, **kwargs: None)    # this test is about the model call
    _, job, _, model = run_job(tmp_path, monkeypatch, "source.c", C_SOURCE, C_FINDINGS, {"greet": C_REPLY})
    assert job["status"] == main.VALIDATING and "snprintf" in job["diff"]
    assert len(model.calls) == 1
    assert job["attempts"][0]["raw_model_answer"] == C_REPLY


# The task card: one SQL job from upload to accepted, with no stub and no manual step

@posix_only
def test_sql_job_from_the_corpus_is_accepted_with_every_step_real(tmp_path, monkeypatch):
    job_id, job, meta, _ = run_job(tmp_path, monkeypatch, "source.py", SQLI_01, [SQLI_01_FINDING],
                                   {"get_user": reply(SQLI_01_FIXED)})
    assert job["status"] == main.ACCEPTED and job["decision"] == main.ACCEPTED
    assert "name = ?" in job["diff"]
    result, = [a["validation_result"] for a in job["attempts"]]
    assert result["ok"] is True and result["failed_step"] is None
    assert "Applied patch source.py cleanly." in result["apply_log"]                   # git_apply ran
    assert "get_user(<db>, 'alice')" in result["test_output"]                            # the functional test ran
    assert result["scanner_findings"] == [] and result["exploit_output"] == ""
    assert (tmp_path / job_id / "original").read_bytes() == SQLI_01                      # upload untouched
    record, = meta["attempt_records"]
    assert record["validation_feedback"] == "" and record["validation_actionable"] is False


@posix_only
@real_scanners
def test_sql_job_from_the_corpus_is_accepted_with_the_real_scanners(tmp_path, monkeypatch):
    job_id, job, _, _ = run_job(tmp_path, monkeypatch, "source.py", SQLI_01, None,
                                {"get_user": reply(SQLI_01_FIXED)}, real_scan=True)
    assert job["status"] == main.ACCEPTED, job["explanation"]
    assert job["attempts"][0]["validation_result"]["scanner_findings"] == []
    assert (tmp_path / job_id / "original").read_bytes() == SQLI_01


@posix_only
def test_sql_job_that_is_not_in_the_corpus_is_accepted_too(tmp_path, monkeypatch):
    job_id, job, _, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD})
    assert job["status"] == main.ACCEPTED and job["decision"] == main.ACCEPTED
    result = job["attempts"][0]["validation_result"]
    assert result["ok"] is True and "get_user(<db>, 'alice')" in result["test_output"]   # the generated test
    assert (tmp_path / job_id / "original").read_bytes() == SQL


@posix_only
def test_a_patch_that_changes_the_behavior_ends_at_functional(tmp_path, monkeypatch):
    job_id, job, meta, _ = run_job(tmp_path, monkeypatch, "source.py", SQLI_01, [SQLI_01_FINDING],
                                   {"get_user": reply(SQLI_01_WRONG)})
    assert job["status"] == main.NEEDS_HUMAN and job["decision"] == main.NEEDS_HUMAN
    result = job["attempts"][0]["validation_result"]
    assert result["ok"] is False and result["failed_step"] == "functional"
    assert result["scanner_findings"] == [] and result["exploit_output"] == ""          # later steps never ran
    assert "failed validation at functional" in job["explanation"]
    record, = meta["attempt_records"]
    assert record["validation_feedback"] == f"failed at functional: {result['test_output']}"
    assert record["validation_actionable"] is True
    assert (tmp_path / job_id / "original").read_bytes() == SQLI_01


@posix_only
def test_a_comment_only_patch_ends_at_the_scanner(tmp_path, monkeypatch):
    still_there = [dict(SQLI_01_FINDING, file="source.py", line=6)]
    job_id, job, meta, _ = run_job(tmp_path, monkeypatch, "source.py", SQLI_01, [SQLI_01_FINDING],
                                   {"get_user": reply(SQLI_01_COMMENT)}, lambda path, language: still_there)
    assert job["status"] == main.NEEDS_HUMAN and job["decision"] == main.NEEDS_HUMAN
    result = job["attempts"][0]["validation_result"]
    assert result["failed_step"] == "scanner" and result["scanner_findings"] == still_there
    assert "alice" in result["test_output"]                                              # functional passed first
    assert "CWE-89 is still reported (python.sqli at line 6)" in job["explanation"]
    assert meta["attempt_records"][0]["validation_feedback"] == (
        "failed at scanner: CWE-89 is still reported (python.sqli at line 6)")
    assert (tmp_path / job_id / "original").read_bytes() == SQLI_01


@posix_only
def test_an_upload_with_no_usable_functional_test_ends_in_needs_human_with_that_message(tmp_path, monkeypatch):
    source = SQL.replace(b"def get_user(conn, name):\n",
                         b'import os\n\n\ndef get_user(conn, name):\n    os.environ["NEEDS_A_SECRET"]\n')
    finding = dict(FINDING, line=9)
    fixed = reply('''def get_user(conn, name):
    os.environ["NEEDS_A_SECRET"]
    cur = conn.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchall()''')
    job_id, job, meta, _ = run_job(tmp_path, monkeypatch, "page.py", source, [finding], {"get_user": fixed})
    assert job["status"] == main.NEEDS_HUMAN and job["decision"] == main.NEEDS_HUMAN
    assert "no functional test available" in job["explanation"].lower()
    result = job["attempts"][0]["validation_result"]
    assert result["ok"] is False and result["failed_step"] == "functional"
    assert result["test_output"].startswith("no functional test available")
    assert meta["attempt_records"][0]["validation_actionable"] is False              # another try cannot fix it
    assert (tmp_path / job_id / "original").read_bytes() == source


@posix_only
def test_a_validator_crash_ends_as_needs_human_without_a_result(tmp_path, monkeypatch):
    def crash(*args, **kwargs):
        raise RuntimeError("the validator broke")
    monkeypatch.setattr(main, "validate_detailed", crash)
    _, job, meta, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD})
    assert job["status"] == main.NEEDS_HUMAN and job["decision"] == main.NEEDS_HUMAN
    assert "could not run" in job["explanation"]
    assert job["attempts"][0]["validation_result"] is None and meta["error"] == "validation_error"


@posix_only
def test_status_decision_and_result_reach_meta_json_in_one_write(tmp_path, monkeypatch):
    writes = []
    real_write = main.write_meta
    monkeypatch.setattr(main, "write_meta", lambda job_id, meta: (
        writes.append((meta["status"], meta.get("decision"),
                       meta["attempts"][-1]["validation_result"] if meta.get("attempts") else None)),
        real_write(job_id, meta)))
    run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD})
    validating = [w for w in writes if w[0] == main.VALIDATING]
    assert len(validating) == 1 and validating[0][1] is None and validating[0][2] is None
    assert [w for w in writes if w[0] == main.ACCEPTED] == [(main.ACCEPTED, main.ACCEPTED, writes[-1][2])]
    status, decision, result = writes[-1]
    assert (status, decision) == (main.ACCEPTED, main.ACCEPTED) and result["ok"] is True
    assert [w[0] for w in writes].count(main.ACCEPTED) == 1


@posix_only
def test_a_result_for_a_different_patch_is_never_accepted(tmp_path, monkeypatch):
    real = main.validate_detailed

    def swap_the_patch_first(job_id, patch, **kwargs):
        patch.write_text(patch.read_text().replace("name = ?", "name = ? "))    # not the diff the job stored
        return real(job_id, patch, **kwargs)
    monkeypatch.setattr(main, "validate_detailed", swap_the_patch_first)
    _, job, meta, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD})
    assert job["status"] == main.NEEDS_HUMAN and meta["error"] == "patch_mismatch"
    assert job["attempts"][0]["validation_result"] is None


@posix_only
def test_running_the_validation_again_changes_nothing(tmp_path, monkeypatch):
    job_id, job, meta, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD})
    assert job["status"] == main.ACCEPTED
    monkeypatch.setattr(main, "validate_detailed", lambda *a, **k: pytest.fail("a replay must not validate again"))
    main.run_validation(job_id, meta)
    assert json.loads((tmp_path / job_id / "meta.json").read_text()) == meta


@posix_only
def test_scanner_step_uses_the_cwe_of_the_finding_the_model_fixed(tmp_path, monkeypatch):
    seen = []
    def rescan(path, language):
        seen.append((Path(path).name, language, Path(path).read_bytes()))
        return []
    job_id, job, _, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD}, rescan)
    assert job["status"] == main.ACCEPTED
    assert [(name, language) for name, language, _ in seen] == [("page.py", "python")]
    assert b"name = ?" in seen[0][2]                             # it scanned the patched copy
    assert (tmp_path / job_id / "original").read_bytes() == SQL


@posix_only
def test_a_finding_that_survives_the_patch_ends_as_needs_human_at_the_scanner(tmp_path, monkeypatch):
    still_there = [dict(FINDING, file="page.py", line=9)]        # moved to another line: still the same pair
    _, job, _, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD}, lambda path, language: still_there)
    assert job["status"] == main.NEEDS_HUMAN and job["decision"] == main.NEEDS_HUMAN
    assert "failed validation at scanner" in job["explanation"]
    assert "CWE-89 is still reported (python.sqli at line 9)" in job["explanation"]
    result = job["attempts"][0]["validation_result"]
    assert result["failed_step"] == "scanner" and result["scanner_findings"] == still_there
    assert result["exploit_output"] == ""                        # the attack step is not required


@posix_only
def test_scanner_that_cannot_run_ends_as_needs_human_with_the_reason(tmp_path, monkeypatch):
    def broken(path, language):
        raise FileNotFoundError("semgrep is not installed. Follow docs/scanners.md.")
    _, job, meta, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD}, broken)
    assert job["status"] == main.NEEDS_HUMAN
    assert "could not be validated at scanner" in job["explanation"]
    assert "semgrep is not installed" in job["explanation"]
    assert job["attempts"][0]["validation_result"]["scanner_findings"] == []
    assert meta["attempt_records"][0]["validation_actionable"] is False


@posix_only
@needs_gcc
def test_c_job_is_scanned_for_the_cwe_the_model_was_asked_to_fix(tmp_path, monkeypatch):
    seen = []
    def rescan(path, language):
        seen.append(language)
        return [dict(C_FINDINGS[0], file="source.c")]            # only CWE-119 is left, not the target
    job_id, job, _, _ = run_job(tmp_path, monkeypatch, "source.c", C_SOURCE, C_FINDINGS,
                                {"greet": C_REPLY}, rescan)
    assert seen == ["c"] and job["status"] == main.ACCEPTED       # CWE-120 (the target) is gone
    result = job["attempts"][0]["validation_result"]
    assert "Hello Bob" in result["test_output"]                  # C_SOURCE is the corpus case bof_02: P4's test ran
    assert [f["cwe"] for f in result["scanner_findings"]] == ["CWE-119"]    # still returned


@posix_only
def test_accepted_job_serves_the_fixed_file_and_leaves_the_original(tmp_path, monkeypatch):
    job_id, job, _, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD})
    assert job["status"] == main.ACCEPTED
    response = client.get(f"/jobs/{job_id}/fixed")
    assert response.status_code == 200
    assert response.content == SQL.replace(b"""\"SELECT * FROM users WHERE name = '" + name + "'\")""",
                                           b'"SELECT * FROM users WHERE name = ?", (name,))')
    assert b"name = ?" in response.content and b"+ name +" not in response.content
    assert 'filename="fixed_page.py"' in response.headers["content-disposition"]
    assert response.headers["x-content-type-options"] == "nosniff"
    assert (tmp_path / job_id / "original").read_bytes() == SQL
    assert sorted(p.name for p in (tmp_path / job_id).iterdir()) == [
        "generation.jsonl", "meta.json", "original", "patch_attempt_1.diff"]     # nothing else stored


@posix_only
@needs_gcc
def test_fixed_c_file_keeps_the_rest_of_the_file(tmp_path, monkeypatch):
    job_id, job, _, _ = run_job(tmp_path, monkeypatch, "source.c", C_SOURCE, C_FINDINGS, {"greet": C_REPLY})
    assert job["status"] == main.ACCEPTED
    fixed = client.get(f"/jobs/{job_id}/fixed").content
    assert fixed == C_SOURCE.replace(b'sprintf(buf, "Hello %s", name);',
                                     b'snprintf(buf, sizeof(buf), "Hello %s", name);')


@posix_only
def test_only_an_accepted_job_has_a_fixed_file(tmp_path, monkeypatch):
    job_id, job, _, _ = run_job(tmp_path, monkeypatch, "source.py", SQLI_01, [SQLI_01_FINDING],
                                {"get_user": reply(SQLI_01_WRONG)})
    assert job["status"] == main.NEEDS_HUMAN
    response = client.get(f"/jobs/{job_id}/fixed")
    assert response.status_code == 409 and "Only an accepted job" in response.json()["detail"]


@posix_only
def test_fixed_file_is_refused_when_the_patch_no_longer_applies(tmp_path, monkeypatch):
    job_id, _, _, _ = run_job(tmp_path, monkeypatch, "page.py", SQL, [FINDING], {"get_user": GOOD})
    (tmp_path / job_id / "original").write_bytes(b"import sqlite3\n")
    response = client.get(f"/jobs/{job_id}/fixed")
    assert response.status_code == 409 and "no longer applies" in response.json()["detail"]


@pytest.mark.parametrize("job_id", ["not-a-uuid", "00000000-0000-4000-8000-000000000000"])
def test_fixed_file_of_an_unknown_job_is_404(tmp_path, monkeypatch, job_id):
    monkeypatch.setattr(main, "UPLOAD_DIR", tmp_path)
    assert client.get(f"/jobs/{job_id}/fixed").status_code == 404


@pytest.mark.parametrize("name", ['we"ird\r\nname.py', "naïve ü.py", "../up.py"])
def test_download_name_is_safe_in_a_header(name):
    headers = main.download_headers(name)
    disposition = headers["Content-Disposition"]
    assert "\r" not in disposition and "\n" not in disposition
    assert disposition.isascii() and disposition.startswith('attachment; filename="fixed_')
    assert disposition.count('"') == 2


# A file with several vulnerabilities: every vulnerable function is fixed in one candidate

TWO_FUNCTIONS = b'''import sqlite3


def get_user(conn, name):
    cur = conn.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cur.fetchall()


def find_order(conn, number):
    cur = conn.execute("SELECT * FROM orders WHERE number = '" + number + "'")
    return cur.fetchall()
'''
FIND_ORDER_FIXED = '''def find_order(conn, number):
    cur = conn.execute("SELECT * FROM orders WHERE number = ?", (number,))
    return cur.fetchall()'''
FIND_ORDER = reply(FIND_ORDER_FIXED)
TWO_FINDINGS = [FINDING, dict(FINDING, line=10)]                  # get_user, find_order


@posix_only
def test_every_vulnerable_function_is_fixed_in_one_candidate(tmp_path, monkeypatch):
    job_id, job, meta, model = run_job(tmp_path, monkeypatch, "page.py", TWO_FUNCTIONS, TWO_FINDINGS,
                                       {"get_user": GOOD, "find_order": FIND_ORDER})
    assert job["status"] == main.ACCEPTED and job["decision"] == main.ACCEPTED
    assert len(model.calls) == 2                                          # one model call per function
    assert "find_order" in json.dumps(model.calls[0])                     # the lower function first
    assert "name = ?" in job["diff"] and "number = ?" in job["diff"]      # one diff holds both fixes
    assert job["diff"].count("--- a/page.py") == 1
    attempt, = job["attempts"]                                            # still one candidate, one attempt
    assert FIND_ORDER_FIXED in attempt["corrected_function"] and "name = ?" in attempt["corrected_function"]
    assert attempt["corrected_function"].index("get_user") < attempt["corrected_function"].index("find_order")
    assert GOOD in attempt["raw_model_answer"] and FIND_ORDER in attempt["raw_model_answer"]
    assert attempt["validation_result"]["ok"] is True
    record, = meta["attempt_records"]
    assert sorted(t["line"] for t in record["targets"]) == [5, 10] and record["unfixed"] == []
    fixed = client.get(f"/jobs/{job_id}/fixed").content
    assert b"name = ?" in fixed and b"number = ?" in fixed and b"+ name +" not in fixed and b"+ number +" not in fixed
    assert (tmp_path / job_id / "original").read_bytes() == TWO_FUNCTIONS
    assert sorted(p.name for p in (tmp_path / job_id).glob("patch_attempt_*")) == ["patch_attempt_1.diff"]


@posix_only
def test_the_functional_test_checks_both_fixed_functions(tmp_path, monkeypatch):
    _, job, _, _ = run_job(tmp_path, monkeypatch, "page.py", TWO_FUNCTIONS, TWO_FINDINGS,
                           {"get_user": GOOD, "find_order": FIND_ORDER})
    output = job["attempts"][0]["validation_result"]["test_output"]
    assert "get_user(<db>, 'alice')" in output and "find_order(<db>, '1')" in output


@posix_only
def test_a_function_whose_fix_changes_the_behavior_fails_the_whole_candidate(tmp_path, monkeypatch):
    wrong = reply(FIND_ORDER_FIXED.replace("return cur.fetchall()", "return []"))
    _, job, meta, _ = run_job(tmp_path, monkeypatch, "page.py", TWO_FUNCTIONS, TWO_FINDINGS,
                              {"get_user": GOOD, "find_order": wrong})
    assert job["status"] == main.NEEDS_HUMAN
    result = job["attempts"][0]["validation_result"]
    assert result["failed_step"] == "functional" and "find_order" in result["test_output"]
    assert "name = ?" in job["diff"]                                      # the good fix stays in the candidate for review


@posix_only
def test_a_finding_the_scanner_still_reports_after_the_patch_fails_the_scanner_step(tmp_path, monkeypatch):
    still_there = [dict(FINDING, file="page.py", line=9)]                 # the second function is still vulnerable
    _, job, _, _ = run_job(tmp_path, monkeypatch, "page.py", TWO_FUNCTIONS, TWO_FINDINGS,
                           {"get_user": GOOD, "find_order": FIND_ORDER}, lambda path, language: still_there)
    assert job["status"] == main.NEEDS_HUMAN
    assert "CWE-89 is still reported (python.sqli at line 9)" in job["explanation"]


@posix_only
def test_the_scanner_step_gates_every_cwe_that_was_fixed(tmp_path, monkeypatch):
    source = TWO_FUNCTIONS + b'''

def run(host):
    import os
    os.system("echo " + host)
'''
    cmdi = dict(FINDING, line=15, cwe="CWE-78", rule_id="python.cmdi")
    run_reply = reply("def run(host):\n    import subprocess\n    subprocess.run([\"echo\", host])")
    remaining = [dict(cmdi, file="page.py", line=14)]                     # only the command injection is left
    _, job, meta, model = run_job(tmp_path, monkeypatch, "page.py", source, TWO_FINDINGS + [cmdi],
                                  {"get_user": GOOD, "find_order": FIND_ORDER, "run": run_reply},
                                  lambda path, language: remaining)
    assert len(model.calls) == 3
    assert sorted(t["cwe"] for t in meta["attempt_records"][0]["targets"]) == ["CWE-78", "CWE-89", "CWE-89"]
    assert job["status"] == main.NEEDS_HUMAN and "CWE-78 is still reported" in job["explanation"]


@posix_only
def test_two_findings_in_one_function_make_one_model_call(tmp_path, monkeypatch):
    findings = [FINDING, dict(FINDING, line=6, rule_id="python.sqli.second")]
    _, job, meta, model = run_job(tmp_path, monkeypatch, "page.py", SQL, findings, {"get_user": GOOD})
    assert len(model.calls) == 1 and job["status"] == main.ACCEPTED
    assert [t["line"] for t in meta["attempt_records"][0]["targets"]] == [5]


@posix_only
def test_a_failed_generation_for_one_function_ends_the_job_without_a_candidate(tmp_path, monkeypatch):
    _, job, meta, _ = run_job(tmp_path, monkeypatch, "page.py", TWO_FUNCTIONS, TWO_FINDINGS,
                              {"get_user": GOOD, "find_order": FIND_ORDER}, modes=("good", "malformed"))
    assert job["status"] == main.NEEDS_HUMAN and meta["error"] == "malformed_reply"
    assert job["diff"] is None and not list((tmp_path / job["id"]).glob("patch_*"))


@posix_only
def test_findings_without_a_fix_prompt_are_listed_as_not_fixed(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "run_validation", lambda job_id, meta, **kwargs: None)      # this test is about the plan
    _, job, meta, model = run_job(tmp_path, monkeypatch, "source.c", C_SOURCE, C_FINDINGS, {"greet": C_REPLY})
    assert len(model.calls) == 1                                          # CWE-120 only: CWE-119 has no fix prompt
    assert "Not fixed automatically: CWE-119 (FF1013) at line 4." in job["explanation"]
    record, = meta["attempt_records"]
    assert [t["cwe"] for t in record["targets"]] == ["CWE-120"]
    assert [(u["cwe"], u["line"]) for u in record["unfixed"]] == [("CWE-119", 4)]
    assert "no fix was attempted" in record["unfixed"][0]["reason"]
    assert record["explanation"] == job["explanation"]


def test_plan_fixes_orders_functions_from_the_bottom_of_the_file_up():
    meta = {"filename": "page.py", "language": "python", "findings": TWO_FINDINGS}
    plan, unfixed = main.plan_fixes(meta, TWO_FUNCTIONS.decode())
    assert [f["line"] for f in plan] == [10, 5] and unfixed == []


def test_plan_fixes_caps_the_number_of_functions(monkeypatch):
    monkeypatch.setattr(main, "MAX_FIXES", 1)
    meta = {"filename": "page.py", "language": "python", "findings": TWO_FINDINGS}
    plan, unfixed = main.plan_fixes(meta, TWO_FUNCTIONS.decode())
    assert [f["line"] for f in plan] == [10]
    assert [u["finding"]["line"] for u in unfixed] == [5] and "more than 1" in unfixed[0]["reason"]


# Validation retry loop: the model receives P5's stage-specific appendix and each
# candidate keeps its own attempt log and patch artifact.
@posix_only
def test_actionable_validation_failure_retries_and_accepts_second_candidate(tmp_path, monkeypatch):
    first = reply(SQLI_01_WRONG)  # parameterized, but changes the normal return behavior
    second = reply(SQLI_01_FIXED)
    job_id, job, meta, model = run_job(
        tmp_path, monkeypatch, "source.py", SQLI_01, [SQLI_01_FINDING],
        {"get_user": [first, second]}, max_attempts=3,
    )

    assert job["status"] == main.ACCEPTED and job["decision"] == main.ACCEPTED
    assert len(job["attempts"]) == 2
    assert [item["attempt_number"] for item in job["attempts"]] == [1, 2]
    assert job["attempts"][0]["validation_result"]["ok"] is False
    assert job["attempts"][0]["validation_result"]["failed_step"] == "functional"
    assert job["attempts"][1]["validation_result"]["ok"] is True
    assert job["attempts"][0]["raw_model_answer"] == first
    assert job["attempts"][1]["raw_model_answer"] == second
    assert len(model.calls) == 2

    retry_user = next(message["content"] for message in model.calls[1]["messages"]
                      if message["role"] == "user")
    assert "RETRY FEEDBACK (attempt 2; failed step: functional)" in retry_user
    assert "<P5-RETRY-DATA-BEGIN>" in retry_user
    assert "test_output_tail:" in retry_user
    assert (tmp_path / job_id / "original").read_bytes() == SQLI_01
    assert sorted(path.name for path in (tmp_path / job_id).glob("patch_attempt_*.diff")) == [
        "patch_attempt_1.diff", "patch_attempt_2.diff"
    ]
    assert len(meta["attempt_records"]) == 2


@posix_only
def test_three_actionable_validation_failures_escalate_and_keep_every_artifact(tmp_path, monkeypatch):
    wrong = reply(SQLI_01_WRONG)
    job_id, job, meta, model = run_job(
        tmp_path, monkeypatch, "source.py", SQLI_01, [SQLI_01_FINDING],
        {"get_user": [wrong]}, max_attempts=3,
    )

    assert job["status"] == main.NEEDS_HUMAN and job["decision"] == main.NEEDS_HUMAN
    assert len(job["attempts"]) == 3
    assert [item["attempt_number"] for item in job["attempts"]] == [1, 2, 3]
    assert all(item["validation_result"]["ok"] is False for item in job["attempts"])
    assert len(model.calls) == 3  # never a fourth generation
    assert len(meta["attempt_records"]) == 3
    for number, attempt in enumerate(job["attempts"], start=1):
        assert attempt["raw_model_answer"] == wrong
        assert attempt["corrected_function"] is not None
        assert attempt["diff"] is not None
        assert attempt["validation_result"] is not None
        assert (tmp_path / job_id / f"patch_attempt_{number}.diff").is_file()
    assert len((tmp_path / job_id / "generation.jsonl").read_text().splitlines()) == 3
    assert (tmp_path / job_id / "original").read_bytes() == SQLI_01


@posix_only
def test_non_actionable_validation_failure_does_not_retry(tmp_path, monkeypatch):
    # A missing functional fixture cannot be repaired by another model generation.
    source = SQL.replace(b"def get_user(conn, name):\n",
                         b'import os\n\n\ndef get_user(conn, name):\n    os.environ["NEEDS_A_SECRET"]\n')
    finding = dict(FINDING, line=9)
    fixed = reply('''def get_user(conn, name):
    import os
    os.environ["NEEDS_A_SECRET"]
    cur = conn.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchall()''')
    job_id, job, meta, model = run_job(
        tmp_path, monkeypatch, "page.py", source, [finding], {"get_user": fixed}, max_attempts=3
    )
    assert job["status"] == main.NEEDS_HUMAN
    assert len(job["attempts"]) == 1 and len(model.calls) == 1
    assert meta["attempt_records"][0]["validation_actionable"] is False
    assert (tmp_path / job_id / "original").read_bytes() == source



def test_production_retry_budget_is_three():
    assert main.MAX_ATTEMPTS == 3



def test_operational_cohort_changes_when_the_shared_retry_policy_changes(monkeypatch):
    identity = {"model_config_hash": "a" * 64}
    current = projection.RETRY_POLICY
    cohort = projection.operational_cohort(identity, "p5-v1", "p3-v1")
    monkeypatch.setattr(projection, "RETRY_POLICY", current + "-different")
    assert projection.operational_cohort(identity, "p5-v1", "p3-v1") != cohort
