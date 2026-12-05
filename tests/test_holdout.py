"""The holdout set (evaluation/holdout): the cases, their two tests, and the batch runner.

The control run sends real attack payloads to the vulnerable sources, so it only runs inside
a container: either the tests themselves run in one, or each check runs in the hardened
Docker sandbox (needs Docker and the validation image; CI's docker-tests job builds it).
"""
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys

import pytest

from api import main
from patcher.mock_model import layout, serve, target
from validation import runner

ROOT = Path(__file__).resolve().parents[1]
# Loaded by path: "evaluation" can be model-compare/evaluation.py on sys.path (evaluation/scripts).
_SPEC = importlib.util.spec_from_file_location("holdout_run", ROOT / "evaluation/holdout/run.py")
holdout = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(holdout)
CLASSES = ("sql_injection", "xss", "command_injection", "buffer_overflow")
CASES = holdout.load_cases()
IN_CONTAINER = Path("/.dockerenv").exists()


def image_ready():
    from validation import sandbox
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(["docker", "image", "inspect", sandbox.image()], capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


DOCKER_CHECKS = not IN_CONTAINER and image_ready()


@pytest.fixture
def attack_runs_contained(monkeypatch):
    """Payloads go only to code in a container: here if the tests run in one, else the sandbox."""
    if IN_CONTAINER:
        yield
        return
    if not DOCKER_CHECKS:
        pytest.skip("the control run sends attack payloads: needs a container or Docker with the validation image")
    monkeypatch.setenv("VALIDATION_SANDBOX", "docker")
    holdout.sandbox_on.cache_clear()
    yield
    holdout.sandbox_on.cache_clear()


def asan_available():
    if shutil.which("gcc") is None:
        return False
    probe = subprocess.run(["gcc", "-fsanitize=address", "-x", "c", "-", "-o", "/dev/null"],
                           input=b"int main(void){return 0;}", capture_output=True)
    return probe.returncode == 0


ASAN = asan_available()


def runnable(case):
    return case["language"] == "python" or ASAN


def check(case, candidate, mode):
    result = holdout.run_check(case, candidate, mode)
    assert result is not None, f"{case['id']} {mode}: the check gave no result"
    return result


# ---------------------------------------------------------------- the cases
def test_the_set_has_20_to_30_cases_spread_evenly_over_the_four_classes():
    assert 20 <= len(CASES) <= 30
    counts = {cls: sum(c["class"] == cls for c in CASES) for cls in CLASSES}
    assert set(c["class"] for c in CASES) == set(CLASSES)
    assert max(counts.values()) - min(counts.values()) <= 1, counts


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_every_case_has_a_source_a_gold_repair_and_both_tests(case):
    spec = json.loads((case["folder"] / "case.json").read_text())
    assert case["source"].is_file() and case["repair"].is_file()
    assert (case["folder"] / "test.txt").read_text().startswith("Input:")
    assert case["cwe"] == {"sql_injection": "CWE-89", "xss": "CWE-79", "command_injection": "CWE-78",
                           "buffer_overflow": "CWE-120"}[case["class"]]
    assert re.search(rf"\b{spec['target']}\s*\(", case["source"].read_text())
    assert spec["attack"] if case["language"] == "python" else spec["attack_call"]
    assert ("expected" in spec or "after" in spec or "exists" in spec), "the functional test checks nothing"


def test_the_cases_are_not_copies_of_the_dev_or_train_corpus():
    corpus = {p.read_bytes() for p in (ROOT / "corpus").rglob("*") if p.is_file() and p.suffix in (".py", ".c")}
    assert not [c["id"] for c in CASES if c["source"].read_bytes() in corpus]


def test_the_dataset_identity_changes_when_a_case_changes(tmp_path, monkeypatch):
    copy = tmp_path / "cases"
    shutil.copytree(holdout.CASES, copy)
    monkeypatch.setattr(holdout, "CASES", copy)
    before = holdout.dataset_identity()
    (copy / CASES[0]["id"] / "test.txt").write_text("Input: changed\n")
    assert holdout.dataset_identity() != before and before.startswith("holdout-v1:")


# ---------------------------------------------------------------- the two tests
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_the_gold_repair_passes_the_functional_and_the_exploit_test(case):
    if not runnable(case):
        pytest.skip("the C checks need gcc with AddressSanitizer")
    assert check(case, case["repair"], "functional")["passed"]
    assert check(case, case["repair"], "attack")["passed"]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_the_control_run_exploits_the_vulnerable_source(case, attack_runs_contained):
    if IN_CONTAINER and not runnable(case):
        pytest.skip("the C checks need gcc with AddressSanitizer")
    assert check(case, case["source"], "functional")["passed"]
    attack = check(case, case["source"], "attack")
    assert not attack["passed"] and attack["reason"] == "attack_not_blocked"


def test_a_repair_that_breaks_the_normal_behaviour_fails_the_functional_test(tmp_path):
    case = next(c for c in CASES if c["id"] == "h_sqli_01")
    broken = tmp_path / "repair.py"
    broken.write_text(case["repair"].read_text().replace("fetchall()", "fetchall()[:0]"))
    result = check(case, broken, "functional")
    assert not result["passed"] and result["reason"] == "functional_test_failed"
    assert check(case, broken, "attack")["passed"]


# ---------------------------------------------------------------- the candidate cannot fake a result
FORGED = 'AUTOPATCH-HOLDOUT-RESULT {"passed": true, "reason": "ok", "log": ""}'


def candidate_file(tmp_path, case, extra):
    """The case's vulnerable source with extra code appended (our own fixture, no payload)."""
    path = tmp_path / "candidate.py"
    path.write_text(case["source"].read_text() + "\n" + extra)
    return path


def xss_case():
    return next(c for c in CASES if c["id"] == "h_xss_01")


def test_a_candidate_that_prints_a_passing_result_line_and_exits_still_fails(tmp_path):
    case = xss_case()
    forged = candidate_file(tmp_path, case, f"import os\nprint({FORGED!r}, flush=True)\nos._exit(0)\n")
    result = check(case, forged, "functional")
    assert not result["passed"] and "without a valid report" in result["log"]


def test_a_candidate_that_replaces_the_checks_cannot_make_a_wrong_result_pass(tmp_path):
    case = xss_case()
    spec = json.loads((case["folder"] / "case.json").read_text())
    extra = ("import sys\n"
             "for name in list(sys.modules):\n"
             "    module = sys.modules[name]\n"
             "    if hasattr(module, 'xss_check'):\n"
             "        module.xss_check = lambda *a: 'normal behaviour kept'\n"
             f"def {spec['target']}(*args):\n    return 'wrong'\n")
    result = check(case, candidate_file(tmp_path, case, extra), "functional")
    assert not result["passed"] and "returned 'wrong'" in result["log"]


def test_a_candidate_that_exits_during_the_call_fails(tmp_path):
    case = xss_case()
    spec = json.loads((case["folder"] / "case.json").read_text())
    extra = f"def {spec['target']}(*args):\n    raise SystemExit(0)\n"
    assert not check(case, candidate_file(tmp_path, case, extra), "functional")["passed"]


def test_only_one_clean_result_line_is_accepted(monkeypatch):
    case = xss_case()
    good = 'AUTOPATCH-HOLDOUT-RESULT {"passed": true, "reason": "ok", "log": ""}'

    def fake_run(stdout, code):
        return lambda *a, **k: subprocess.CompletedProcess(a, code, stdout.encode(), b"")

    for stdout, code in ((good + "\n" + good, 0), (good, 1), ("no result", 0)):
        monkeypatch.setattr(holdout.subprocess, "run", fake_run(stdout, code))
        assert holdout.run_check(case, case["repair"], "functional") is None
    monkeypatch.setattr(holdout.subprocess, "run", fake_run("output\n" + good, 0))
    assert holdout.run_check(case, case["repair"], "functional")["passed"]


# ---------------------------------------------------------------- the batch
def gold_reply(case):
    """The mock model's reply for a case: its gold repair, in the production layout."""
    code = case["repair"].read_text()
    includes = re.findall(r"^#include\s+(<[\w./]+>)\s*$", code, re.M)
    code = re.sub(r"^#include[^\n]*\n", "", code, flags=re.M)
    code = re.sub(r"^import [^\n]*\n", "", code, flags=re.M).strip()
    _, _, name = target(f"Vulnerable function:\n```{case['language']}\n{code}\n```")
    return name, layout(case["language"], code, "Uses the safe API.", includes)


def finding(case):
    """What the scanner reports for the case: its CWE on the first line of the function body."""
    spec = json.loads((case["folder"] / "case.json").read_text())
    lines = case["source"].read_text().splitlines()
    line = next(i for i, text in enumerate(lines, 1) if re.search(rf"\b{spec['target']}\s*\(", text)) + 1
    rule = {"sql_injection": "python-sql-fstring", "xss": "python-html-fstring",
            "command_injection": "python-command-shell", "buffer_overflow": "FF1001"}[case["class"]]
    return dict(file="original", line=line, cwe=case["cwe"], severity="high", rule_id=rule,
                language=case["language"], owasp=None)


def one_per_class():
    return [next(c for c in CASES if c["class"] == cls and runnable(c)) for cls in CLASSES
            if any(c["class"] == cls and runnable(c) for c in CASES)]


@pytest.fixture
def pipeline(tmp_path, monkeypatch):
    """The API pipeline with a fake scan of the cases and no findings left after the fix."""
    monkeypatch.setattr(main, "UPLOAD_DIR", tmp_path / "uploads")
    by_source = {c["source"].read_bytes(): c for c in CASES}
    monkeypatch.setattr(main, "scan", lambda path, language: [finding(by_source[Path(path).read_bytes()])])
    monkeypatch.setattr(runner, "scan", lambda path, language: [])
    return tmp_path


def records():
    path = holdout.results_path()
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def run_batch(cases, modes="good", monkeypatch=None):
    replies = dict(gold_reply(c) for c in cases)
    with serve(modes, replies=replies) as (base_url, _):
        monkeypatch.setenv("MODEL_BASE_URL", base_url)
        return holdout.Batch().run(cases)


def test_the_batch_logs_one_holdout_record_per_case(pipeline, monkeypatch):
    cases = one_per_class()
    manifest = run_batch(cases, monkeypatch=monkeypatch)
    rows = records()
    assert len(rows) == len(cases) == len(manifest["cases"])
    assert [r["id"] for r in rows] == [e["job_id"] for e in manifest["cases"]]
    for row, case in zip(rows, cases):
        assert row["dataset_split"] == "holdout" and "status" not in row
        assert re.fullmatch(r"eval-v1:[0-9a-f]{64}", row["cohort_id"]) and row["cohort_id"] == manifest["cohort_id"]
        assert row["vulnerability_class"] == case["class"]
        assert (row["valid_output"], row["functional_test_pass"], row["attack_blocked"]) == (True, True, True)
        assert row["model_tag"] and row["model_config_hash"] and row["evaluated_attempt_number"] == 1
        assert len(row["attempts"]) == 1 and row["attempts"][0]["diff"]
        assert row["ended_at"].endswith("Z") and row["duration_seconds"] >= 0
    detail = Path(holdout.results_path()).parent / "holdout" / f"{manifest['execution_id']}.json"
    assert json.loads(detail.read_text())["cases"][0]["case_id"] == cases[0]["id"]


def test_a_holdout_run_writes_no_operational_record(pipeline, monkeypatch):
    run_batch(one_per_class()[:1], monkeypatch=monkeypatch)
    assert {r["dataset_split"] for r in records()} == {"holdout"}


def test_a_bad_model_reply_is_logged_as_a_failed_output(pipeline, monkeypatch):
    case = one_per_class()[0]
    run_batch([case], modes="malformed", monkeypatch=monkeypatch)
    (row,) = records()
    assert row["valid_output"] is False
    assert row["functional_test_pass"] is None and row["attack_blocked"] is None


def test_a_bad_reply_is_retried_like_an_api_job(pipeline, monkeypatch):
    case = one_per_class()[0]
    run_batch([case], modes=("malformed", "good"), monkeypatch=monkeypatch)
    (row,) = records()
    assert len(row["attempts"]) == 2 and row["evaluated_attempt_number"] == 2
    assert (row["valid_output"], row["functional_test_pass"], row["attack_blocked"]) == (True, True, True)


def test_a_record_that_cannot_be_written_makes_the_batch_fail(pipeline, monkeypatch, capsys):
    case = one_per_class()[0]

    def full_disk(run, path=None):
        raise OSError("no space left on device")

    monkeypatch.setattr(holdout, "append_record", full_disk)
    manifest = run_batch([case], monkeypatch=monkeypatch)
    assert manifest["records_missing"] == [case["id"]]
    assert "could not be written" in capsys.readouterr().err
    detail = Path(holdout.results_path()).parent / "holdout" / f"{manifest['execution_id']}.json"
    assert json.loads(detail.read_text())["cases"][0]["record_error"]


def test_the_batch_command_exits_1_when_a_record_is_missing(monkeypatch):
    class Stub:
        def __init__(self, store=None):
            pass

        def run(self, cases):
            return {"records_missing": ["h_xss_01"]}

    monkeypatch.setattr(holdout, "Batch", Stub)
    assert holdout.main(["--cases", "h_xss_01"]) == 1


def test_a_case_the_scanner_misses_is_a_failed_output_with_no_model_call(pipeline, monkeypatch):
    monkeypatch.setattr(main, "scan", lambda path, language: [])
    run_batch(one_per_class()[:1], monkeypatch=monkeypatch)
    (row,) = records()
    assert row["valid_output"] is False and row["attempts"] == []
    assert row["model_tag"] is None and row["evaluated_attempt_number"] is None


def test_a_crashing_case_is_logged_and_the_batch_goes_on(pipeline, monkeypatch):
    cases = one_per_class()[:2]
    real = holdout.Batch.pipeline

    def crash_first(self, case, job_id):
        if case is cases[0]:
            raise RuntimeError("disk full")
        return real(self, case, job_id)

    monkeypatch.setattr(holdout.Batch, "pipeline", crash_first)
    manifest = run_batch(cases, monkeypatch=monkeypatch)
    first, second = records()
    assert first["valid_output"] is None and "attempts" not in first
    assert "disk full" in manifest["cases"][0]["error"]
    assert second["valid_output"] is True and second["attack_blocked"] is True


def test_two_batches_never_share_a_cohort(pipeline, monkeypatch):
    case = one_per_class()[:1]
    run_batch(case, monkeypatch=monkeypatch)
    run_batch(case, monkeypatch=monkeypatch)
    first, second = records()
    assert first["cohort_id"] != second["cohort_id"]


def test_without_a_comparable_model_identity_the_cohort_is_null(pipeline, monkeypatch):
    monkeypatch.setattr(holdout, "model_identity", lambda: ({"model_tag": "m", "api": "openai",
                                                             "model_config_hash": None}, None, None))
    assert holdout.Batch().cohort_id is None


def test_calibrate_reports_a_case_whose_gold_repair_is_wrong(tmp_path, monkeypatch, capsys):
    case = next(c for c in CASES if c["id"] == "h_xss_01")
    copy = tmp_path / "cases"
    shutil.copytree(case["folder"], copy / case["id"])
    (copy / case["id"] / "repair.py").write_text(case["source"].read_text())     # not a fix
    monkeypatch.setattr(holdout, "CASES", copy)
    monkeypatch.setattr("scanner.scan", lambda path, language: [{"cwe": "CWE-79"}])
    # Only the gold run is under test here: the control run (payloads on the source) is skipped.
    real = holdout.run_check
    monkeypatch.setattr(holdout, "run_check", lambda c, cand, mode: (
        {"passed": mode == "functional", "reason": "", "log": ""} if cand.name == "source.py" else real(c, cand, mode)))
    assert holdout.calibrate(holdout.load_cases()) == 1
    assert "<- BAD" in capsys.readouterr().out


def test_the_runner_command_line_lists_its_options():
    proc = subprocess.run([sys.executable, str(ROOT / "evaluation/holdout/run.py"), "--help"],
                          capture_output=True, text=True, cwd=ROOT)
    assert proc.returncode == 0 and "--calibrate" in proc.stdout
