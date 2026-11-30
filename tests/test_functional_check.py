import shutil
from pathlib import Path
import subprocess
import sys

import pytest

from training.functional_check import (
    CASE_REGISTRY,
    DEV_CASES,
    DEV_CASE_REGISTRY,
    functional_check,
    parse_testtxt,
)

ROOT = Path(__file__).resolve().parents[1]
TRAIN = ROOT / "corpus" / "train"


def _source(case_id, version):
    extension = "py"
    return (TRAIN / case_id / f"{version}.{extension}").read_text(encoding="utf-8")


@pytest.mark.parametrize("case_id", CASE_REGISTRY)
def test_gold_repairs_preserve_normal_behavior(case_id):
    if case_id == "gold_cmdi_01" and shutil.which("tar") is None:
        pytest.skip("tar is required for gold_cmdi_01")
    if case_id == "gold_cmdi_02" and shutil.which("head") is None:
        pytest.skip("head is required for gold_cmdi_02")

    result = functional_check(case_id, _source(case_id, "repair"))

    assert result["passed"], result["test_output"]
    assert result["reason"] is None
    assert len(result["test_output"]) <= 800


@pytest.mark.parametrize("case_id", CASE_REGISTRY)
def test_vulnerable_sources_have_same_normal_behavior(case_id):
    if case_id == "gold_cmdi_01" and shutil.which("tar") is None:
        pytest.skip("tar is required for gold_cmdi_01")
    if case_id == "gold_cmdi_02" and shutil.which("head") is None:
        pytest.skip("head is required for gold_cmdi_02")

    result = functional_check(case_id, _source(case_id, "vulnerable"))

    assert result["passed"], result["test_output"]


BROKEN_PATCHES = {
    "gold_sqli_01": "def find_invoice(conn, number):\n    return []\n",
    "gold_sqli_02": "def rename_team(conn, team_id, name):\n    return None\n",
    "gold_xss_01": "def welcome(name):\n    return ''\n",
    "gold_xss_02": "def profile_link(url, label):\n    return ''\n",
    "gold_cmdi_01": "def archive_folder(folder):\n    return 1\n",
    "gold_cmdi_02": "def first_lines(filename):\n    return b''\n",
}


@pytest.mark.parametrize("case_id,source", BROKEN_PATCHES.items())
def test_broken_patch_fails_normal_behavior(case_id, source):
    result = functional_check(case_id, source)

    assert result["passed"] is False
    assert result["reason"] == "functional_test_failed"
    assert result["test_output"]


def test_unknown_case_returns_failure():
    result = functional_check("unknown_case", "def anything(): pass\n")

    assert result == {
        "passed": False,
        "reason": "unknown_case",
        "test_output": "unknown_case",
    }


def test_timeout_returns_failure():
    source = "def find_invoice(conn, number):\n    while True: pass\n"

    result = functional_check("gold_sqli_01", source, timeout=1)

    assert result["passed"] is False
    assert result["reason"] == "timeout"


def test_syntax_error_returns_compile_error():
    result = functional_check("gold_sqli_01", "def find_invoice(:\n    pass\n")

    assert result["passed"] is False
    assert result["reason"] == "compile_error"
    assert result["test_output"]


def test_import_error_returns_failure():
    source = "import module_that_does_not_exist_for_this_test\n"

    result = functional_check("gold_sqli_01", source)

    assert result["passed"] is False
    assert result["reason"] == "import_error"
    assert result["test_output"]


def _dev_source(case_id):
    folder = ROOT / "corpus" / "dev" / case_id
    source = next(folder / f"source.{extension}" for extension in ("py", "c")
                  if (folder / f"source.{extension}").is_file())
    return source.read_text(encoding="utf-8")


@pytest.mark.parametrize("case_id", DEV_CASE_REGISTRY)
def test_dev_case_source_preserves_testtxt_normal_behavior(case_id):
    if case_id.startswith("bof_") and shutil.which("gcc") is None:
        pytest.skip("gcc is required for dev C cases")

    result = functional_check(case_id, _dev_source(case_id))

    assert result["passed"], result["test_output"]
    assert result["reason"] is None
    assert len(result["test_output"]) <= 800


@pytest.mark.parametrize("case_id", DEV_CASE_REGISTRY)
def test_dev_registry_matches_input_and_expected_text_in_testtxt(case_id):
    case = DEV_CASE_REGISTRY[case_id]
    values, normal_result = parse_testtxt(DEV_CASES[case_id]["test_file"])
    expected_fields = set(case["arguments"])
    if "stdin" in values:
        expected_fields.add("stdin")

    assert set(values) == expected_fields, f"{case_id}: input fields changed in test.txt"
    assert normal_result == case["normal_result"], f"{case_id}: Normal result changed in test.txt"


DEV_BROKEN_PATCHES = {
    "sqli_01": "def get_user(conn, username):\n    return []\n",
    "xss_01": "def greet_page(name):\n    return ''\n",
    "cmdi_03": "def backup_folder(folder):\n    return 1\n",
    "bof_02": '#include <stdio.h>\nvoid greet(const char *name) { puts("broken"); }\n',
}


@pytest.mark.parametrize("case_id,source", DEV_BROKEN_PATCHES.items())
def test_dev_broken_patch_fails(case_id, source):
    result = functional_check(case_id, source)

    assert result["passed"] is False
    assert result["reason"] == "functional_test_failed"


def test_all_cli_reports_every_registered_case():
    result = subprocess.run(
        [sys.executable, str(ROOT / "training" / "functional_check.py"), "--all"],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "case | source file | result | test_output" in result.stdout
    assert "38 passed, 0 failed" in result.stdout
