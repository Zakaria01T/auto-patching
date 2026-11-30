from pathlib import Path

import pytest

from training.functional_check import CASE_REGISTRY, parse_testtxt


ROOT = Path(__file__).resolve().parents[1]
GOLD_TEST_EXPECTATIONS = {
    "gold_sqli_01": {
        "input": {"number": "A-100"},
        "normal_result": "[(1, 50.0)]",
        "expected": [(1, 50.0)],
    },
    "gold_sqli_02": {
        "input": {"team_id": 1, "name": "blue"},
        "normal_result": "team 1 is named blue and its owner is still alice",
        "expected": [("blue", "alice")],
    },
    "gold_xss_01": {
        "input": {"name": "Sara"},
        "normal_result": '"<h1>Welcome Sara</h1>"',
        "expected": "<h1>Welcome Sara</h1>",
    },
    "gold_xss_02": {
        "input": {"url": "https://example.com/sara", "label": "Sara"},
        "normal_result": '"<a href=\'https://example.com/sara\'>Sara</a>"',
        "expected": "<a href='https://example.com/sara'>Sara</a>",
    },
    "gold_cmdi_01": {
        "input": {"folder": "docs"},
        "normal_result": "returns 0 and creates out.tgz",
        "expected": (0, True),
    },
    "gold_cmdi_02": {
        "input": {"filename": "notes.txt"},
        "normal_result": 'returns b"a\\nb\\n"',
        "expected": b"a\nb\n",
    },
}


@pytest.mark.parametrize("case_id", CASE_REGISTRY)
def test_gold_registry_matches_its_testtxt(case_id):
    test_path = ROOT / "corpus" / "train" / case_id / "test.txt"
    values, normal_result = parse_testtxt(test_path)
    expected = GOLD_TEST_EXPECTATIONS[case_id]
    registry = CASE_REGISTRY[case_id]

    assert values == expected["input"], f"{case_id}: Input changed in test.txt"
    assert normal_result == expected["normal_result"], (
        f"{case_id}: Normal result changed in test.txt"
    )
    assert registry["input"] == expected["input"], (
        f"{case_id}: registry input no longer matches test.txt"
    )
    assert registry["expected"] == expected["expected"], (
        f"{case_id}: registry expected value no longer matches test.txt"
    )
