"""Pure-function tests for the read-only metrics dashboard."""

import json
from pathlib import Path

from streamlit.testing.v1 import AppTest

from ui import dashboard_metrics as dm


FIXTURE = Path(__file__).parent / "fixtures" / "dashboard_sample.jsonl"
PAGE = Path(__file__).resolve().parents[1] / "ui" / "pages" / "2_Metrics_Dashboard.py"


def record(run_id, vclass, status=None, *, valid, functional, attack, regression,
           duration, attempts, ended_at, dataset_split="dev"):
    result = {
        "schema_version": 1,
        "id": f"00000000-0000-4000-8000-{int(run_id[1:]):012d}",
        "dataset_split": dataset_split,
        "cohort_id": ("ops-v1:" if dataset_split == "operational" else "eval-v1:") + "a" * 64,
        "model_tag": "test-model",
        "api": "ollama",
        "model_config_hash": None,
        "vulnerability_class": vclass,
        "attempts": attempts,
        "evaluated_attempt_number": len(attempts) or None,
        "duration_seconds": duration,
        "ended_at": ended_at,
        "valid_output": valid,
        "functional_test_pass": functional,
        "attack_blocked": attack,
        "scanner_execution": True,
        "scanner_cleared": None,
        "regression": regression,
        "pr_link": None,
    }
    if dataset_split == "operational":
        result["status"] = status
    return result


def attempts(count):
    return [{
        "attempt_number": i,
        "timestamp": f"2026-12-01T10:00:0{i}Z",
        "raw_model_answer": "answer",
        "corrected_function": "def f(): pass",
        "diff": "diff",
        "validation_result": None,
    } for i in range(1, count + 1)]


def hand_calculated_records():
    # Hand calculation: 4 eligible runs, 2 fixes => 50%; regression is true on
    # 1 of 3 evaluable rows => 1 (33 1/3%); retries are 1+2+0+0=3 (0.75/run).
    # The 2 successful fixes took 10 and 30 seconds => mean and median 20 seconds.
    return [
        record("r1", "sql_injection", "accepted", valid=True, functional=True, attack=True,
               regression=False, duration=10, attempts=attempts(2), ended_at="2026-12-01T10:00:00Z"),
        record("r2", "sql_injection", "needs_human", valid=True, functional=False, attack=None,
               regression=True, duration=20, attempts=attempts(3), ended_at="2026-12-01T11:00:00Z"),
        record("r3", "xss", "accepted", valid=True, functional=True, attack=True,
               regression=None, duration=30, attempts=[], ended_at="2026-12-01T12:00:00Z"),
        record("r4", "command_injection", "needs_human", valid=True, functional=True, attack=False,
               regression=False, duration=None, attempts=attempts(1), ended_at="2026-12-01T13:00:00Z"),
    ]


def test_hand_calculated_kpis_and_class_breakdown():
    view = dm.calculate_dashboard(hand_calculated_records())
    overall = view["overall"]
    assert overall["eligible_runs"] == 4
    assert overall["fixes"] == 2
    assert overall["fix_rate_pct"] == 50
    assert overall["regression_count"] == 1
    assert overall["regression_rate_pct"] == 100 / 3
    assert overall["regressions_evaluable"] == 3
    assert overall["retry_total"] == 3
    assert overall["retry_average"] == 0.75
    assert overall["time_per_fix_mean_seconds"] == 20
    assert overall["time_per_fix_median_seconds"] == 20
    assert view["per_class"]["sql_injection"]["eligible_runs"] == 2
    assert view["per_class"]["sql_injection"]["fixes"] == 1
    assert view["per_class"]["sql_injection"]["fix_rate_pct"] == 50
    assert view["per_class"]["xss"]["fix_rate_pct"] == 100
    assert view["per_class"]["buffer_overflow"]["fix_rate_pct"] is None


def test_fix_chart_has_measured_cumulative_rate_and_80_percent_target():
    chart = dm.calculate_dashboard(hand_calculated_records())["fix_rate_chart"]
    assert len(chart) == 4
    assert [row["target_pct"] for row in chart] == [80.0] * 4
    assert [row["fix_rate_pct"] for row in chart] == [100, 50, 200 / 3, 50]


def test_chart_orders_optional_fractional_utc_timestamps_by_instant():
    later_fix = record("r2", "xss", valid=True, functional=True, attack=True,
                       regression=None, duration=2, attempts=[],
                       ended_at="2026-12-01T10:00:00.1Z")
    earlier_failure = record("r1", "xss", valid=False, functional=False, attack=False,
                              regression=None, duration=None, attempts=[],
                              ended_at="2026-12-01T10:00:00Z")
    chart = dm.calculate_dashboard([later_fix, earlier_failure])["fix_rate_chart"]
    assert [point["fix_rate_pct"] for point in chart] == [0, 50]


def test_unsupported_split_is_rejected_until_dashboard_contract_changes():
    row = record("r1", "xss", valid=True, functional=True, attack=True,
                 regression=False, duration=5, attempts=[],
                 ended_at="2026-12-01T10:00:00Z", dataset_split="holdout")
    assert dm.validate_record(row) == "unknown dataset_split"


def test_operational_chart_is_suppressed_when_required_evidence_is_unknown():
    row = record("r1", "xss", "needs_human", valid=True, functional=False, attack=None,
                 regression=None, duration=None, attempts=attempts(1),
                 ended_at="2026-12-01T10:00:00Z", dataset_split="operational")
    view = dm.calculate_dashboard([row])
    assert view["overall"]["fix_rate_pct"] is None
    assert view["fix_rate_chart"] == []


def test_empty_store_and_division_by_zero(tmp_path):
    records, malformed, errors = dm.load_results(tmp_path / "missing.jsonl")
    assert records == [] and malformed == 0 and errors == []
    metrics = dm.calculate_dashboard(records)["overall"]
    assert metrics["fix_rate_pct"] is None
    assert metrics["regression_rate_pct"] is None
    assert metrics["retry_total"] == 0
    assert metrics["retry_average"] is None
    assert metrics["time_per_fix_mean_seconds"] is None


def test_operational_fix_rate_is_not_published_with_unknown_required_evidence():
    row = record("r1", "xss", "needs_human", valid=True, functional=False, attack=None,
                 regression=None, duration=None, attempts=attempts(1),
                 ended_at="2026-12-01T10:00:00Z", dataset_split="operational")
    metrics = dm.calculate_dashboard([row])["overall"]
    assert metrics["eligible_runs"] == 1
    assert metrics["fixes"] == 0
    assert metrics["fix_rate_pct"] is None
    assert metrics["indeterminate_outcomes"] == 1


def test_invalid_json_missing_field_unknown_class_and_status_are_counted(tmp_path):
    good = hand_calculated_records()[0]
    missing = dict(good)
    missing.pop("attack_blocked")
    wrong_type = dict(good, valid_output=1)
    unknown_class = dict(good, vulnerability_class="cobol_injection")
    unknown_status = dict(good, dataset_split="operational", status="finished")
    path = tmp_path / "records.jsonl"
    path.write_text("\n".join([
        json.dumps(good), "{bad json", json.dumps(missing), json.dumps(wrong_type),
        json.dumps(unknown_class), json.dumps(unknown_status),
    ]) + "\n", encoding="utf-8")
    rows, malformed, errors = dm.load_results(path)
    assert rows == [good]
    assert malformed == 5
    assert len(errors) == 5
    assert any("invalid JSON" in error for error in errors)
    assert any("missing required fields" in error for error in errors)
    assert any("valid_output must be a boolean" in error for error in errors)
    assert any("unknown vulnerability_class" in error for error in errors)
    assert any("unknown status" in error for error in errors)


def test_run_details_expose_diff_validation_and_pr_link():
    original = FIXTURE.read_bytes()
    records, malformed, _ = dm.load_results(FIXTURE)
    assert FIXTURE.read_bytes() == original  # reading the projection never mutates it
    assert malformed == 0
    row = records[0]
    details = dm.attempt_details(row)
    assert details[0]["diff"].startswith("--- a/app.py")
    assert details[0]["validation_result"]["test_output"] == "Passed"
    assert row["pr_link"] == "https://github.com/example/project/pull/1"


def test_streamlit_page_renders_kpis_chart_and_run_drilldown(monkeypatch):
    monkeypatch.setenv("DASHBOARD_RESULTS_PATH", str(FIXTURE))
    app = AppTest.from_file(str(PAGE)).run()
    assert not app.exception
    values = {metric.label: metric.value for metric in app.metric}
    assert values == {
        "Fix rate": "50.00%",
        "Regressions": "1",
        "Average retries per run": "0.75",
        "Time per fix": "20.00 s",
    }
    assert len(app.get("vega_lite_chart")) == 1
    assert "By vulnerability type" in [heading.value for heading in app.subheader]
    assert app.selectbox[-1].label == "Select a run"
    assert app.expander[0].label == "Attempt 1"
    assert any("--- a/app.py" in item.value for item in app.expander[0].code)
    assert any("test_output" in item.value for item in app.expander[0].json)
    assert [(link.label, link.url) for link in app.get("link_button")] == [
        ("Open pull request", "https://github.com/example/project/pull/1")
    ]


def test_streamlit_page_does_not_render_operational_chart_with_unknown_evidence(monkeypatch, tmp_path):
    row = json.loads(FIXTURE.read_text(encoding="utf-8").splitlines()[0])
    row["id"] = "00000000-0000-4000-8000-000000000099"
    row["status"] = "needs_human"
    row["functional_test_pass"] = None
    path = tmp_path / "incomplete-operational.jsonl"
    path.write_text(json.dumps(row) + "\n", encoding="utf-8")
    monkeypatch.setenv("DASHBOARD_RESULTS_PATH", str(path))
    app = AppTest.from_file(str(PAGE)).run()
    assert not app.exception
    assert len(app.get("vega_lite_chart")) == 0
    assert any("Fix-rate chart unavailable" in message.value for message in app.info)


def test_needs_human_runs_are_a_separate_view():
    rows = hand_calculated_records()
    rows[1].update(dataset_split="operational", status="needs_human")
    rows[3].update(dataset_split="operational", status="needs_human")
    view = dm.calculate_dashboard([rows[1], rows[3]])
    assert [row["id"] for row in view["needs_human"]] == [
        "00000000-0000-4000-8000-000000000002",
        "00000000-0000-4000-8000-000000000004",
    ]


def test_scope_never_combines_different_splits_or_cohorts():
    rows = hand_calculated_records()
    rows[1]["dataset_split"] = "benchmark"
    try:
        dm.calculate_dashboard(rows)
    except ValueError as exc:
        assert "one dataset split and one cohort" in str(exc)
    else:
        raise AssertionError("mixed split aggregation must be rejected")


def test_dashboard_code_does_not_import_backend_or_model_components():
    ui_root = Path(__file__).resolve().parents[1] / "ui"
    sources = [ui_root / "dashboard_metrics.py", ui_root / "pages" / "2_Metrics_Dashboard.py"]
    for source in sources:
        text = source.read_text(encoding="utf-8")
        assert "from scanner" not in text and "import scanner" not in text
        assert "from patcher" not in text and "import patcher" not in text
        assert "from api" not in text and "import api" not in text
        assert "import ollama" not in text.lower()
        assert "from ollama" not in text.lower()

