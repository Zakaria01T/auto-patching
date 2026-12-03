"""Read-only dashboard for schema-v1 run projections."""

from __future__ import annotations

import streamlit as st

try:  # Supports both `streamlit run ui/app.py` multipage imports and package tests.
    from ui.dashboard_metrics import (
        CLASS_LABELS,
        attempt_details,
        calculate_dashboard,
        is_fix,
        load_results,
        results_path,
    )
except ModuleNotFoundError:  # Streamlit may put ui/ rather than the repo root on sys.path.
    from dashboard_metrics import CLASS_LABELS, attempt_details, calculate_dashboard, is_fix, load_results, results_path


def _display(value, suffix=""):
    if value is None:
        return "N/A"
    if type(value) is int:
        return f"{value:,}{suffix}"
    if isinstance(value, float):
        return f"{value:,.2f}{suffix}"
    return str(value)


def _metric_label(value, denominator, label):
    return f"{_display(value)}{label} · {denominator} eligible runs"


st.title("Metrics Dashboard")
source = results_path()
st.caption(f"Read-only results projection: `{source}`")
records, malformed_count, errors = load_results(source)
if malformed_count:
    st.warning(f"Skipped {malformed_count} malformed record(s). Valid records remain available below.")
    with st.expander("Malformed record details"):
        for error in errors:
            st.text(error)
if not records:
    st.info("No valid run records are available yet. Add schema-v1 JSONL projections to the configured results path.")
    st.stop()

split_values = sorted({row["dataset_split"] for row in records})
selected_split = st.selectbox("Dataset split", split_values)
split_rows = [row for row in records if row["dataset_split"] == selected_split]
unattributed_count = sum(row["cohort_id"] is None for row in split_rows)
cohort_values = sorted({row["cohort_id"] for row in split_rows if row["cohort_id"] is not None})
if unattributed_count:
    st.warning(f"{unattributed_count} row(s) in this split have no cohort_id and are excluded from cohort metrics.")
if not cohort_values:
    st.info("No attributed cohort is available for this split, so metrics cannot be compared safely.")
    st.stop()
selected_cohort = st.selectbox("Compatible cohort", cohort_values)
scoped_records = [row for row in split_rows if row["cohort_id"] == selected_cohort]
if selected_split in {"dev", "benchmark"}:
    st.caption(
        "These aggregates use the rows present in this cohort file. Schema v1 does not contain an "
        "assignment-ledger count or publication state, so cohort completeness must be verified by P6."
    )
elif selected_split == "operational":
    st.caption(
        "The producer must include only eligible remediation runs. Schema v1 has no separate "
        "target-enrollment flag for distinguishing a no-finding acceptance from an unclassified run."
    )
view = calculate_dashboard(scoped_records)
metrics = view["overall"]
columns = st.columns(4)
columns[0].metric("Fix rate", _display(metrics["fix_rate_pct"], "%"),
                  _metric_label(metrics["fixes"], metrics["eligible_runs"], " fixes"))
if selected_split == "operational" and metrics["indeterminate_outcomes"]:
    st.caption(
        f"Operational fix rate is not measurable: {metrics['indeterminate_outcomes']} eligible run(s) "
        "lack valid-output, functional-test, or attack evidence. Unknown outcomes do not count as fixes."
    )
elif metrics["indeterminate_outcomes"]:
    st.caption(f"{metrics['indeterminate_outcomes']} eligible run(s) have incomplete fix evidence and do not count as fixes.")
regression_text = _display(metrics["regression_count"])
regression_delta = (f"{_display(metrics['regression_rate_pct'], '%')} of "
                    f"{metrics['regressions_evaluable']} evaluable")
columns[1].metric("Regressions", regression_text, regression_delta)
retry_average = _display(metrics["retry_average"])
retry_delta = (f"{_display(metrics['retry_total'])} total retries · "
               f"{metrics['retry_histories_known']}/{metrics['eligible_runs']} histories complete"
               if metrics["retry_history_complete"]
               else f"{metrics['retry_histories_known']}/{metrics['eligible_runs']} histories complete")
columns[2].metric("Average retries per run", retry_average, retry_delta)
if not metrics["retry_history_complete"]:
    st.caption(
        f"Known-history subtotal: {metrics['retry_known_subtotal']} retries across "
        f"{metrics['retry_histories_known']}/{metrics['eligible_runs']} eligible runs."
    )
time_text = _display(metrics["time_per_fix_mean_seconds"], " s")
time_delta = (f"median {_display(metrics['time_per_fix_median_seconds'], ' s')} · "
              f"{metrics['fixes_with_duration']}/{metrics['fixes']} fixes timed")
columns[3].metric("Time per fix", time_text, time_delta)

st.subheader("Fix rate")
if view["fix_rate_chart"]:
    st.line_chart(view["fix_rate_chart"], x="run", y=["fix_rate_pct", "target_pct"])
    st.caption("The flat target series marks the 80% fix-rate threshold; values are cumulative over eligible runs.")
else:
    if metrics["eligible_runs"] and metrics["fix_rate_pct"] is None:
        st.info("Fix-rate chart unavailable: this cohort lacks required outcome evidence.")
    else:
        st.info("No eligible runs to chart.")

st.subheader("By vulnerability type")
class_rows = []
for key, label in CLASS_LABELS.items():
    values = view["per_class"][key]
    class_rows.append({
        "Vulnerability type": label,
        "Eligible runs": values["eligible_runs"],
        "Fixes": values["fixes"],
        "Fix rate": _display(values["fix_rate_pct"], "%"),
        "Regressions": values["regression_count"],
        "Retries": _display(values["retry_total"]),
        "Mean retries/run": _display(values["retry_average"]),
        "Mean time/fix": _display(values["time_per_fix_mean_seconds"], " s"),
    })
st.dataframe(class_rows, hide_index=True, width="stretch")

left, right = st.columns(2)
with left:
    st.subheader("Retries by run")
    retry_rows = []
    for row in view["runs"]:
        attempts = row.get("attempts")
        retry_rows.append({
            "Run": row["id"],
            "Vulnerability type": CLASS_LABELS.get(row["vulnerability_class"], "Unknown"),
            "Retries": _display(max(0, len(attempts) - 1)) if isinstance(attempts, list) else "Unknown",
        })
    st.dataframe(retry_rows, hide_index=True, width="stretch")
with right:
    st.subheader("Time per successful fix")
    timing_rows = [
        {"Run": row["id"], "Seconds": row["duration_seconds"]}
        for row in view["runs"] if row["valid_output"] is True
        and row["functional_test_pass"] is True and row["attack_blocked"] is True
    ]
    st.dataframe(timing_rows, hide_index=True, width="stretch")

st.subheader("Run details")
if view["runs"]:
    run_rows = []
    for run in view["runs"]:
        outcome_known = all(run[key] is not None for key in
                            ("valid_output", "functional_test_pass", "attack_blocked"))
        attempts = run.get("attempts")
        run_rows.append({
            "Run": run["id"],
            "Vulnerability type": CLASS_LABELS.get(run["vulnerability_class"], "Unclassified / not recorded"),
            "Status": run.get("status", run["dataset_split"]),
            "Fix": "Confirmed" if is_fix(run) else ("Not confirmed" if outcome_known else "Indeterminate"),
            "Regression": {True: "Yes", False: "No", None: "Unknown"}[run["regression"]],
            "Retries": _display(max(0, len(attempts) - 1)) if isinstance(attempts, list) else "Unknown",
            "Duration (s)": run["duration_seconds"],
            "PR link": run["pr_link"] or "Not recorded",
        })
    st.dataframe(run_rows, hide_index=True, width="stretch")
    labels = {f"{row['id']} · {row.get('status', row['dataset_split'])}": row for row in view["runs"]}
    selected = st.selectbox("Select a run", list(labels))
    row = labels[selected]
    st.write({key: row.get(key) for key in (
        "id", "dataset_split", "cohort_id", "model_tag", "vulnerability_class", "status",
        "valid_output", "functional_test_pass", "attack_blocked", "scanner_execution",
        "scanner_cleared", "regression", "duration_seconds", "ended_at",
    )})
    if row.get("pr_link"):
        st.link_button("Open pull request", row["pr_link"])
    else:
        st.caption("No PR link recorded.")
    for detail in attempt_details(row):
        with st.expander(f"Attempt {detail['attempt_number']}"):
            st.markdown("**Diff**")
            if detail["diff"]:
                st.code(detail["diff"], language="diff")
            else:
                st.caption("No diff recorded.")
            st.markdown("**Validation result**")
            if detail["validation_result"] is not None:
                st.json(detail["validation_result"])
            else:
                st.caption("No validation result recorded.")
else:
    st.info("No eligible run details to show.")

st.subheader("Needs human review")
if view["needs_human"]:
    st.dataframe([
        {"Run": row["id"], "Vulnerability type": CLASS_LABELS.get(row["vulnerability_class"], "Unknown"),
         "Attempts": _display(len(row["attempts"])) if isinstance(row.get("attempts"), list) else "Unknown",
         "PR": row.get("pr_link") or "Not recorded"}
        for row in view["needs_human"]
    ], hide_index=True, width="stretch")
else:
    st.info("No eligible runs are currently flagged needs_human.")

