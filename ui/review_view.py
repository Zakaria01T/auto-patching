"""P7: status tracker, attempt counter, validation steps and the human review view.

Same rules as ui/job_view.py:
- it works on a job dict already cleaned by job_view.parse_job (no API call here);
- it does not import streamlit, so plain pytest can test it;
- every text that comes from the job (diff, logs, model answer) is HTML-escaped;
- every HTML string is built on ONE line (no "\\n"), so Streamlit's markdown parser keeps the block.
"""

from __future__ import annotations

import html

try:
    from ui import job_view as jv
except ImportError:  # `streamlit run ui/app.py` puts ui/ on sys.path, not the repo root
    import job_view as jv

# The attempt budget is not in the job JSON (docs/job.md section 12: P2 and P3 still have to
# agree on it). Change this one number when they do.
MAX_ATTEMPTS = 3

STATUS_LABELS = {
    "patching": "Patching",
    "validating": "Validating",
    "accepted": "Accepted",
    "needs_human": "Needs human review",
}
FLOW = ("patching", "validating", "result")     # the three boxes of the tracker

# The four validation stages, in the order docs/job.md section 5 runs them.
STEP_ORDER = ("git_apply", "functional", "scanner", "attack")
STEP_LABELS = {
    "git_apply": "Apply patch",
    "functional": "Functional test",
    "scanner": "Scanner re-run",
    "attack": "Exploit test",
}
STEP_STATE_TEXT = {
    "pass": ("\u2713", "Passed"),
    "fail": ("\u2717", "Failed"),
    "skipped": ("\u2013", "Skipped"),
    "pending": ("\u2026", "Waiting"),
    "not_run": ("\u2013", "Not run"),
    "unknown": ("?", "Unknown"),
}


# ------------------------------------------------------------------ status

def status_label(status: str) -> str:
    return STATUS_LABELS.get(status) or status.replace("_", " ").capitalize()


def status_badge_html(status: str) -> str:
    """A coloured pill for a job status. Unknown statuses get a neutral pill."""
    css = f"st-{status}" if status in STATUS_LABELS else "st-other"
    return f'<span class="status-badge {css}">{html.escape(status_label(status))}</span>'


def tracker_position(status: str):
    """Index of the current box in FLOW, or None when the status is not one of the four."""
    if status in ("patching", "validating"):
        return FLOW.index(status)
    if status in ("accepted", "needs_human"):
        return FLOW.index("result")
    return None


def attempt_info(job: dict):
    """{'number', 'max', 'text'} for the newest attempt, or None when there is no attempt yet."""
    attempts = job.get("attempts") or []
    if not attempts:
        return None
    number = attempts[-1].get("attempt_number")
    if not isinstance(number, int) or isinstance(number, bool) or number < 1:
        number = len(attempts)
    limit = max(MAX_ATTEMPTS, number)           # never show "attempt 4 of 3"
    return {"number": number, "max": limit, "text": f"Attempt {number} of {limit}"}


def status_overview_html(job: dict) -> str:
    """The tracker (patching -> validating -> accepted / needs human) and the attempt chip."""
    status = job["status"]
    position = tracker_position(status)
    last = latest_attempt(job)
    has_candidate = bool(last and last.get("diff"))
    parts = []
    if position is not None:
        boxes = []
        for index, name in enumerate(FLOW):
            if name == "result":
                label = status_label(status) if position == 2 else "Accepted or needs human"
                css_name = status if position == 2 else "result"
            else:
                label, css_name = status_label(name), name
            state = "done" if index < position else "current" if index == position else "todo"
            if name == "validating" and state == "done" and status == "needs_human" and not has_candidate:
                state = "todo"                  # generation failed: validation never started
            boxes.append(f'<span class="flow-box flow-{state} flow-{css_name}">{html.escape(label)}</span>')
        parts.append('<div class="flow" role="list" aria-label="Job progress">'
                     + '<span class="flow-arrow" aria-hidden="true">\u203a</span>'.join(boxes) + "</div>")
    info = attempt_info(job)
    if info:
        parts.append(f'<span class="attempt-chip">{html.escape(info["text"])}</span>')
    if not parts:
        return ""
    return f'<div class="overview">{"".join(parts)}</div>'


# ------------------------------------------------------- validation steps

def validation_steps(result) -> list[dict]:
    """The four stages of one attempt: [{'key', 'label', 'state'}].

    state is pass, fail, skipped, pending (no result yet), not_run or unknown.
    Rules (docs/job.md section 5): failed_step is the FIRST failing stage, so the stages before
    it passed and the stages after it did not run. The exploit test is not built this sprint:
    an accepted job with an empty exploit_output shows it as "Not run", never as "Passed".
    """
    def build(states):
        return [{"key": k, "label": STEP_LABELS[k], "state": s} for k, s in zip(STEP_ORDER, states)]

    if not isinstance(result, dict):
        return build(["pending"] * 4)
    if result.get("ok") is True:
        exploit_ran = bool(str(result.get("exploit_output") or "").strip())
        return build(["pass", "pass", "pass", "pass" if exploit_ran else "not_run"])
    failed = result.get("failed_step")
    if failed not in STEP_ORDER:
        return build(["unknown"] * 4)
    cut = STEP_ORDER.index(failed)
    return build(["pass"] * cut + ["fail"] + ["skipped"] * (3 - cut))


def steps_html(steps: list[dict]) -> str:
    rows = []
    for step in steps:
        icon, text = STEP_STATE_TEXT[step["state"]]
        rows.append(f'<div class="step step-{step["state"]}"><span class="step-ic" aria-hidden="true">{icon}</span>'
                    f'<span class="step-name">{html.escape(step["label"])}</span>'
                    f'<span class="step-state">{text}</span></div>')
    return f'<div class="steps" role="list" aria-label="Validation steps">{"".join(rows)}</div>'


def latest_attempt(job: dict):
    attempts = job.get("attempts") or []
    return attempts[-1] if attempts else None


def validation_html(job: dict) -> str:
    """'Validation steps' block for the newest attempt (empty when there is no candidate)."""
    attempt = latest_attempt(job)
    if not attempt or not attempt.get("diff"):
        return ""
    steps = validation_steps(attempt.get("validation_result"))
    return ('<div class="job-h">Validation steps</div>' + steps_html(steps))


# ------------------------------------------------------------ human review

def scanner_lines(findings) -> str:
    rows = []
    for f in findings if isinstance(findings, list) else []:
        if isinstance(f, dict):
            rows.append(f"line {f.get('line', '-')}: {f.get('cwe', '-')} {f.get('rule_id', '-')} "
                        f"({f.get('severity', '-')})")
    return "\n".join(rows)


def attempt_error_log(attempt: dict):
    """(title, log text) of what went wrong in one attempt, or (None, '') when nothing did."""
    result = attempt.get("validation_result")
    if not isinstance(result, dict):
        if attempt.get("diff"):
            return ("No validation result",
                    "Validation did not finish for this patch (the validator crashed or was not run).")
        return ("Generation failed", "The model did not produce a usable patch for this attempt.")
    if result.get("ok") is True:
        return None, ""
    step = result.get("failed_step")
    if step == "git_apply":
        text = result.get("apply_log")
    elif step == "functional":
        text = result.get("test_output")
    elif step == "scanner":
        text = scanner_lines(result.get("scanner_findings")) or "The scanner did not clear the finding."
    elif step == "attack":
        text = result.get("exploit_output")
    else:
        text = "\n".join(str(result.get(k) or "") for k in ("apply_log", "test_output", "exploit_output"))
    text = text if isinstance(text, str) and text.strip() else "No log was recorded for this step."
    return f"{STEP_LABELS.get(step, str(step))} failed", text


def review_attempts(job: dict) -> list[dict]:
    """One entry per attempt, oldest first, with everything a reviewer needs."""
    out = []
    for position, attempt in enumerate(job.get("attempts") or [], 1):
        number = attempt.get("attempt_number")
        title, log = attempt_error_log(attempt)
        diff = attempt.get("diff")
        raw = attempt.get("raw_model_answer")
        out.append({
            "number": number if isinstance(number, int) and not isinstance(number, bool) else position,
            "timestamp": attempt.get("timestamp") if isinstance(attempt.get("timestamp"), str) else None,
            "diff": diff if isinstance(diff, str) and diff.strip() else None,
            "steps": validation_steps(attempt.get("validation_result")),
            "error_title": title,
            "error_log": log,
            "raw_answer": raw if isinstance(raw, str) and raw.strip() else None,
        })
    return out


def review_html(job: dict) -> str:
    """The read-only human review view: every attempt with its steps, diff and error log."""
    attempts = review_attempts(job)
    limit = max(MAX_ATTEMPTS, len(attempts))
    out = ['<div class="job-h">Human review <span class="pill pill-warn">Read-only</span></div>',
           '<div class="pane-note">Automation stopped. Below is every attempt, oldest first, '
           'with its diff and its error log.</div>']
    if not attempts:
        out.append('<div class="empty">No attempt was recorded for this job.</div>')
        return "".join(out)
    for item in attempts:
        when = f' <span class="attempt-when">{html.escape(item["timestamp"])}</span>' if item["timestamp"] else ""
        out.append(f'<div class="review-attempt"><div class="fix-h">Attempt {item["number"]} of {limit}{when}</div>')
        out.append(steps_html(item["steps"]))
        out.append('<div class="pane-title review-sub">Diff</div>')
        out.append(jv.diff_html(item["diff"]) if item["diff"] else '<div class="empty">No diff for this attempt.</div>')
        if item["error_title"]:
            out.append(f'<div class="pane-title review-sub">Error log: {html.escape(item["error_title"])}</div>')
            out.append(jv.code_html(item["error_log"], f'Error log, attempt {item["number"]}'))
        if item["raw_answer"] and not item["diff"]:
            out.append('<div class="pane-title review-sub">Model answer (as received)</div>')
            out.append(jv.code_html(item["raw_answer"], f'Model answer, attempt {item["number"]}'))
        out.append("</div>")
    return "".join(out)


REVIEW_CSS = """
<style>
.status-badge { display:inline-block; border-radius:30px; padding:.25rem .8rem; font-size:.85rem;
                font-weight:600; border:1px solid transparent; }
.status-badge.st-patching    { color:#C6DEFF; background:#203A5B; border-color:#3F6AA3; }
.status-badge.st-validating  { color:#E4D4FF; background:#3A2A5C; border-color:#7A5BB8; }
.status-badge.st-accepted    { color:#CFF5D8; background:#14472A; border-color:#2E8B57; }
.status-badge.st-needs_human { color:#FFE7B0; background:#5A4310; border-color:#B8892A; }
.status-badge.st-other       { color:#C0CCDE; background:#1C2638; border-color:#34445D; }
.overview { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap;
            gap:.8rem; margin:1rem 0; text-align:left; }
.flow { display:flex; align-items:center; flex-wrap:wrap; gap:.4rem; }
.flow-arrow { color:#94A9C3; font-size:1.2rem; }
.flow-box { padding:.35rem .8rem; border-radius:8px; font-size:.9rem; font-weight:600;
            border:1px solid var(--border); color:#94A9C3; background:#0B1322; }
.flow-box.flow-done { color:#CFF5D8; border-color:#2E8B57; }
.flow-box.flow-current { color:#07111F; background:#78ABFF; border-color:#78ABFF; }
.flow-box.flow-current.flow-accepted { background:#4CC38A; border-color:#4CC38A; }
.flow-box.flow-current.flow-needs_human { background:#F0B84A; border-color:#F0B84A; }
.attempt-chip { color:#C6DEFF; background:#203A5B; border-radius:30px; padding:.3rem .9rem;
                font-size:.9rem; font-weight:700; }
.steps { display:grid; grid-template-columns:repeat(4,minmax(0,1fr)); gap:.6rem; }
@media (max-width:900px) { .steps { grid-template-columns:repeat(2,minmax(0,1fr)); } }
.step { display:flex; align-items:center; gap:.5rem; padding:.6rem .8rem; border-radius:10px;
        border:1px solid var(--border); background:#0B1322; text-align:left; }
.step-ic { font-weight:800; width:1.1rem; text-align:center; }
.step-name { flex:1; color:#E4ECF8; font-size:.9rem; font-weight:600; }
.step-state { font-size:.8rem; color:#94A9C3; }
.step-pass { border-color:#2E8B57; } .step-pass .step-ic { color:#4CC38A; }
.step-fail { border-color:#C2455A; background:#33141A; } .step-fail .step-ic { color:#FF7A8E; }
.step-fail .step-state { color:#FFD3D8; }
.step-pending .step-ic, .step-skipped .step-ic, .step-not_run .step-ic, .step-unknown .step-ic { color:#94A9C3; }
.review-attempt { border:1px solid var(--border); border-radius:12px; padding:.2rem 1rem 1rem;
                  margin:1rem 0; text-align:left; }
.review-sub { margin-top:1rem; }
.attempt-when { color:#94A9C3; font-size:.8rem; font-weight:400; margin-left:.5rem; }
</style>
"""