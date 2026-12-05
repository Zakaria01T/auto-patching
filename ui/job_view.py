"""Helpers for the job page: parse a job JSON and build the HTML to show it.

Rules for this module:
- it reads job JSON from GET /jobs/{id} only (no scanner import, no Ollama call);
- it does not import streamlit, so it can be tested with plain pytest;
- every piece of text that comes from the job (code, diff, explanation) is
  HTML-escaped, because the model output is not trusted;
- the HTML is built on ONE line (no "\\n"), because a blank line inside an HTML
  block makes Streamlit's markdown parser break the block.
"""

from __future__ import annotations

import html
import re

import requests

ACTIVE_STATUSES = ("uploaded", "scanning", "patching", "validating")
TERMINAL_STATUSES = ("clean", "rejected", "accepted", "needs_human")

LABEL_NOT_VALIDATED = "Not validated"
LABEL_VALIDATED = "Validated"

# The backend can stay in "validating" for now (P3 is not wired). After this
# many seconds in "validating" with a patch available, stop polling to avoid
# keeping the page busy indefinitely.
VALIDATING_GRACE_S = 20

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


class JobError(Exception):
    """A problem the user must see: network error, HTTP error, empty or malformed reply."""



def parse_job(data) -> dict:
    """Check a decoded JSON reply and return a clean job dict.

    Raises JobError for an empty or malformed reply. Wrong types inside
    optional fields are ignored instead of crashing the page.
    """
    if data is None or data == {} or data == []:
        raise JobError("The API returned an empty response.")
    if not isinstance(data, dict):
        raise JobError("The API returned a malformed response (expected a JSON object).")
    status = data.get("status")
    if not isinstance(status, str) or not status.strip():
        raise JobError("The API response is malformed: it has no job status.")

    findings = data.get("findings")
    attempts = data.get("attempts")
    diff = data.get("diff")
    explanation = data.get("explanation")
    vulnerable = data.get("vulnerable_function")
    return {
        "id": data.get("id") if isinstance(data.get("id"), str) else None,
        "status": status.strip(),
        "language": data.get("language") if isinstance(data.get("language"), str) else None,
        "filename": data.get("filename") if isinstance(data.get("filename"), str) else None,
        "findings": [f for f in findings if isinstance(f, dict)] if isinstance(findings, list) else [],
        "attempts": [a for a in attempts if isinstance(a, dict)] if isinstance(attempts, list) else [],
        "diff": diff if isinstance(diff, str) and diff.strip() else None,
        "explanation": explanation.strip() if isinstance(explanation, str) and explanation.strip() else None,
        "decision": data.get("decision") if isinstance(data.get("decision"), str) else None,
        # Optional field: not in the sprint 4 contract, used if the backend adds it.
        "vulnerable_function": vulnerable if isinstance(vulnerable, str) and vulnerable.strip() else None,
    }


def error_detail(resp) -> str:
    """Readable message from a failed HTTP response (FastAPI puts it in 'detail')."""
    try:
        detail = resp.json().get("detail", resp.text)
    except (ValueError, AttributeError):
        return getattr(resp, "text", "") or "No error message returned."
    if isinstance(detail, list):
        return "; ".join(str(i.get("msg", i)) if isinstance(i, dict) else str(i) for i in detail)
    return str(detail)


def fetch_job(job_id: str, api_url: str, get=requests.get, timeout: float = 15) -> dict:
    """GET /jobs/{id} once. Return the parsed job or raise JobError."""
    url = f"{api_url.rstrip('/')}/jobs/{job_id}"
    try:
        resp = get(url, timeout=timeout)
    except requests.exceptions.ConnectionError:
        raise JobError(f"Cannot reach the API at {api_url}. Check that FastAPI is running.") from None
    except requests.exceptions.Timeout:
        raise JobError("The API did not answer in time. Try again.") from None
    except requests.exceptions.RequestException as exc:
        raise JobError(f"Job request failed: {exc}") from None
    if not resp.ok:
        raise JobError(f"Job API error {resp.status_code}: {error_detail(resp)}")
    try:
        data = resp.json()
    except ValueError:
        raise JobError("The API returned an invalid JSON response.") from None
    return parse_job(data)


def fixed_file_name(job: dict) -> str:
    """Name of the downloaded file: the upload's name with a fixed_ prefix."""
    name = (job.get("filename") or "source").replace("\\", "/").rsplit("/", 1)[-1] or "source"
    return f"fixed_{name}"


def fetch_fixed_file(job_id: str, api_url: str, get=requests.get, timeout: float = 15) -> bytes:
    """GET /jobs/{id}/fixed once. Return the patched file's bytes or raise JobError."""
    url = f"{api_url.rstrip('/')}/jobs/{job_id}/fixed"
    try:
        resp = get(url, timeout=timeout)
    except requests.exceptions.ConnectionError:
        raise JobError(f"Cannot reach the API at {api_url}. Check that FastAPI is running.") from None
    except requests.exceptions.Timeout:
        raise JobError("The API did not answer in time. Try again.") from None
    except requests.exceptions.RequestException as exc:
        raise JobError(f"Download request failed: {exc}") from None
    if not resp.ok:
        raise JobError(f"Job API error {resp.status_code}: {error_detail(resp)}")
    return resp.content


def should_stop_polling(job: dict, validating_seconds: float = 0) -> bool:
    """True when the polling loop can stop."""
    status = job["status"]
    if status in TERMINAL_STATUSES:
        return True
    if status == "validating" and job["diff"] and validating_seconds >= VALIDATING_GRACE_S:
        return True
    return False


# ------------------------------------------------------- finding / functions

def finding_rows(job: dict) -> list[dict]:
    """One row per original finding: file, line, CWE, severity."""
    def val(f, key):
        v = f.get(key)
        return "-" if v in (None, "") else v

    rows = []
    for f in job["findings"]:
        rows.append({
            "File": f.get("file") or job.get("filename") or "-",
            "Line": val(f, "line"),
            "CWE": val(f, "cwe"),
            "Severity": str(val(f, "severity")).capitalize(),
        })
    return rows


def fixed_function(job: dict):
    """(corrected_function, attempt_number) of the latest attempt that has one, else None."""
    for attempt in reversed(job["attempts"]):
        code = attempt.get("corrected_function")
        if isinstance(code, str) and code.strip():
            return code, attempt.get("attempt_number")
    return None


def old_side_of_diff(diff: str):
    """Rebuild the 'before' text from a unified diff (context + removed lines)."""
    parts, in_hunk, prev_end, cur = [], False, None, 0
    for raw in diff.splitlines():
        m = HUNK_RE.match(raw)
        if m:
            start = int(m.group(1))
            if prev_end is not None and start > prev_end:
                parts.append("...")          # lines between two hunks are not in the diff
            in_hunk, cur = True, start
            continue
        if not in_hunk or raw.startswith("\\"):
            continue
        if raw.startswith("+"):
            continue
        parts.append(raw[1:] if raw[:1] in ("-", " ") else raw)
        cur += 1
        prev_end = cur
    return "\n".join(parts) if parts else None


CHANGE_CONTEXT = 3        # unchanged lines shown around a change


def diff_changes(diff: str) -> list[dict]:
    """One entry per separate change in a unified diff: first line, code before, code after.

    Git joins changes that are less than two context blocks apart into one hunk, so a patch that
    fixes two nearby functions can be a single hunk. Changes with more than CHANGE_CONTEXT
    unchanged lines between them are split again here, each with a few lines of context.
    """
    hunks, current = [], None
    for raw in (diff or "").splitlines():
        m = HUNK_RE.match(raw)
        if m:
            current = {"start": int(m.group(1)), "lines": []}
            hunks.append(current)
        elif current is not None and not raw.startswith("\\"):
            tag = raw[:1] if raw[:1] in ("+", "-", " ") else " "
            current["lines"].append((tag, raw[1:] if raw[:1] in ("+", "-", " ") else raw))

    changes = []
    for hunk in hunks:
        lines, old_no, old_numbers = hunk["lines"], hunk["start"], []
        for tag, _ in lines:                       # the old-file line number of each entry
            old_numbers.append(old_no)
            old_no += tag != "+"
        changed = [i for i, (tag, _) in enumerate(lines) if tag != " "]
        groups = []
        for i in changed:
            if groups and i - groups[-1][1] - 1 <= CHANGE_CONTEXT:
                groups[-1][1] = i
            else:
                groups.append([i, i])
        for first, last in groups or [[0, max(len(lines) - 1, 0)]]:
            lo, hi = max(0, first - CHANGE_CONTEXT), min(len(lines), last + CHANGE_CONTEXT + 1)
            piece = lines[lo:hi]
            changes.append({
                "line": old_numbers[lo] if old_numbers else hunk["start"],
                "before": "\n".join(t for tag, t in piece if tag != "+"),
                "after": "\n".join(t for tag, t in piece if tag != "-"),
            })
    return changes


def vulnerable_function(job: dict):
    """(text, origin) or None. origin is 'job' or 'diff'.

    The job contract has no field for the original function. Use the optional
    'vulnerable_function' field if the backend sends it, otherwise rebuild it
    from the old side of the unified diff.
    """
    if job.get("vulnerable_function"):
        return job["vulnerable_function"], "job"
    if job["attempts"]:
        extra = job["attempts"][-1].get("vulnerable_function")
        if isinstance(extra, str) and extra.strip():
            return extra, "job"
    if job["diff"]:
        text = old_side_of_diff(job["diff"])
        if text and text.strip():
            return text, "diff"
    return None


# ------------------------------------------------------------ view model

def attack_note(job: dict) -> str:
    """One sentence on the attack test of the latest attempt, for an accepted job.

    An accepted patch passed the required checks. The attack test only blocks a patch when
    an attack still works, so "accepted" can come with "not tested": say which it is.
    """
    result = job["attempts"][-1].get("validation_result") if job["attempts"] else None
    output = result.get("exploit_output") if isinstance(result, dict) else None
    first = output.strip().splitlines()[0] if isinstance(output, str) and output.strip() else ""
    if first.startswith("attack test: passed"):
        return "Attack test passed: " + first.partition(": passed: ")[2]
    if first.startswith("attack test: not tested"):
        return "Attack test not run on this file: " + first.partition(": not tested: ")[2]
    return "Attack test not run."


def describe_job(job: dict) -> dict:
    """Decide what the page shows for this job snapshot."""
    status = job["status"]
    fixed = fixed_function(job)
    diff = job["diff"]
    has_repair = bool(diff or fixed)
    explanation = job["explanation"]

    state, banner, label = "unknown", None, None

    if status == "rejected":
        state, banner = "rejected", ("error", explanation or "The API rejected this file.")
    elif status == "clean" or (status == "accepted" and not job["findings"] and not has_repair):
        state, banner = "no_findings", ("success", "No findings. There is nothing to repair.")
    elif status in ("uploaded", "scanning") and not has_repair:
        state, banner = "scanning", ("loading", "Scanning your file for vulnerabilities...")
    elif status == "patching" and not has_repair:
        state, banner = "patching", ("loading", "Generating a repair for the finding...")
    elif has_repair:
        state = "repair"
        label = LABEL_VALIDATED if status == "accepted" else LABEL_NOT_VALIDATED
        if status == "accepted":
            banner = ("success", f"The patch passed validation. {attack_note(job)}")
        elif status == "needs_human":
            banner = ("warning", explanation or "Automated remediation stopped. A human must review this patch.")
        elif status in ("scanning", "patching", "uploaded"):
            banner = ("loading", "Working on the repair...")
        else:
            banner = ("info", "Validation is in progress. This patch is a candidate and is not validated.")
    elif status == "needs_human":
        state = "needs_human"
        banner = ("warning", explanation or "Automated remediation stopped. A human must review this job.")
    elif status == "accepted":
        state, banner = "no_patch", ("info", "The job was accepted but has no patch to show.")
    else:
        banner = ("info", f"Job status: {status}")

    return {
        "state": state,
        "status": status,
        "loading": bool(banner and banner[0] == "loading"),
        "terminal": status in TERMINAL_STATUSES,
        "banner": banner,
        "label": label,
        "findings": finding_rows(job),
        "repair": state == "repair",
        "vulnerable": vulnerable_function(job) if has_repair else None,
        "fixed": fixed,
        "diff": diff,
        "changes": diff_changes(diff) if diff else [],
        # For human review the explanation is the failure reason, shown in the banner.
        "explanation": None if status == "needs_human" else explanation,
        "multiple_findings": len(job["findings"]) > 1,
    }


# ------------------------------------------------------------------ HTML

def _line(text: str, css: str) -> str:
    safe = html.escape(text, quote=True).replace("$", "&#36;") or "&#8203;"
    return f'<span class="ln {css}">{safe}</span>'


def code_html(code: str, title: str) -> str:
    """A code block that keeps the formatting (one span per line)."""
    lines = "".join(_line(row, "ln-ctx") for row in code.split("\n"))
    return (f'<div class="code" role="region" aria-label="{html.escape(title)}">'
            f'<div class="code-inner">{lines}</div></div>')


def diff_html(diff: str) -> str:
    """Unified diff: removed lines red with '-', added lines green with '+'."""
    rows, in_hunk = [], False
    for raw in diff.rstrip("\n").split("\n"):
        if raw.startswith("@@"):
            in_hunk, css = True, "ln-hunk"
        elif not in_hunk:
            css = "ln-meta"                  # ---/+++ headers, 'diff --git', 'index'
        elif raw.startswith("+"):
            css = "ln-add"
        elif raw.startswith("-"):
            css = "ln-del"
        elif raw.startswith("\\"):
            css = "ln-meta"
        else:
            css = "ln-ctx"
        rows.append(_line(raw, css))
    return ('<div class="code diff" role="region" aria-label="Unified diff">'
            f'<div class="code-inner">{"".join(rows)}</div></div>')


def banner_html(level: str, text: str) -> str:
    spinner = '<span class="spin" aria-hidden="true"></span>' if level == "loading" else ""
    role = "alert" if level in ("error", "warning") else "status"
    return f'<div class="banner banner-{level}" role="{role}">{spinner}<span>{html.escape(text)}</span></div>'


def repair_html(view: dict) -> str:
    """Generated repair: label, both functions side by side, explanation, diff."""
    label = view["label"] or LABEL_NOT_VALIDATED
    pill = "pill-ok" if label == LABEL_VALIDATED else "pill-warn"
    out = [f'<div class="job-h">Generated repair <span class="pill {pill}">{html.escape(label)}</span></div>']

    changes = view.get("changes") or []
    if len(changes) > 1:
        out.append(f'<div class="pane-note">This patch makes {len(changes)} separate fixes in the file.</div>')
        for number, change in enumerate(changes, 1):
            out.append(f'<div class="fix-h">Fix {number} of {len(changes)} (line {change["line"]})</div>'
                       '<div class="code-grid">'
                       '<div class="code-pane"><div class="pane-title">Before</div>'
                       f'{code_html(change["before"], f"Before, fix {number}")}</div>'
                       '<div class="code-pane"><div class="pane-title">After</div>'
                       f'{code_html(change["after"], f"After, fix {number}")}</div>'
                       '</div>')
        return _repair_tail(view, out)

    vuln, fixed = view["vulnerable"], view["fixed"]
    if vuln:
        note = "" if vuln[1] == "job" else '<div class="pane-note">Rebuilt from the diff; context may be partial.</div>'
        left = code_html(vuln[0], "Vulnerable function") + note
    else:
        left = '<div class="empty">Vulnerable function not available.</div>'
    if fixed:
        right = code_html(fixed[0], "Generated corrected function")
    else:
        right = '<div class="empty">Corrected function not available.</div>'
    out.append('<div class="code-grid">'
               f'<div class="code-pane"><div class="pane-title">Vulnerable function</div>{left}</div>'
               f'<div class="code-pane"><div class="pane-title">Generated corrected function</div>{right}</div>'
               '</div>')

    return _repair_tail(view, out)


def _repair_tail(view: dict, out: list) -> str:
    """The explanation and the unified diff, shown under the code panes."""
    text = view["explanation"]
    out.append('<div class="job-h">Explanation</div>')
    out.append(f'<div class="explain">{html.escape(text)}</div>' if text
               else '<div class="empty">No explanation provided.</div>')

    out.append('<div class="job-h">Unified diff</div>')
    out.append(diff_html(view["diff"]) if view["diff"] else '<div class="empty">No diff available.</div>')
    return "".join(out)


JOB_CSS = """
<style>
.job-h { color:#fff; font-family:'Space Grotesk',sans-serif; font-size:1.15rem; font-weight:600;
         margin:1.6rem 0 .6rem; text-align:left; display:flex; align-items:center; gap:.7rem; flex-wrap:wrap; }
.pill.pill-warn { color:#FFE7B0; background:#5A4310; border:1px solid #B8892A; }
.pill.pill-ok   { color:#CFF5D8; background:#14472A; border:1px solid #2E8B57; }
.banner { display:flex; align-items:center; gap:.7rem; padding:.85rem 1rem; margin:1rem 0;
          border-radius:10px; border:1px solid var(--border); text-align:left; line-height:1.5; }
.banner-loading { background:#101827; color:#C6DEFF; }
.banner-info    { background:#101827; color:#C6DEFF; }
.banner-success { background:#102A1C; color:#CFF5D8; border-color:#2E8B57; }
.banner-warning { background:#2E2410; color:#FFE7B0; border-color:#B8892A; }
.banner-error   { background:#33141A; color:#FFD3D8; border-color:#C2455A; }
.spin { width:16px; height:16px; flex:none; border:2px solid #34445D; border-top-color:#78ABFF;
        border-radius:50%; animation:jobspin .8s linear infinite; }
@keyframes jobspin { to { transform:rotate(360deg); } }
.fix-h { color:#C6DEFF; font-weight:600; margin:1.1rem 0 .4rem; text-align:left; }
.code-grid { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:1rem; }
@media (max-width:900px) { .code-grid { grid-template-columns:minmax(0,1fr); } }
.code-pane { min-width:0; text-align:left; }
.pane-title { color:#AFC0D5; font-size:.9rem; font-weight:600; margin-bottom:.4rem; }
.pane-note, .empty { color:#94A9C3; font-size:.85rem; margin-top:.4rem; text-align:left; }
.code { overflow-x:auto; background:#0B1322; border:1px solid var(--border); border-radius:10px;
        padding:.5rem 0; text-align:left; }
.code-inner { display:inline-block; min-width:100%; }
.ln { display:block; white-space:pre; padding:0 .8rem; color:#E4ECF8; tab-size:4;
      font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace;
      font-size:.85rem; line-height:1.6; }
.ln-add  { background:rgba(46,160,67,.25);  color:#DDF7E3; }
.ln-del  { background:rgba(248,81,73,.25);  color:#FFE3E1; }
.ln-hunk { background:rgba(120,171,255,.14); color:#9CC3FF; }
.ln-meta { color:#94A9C3; }
.explain { background:#101827; border:1px solid var(--border); border-radius:10px;
           padding:.85rem 1rem; text-align:left; line-height:1.6; overflow-wrap:anywhere; }
</style>
"""