"""Frontend tests for the job page (ui/job_view.py and ui/app.py).

The page only reads job JSON from GET /jobs/{id}. These tests feed it job
snapshots shaped like docs/job.md, with no API, scanner or model running.
"""
import re
from pathlib import Path

import pytest
import requests

from ui import job_view as jv

UI_DIR = Path(__file__).resolve().parent.parent / "ui"

FINDING = {"file": "page.py", "line": 2, "cwe": "CWE-79", "severity": "medium",
           "rule_id": "python-html-concat", "language": "python", "owasp": "A03:2021-Injection"}
DIFF = ("--- a/page.py\n+++ b/page.py\n@@ -1,2 +1,3 @@\n def page(name):\n"
        "-    return \"<p>\" + name + \"</p>\"\n"
        "+    from html import escape\n"
        "+    return \"<p>\" + escape(name) + \"</p>\"\n")
FIXED = 'def page(name):\n    from html import escape\n    return "<p>" + escape(name) + "</p>"\n'
EXPLANATION = "Escape the name before inserting it into HTML."


def attempt(**over):
    base = {"attempt_number": 1, "raw_model_answer": "raw", "corrected_function": FIXED,
            "diff": DIFF, "validation_result": None, "timestamp": "2026-11-23T20:00:00Z"}
    base.update(over)
    return base


def job(status="validating", **over):
    base = {"id": "e1b50c4d-77dc-4e00-9368-7b3051700218", "status": status, "language": "python",
            "filename": "page.py", "findings": [FINDING], "diff": DIFF, "explanation": EXPLANATION,
            "attempts": [attempt()], "decision": None}
    base.update(over)
    return base


def view(raw):
    return jv.describe_job(jv.parse_job(raw))


class FakeResponse:
    def __init__(self, status_code=200, payload=None, text="", bad_json=False):
        self.status_code, self._payload, self.text, self._bad = status_code, payload, text, bad_json
        self.ok = status_code < 400

    def json(self):
        if self._bad:
            raise ValueError("not json")
        return self._payload


def fetch(response=None, exc=None):
    def get(url, timeout):
        if exc:
            raise exc
        return response
    return jv.fetch_job("abc", "http://api:8000/", get=get)


def fetch_error(response=None, exc=None):
    try:
        fetch(response, exc)
    except jv.JobError as e:
        return str(e)
    raise AssertionError("JobError expected")


# ---------------------------------------------------------- successful display

def test_finding_row_has_file_line_cwe_severity():
    assert view(job())["findings"] == [{"File": "page.py", "Line": 2, "CWE": "CWE-79", "Severity": "Medium"}]


def test_both_functions_explanation_and_diff_are_displayed():
    v = view(job())
    html_out = jv.repair_html(v)
    assert v["repair"] is True
    assert v["fixed"][0] == FIXED
    assert "return &quot;&lt;p&gt;&quot; + name" in html_out          # vulnerable (old) side
    assert "escape(name)" in html_out                                 # corrected side
    assert "Vulnerable function" in html_out and "Generated corrected function" in html_out
    assert EXPLANATION in html_out
    assert "Unified diff" in html_out
    assert html_out.index("Vulnerable function") < html_out.index("Generated corrected function")


def test_functions_are_in_a_two_column_grid():
    assert html_has_class(jv.repair_html(view(job())), "code-grid")
    assert "grid-template-columns:repeat(2" in jv.JOB_CSS


def test_vulnerable_function_field_is_used_when_the_backend_sends_it():
    original = 'def page(name):\n    return "<p>" + name + "</p>"\n'
    v = view(job(vulnerable_function=original))
    assert v["vulnerable"] == (original, "job")
    assert "Rebuilt from the diff" not in jv.repair_html(v)


def test_vulnerable_function_is_rebuilt_from_the_diff_otherwise():
    v = view(job())
    text, origin = v["vulnerable"]
    assert origin == "diff"
    assert text == 'def page(name):\n    return "<p>" + name + "</p>"'
    assert "Rebuilt from the diff" in jv.repair_html(v)


def test_old_side_marks_the_gap_between_two_hunks():
    diff = ("--- a/f.py\n+++ b/f.py\n@@ -1,2 +1,2 @@\n a\n-b\n+B\n@@ -10,2 +10,2 @@\n j\n-k\n+K\n")
    assert jv.old_side_of_diff(diff) == "a\nb\n...\nj\nk"


def test_diff_marks_added_and_removed_lines():
    out = jv.diff_html(DIFF)
    assert out.count('class="ln ln-add"') == 2
    assert out.count('class="ln ln-del"') == 1
    assert out.count('class="ln ln-hunk"') == 1
    assert out.count('class="ln ln-meta"') == 2                       # --- and +++ headers
    assert "+    from html import escape" in out                      # the +/- sign stays in the text
    assert "-    return" in out


def test_a_removed_line_that_looks_like_a_header_is_still_a_removed_line():
    diff = "--- a/x.sql\n+++ b/x.sql\n@@ -1,2 +1,1 @@\n ok\n--- comment\n"
    out = jv.diff_html(diff)
    assert out.count("ln-del") == 1 and out.count("ln-meta") == 2


def test_code_formatting_is_kept():
    code = "def f():\n\n    if x:\n\t\treturn 1"
    out = jv.code_html(code, "t")
    assert "\n" not in out                                            # one line: safe for markdown
    assert '<span class="ln ln-ctx">    if x:</span>' in out         # indentation kept
    assert "\t\treturn 1" in out                                      # tabs kept
    assert '<span class="ln ln-ctx">&#8203;</span>' in out            # blank line keeps its height
    assert "white-space:pre" in jv.JOB_CSS


def test_diff_html_is_a_single_line():
    assert "\n" not in jv.diff_html(DIFF)
    assert "\n" not in jv.repair_html(view(job()))


def test_untrusted_text_is_escaped():
    evil = "<script>alert(1)</script>"
    v = view(job(explanation=evil, attempts=[attempt(corrected_function=evil)],
                 diff="--- a/p\n+++ b/p\n@@ -1,1 +1,1 @@\n-<img src=x onerror=1>\n+" + evil + "\n"))
    out = jv.repair_html(v) + jv.banner_html("error", evil)
    assert "<script>" not in out and "<img" not in out
    assert "&lt;script&gt;" in out


def test_dollar_signs_cannot_trigger_markdown_math():
    assert "$" not in jv.code_html("echo $HOME $x$", "t")


# --------------------------------------------------------------- Not validated

def test_candidate_is_labeled_not_validated_while_validating():
    v = view(job("validating"))
    assert v["label"] == "Not validated"
    assert "Not validated" in jv.repair_html(v)


def test_label_stays_not_validated_for_every_status_but_accepted():
    for status in ("patching", "validating", "needs_human"):
        assert view(job(status))["label"] == "Not validated", status


def test_accepted_patch_is_no_longer_labeled_not_validated():
    v = view(job("accepted", decision="accepted"))
    assert v["label"] == "Validated"
    out = jv.repair_html(v)
    assert "Not validated" not in out and "Validated" in out


def test_needs_human_keeps_the_candidate_visible_with_the_reason():
    v = view(job("needs_human", explanation="The regression fixture was unavailable.", decision="needs_human"))
    assert v["repair"] and v["label"] == "Not validated"
    assert v["banner"] == ("warning", "The regression fixture was unavailable.")
    assert v["explanation"] is None                                   # shown once, in the banner


def test_accepted_without_findings_shows_no_findings_and_no_patch():
    v = view(job("accepted", findings=[], diff=None, attempts=[], decision="accepted",
                 explanation="The scan completed with no findings."))
    assert v["state"] == "no_findings" and not v["repair"] and v["label"] is None
    assert v["banner"][0] == "success" and "No findings" in v["banner"][1]


def test_clean_job_shows_no_findings():
    v = view(job("clean", findings=[], diff=None, attempts=[], explanation=None))
    assert v["state"] == "no_findings" and not v["repair"]


# ------------------------------------------------------------ loading states

def test_scanning_and_uploaded_show_a_loading_banner():
    for status in ("uploaded", "scanning"):
        v = view(job(status, findings=[], diff=None, explanation=None, attempts=[]))
        assert v["loading"] and not v["terminal"] and not v["repair"]
        assert v["banner"] == ("loading", "Scanning your file for vulnerabilities...")


def test_patching_without_a_candidate_shows_a_loading_banner_with_the_finding():
    v = view(job("patching", diff=None, explanation=None, attempts=[attempt(corrected_function=None, diff=None)]))
    assert v["loading"] and not v["repair"]
    assert v["banner"][0] == "loading" and "repair" in v["banner"][1]
    assert len(v["findings"]) == 1


def test_loading_banner_has_a_spinner_and_status_role():
    out = jv.banner_html("loading", "Working...")
    assert 'class="spin"' in out and 'role="status"' in out and "keyframes jobspin" in jv.JOB_CSS


def test_validating_with_a_candidate_is_shown_not_hidden_behind_a_spinner():
    v = view(job("validating"))
    assert v["repair"] and not v["terminal"] and v["banner"][0] == "info"


def test_polling_stops_only_on_a_terminal_status():
    for status in ("clean", "rejected", "accepted", "needs_human"):
        assert jv.should_stop_polling(jv.parse_job(job(status)))
    for status in ("uploaded", "scanning", "patching"):
        assert not jv.should_stop_polling(jv.parse_job(job(status)), 999)


def test_polling_stops_when_validation_does_not_report_back():
    j = jv.parse_job(job("validating"))
    assert not jv.should_stop_polling(j, 1)
    assert jv.should_stop_polling(j, jv.VALIDATING_GRACE_S)
    no_patch = jv.parse_job(job("validating", diff=None, attempts=[]))
    assert not jv.should_stop_polling(no_patch, 999)


# -------------------------------------------------------------- error states

def test_connection_error_message():
    assert "Cannot reach the API at http://api:8000/" in fetch_error(exc=requests.exceptions.ConnectionError())


def test_timeout_message():
    assert "did not answer in time" in fetch_error(exc=requests.exceptions.Timeout())


def test_other_request_errors_are_reported():
    assert "Job request failed" in fetch_error(exc=requests.exceptions.InvalidURL("bad"))


def test_http_404_shows_the_backend_detail():
    msg = fetch_error(FakeResponse(404, {"detail": "job ID not found"}))
    assert "404" in msg and "job ID not found" in msg


def test_http_500_without_json_shows_the_text():
    msg = fetch_error(FakeResponse(500, text="Internal Server Error", bad_json=True))
    assert "500" in msg and "Internal Server Error" in msg


def test_validation_error_list_is_joined():
    msg = fetch_error(FakeResponse(422, {"detail": [{"msg": "field required"}, "other"]}))
    assert "field required; other" in msg


def test_invalid_json_is_an_error_not_a_crash():
    assert "invalid JSON" in fetch_error(FakeResponse(200, bad_json=True))


def test_a_good_reply_is_parsed():
    j = fetch(FakeResponse(200, job("scanning", findings=[], diff=None, attempts=[])))
    assert j["status"] == "scanning" and j["findings"] == []


def test_rejected_job_shows_an_error_banner():
    v = view(job("rejected", findings=[], diff=None, attempts=[], explanation="Only .py and .c files are accepted."))
    assert v["banner"] == ("error", "Only .py and .c files are accepted.")
    assert 'role="alert"' in jv.banner_html(*v["banner"])


# ----------------------------------------------------- empty / malformed data

def test_empty_and_malformed_replies_raise_a_clear_error():
    for bad in (None, {}, [], "ok", 42, {"id": "x"}, {"status": ""}, {"status": 3}):
        try:
            jv.parse_job(bad)
        except jv.JobError as e:
            assert str(e)
        else:
            raise AssertionError(f"JobError expected for {bad!r}")
    assert "empty" in fetch_error(FakeResponse(200, {}))
    assert "malformed" in fetch_error(FakeResponse(200, [1, 2]))


def test_job_with_only_a_status_does_not_crash():
    v = view({"status": "scanning"})
    assert v["findings"] == [] and v["loading"] and v["fixed"] is None and v["diff"] is None


def test_null_and_wrong_typed_fields_are_ignored():
    raw = {"status": "validating", "findings": None, "attempts": "nope", "diff": 5, "explanation": ["x"]}
    v = view(raw)
    assert v["findings"] == [] and not v["repair"] and v["banner"] == ("info", "Job status: validating")


def test_non_dict_items_inside_arrays_are_dropped():
    v = view(job(findings=["bad", None, FINDING], attempts=[1, None, attempt()]))
    assert len(v["findings"]) == 1 and v["fixed"][0] == FIXED


def test_finding_with_missing_keys_shows_dashes():
    v = view(job(findings=[{}]))
    assert v["findings"] == [{"File": "page.py", "Line": "-", "CWE": "-", "Severity": "-"}]


def test_repair_with_missing_pieces_shows_placeholders():
    out = jv.repair_html(view(job(explanation=None, diff=None, attempts=[attempt(diff=None)])))
    assert "Vulnerable function not available." in out
    assert "No explanation provided." in out
    assert "No diff available." in out
    out = jv.repair_html(view(job(attempts=[attempt(corrected_function=None)])))
    assert "Corrected function not available." in out


def test_latest_attempt_with_a_corrected_function_wins():
    attempts = [attempt(attempt_number=1, corrected_function="old"),
                attempt(attempt_number=2, corrected_function=None, diff=None)]
    assert view(job(attempts=attempts))["fixed"] == ("old", 1)
    attempts[1]["corrected_function"] = "new"
    assert view(job(attempts=attempts))["fixed"] == ("new", 2)


def test_several_findings_are_all_listed():
    v = view(job(findings=[FINDING, dict(FINDING, line=9, cwe="CWE-89")]))
    assert [r["Line"] for r in v["findings"]] == [2, 9] and v["multiple_findings"]


# ------------------------------------------------------------ page rules

def test_url_box_stays_disabled():
    source = (UI_DIR / "app.py").read_text(encoding="utf-8")
    block = source[source.index('st.text_input('):]
    block = block[:block.index(")\n")]
    assert "disabled=True" in block
    assert re.search(r'form_submit_button\(\s*"Analyze URL[^)]*disabled=True', source)


def test_ui_does_not_import_the_scanner_or_the_model():
    for path in UI_DIR.glob("*.py"):
        text = path.read_text(encoding="utf-8")
        for forbidden in ("import scanner", "from scanner", "import patcher", "from patcher",
                          "import ollama", "from ollama", "ollama.generate(", "ollama.chat(",
                          "from api", "import api"):
            assert forbidden not in text, f"{path.name} contains {forbidden!r}"


def test_streamlit_listens_on_all_interfaces_for_other_machines():
    path = UI_DIR.parent / ".streamlit" / "config.toml"
    if not path.exists():
        pytest.skip("no .streamlit/config.toml yet (only needed for remote access)")
    assert 'address = "0.0.0.0"' in path.read_text(encoding="utf-8")


def html_has_class(markup, name):
    return re.search(rf'class="[^"]*\b{name}\b', markup) is not None

# ------------------------------------------------------------ fixed file download

class FileResponse(FakeResponse):
    def __init__(self, content=b"", **kw):
        super().__init__(**kw)
        self.content = content


def fetch_fixed(response=None, exc=None):
    calls = []

    def get(url, timeout):
        calls.append(url)
        if exc:
            raise exc
        return response
    try:
        return jv.fetch_fixed_file("abc", "http://api:8000/", get=get), calls
    except jv.JobError as error:
        return error, calls


def test_fixed_file_is_read_from_the_fixed_endpoint():
    content, calls = fetch_fixed(FileResponse(b"int x;\n"))
    assert content == b"int x;\n" and calls == ["http://api:8000/jobs/abc/fixed"]


def test_fixed_file_not_available_shows_the_backend_detail():
    error, _ = fetch_fixed(FileResponse(status_code=409, payload={"detail": "Only an accepted job has a fixed file."}))
    assert isinstance(error, jv.JobError) and "409" in str(error) and "Only an accepted job" in str(error)


@pytest.mark.parametrize("exc, words", [
    (requests.exceptions.ConnectionError(), "Cannot reach the API"),
    (requests.exceptions.Timeout(), "did not answer in time"),
    (requests.exceptions.RequestException("boom"), "Download request failed"),
])
def test_fixed_file_request_errors_are_reported(exc, words):
    error, _ = fetch_fixed(exc=exc)
    assert isinstance(error, jv.JobError) and words in str(error)


@pytest.mark.parametrize("filename, expected", [
    ("source.c", "fixed_source.c"), (None, "fixed_source"), ("", "fixed_source"),
    ("dir/page.py", "fixed_page.py"), ("..\\evil.py", "fixed_evil.py"),
])
def test_downloaded_file_name_has_the_fixed_prefix_and_no_folder(filename, expected):
    assert jv.fixed_file_name({"filename": filename}) == expected


def test_page_offers_the_download_only_for_an_accepted_job():
    text = (UI_DIR / "app.py").read_text(encoding="utf-8")
    assert 'job["status"] == "accepted"' in text and "st.download_button(" in text


# ------------------------------------------------------- several fixes in one patch

TWO_FIXES = ("--- a/f.py\n+++ b/f.py\n@@ -1,3 +1,3 @@\n def a(x):\n-    return x + 1\n+    return x + 2\n \n"
             "@@ -10,3 +10,3 @@\n def b(y):\n-    return y + '<'\n+    return y + '>'\n \n")


def test_diff_changes_gives_one_entry_for_each_hunk():
    changes = jv.diff_changes(TWO_FIXES)
    assert [c["line"] for c in changes] == [1, 10]
    assert changes[0]["before"] == "def a(x):\n    return x + 1\n" and changes[0]["after"] == "def a(x):\n    return x + 2\n"
    assert "y + '<'" in changes[1]["before"] and "y + '>'" in changes[1]["after"] and "'<'" not in changes[1]["after"]
    assert jv.diff_changes("") == [] and jv.diff_changes(None) == []


def test_a_patch_with_several_fixes_shows_each_one_before_and_after():
    v = view(job(diff=TWO_FIXES, attempts=[attempt(diff=TWO_FIXES)]))
    out = jv.repair_html(v)
    assert "2 separate fixes" in out and "Fix 1 of 2 (line 1)" in out and "Fix 2 of 2 (line 10)" in out
    assert out.count('pane-title">Before') == 2 and out.count('pane-title">After') == 2
    assert "return x + 1" in out and "return x + 2" in out and "y + &#x27;&lt;&#x27;" in out
    assert "Unified diff" in out and "\n" not in out


def test_a_patch_with_one_fix_keeps_the_single_pair_view():
    out = jv.repair_html(view(job()))
    assert "separate fixes" not in out and "Generated corrected function" in out


@pytest.mark.parametrize("exploit_output, note", [
    ("attack test: passed: the patch blocks all 7 attack(s) that work on the original (XSS: 7 of 7 blocked)\n"
     "  blocked: ...", "Attack test passed: the patch blocks all 7 attack(s)"),
    ("attack test: not tested: none of the 10 XSS payload(s) tried on page() worked on the original file",
     "Attack test not run on this file: none of the 10 XSS payload(s)"),
    ("", "Attack test not run."),
])
def test_an_accepted_job_says_what_the_attack_test_did(exploit_output, note):
    result = {"ok": True, "failed_step": None, "apply_log": "", "test_output": "", "scanner_findings": [],
              "exploit_output": exploit_output}
    v = view(job("accepted", decision="accepted", attempts=[attempt(validation_result=result)]))
    assert v["banner"][0] == "success" and v["banner"][1].startswith("The patch passed validation. ")
    assert note in v["banner"][1]
