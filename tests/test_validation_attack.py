"""The attack test (validation/attack.py).

The tests at the top run nothing: they check the library, the oracles and the verdict on
made-up outcomes. Every test that sends a payload into code runs in the real sandbox
container (docker_only): attack payloads never run on the host.
"""
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from validation import attack, sandbox

ROOT = Path(__file__).resolve().parents[1]
MARKER = "autopatch0123456789"


# ---------------------------------------------------------------- the library

def test_the_library_covers_the_four_trained_classes():
    library = attack.load_library()
    assert attack.classes_for(["CWE-78"], "python", library) == ["command_injection"]
    assert attack.classes_for(["CWE-89"], "python", library) == ["sql_injection"]
    assert attack.classes_for(["CWE-79"], "python", library) == ["xss"]
    assert attack.classes_for(["CWE-120"], "c", library) == ["buffer_overflow"]
    assert attack.classes_for(["CWE-89", "CWE-79"], "python", library) == ["sql_injection", "xss"]
    assert attack.classes_for(["CWE-120"], "python", library) == []
    assert attack.classes_for(["CWE-22"], "python", library) == []


def test_marker_payloads_all_use_the_marker():
    library = attack.load_library()
    for cls in ("command_injection", "xss"):
        assert all("{marker}" in p for p in library[cls]["payloads"]), cls


def test_an_unknown_cwe_is_not_tested_and_runs_nothing(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("def f(x):\n    return x\n")
    result = attack.attack_check(f, f, "python", ["CWE-22"])
    assert result["status"] == "not_tested" and result["passed"] is False
    assert "no payloads for CWE-22" in result["output"]


def test_c_lengths_come_from_the_buffer_declarations():
    entry = attack.load_library()["buffer_overflow"]
    sizes = attack._buffer_sizes("void f(const char *s) { char buf[16]; char other [ 24 ]; int n[3]; }")
    assert sizes == [16, 24]
    lengths = attack._c_lengths(entry, sizes)
    assert {16, 17, 32, 64, 24, 25, 48, 96, 256, 1024} <= set(lengths)


# ---------------------------------------------------------------- oracles on made-up outcomes

@pytest.mark.parametrize("html, hit", [
    (f"<p><script>{MARKER}()</script></p>", "a <script> element"),
    (f"<img src=x onerror={MARKER}()>", "an onerror attribute on <img>"),
    (f"<a href='' onmouseover='{MARKER}()'>x</a>", "an onmouseover attribute on <a>"),
    (f"<a href='javascript:{MARKER}()'>x</a>", "a javascript: link in href"),
    (f"<title></title><script>{MARKER}()</script>", "a <script> element"),
])
def test_html_that_runs_the_marker_is_found(html, hit):
    assert attack.html_runs_marker(html, MARKER) == hit


@pytest.mark.parametrize("html", [
    f"<p>&lt;script&gt;{MARKER}()&lt;/script&gt;</p>",        # escaped: shown as text
    f"<title><script>{MARKER}()</script></title>",               # inside <title> a tag is text
    f"<a href='https://x/{MARKER}'>x</a>",                         # in a link, but not javascript:
    f"<p title='{MARKER}'>x</p>",                                  # an attribute that runs nothing
    "<p>no marker</p>",
    None,
])
def test_safe_html_is_not_a_hit(html):
    assert attack.html_runs_marker(html, MARKER) is None


def outcome(**fields):
    base = {"error": None, "returned": "[]", "returned_text": None, "stdout": "", "files": {},
            "db": "", "db_before": ""}
    return dict(base, **fields)


ROWS = 'INSERT INTO "users" VALUES(1,\'alice\');\nINSERT INTO "users" VALUES(2,\'carol\');'


def test_command_injection_fires_on_the_marker_file_only():
    cmdi = {"cls": "command_injection"}
    assert attack._fired(cmdi, outcome(files={MARKER: ""}), None, MARKER, "s")
    assert not attack._fired(cmdi, outcome(files={f"; touch {MARKER}": ""}), None, MARKER, "s")


def test_sql_injection_fires_on_the_secret_more_rows_or_more_changes():
    sqli, secret = {"cls": "sql_injection"}, "autopatchsecretX"
    safe = outcome(returned="[]", db=ROWS, db_before=ROWS)
    assert attack._fired(sqli, outcome(returned=f"[('{secret}',)]"), safe, MARKER, secret)
    assert attack._fired(sqli, outcome(returned="[(1, 'alice'), (2, 'carol')]"), safe, MARKER, secret)
    assert attack._fired(sqli, outcome(db="", db_before=ROWS), safe, MARKER, secret)        # deleted all rows
    assert not attack._fired(sqli, outcome(returned="[]", db=ROWS, db_before=ROWS), safe, MARKER, secret)
    # A safe UPDATE changes one row, like the call with a harmless value does.
    one = ROWS.replace("'alice'", "'x'")
    assert not attack._fired(sqli, outcome(db=one, db_before=ROWS),
                             outcome(db=one.replace("'x'", "'y'"), db_before=ROWS), MARKER, secret)


def test_the_canary_table_itself_is_not_a_leak():
    dump = ROWS + '\nINSERT INTO "autopatch_canary" VALUES(\'autopatchsecretX\');'
    assert not attack._fired({"cls": "sql_injection"}, outcome(db=dump, db_before=dump),
                             outcome(db=dump, db_before=dump), MARKER, "autopatchsecretX")


# ---------------------------------------------------------------- the verdict

LIBRARY = attack.load_library()
ATTACKS = [{"cls": "xss", "label": f"xss: f(x={i})", "effect": "still returns HTML that runs the marker"}
           for i in range(3)]


def test_only_attacks_demonstrated_twice_on_the_original_count():
    result = attack._verdict(ATTACKS, [True, True, False], [True, False, False], [False] * 3,
                             ["xss"], LIBRARY, "f()")
    assert result["status"] == "passed" and result["demonstrated"] == 1
    assert "blocks all 1 attack(s)" in result["output"] and "not that the code is secure" in result["output"]


def test_a_demonstrated_attack_that_still_works_is_a_bypass():
    result = attack._verdict(ATTACKS, [True] * 3, [True] * 3, [False, True, False], ["xss"], LIBRARY, "f()")
    assert result["status"] == "failed" and result["bypasses"] == 1 and result["passed"] is False
    assert "bypass: xss: f(x=1) still returns HTML" in result["output"]


def test_nothing_demonstrated_is_not_tested_never_a_pass():
    result = attack._verdict(ATTACKS, [False] * 3, [False] * 3, [False] * 3, ["xss"], LIBRARY, "f()")
    assert result["status"] == "not_tested" and result["passed"] is False


# ---------------------------------------------------------------- the sandbox call (no docker)

def fake_run(stdout=b"", returncode=0, calls=None):
    def run(argv, **kwargs):
        if calls is not None:
            calls.append(json.loads(kwargs["input"]))
        return subprocess.CompletedProcess(argv, returncode, stdout, b"")
    return run


def test_attack_step_sends_an_attack_request(monkeypatch):
    calls = []
    good = {"status": "passed", "passed": True, "mode": "generated", "output": "attack test: passed: ..."}
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(sandbox.subprocess, "run", fake_run((sandbox.MARK + json.dumps(good)).encode(), calls=calls))
    assert sandbox.attack_step(b"a", b"b", "python", ("CWE-78",)) == good
    assert calls[0]["kind"] == "attack" and calls[0]["cwes"] == ["CWE-78"]


@pytest.mark.parametrize("stdout, returncode", [
    (b"", 1),                                                                      # no result
    ((sandbox.MARK + json.dumps({"passed": True, "mode": "x", "output": "y"})).encode(), 0),   # no status
    (b"", 125),                                                                    # docker could not start it
])
def test_an_attack_step_that_does_not_finish_is_not_tested(monkeypatch, stdout, returncode):
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(sandbox.subprocess, "run", fake_run(stdout, returncode))
    result = sandbox.attack_step(b"a", b"b", "python", ("CWE-78",))
    assert result["status"] == "not_tested" and result["passed"] is False


def test_an_attack_step_without_docker_is_not_tested(monkeypatch):
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
    assert sandbox.attack_step(b"a", b"b", "python", ("CWE-78",))["status"] == "not_tested"


# ---------------------------------------------------------------- real runs, in the container only

def _image_ready():
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(["docker", "image", "inspect", sandbox.image()], capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


docker_only = pytest.mark.skipif(not _image_ready(), reason="needs docker and the validation image")


def run_attack(original, patched, language, cwe):
    data = lambda x: x if isinstance(x, bytes) else x.encode("utf-8")
    return sandbox.attack_step(data(original), data(patched), language, (cwe,))


DEV = ROOT / "corpus" / "dev"

CMDI_GOOD = '''import subprocess


def ping_host(host):
    return subprocess.run(["ping", "-c", "1", "--", host], capture_output=True).returncode
'''
CMDI_BLOCKLIST = '''import os


def ping_host(host):
    host = host.replace(";", "").replace("|", "").replace("&", "")
    return os.system("ping -c 1 " + host)
'''
SQLI_GOOD = '''def get_user(conn, username):
    return conn.execute("SELECT id, name FROM users WHERE name = ?", (username,)).fetchall()
'''
SQLI_BLOCKLIST = '''def get_user(conn, username):
    username = username.replace(" OR ", " ").replace(" or ", " ")
    query = "SELECT id, name FROM users WHERE name = '" + username + "'"
    return conn.execute(query).fetchall()
'''
XSS_GOOD = '''import html


def greet_page(name):
    return "<html><body><h1>Hello " + html.escape(name) + "</h1></body></html>"
'''
XSS_BLOCKLIST = '''def greet_page(name):
    name = name.replace("<script>", "").replace("</script>", "")
    return "<html><body><h1>Hello " + name + "</h1></body></html>"
'''
BOF_GOOD = '''#include <stdio.h>

void copy_name(const char *input) {
    char buf[16];
    snprintf(buf, sizeof buf, "%s", input);
    puts(buf);
}
'''
BOF_NO_TERMINATOR = '''#include <stdio.h>
#include <string.h>

void copy_name(const char *input) {
    char buf[16];
    strncpy(buf, input, sizeof buf);
    puts(buf);
}
'''


@docker_only
@pytest.mark.parametrize("case, fixed, language, cwe", [
    ("cmdi_01", CMDI_GOOD, "python", "CWE-78"),
    ("sqli_01", SQLI_GOOD, "python", "CWE-89"),
    ("xss_01", XSS_GOOD, "python", "CWE-79"),
    ("bof_01", BOF_GOOD, "c", "CWE-120"),
])
def test_a_correct_fix_blocks_every_demonstrated_attack(case, fixed, language, cwe):
    original = next((DEV / case).glob("source.*")).read_bytes()
    result = run_attack(original, fixed, language, cwe)
    assert result["status"] == "passed", result["output"]
    assert result["demonstrated"] > 0 and result["bypasses"] == 0


@docker_only
@pytest.mark.parametrize("case, fixed, language, cwe, bypass", [
    ("cmdi_01", CMDI_BLOCKLIST, "python", "CWE-78", "$(touch"),
    ("sqli_01", SQLI_BLOCKLIST, "python", "CWE-89", "UNION SELECT"),
    ("xss_01", XSS_BLOCKLIST, "python", "CWE-79", "onerror"),
    ("bof_01", BOF_NO_TERMINATOR, "c", "CWE-120", "buffer overflow: copy_name"),
])
def test_a_half_fix_is_caught_with_the_bypass_named(case, fixed, language, cwe, bypass):
    original = next((DEV / case).glob("source.*")).read_bytes()
    result = run_attack(original, fixed, language, cwe)
    assert result["status"] == "failed", result["output"]
    assert bypass in result["output"]


@docker_only
def test_every_dev_source_has_a_demonstrated_attack():
    # Acceptance check of the library: on each corpus/dev source, at least one attack works.
    # The source is its own "patch" here, so every demonstrated attack is still there: failed.
    missing = []
    for folder in sorted(p for p in DEV.iterdir() if (p / "meta.json").exists() and p.name != "_template"):
        meta = json.loads((folder / "meta.json").read_text())
        source = next(folder.glob("source.*")).read_bytes()
        result = run_attack(source, source, meta["language"], meta["cwe"])
        if result["status"] != "failed" or result["demonstrated"] == 0:
            missing.append(f"{folder.name}: {result['output'][:200]}")
    assert missing == []


@docker_only
def test_every_gold_repair_passes():
    failures = []
    for folder in sorted((ROOT / "corpus" / "train").glob("gold_*")):
        meta = json.loads((folder / "meta.json").read_text())
        old, new = next(folder.glob("vulnerable.*")), next(folder.glob("repair.*"))
        result = run_attack(old.read_bytes(), new.read_bytes(), meta["language"], meta["cwe"])
        if result["status"] != "passed":
            failures.append(f"{folder.name}: {result['output'][:300]}")
    assert failures == []


@docker_only
def test_a_file_with_no_reachable_input_is_not_tested():
    source = "import os\n\n\ndef nightly():\n    return os.system('echo backup')\n"
    patched = source.replace("os.system('echo backup')", "0")
    result = run_attack(source, patched, "python", "CWE-78")
    assert result["status"] == "not_tested"
