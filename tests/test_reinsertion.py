from dataclasses import replace
import hashlib
import json
from pathlib import Path
import subprocess
from uuid import uuid4

import pytest

from patcher import reinsertion as p
from patcher.model_input import build_model_input
from patcher.model_input.types import LocatedFunction
from patcher.patch_service import parse_reply

FIXTURE = Path(__file__).resolve().parents[1] / "corpus/dev/sqli_01/source.py"
CORRECTED = '''def get_user(conn, username):
    query = "SELECT id, name FROM users WHERE name = ?"
    return conn.execute(query, (username,)).fetchall()'''


def target(text, line=2, language="python", file="original"):
    return build_model_input(dict(file=file, line=line, cwe="CWE-89", rule_id="test",
                                  language=language, severity="high", owasp=None), text)


def setup_upload(root, data, logical="app.py", nested=None):
    uid = str(uuid4())
    folder = root / uid
    folder.mkdir()
    (folder / "meta.json").write_text(json.dumps(dict(id=uid, filename=logical, language="python")))
    original = folder / (nested or "original")
    original.parent.mkdir(parents=True, exist_ok=True)
    original.write_bytes(data)
    return uid, folder, original


def parsed(t, code=CORRECTED):
    result = parse_reply(f"```{t.language}\n{code}\n```\nEXPLANATION: Preserve behavior safely.",
                         t.function_source, t.language)
    attempt = dict(attempt_number=1, raw_model_answer=result.raw_answer,
                   corrected_function=code, diff=None, validation_result=None,
                   timestamp="2026-11-28T00:00:00Z")
    return result, [attempt]


@pytest.mark.parametrize("newline,final", [(b"\n", True), (b"\r\n", True), (b"\n", False), (b"\r\n", False)])
def test_sql_fixture_real_git(tmp_path, monkeypatch, newline, final):
    data = FIXTURE.read_bytes().rstrip(b"\n").replace(b"\n", newline) + (newline if final else b"")
    uid, folder, source = setup_upload(tmp_path, data, nested="src/app.py")
    t = target(data.decode(), file="src/app.py")
    expected = CORRECTED.encode().replace(b"\n", newline) + (newline if final else b"")
    before = hashlib.sha256(source.read_bytes()).hexdigest()
    result, log = parsed(t)
    checked = []
    check = p.check_patch
    def record(*args):
        checked.append(check(*args))
        return checked[-1]
    monkeypatch.setattr(p, "check_patch", record)
    candidate = p.assemble_candidate(uid, t, result, log, uploads_dir=tmp_path, source_path="src/app.py")
    diff = (folder / "patch_attempt_1.diff").read_bytes()
    assert checked[0].returncode == 0
    assert diff == candidate["diff"].encode() == p.generate_unified_diff(data, expected, "src/app.py")
    assert diff.startswith(b"--- a/src/app.py\n+++ b/src/app.py\n")
    assert (b"\\ No newline at end of file\n" in diff) == (not final)
    assert candidate["patched_preview"].encode() == expected
    assert set(candidate) == {"diff", "patched_preview", "attempt_log"}
    assert candidate["attempt_log"] == [{**log[0], "diff": candidate["diff"]}]
    assert log[0]["diff"] is None
    assert data == source.read_bytes() and before == hashlib.sha256(source.read_bytes()).hexdigest()


def test_api_storage_retries_preserve_prior_patch(tmp_path):
    data = FIXTURE.read_bytes()
    uid, folder, original = setup_upload(tmp_path, data)
    t = target(data.decode())
    result, log = parsed(t)
    first = p.assemble_candidate(uid, t, result, log, uploads_dir=tmp_path)
    first_patch = folder / "patch_attempt_1.diff"
    assert first["diff"].startswith("--- a/app.py\n+++ b/app.py\n")
    with pytest.raises(p.PatchAssemblyError, match="already exists"):
        p.assemble_candidate(uid, t, result, log, uploads_dir=tmp_path)
    second_log = [*first["attempt_log"], {**log[0], "attempt_number": 2}]
    second = p.assemble_candidate(uid, t, result, second_log, uploads_dir=tmp_path)
    assert first_patch.read_bytes() == (folder / "patch_attempt_2.diff").read_bytes()
    assert second["attempt_log"][0] == first["attempt_log"][0]
    assert second["attempt_log"][1]["validation_result"] is None
    assert original.read_bytes() == data


def test_decorated_method_preserves_context():
    source = '''import os

class A:
    @staticmethod
    def run(
        x: int,
    ):
        if x:
            return x
        return 0  # suffix

    def runner(self):
        return 7
'''
    code = '@staticmethod\ndef run(x: int):\n    note = """first\nsecond"""\n    return x + 1'
    preview = p.reinsert_function(source, target(source, 8), code)
    assert '    @staticmethod\n    def run(x: int):\n        note = """first\nsecond"""' in preview
    assert preview.startswith("import os\n\nclass A:\n")
    assert preview.endswith("        return x + 1  # suffix\n\n    def runner(self):\n        return 7\n")


def test_physical_lines_and_same_named_method():
    source = 'banner = "é\u2028"\nclass A:\n    def run(self): return "a"\n' \
             'class B:\n    def run(self): return "b"\n'
    t = target(source, 5)
    assert p.reinsert_function(source, t, 'def run(self): return "c"') == (
        source.replace('return "b"', 'return "c"')
    )
    with pytest.raises(p.FunctionReinsertionError, match="stale extraction metadata"):
        p.reinsert_function(source + "# changed after extraction\n", t, 'def run(self): return "c"')
    with pytest.raises(p.FunctionReinsertionError, match="invalid function syntax"):
        p.reinsert_function(source, t, "def run(self): break")


def test_c_standalone_only_and_comments():
    source = "#include <stdio.h>\n\n/* keep */\nint f(int x) {\n    return 1;\n} // keep\n\nint g(void) { return 2; }\n"
    t = target(source, 5, "c")
    assert p.reinsert_function(source, t, "int f(int x) {\n    return x;\n}") == source.replace("return 1;", "return x;")
    with pytest.raises(p.FunctionReinsertionError):
        p.reinsert_function(source, t, "int f(int x) { return x; }\nint g;")


def test_real_ambiguous_c_range():
    t = target("int f(void) { return 1; }\n", 1, "c")
    ambiguous = "int f(void) { return 1; } int g(void) { return 2; }\n"
    with pytest.raises(p.FunctionReinsertionError, match="two or more"):
        p.reinsert_function(ambiguous, t, "int f(void) { return 3; }")


@pytest.mark.parametrize("change", ["stale", "missing", "empty", "same", "malformed", "invalid_range"])
def test_bad_candidate_is_not_published(tmp_path, monkeypatch, change):
    data = FIXTURE.read_bytes()
    uid, folder, original = setup_upload(tmp_path, data)
    t = target(data.decode())
    result, log = parsed(t)
    if change == "stale":
        t = replace(t, function_source="stale")
    elif change == "missing":
        t = replace(t, line=99)
    elif change == "invalid_range":
        monkeypatch.setattr(p, "locate", lambda *a: LocatedFunction("get_user", 0, 99, False))
    else:
        code = {"empty":"", "same":t.function_source, "malformed":"def get_user("}[change]
        result = replace(result, corrected_function=code)
        log[0]["corrected_function"] = code
    with pytest.raises((p.PatchAssemblyError, p.FunctionReinsertionError), match="reinsertion|did not change"):
        p.assemble_candidate(uid, t, result, log, uploads_dir=tmp_path)
    assert not list(folder.glob("*.diff"))
    assert original.read_bytes() == data


def test_nested_source_symlink_not_followed(tmp_path):
    data = FIXTURE.read_bytes()
    uid, folder, original = setup_upload(tmp_path, data)
    (folder / "src").symlink_to(folder, target_is_directory=True)
    t = target(data.decode(), file="src/original")
    result, log = parsed(t)
    with pytest.raises(p.PatchAssemblyError, match="unsafe or inaccessible"):
        p.assemble_candidate(uid, t, result, log, uploads_dir=tmp_path, source_path="src/original")
    assert original.read_bytes() == data
    assert not list(folder.glob("*.diff"))


@pytest.mark.parametrize("reason", ["git_apply", "git_missing", "git_timeout"])
def test_git_failure_cleans_workspace(tmp_path, monkeypatch, reason):
    data = FIXTURE.read_bytes()
    uid, folder, source = setup_upload(tmp_path, data)
    t = target(data.decode())
    result, log = parsed(t)
    work = []
    def fail(argv, *, cwd, **kwargs):
        work.append(cwd)
        assert cwd != folder and "--check" in argv
        if reason == "git_missing":
            raise FileNotFoundError
        if reason == "git_timeout":
            raise subprocess.TimeoutExpired(argv, 10)
        return subprocess.CompletedProcess(argv, 1, b"", b"not applicable")
    monkeypatch.setattr(p.subprocess, "run", fail)
    with pytest.raises(p.PatchAssemblyError) as exc:
        p.assemble_candidate(uid, t, result, log, uploads_dir=tmp_path)
    assert exc.value.code == reason
    assert all(not w.parent.exists() for w in work)
    assert source.read_bytes() == data and not list(folder.glob("*.diff"))


def test_no_clobber_and_storage_failure(tmp_path, monkeypatch):
    data = FIXTURE.read_bytes()
    uid, folder, original = setup_upload(tmp_path, data)
    t = target(data.decode())
    result, log = parsed(t)
    path = folder / "patch_attempt_1.diff"
    path.symlink_to(original)
    with pytest.raises(p.PatchAssemblyError, match="already exists"):
        p.assemble_candidate(uid, t, result, log, uploads_dir=tmp_path)
    assert path.is_symlink()
    path.unlink()
    def fail(*args, **kwargs):
        raise PermissionError
    monkeypatch.setattr(p.os, "link", fail)
    with pytest.raises(p.PatchAssemblyError, match="could not store"):
        p.assemble_candidate(uid, t, result, log, uploads_dir=tmp_path)
    assert original.read_bytes() == data and set(folder.iterdir()) == {original, folder/"meta.json"}


@pytest.mark.parametrize("unsafe", ["../app.py", "/tmp/app.py", "a//b.py", "a/.git/config", "a\\b.py", "a\t.py"])
def test_unsafe_diff_path(unsafe):
    with pytest.raises(p.PatchAssemblyError, match="unsafe"):
        p.generate_unified_diff(b"before", b"after", unsafe)


def test_upload_id_missing_original_and_encoding(tmp_path):
    data = FIXTURE.read_bytes()
    uid, folder, original = setup_upload(tmp_path, data)
    t = target(data.decode())
    result, log = parsed(t)
    for id_, expected in [("../elsewhere", "upload_id"), (str(uuid4()), "source_missing")]:
        with pytest.raises(p.PatchAssemblyError) as exc:
            p.assemble_candidate(id_, t, result, log, uploads_dir=tmp_path)
        assert exc.value.code == expected
    original.write_bytes(b"# coding: latin-1\ndef f(): pass\n")
    with pytest.raises(p.PatchAssemblyError) as exc:
        p.assemble_candidate(uid, t, result, log, uploads_dir=tmp_path)
    assert exc.value.code == "encoding"


def test_integrity_failure_not_restored(tmp_path, monkeypatch):
    data = FIXTURE.read_bytes()
    uid, folder, original = setup_upload(tmp_path, data)
    t = target(data.decode())
    result, log = parsed(t)
    monkeypatch.setattr(p, "check_patch", lambda *a: original.write_bytes(b"external change"))
    with pytest.raises(p.PatchAssemblyError) as exc:
        p.assemble_candidate(uid, t, result, log, uploads_dir=tmp_path)
    assert exc.value.code == "integrity"
    assert original.read_bytes() == b"external change"
    assert not list(folder.glob("*.diff"))


def test_integrity_change_during_publication_removes_artifact(tmp_path, monkeypatch):
    data = FIXTURE.read_bytes()
    uid, folder, original = setup_upload(tmp_path, data)
    t = target(data.decode())
    result, log = parsed(t)
    link = p.os.link

    def mutate_after_link(*args, **kwargs):
        link(*args, **kwargs)
        original.write_bytes(b"external change during publication")

    monkeypatch.setattr(p.os, "link", mutate_after_link)
    with pytest.raises(p.PatchAssemblyError) as exc:
        p.assemble_candidate(uid, t, result, log, uploads_dir=tmp_path)
    assert exc.value.code == "integrity"
    assert original.read_bytes() == b"external change during publication"
    assert set(folder.iterdir()) == {original, folder / "meta.json"}


TWO = '''import sqlite3


def first(conn, name):
    return conn.execute("SELECT 1 WHERE n = '" + name + "'").fetchall()


def second(conn, name):
    return conn.execute("SELECT 2 WHERE n = '" + name + "'").fetchall()
'''
FIRST_FIXED = '''def first(conn, name):
    return conn.execute("SELECT 1 WHERE n = ?", (name,)).fetchall()'''
SECOND_FIXED = '''def second(conn, name):
    return conn.execute("SELECT 2 WHERE n = ?", (name,)).fetchall()'''


def test_several_fixes_make_one_diff_applied_bottom_up(tmp_path):
    uid, folder, original = setup_upload(tmp_path, TWO.encode())
    t_first, t_second = target(TWO, line=5), target(TWO, line=9)
    # the second function is fixed first, so the line numbers of the first one stay valid
    after_second = p.reinsert_function(TWO, t_second, SECOND_FIXED)
    t_first_now = target(after_second, line=5)
    result, log = parsed(t_first_now, FIRST_FIXED)
    candidate = p.assemble_candidate(uid, t_first_now, result, log, uploads_dir=tmp_path,
                                     fixes=[(t_second, SECOND_FIXED), (t_first_now, FIRST_FIXED)])
    preview = candidate["patched_preview"]
    assert "(name,)" in preview and preview.count("?") == 2 and "+ name +" not in preview
    assert candidate["diff"].count("@@") >= 2 and candidate["diff"].startswith("--- a/app.py\n+++ b/app.py\n")
    assert original.read_bytes() == TWO.encode()
    assert (folder / "patch_attempt_1.diff").read_bytes() == candidate["diff"].encode()


def test_fixes_for_a_different_file_are_refused(tmp_path):
    uid, _, _ = setup_upload(tmp_path, TWO.encode())
    other = target(TWO, line=5, file="other.py")
    result, log = parsed(other, FIRST_FIXED)
    with pytest.raises(p.FunctionReinsertionError, match="does not identify this source"):
        p.assemble_candidate(uid, other, result, log, uploads_dir=tmp_path, fixes=[(other, FIRST_FIXED)])
