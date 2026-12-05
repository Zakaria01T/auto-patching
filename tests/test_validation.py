import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from pathlib import Path

import pytest

from patcher.reinsertion import generate_unified_diff
from validation import RESULT_KEYS, STEPS, OriginalChangedError, check_result, validate
from validation import functional, runner

GIT_ONLY = ("git_apply",)

JOB_DOC = Path(__file__).resolve().parents[1] / "docs" / "job.md"

SOURCE = b'''import sqlite3


def get_user(conn, name):
    cur = conn.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cur.fetchall()
'''
FIXED = SOURCE.replace(b'''"SELECT * FROM users WHERE name = '" + name + "'")''',
                       b'"SELECT * FROM users WHERE name = ?", (name,))')
GOOD_PATCH = generate_unified_diff(SOURCE, FIXED, "page.py")


def read_tree(root):
    """Everything under root, read independently of the validator: path -> (mode, content or link)."""
    root = Path(root)
    if root.is_file():
        return {root.name: (root.stat().st_mode, root.read_bytes())}
    tree = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            tree[str(path.relative_to(root))] = ("link", path.readlink())
        elif path.is_file():
            tree[str(path.relative_to(root))] = (path.stat().st_mode, path.read_bytes())
    return tree


class Job:
    """A job folder laid out like the API's, with P2's patch files next to it.

    Single file (default): `original` is the file and meta.json names it.
    Repository (files=...): `original` is the repository's root directory.
    """

    def __init__(self, uploads, scratch, source=SOURCE, filename="page.py", files=None, language="python"):
        self.id = str(uuid.uuid4())
        self.uploads, self.scratch = uploads, scratch
        self.folder = uploads / self.id
        self.folder.mkdir(parents=True)
        self.original = self.folder / "original"
        if files is None:
            self.original.write_bytes(source)
            (self.folder / "meta.json").write_text(json.dumps(
                {"id": self.id, "filename": filename, "language": language}))
        else:
            for name, data in files.items():
                (self.original / name).parent.mkdir(parents=True, exist_ok=True)
                (self.original / name).write_bytes(data)
        self.tree = read_tree(self.original)

    def patch(self, data, n=1):
        path = self.folder / f"patch_attempt_{n}.diff"
        path.write_bytes(data)
        return path

    def validate(self, patch_path, **kwargs):
        """Validate, then check the original upload is unchanged and the temp copy is gone.

        Later tests should call this rather than validate() so they keep both checks.
        Unless required= is given, the steps run are git_apply plus the ones the keyword
        arguments ask for: functional with case_id, scanner with target_cwe.
        """
        return self.detailed(patch_path, **kwargs)[0]

    def detailed(self, patch_path, **kwargs):
        """validate_detailed with the same two checks. Returns (result, details)."""
        kwargs.setdefault("required", ("git_apply",
                                       *(["functional"] if "case_id" in kwargs else []),
                                       *(["scanner"] if "target_cwe" in kwargs else [])))
        result, details = runner.validate_detailed(self.id, patch_path, uploads_dir=self.uploads, **kwargs)
        check_result(result)
        assert read_tree(self.original) == self.tree
        assert list(self.scratch.iterdir()) == []
        return result, details

    def set_meta(self, **fields):
        path = self.folder / "meta.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), **fields}))


@pytest.fixture
def scratch(tmp_path, monkeypatch):
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    return scratch


@pytest.fixture
def job(tmp_path, scratch):
    return Job(tmp_path / "uploads", scratch)


# Step 1: git_apply

def test_valid_patch_applies_cleanly(job):
    result = job.validate(job.patch(GOOD_PATCH))
    assert result["ok"] is True and result["failed_step"] is None
    assert "Applied patch page.py cleanly." in result["apply_log"]


def test_patch_changes_the_copy_into_the_fixed_source(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / "page.py").write_bytes(SOURCE)
    (tmp_path / "fix.diff").write_bytes(GOOD_PATCH)
    assert runner.apply_patch(work, "page.py", tmp_path / "fix.diff")[0] is True
    assert (work / "page.py").read_bytes() == FIXED


def test_patch_that_does_not_match_the_source_fails_with_the_apply_log(job):
    stale = generate_unified_diff(SOURCE.replace(b"name = '", b"login = '"),
                                  FIXED.replace(b"name = ?", b"login = ?"), "page.py")
    result = job.validate(job.patch(stale))
    assert result["ok"] is False and result["failed_step"] == "git_apply"
    assert "patch does not apply" in result["apply_log"]
    assert result["test_output"] == "" and result["scanner_findings"] == []
    assert result["exploit_output"] == ""


def _remove_all(name):
    lines = SOURCE.splitlines(keepends=True)
    return (f"--- a/{name}\n+++ /dev/null\n@@ -1,{len(lines)} +0,0 @@\n".encode()
            + b"".join(b"-" + line for line in lines))


@pytest.mark.parametrize("patch, words", [
    (b"", "No valid patches"),
    (b"this is not a diff\n", "No valid patches"),
    (b"--- /dev/null\n+++ b/../evil.py\n@@ -0,0 +1 @@\n+x\n", "invalid path"),
    (b"--- /dev/null\n+++ b//tmp/evil.py\n@@ -0,0 +1 @@\n+x\n", "invalid path"),
    (b"--- /dev/null\n+++ b/other.py\n@@ -0,0 +1 @@\n+x\n", "may only modify page.py"),
    (GOOD_PATCH + b"--- /dev/null\n+++ b/other.py\n@@ -0,0 +1 @@\n+x\n", "may only modify page.py"),
    (_remove_all("page.py"), "may only modify page.py"),
    (b"diff --git a/page.py b/page.py\nold mode 100644\nnew mode 100755\n", "may not change file modes"),
])
def test_unusable_patch_fails_at_git_apply(job, patch, words):
    result = job.validate(job.patch(patch))
    assert result["ok"] is False and result["failed_step"] == "git_apply"
    assert words in result["apply_log"]


def test_missing_patch_file_fails_at_git_apply_without_leaking_paths(job):
    result = job.validate(job.folder / "patch_attempt_9.diff")
    assert result["failed_step"] == "git_apply"
    assert "cannot read the patch file patch_attempt_9.diff" in result["apply_log"]
    assert str(job.folder) not in result["apply_log"]


def test_enclosing_repository_config_does_not_affect_the_apply(job, tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "apply.whitespace", "error"], check=True)
    job.scratch = repo / "tmp"
    job.scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(job.scratch))
    trailing_space = generate_unified_diff(SOURCE, FIXED.replace(b"fetchall()", b"fetchall()  "), "page.py")
    assert job.validate(job.patch(trailing_space))["ok"] is True


def test_original_changing_during_the_run_is_an_error(job, monkeypatch):
    def apply_and_touch_original(work, filename, patch_path):
        (job.folder / "original").write_bytes(FIXED)
        return True, ""
    monkeypatch.setattr(runner, "apply_patch", apply_and_touch_original)
    with pytest.raises(OriginalChangedError):
        validate(job.id, job.patch(GOOD_PATCH), uploads_dir=job.uploads, required=GIT_ONLY)
    assert list(job.scratch.iterdir()) == []


@pytest.mark.parametrize("job_id", ["../escape", "not-a-uuid", str(uuid.uuid4()).upper()])
def test_non_canonical_job_id_is_refused(job, job_id):
    with pytest.raises(ValueError):
        validate(job_id, job.patch(GOOD_PATCH), uploads_dir=job.uploads, required=GIT_ONLY)


@pytest.mark.parametrize("filename", ["../page.py", "sub/page.py", "/page.py", ".."])
def test_unsafe_upload_name_is_refused(job, filename):
    (job.folder / "meta.json").write_text(json.dumps({"id": job.id, "filename": filename}))
    with pytest.raises(ValueError, match="file name"):
        validate(job.id, job.patch(GOOD_PATCH), uploads_dir=job.uploads, required=GIT_ONLY)


def test_original_symlink_is_refused(job, tmp_path):
    elsewhere = tmp_path / "elsewhere.py"
    elsewhere.write_bytes(SOURCE)
    job.original.unlink()
    job.original.symlink_to(elsewhere)
    with pytest.raises(ValueError, match="not a link"):
        validate(job.id, job.patch(GOOD_PATCH), uploads_dir=job.uploads, required=GIT_ONLY)
    assert elsewhere.read_bytes() == SOURCE and list(job.scratch.iterdir()) == []


# Step 1 for a repository upload: `original` is the repository's root directory

UTIL = b"def helper():\n    return 1\n"
UTIL_FIXED = b"def helper():\n    return 2\n"
REPO = {"README.md": b"# demo\n", "pkg/page.py": SOURCE, "pkg/util.py": UTIL,
        "tests/test_page.py": b"def test_page():\n    pass\n"}
REPO_PATCH = generate_unified_diff(SOURCE, FIXED, "pkg/page.py")


@pytest.fixture
def repo(tmp_path, scratch):
    return Job(tmp_path / "uploads", scratch, files=REPO)


def test_repo_valid_patch_applies_to_the_nested_file(repo):
    result = repo.validate(repo.patch(REPO_PATCH))
    assert result["ok"] is True and result["failed_step"] is None
    assert "Applied patch pkg/page.py cleanly." in result["apply_log"]
    assert not (repo.folder / "meta.json").exists()          # a repo upload needs no file name


def test_repo_patch_is_applied_only_to_the_copy(repo, tmp_path):
    work = tmp_path / "work"
    runner.shutil.copytree(repo.original, work)
    (tmp_path / "fix.diff").write_bytes(REPO_PATCH)
    assert runner.apply_patch(work, None, tmp_path / "fix.diff")[0] is True
    assert (work / "pkg" / "page.py").read_bytes() == FIXED
    assert (work / "pkg" / "util.py").read_bytes() == UTIL
    assert read_tree(repo.original) == repo.tree


def test_repo_patch_may_change_several_files(repo):
    both = REPO_PATCH + generate_unified_diff(UTIL, UTIL_FIXED, "pkg/util.py")
    result = repo.validate(repo.patch(both))
    assert result["ok"] is True
    assert "pkg/page.py" in result["apply_log"] and "pkg/util.py" in result["apply_log"]


def test_repo_patch_that_does_not_match_fails_with_the_apply_log(repo):
    stale = generate_unified_diff(SOURCE.replace(b"name = '", b"login = '"),
                                  FIXED.replace(b"name = ?", b"login = ?"), "pkg/page.py")
    result = repo.validate(repo.patch(stale))
    assert result["ok"] is False and result["failed_step"] == "git_apply"
    assert "patch does not apply" in result["apply_log"]
    assert result["exploit_output"] == ""


@pytest.mark.parametrize("patch", [
    b"--- /dev/null\n+++ b/pkg/new.py\n@@ -0,0 +1 @@\n+x\n",
    b"--- a/pkg/util.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-def helper():\n-    return 1\n",
    b"diff --git a/pkg/util.py b/pkg/moved.py\nsimilarity index 100%\n"
    b"rename from pkg/util.py\nrename to pkg/moved.py\n",
    REPO_PATCH + b"--- /dev/null\n+++ b/new.py\n@@ -0,0 +1 @@\n+x\n",
], ids=["creates", "deletes", "renames", "fix plus a new file"])
def test_repo_patch_may_not_add_remove_or_rename_files(repo, patch):
    result = repo.validate(repo.patch(patch))
    assert result["ok"] is False and result["failed_step"] == "git_apply"
    assert "may only modify the existing files of the repository" in result["apply_log"]


@pytest.mark.parametrize("patch, words", [
    (b"--- /dev/null\n+++ b/../evil.py\n@@ -0,0 +1 @@\n+x\n", "invalid path"),
    (b"--- /dev/null\n+++ b//tmp/evil.py\n@@ -0,0 +1 @@\n+x\n", "invalid path"),
    (b"--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-x\n+y\n", "No such file or directory"),
    (b"", "No valid patches"),
    (b"diff --git a/pkg/util.py b/pkg/util.py\nold mode 100644\nnew mode 100755\n", "may not change file modes"),
])
def test_repo_unusable_patch_fails_at_git_apply(repo, patch, words):
    result = repo.validate(repo.patch(patch))
    assert result["ok"] is False and result["failed_step"] == "git_apply"
    assert words in result["apply_log"]


def test_repo_patch_cannot_go_through_a_symbolic_link(tmp_path, scratch):
    job = Job(tmp_path / "uploads", scratch, files=REPO)
    (job.original / "alias").symlink_to("pkg")                # directory link
    (job.original / "pkg" / "latest.py").symlink_to("page.py")  # file link
    job.tree = read_tree(job.original)
    for target in ("alias/page.py", "pkg/latest.py"):
        result = job.validate(job.patch(generate_unified_diff(SOURCE, FIXED, target)))
        assert result["ok"] is False and result["failed_step"] == "git_apply", target
    assert (job.original / "alias").is_symlink()


def test_repo_own_git_directory_is_neither_used_nor_changed(tmp_path, scratch):
    job = Job(tmp_path / "uploads", scratch, files=REPO)
    subprocess.run(["git", "init", "-q", str(job.original)], check=True)
    subprocess.run(["git", "-C", str(job.original), "config", "apply.whitespace", "error"], check=True)
    job.tree = read_tree(job.original)
    assert (job.original / ".git" / "config").is_file()
    trailing_space = generate_unified_diff(SOURCE, FIXED.replace(b"fetchall()", b"fetchall()  "), "pkg/page.py")
    assert job.validate(job.patch(trailing_space))["ok"] is True


def test_repo_with_a_special_file_is_refused(repo):
    os.mkfifo(repo.original / "pipe")
    with pytest.raises(ValueError, match="unsupported file type"):
        validate(repo.id, repo.patch(REPO_PATCH), uploads_dir=repo.uploads, required=GIT_ONLY)
    assert list(repo.scratch.iterdir()) == []


def test_repo_changing_during_the_run_is_an_error(repo, monkeypatch):
    def apply_and_add_a_file(work, filename, patch_path):
        (repo.original / "pkg" / "sneaky.py").write_bytes(b"x = 1\n")
        return True, ""
    monkeypatch.setattr(runner, "apply_patch", apply_and_add_a_file)
    with pytest.raises(OriginalChangedError):
        validate(repo.id, repo.patch(REPO_PATCH), uploads_dir=repo.uploads, required=GIT_ONLY)
    assert list(repo.scratch.iterdir()) == []


def test_repo_upload_can_only_be_checked_by_git_apply_for_now(repo):
    patch = repo.patch(REPO_PATCH)
    for required in (("git_apply", "functional"), ("git_apply", "scanner"), runner.REQUIRED_STEPS):
        with pytest.raises(ValueError, match="repository upload"):
            validate(repo.id, patch, uploads_dir=repo.uploads, required=required)
    assert list(repo.scratch.iterdir()) == []


# export_fixed: the patched upload written to a folder (one file now, a repository later)

def export(job, patch, dest):
    """Export, then check the original upload is unchanged and the temp copy is gone."""
    paths = runner.export_fixed(job.id, patch, dest, uploads_dir=job.uploads)
    assert read_tree(job.original) == job.tree
    assert list(job.scratch.iterdir()) == []
    return paths


def test_export_writes_the_patched_single_file(job, tmp_path):
    dest = tmp_path / "out"
    assert export(job, job.patch(GOOD_PATCH), dest) == ["page.py"]
    assert (dest / "page.py").read_bytes() == FIXED
    assert job.original.read_bytes() == SOURCE


def test_export_with_a_patch_that_does_not_apply_raises_with_the_apply_log(job, tmp_path):
    stale = generate_unified_diff(SOURCE.replace(b"name = '", b"login = '"),
                                  FIXED.replace(b"name = ?", b"login = ?"), "page.py")
    dest = tmp_path / "out"
    with pytest.raises(runner.PatchNotApplied, match="patch does not apply") as caught:
        export(job, job.patch(stale), dest)
    assert "patch does not apply" in caught.value.apply_log
    assert not dest.exists() and read_tree(job.original) == job.tree
    assert list(job.scratch.iterdir()) == []


def test_export_refuses_the_patches_validation_refuses(job, tmp_path):
    adds_a_file = b"--- /dev/null\n+++ b/new.py\n@@ -0,0 +1 @@\n+x\n"
    with pytest.raises(runner.PatchNotApplied, match="may only modify page.py"):
        export(job, job.patch(adds_a_file), tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_export_writes_the_patched_repository_without_its_git_directory(tmp_path, scratch):
    job = Job(tmp_path / "uploads", scratch, files=REPO)
    subprocess.run(["git", "init", "-q", str(job.original)], check=True)
    job.tree = read_tree(job.original)
    dest = tmp_path / "out"
    paths = export(job, job.patch(REPO_PATCH), dest)
    assert paths == sorted(REPO)
    written = {name: data for name, (_, data) in read_tree(dest).items()}
    assert written == {**REPO, "pkg/page.py": FIXED}
    assert not (dest / ".git").exists()


def test_export_checks_that_the_original_did_not_change(job, tmp_path, monkeypatch):
    def apply_and_edit_the_original(work, filename, patch_path):
        job.original.write_bytes(b"x = 1\n")
        return True, ""
    monkeypatch.setattr(runner, "apply_patch", apply_and_edit_the_original)
    with pytest.raises(OriginalChangedError):
        runner.export_fixed(job.id, job.patch(GOOD_PATCH), tmp_path / "out", uploads_dir=job.uploads)
    assert list(job.scratch.iterdir()) == []


def test_export_needs_a_canonical_job_id(job, tmp_path):
    with pytest.raises(ValueError, match="canonical job UUID"):
        runner.export_fixed(job.id.upper(), job.patch(GOOD_PATCH), tmp_path / "out", uploads_dir=job.uploads)


# Step 2: the functional check (P4's training/functional_check.py), when a case_id is given

CASES = Path(__file__).resolve().parents[1] / "corpus" / "dev"
XSS_SOURCE = (CASES / "xss_01" / "source.py").read_bytes()
XSS_SAFE = XSS_SOURCE.replace(b'"<html><body><h1>Hello " + name + "</h1></body></html>"',
                              b'"<html><body><h1>Hello " + __import__("html").escape(name) + "</h1></body></html>"')
XSS_BROKEN = XSS_SOURCE.replace(b"Hello ", b"Goodbye ")                 # "fixed", but changes the page
BOF_SOURCE = (CASES / "bof_02" / "source.c").read_bytes()
BOF_SAFE = BOF_SOURCE.replace(b'sprintf(buf, "Hello %s", name)', b'snprintf(buf, sizeof(buf), "Hello %s", name)')
needs_gcc = pytest.mark.skipif(shutil.which("gcc") is None, reason="the C cases need gcc")


@pytest.fixture
def xss(tmp_path, scratch):
    return Job(tmp_path / "uploads", scratch, source=XSS_SOURCE, filename="source.py")


def test_functional_step_passes_a_patch_that_keeps_the_normal_behavior(xss):
    patch = xss.patch(generate_unified_diff(XSS_SOURCE, XSS_SAFE, "source.py"))
    result = xss.validate(patch, case_id="xss_01")
    assert result["ok"] is True and result["failed_step"] is None
    assert "Hello Sara" in result["test_output"]
    assert result["scanner_findings"] == [] and result["exploit_output"] == ""


def test_functional_step_fails_a_patch_that_changes_the_normal_behavior(xss):
    patch = xss.patch(generate_unified_diff(XSS_SOURCE, XSS_BROKEN, "source.py"))
    result = xss.validate(patch, case_id="xss_01")
    assert result["ok"] is False and result["failed_step"] == "functional"
    assert "Goodbye Sara" in result["test_output"] and "Hello Sara" in result["test_output"]
    assert result["scanner_findings"] == [] and result["exploit_output"] == ""   # later steps never ran


def test_functional_step_does_not_run_when_the_patch_does_not_apply(xss, monkeypatch):
    monkeypatch.setattr(runner, "run_functional", lambda *a, **k: pytest.fail("ran on a failed apply"))
    result = xss.validate(xss.patch(b"nope\n"), case_id="xss_01")
    assert result["failed_step"] == "git_apply" and result["test_output"] == ""


def test_functional_step_runs_on_the_patched_file_not_the_original(xss, monkeypatch):
    seen = []
    monkeypatch.setattr(runner, "run_functional",
                        lambda case_id, source, timeout=10: seen.append((case_id, source)) or
                        {"passed": True, "reason": None, "test_output": "ok"})
    xss.validate(xss.patch(generate_unified_diff(XSS_SOURCE, XSS_SAFE, "source.py")), case_id="xss_01")
    assert seen == [("xss_01", XSS_SAFE.decode())]


def test_unknown_case_is_a_functional_failure(xss):
    patch = xss.patch(generate_unified_diff(XSS_SOURCE, XSS_SAFE, "source.py"))
    result = xss.validate(patch, case_id="no_such_case")
    assert result["failed_step"] == "functional" and "no_such_case" in result["test_output"]


def test_non_utf8_patched_file_fails_the_functional_step_without_running_it(tmp_path, scratch, monkeypatch):
    monkeypatch.setattr(runner, "run_functional", lambda *a, **k: pytest.fail("must not run"))
    source = b"# caf\xe9\nx = 1\n"
    job = Job(tmp_path / "uploads", scratch, source=source, filename="source.py")
    patch = job.patch(generate_unified_diff(source, source.replace(b"x = 1", b"x = 2"), "source.py"))
    result = job.validate(patch, case_id="xss_01")
    assert result["failed_step"] == "functional" and "not valid UTF-8" in result["test_output"]


def test_a_case_id_needs_a_single_file_upload(repo):
    with pytest.raises(ValueError, match="repository upload"):
        validate(repo.id, repo.patch(REPO_PATCH), uploads_dir=repo.uploads, case_id="xss_01")
    assert list(repo.scratch.iterdir()) == []


@needs_gcc
def test_functional_step_checks_a_c_upload(tmp_path, scratch):
    job = Job(tmp_path / "uploads", scratch, source=BOF_SOURCE, filename="source.c")
    good = job.validate(job.patch(generate_unified_diff(BOF_SOURCE, BOF_SAFE, "source.c")), case_id="bof_02")
    assert good["ok"] is True and "Hello Bob" in good["test_output"]
    quiet = BOF_SAFE.replace(b"puts(buf);", b"")
    bad = job.validate(job.patch(generate_unified_diff(BOF_SOURCE, quiet, "source.c"), n=2), case_id="bof_02")
    assert bad["failed_step"] == "functional" and "Hello Bob" in bad["test_output"]
    broken = BOF_SAFE.replace(b"puts(buf);", b"puts(buf)")                 # does not compile
    result = job.validate(job.patch(generate_unified_diff(BOF_SOURCE, broken, "source.c"), n=3), case_id="bof_02")
    assert result["failed_step"] == "functional" and result["test_output"]


def test_run_functional_returns_p4s_result():
    result = runner.run_functional("xss_01", XSS_SOURCE.decode())
    assert result == {"passed": True, "reason": None, "test_output": result["test_output"]}
    assert runner.run_functional("xss_01", XSS_BROKEN.decode())["reason"] == "functional_test_failed"
    assert runner.run_functional("no_such_case", "x = 1")["reason"] == "unknown_case"


# Step 3: the scanner re-run, when a target_cwe is given

SQLI = dict(file="page.py", line=5, cwe="CWE-89", severity="high", rule_id="B608", language="python",
            owasp="A03:2021-Injection")
UNFIXED_PATCH = generate_unified_diff(SOURCE, b"# reviewed\n" + SOURCE, "page.py")   # applies, fixes nothing


def fake_scanner(monkeypatch, while_vulnerable=(), once_fixed=(), error=None):
    """Replace the scanner: it reports `while_vulnerable` as long as the file still
    concatenates the query, and `once_fixed` after that. Returns the list of calls."""
    calls = []

    def fake(path, language):
        calls.append((Path(path).name, language))
        if error:
            raise error
        vulnerable = b"+ name +" in Path(path).read_bytes()
        return [dict(f) for f in (while_vulnerable if vulnerable else once_fixed)]
    monkeypatch.setattr(runner, "scan", fake)
    return calls


@pytest.fixture
def scanned(job):
    job.set_meta(findings=[SQLI])                                # what the upload's scan stored
    return job


def test_scanner_step_passes_when_the_original_finding_is_gone(scanned, monkeypatch):
    calls = fake_scanner(monkeypatch, while_vulnerable=[SQLI])
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH), target_cwe="CWE-89")
    assert result["ok"] is True and result["failed_step"] is None
    assert result["scanner_findings"] == []
    assert details["scanner"]["status"] == "cleared" and details["scanner"]["passed"] is True
    assert "CWE-89 is no longer reported" in details["scanner"]["detail"]
    assert calls == [("page.py", "python")]                      # the patched file, once: meta.json had the original findings


def test_scanner_step_fails_on_an_unpatched_file_and_returns_what_remains(scanned, monkeypatch):
    moved = dict(SQLI, line=6)                                   # the comment pushed the finding down a line
    fake_scanner(monkeypatch, while_vulnerable=[moved])
    result, details = scanned.detailed(scanned.patch(UNFIXED_PATCH), target_cwe="CWE-89")
    assert result["ok"] is False and result["failed_step"] == "scanner"
    assert result["scanner_findings"] == [moved]                 # a moved finding is still the same finding
    assert details["scanner"]["status"] == "persisted" and details["scanner"]["remaining"] == [moved]
    assert "CWE-89 is still reported (B608 at line 6)" in details["scanner"]["detail"]
    assert result["test_output"] == "" and result["exploit_output"] == ""     # the functional step was not required


def test_other_findings_are_returned_but_do_not_fail_the_step(scanned, monkeypatch):
    other = dict(SQLI, cwe="CWE-20", rule_id="X1", line=2)
    fake_scanner(monkeypatch, while_vulnerable=[SQLI], once_fixed=[other])
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH), target_cwe="CWE-89")
    assert result["ok"] is True and result["scanner_findings"] == [other]
    assert details["scanner"]["remaining"] == []


def test_a_new_finding_is_reported_separately_and_does_not_fail_the_step(scanned, monkeypatch):
    new_rule = dict(SQLI, rule_id="B999", line=3)                # same CWE, a rule the original scan did not have
    new_cwe = dict(SQLI, cwe="CWE-78", rule_id="B602", line=4)
    fake_scanner(monkeypatch, while_vulnerable=[SQLI], once_fixed=[new_rule, new_cwe])
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH), target_cwe="CWE-89")
    assert result["ok"] is True
    assert result["scanner_findings"] == [new_rule, new_cwe]     # everything stays in scanner_findings
    assert details["scanner"]["introduced"] == [new_rule, new_cwe]
    assert details["scanner"]["remaining"] == []
    assert "findings not in the original scan: CWE-78 B602, CWE-89 B999" in details["scanner"]["detail"]


def test_a_finding_that_was_already_there_is_not_reported_as_introduced(scanned, monkeypatch):
    before = dict(SQLI, cwe="CWE-119", rule_id="FF1013", line=1)
    scanned.set_meta(findings=[SQLI, before])
    fake_scanner(monkeypatch, while_vulnerable=[SQLI, before], once_fixed=[before])
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH), target_cwe="CWE-89")
    assert result["ok"] is True and result["scanner_findings"] == [before]
    assert details["scanner"]["introduced"] == []


def test_scanner_that_cannot_run_leaves_the_step_unverified(scanned, monkeypatch):
    fake_scanner(monkeypatch, error=RuntimeError("semgrep did not return JSON"))
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH), target_cwe="CWE-89")
    assert result["ok"] is False and result["failed_step"] == "scanner"
    assert result["scanner_findings"] == []                      # only real findings go in the array
    assert details["scanner"]["status"] == "error"
    assert "semgrep did not return JSON" in details["scanner"]["detail"]


def test_scanner_step_needs_an_original_finding_for_the_target_cwe(scanned, monkeypatch):
    calls = fake_scanner(monkeypatch, while_vulnerable=[SQLI])
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH), target_cwe="CWE-78")
    assert result["ok"] is False and result["failed_step"] == "scanner"
    assert details["scanner"]["status"] == "no_original_finding" and calls == []
    scanned.set_meta(findings=[])
    assert scanned.detailed(scanned.patch(GOOD_PATCH, n=2), target_cwe="CWE-89")[0]["failed_step"] == "scanner"


def test_the_scanner_step_gates_several_target_cwes(scanned, monkeypatch):
    cmdi = dict(SQLI, cwe="CWE-78", rule_id="B602", line=4)
    scanned.set_meta(findings=[SQLI, cmdi])
    fake_scanner(monkeypatch, while_vulnerable=[SQLI, cmdi], once_fixed=[])
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH), target_cwe=["CWE-89", "CWE-78"])
    assert result["ok"] is True and details["scanner"]["detail"] == "CWE-89, CWE-78 are no longer reported"
    fake_scanner(monkeypatch, while_vulnerable=[SQLI, cmdi], once_fixed=[cmdi])       # the second one is not fixed
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH, n=2), target_cwe=["CWE-89", "CWE-78"])
    assert result["ok"] is False and result["failed_step"] == "scanner"
    assert details["scanner"]["remaining"] == [cmdi]
    assert details["feedback"] == "failed at scanner: CWE-78 is still reported (B602 at line 4)"
    assert scanned.detailed(scanned.patch(GOOD_PATCH, n=3), target_cwe="CWE-89")[0]["ok"] is True   # a string still works


def test_original_is_scanned_when_the_job_stored_no_findings(job, monkeypatch):
    calls = fake_scanner(monkeypatch, while_vulnerable=[SQLI])
    result, _ = job.detailed(job.patch(GOOD_PATCH), target_cwe="CWE-89")
    assert result["ok"] is True
    assert calls == [("original", "python"), ("page.py", "python")]


def test_original_that_cannot_be_scanned_leaves_the_step_unverified(job, monkeypatch):
    fake_scanner(monkeypatch, error=FileNotFoundError("flawfinder is not installed"))
    result, details = job.detailed(job.patch(GOOD_PATCH), target_cwe="CWE-89")
    assert result["failed_step"] == "scanner" and "on the original" in details["scanner"]["detail"]


def test_scanner_does_not_run_after_an_earlier_failure(scanned, monkeypatch):
    calls = fake_scanner(monkeypatch, while_vulnerable=[SQLI])
    required = ("git_apply", "functional", "scanner")
    assert scanned.validate(scanned.patch(b"nope\n"), required=required, target_cwe="CWE-89",
                            case_id="xss_01")["failed_step"] == "git_apply"
    monkeypatch.setattr(runner, "run_functional", lambda *a, **k: {"passed": False, "reason": "x", "test_output": "boom"})
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH, n=2), required=required,
                                       target_cwe="CWE-89", case_id="xss_01")
    assert result["failed_step"] == "functional" and result["scanner_findings"] == []
    assert calls == [] and details["scanner"] is None


def test_case_id_and_target_cwe_work_together(tmp_path, scratch, monkeypatch):
    job = Job(tmp_path / "uploads", scratch, source=XSS_SOURCE, filename="source.py")
    job.set_meta(findings=[dict(SQLI, file="source.py", cwe="CWE-79", rule_id="X")])
    calls = fake_scanner(monkeypatch, while_vulnerable=[])
    patch = job.patch(generate_unified_diff(XSS_SOURCE, XSS_SAFE, "source.py"))
    result = job.validate(patch, case_id="xss_01", target_cwe="CWE-79")
    assert result["ok"] is True and "Hello Sara" in result["test_output"]
    assert result["exploit_output"] == "" and calls == [("source.py", "python")]
    broken = job.patch(generate_unified_diff(XSS_SOURCE, XSS_BROKEN, "source.py"), n=2)
    assert job.validate(broken, case_id="xss_01", target_cwe="CWE-79")["failed_step"] == "functional"
    assert len(calls) == 1                                       # the scanner waited for the functional step


def test_c_upload_is_scanned_as_c_and_a_remaining_finding_carries_the_flawfinder_note(tmp_path, scratch, monkeypatch):
    c_finding = dict(file="source.c", line=5, cwe="CWE-120", severity="high", rule_id="FF1015", language="c",
                     owasp=None)
    job = Job(tmp_path / "uploads", scratch, source=BOF_SOURCE, filename="source.c", language="c")
    job.set_meta(findings=[c_finding])
    calls = []
    monkeypatch.setattr(runner, "scan", lambda path, language: calls.append(language) or [c_finding])
    result, details = job.detailed(job.patch(generate_unified_diff(BOF_SOURCE, BOF_SAFE, "source.c")),
                                   target_cwe="CWE-120")
    assert calls == ["c"] and result["failed_step"] == "scanner" and result["scanner_findings"] == [c_finding]
    assert details["scanner"]["status"] == "persisted"
    assert "Flawfinder may still flag a correct fix" in details["scanner"]["detail"]


def test_scanner_step_needs_a_single_file_upload(repo):
    with pytest.raises(ValueError, match="repository upload"):
        validate(repo.id, repo.patch(REPO_PATCH), uploads_dir=repo.uploads, target_cwe="CWE-89")
    assert list(repo.scratch.iterdir()) == []


# Step 3 with the real scanners: a gold repair, an unpatched file and a model patch

def scanners_installed():
    from scanner.scan import _tool
    try:
        for name in ("semgrep", "bandit", "flawfinder", "cppcheck"):
            _tool(name)
    except FileNotFoundError:
        return False
    return True


real_scanners = pytest.mark.skipif(not scanners_installed(), reason="needs the scanners of docs/scanners.md")
GOLD = Path(__file__).resolve().parents[1] / "corpus" / "train"


def gold_job(tmp_path, scratch, case, ext):
    vulnerable = (GOLD / case / f"vulnerable.{ext}").read_bytes()
    repair = (GOLD / case / f"repair.{ext}").read_bytes()
    name = f"vulnerable.{ext}"
    job = Job(tmp_path / "uploads", scratch, source=vulnerable, filename=name,
              language="c" if ext == "c" else "python")
    return job, job.patch(generate_unified_diff(vulnerable, repair, name))


@real_scanners
def test_real_scanner_passes_a_gold_python_repair(tmp_path, scratch):
    job, patch = gold_job(tmp_path, scratch, "gold_sqli_01", "py")
    result, details = job.detailed(patch, target_cwe="CWE-89")
    assert result["ok"] is True and result["scanner_findings"] == []
    assert details["scanner"]["status"] == "cleared"


@real_scanners
def test_real_scanner_fails_the_unpatched_python_file(tmp_path, scratch):
    vulnerable = (GOLD / "gold_sqli_01" / "vulnerable.py").read_bytes()
    job = Job(tmp_path / "uploads", scratch, source=vulnerable, filename="vulnerable.py")
    patch = job.patch(generate_unified_diff(vulnerable, b"# reviewed\n" + vulnerable, "vulnerable.py"))
    result, details = job.detailed(patch, target_cwe="CWE-89")
    assert result["ok"] is False and result["failed_step"] == "scanner"
    # Which tool names it (Semgrep's rule or Bandit's B608) depends on the machine; the CWE does not.
    assert [f["cwe"] for f in result["scanner_findings"]] == ["CWE-89"]
    assert details["scanner"]["status"] == "persisted"
    assert result["scanner_findings"][0]["line"] == 3            # it moved down one line and is still caught


@real_scanners
def test_real_scanner_passes_a_gold_c_repair_and_returns_the_finding_outside_the_target(tmp_path, scratch):
    job, patch = gold_job(tmp_path, scratch, "gold_bof_02", "c")
    result, details = job.detailed(patch, target_cwe="CWE-120")
    assert result["ok"] is True
    assert [(f["cwe"], f["rule_id"]) for f in result["scanner_findings"]] == [("CWE-119", "FF1013")]
    assert details["scanner"]["introduced"] == []                # CWE-119 was already in the original scan


@real_scanners
def test_real_scanner_reports_the_new_flawfinder_rules_of_a_gold_c_repair_separately(tmp_path, scratch):
    job, patch = gold_job(tmp_path, scratch, "gold_bof_01", "c")
    result, details = job.detailed(patch, target_cwe="CWE-120")
    assert result["ok"] is True                                  # the original rule, FF1005, is gone
    introduced = {(f["cwe"], f["rule_id"]) for f in details["scanner"]["introduced"]}
    assert introduced == {("CWE-120", "FF1010"), ("CWE-126", "FF1022")}
    assert introduced <= {(f["cwe"], f["rule_id"]) for f in result["scanner_findings"]}


@real_scanners
def test_real_scanner_passes_the_snprintf_patch_the_model_wrote(tmp_path, scratch):
    job = Job(tmp_path / "uploads", scratch, source=BOF_SOURCE, filename="source.c", language="c")
    result, details = job.detailed(job.patch(generate_unified_diff(BOF_SOURCE, BOF_SAFE, "source.c")),
                                   target_cwe="CWE-120")
    assert result["ok"] is True and details["scanner"]["status"] == "cleared"
    assert all(f["cwe"] != "CWE-120" for f in result["scanner_findings"])


# Required steps: every one really runs, and a step that cannot run fails

FULL = runner.REQUIRED_STEPS
BROKEN_FIX = FIXED.replace(b"return cur.fetchall()", b"return []")      # parameterized, but returns nothing


def test_default_required_steps_are_apply_functional_and_scanner():
    assert FULL == ("git_apply", "functional", "scanner")
    assert set(FULL) <= set(STEPS)


def test_every_step_runs_for_an_upload_that_is_not_in_the_corpus(job, monkeypatch):
    job.set_meta(findings=[SQLI])
    calls = fake_scanner(monkeypatch, while_vulnerable=[SQLI])
    assert functional.find_case(SOURCE) is None                     # no hand-written test exists for it
    result, details = job.detailed(job.patch(GOOD_PATCH), required=FULL, target_cwe="CWE-89")
    assert result["ok"] is True and result["failed_step"] is None
    assert details["functional"]["mode"] == "generated"
    assert "get_user(<db>, 'alice')" in result["test_output"]
    assert details["scanner"]["status"] == "cleared" and calls == [("page.py", "python")]
    assert result["exploit_output"] == ""      # not required, and never run on the host (sandbox off)


def test_a_patch_that_changes_the_behavior_fails_at_functional_before_the_scanner(job, monkeypatch):
    job.set_meta(findings=[SQLI])
    calls = fake_scanner(monkeypatch, while_vulnerable=[SQLI])
    patch = job.patch(generate_unified_diff(SOURCE, BROKEN_FIX, "page.py"))
    result, details = job.detailed(patch, required=FULL, target_cwe="CWE-89")
    assert result["ok"] is False and result["failed_step"] == "functional"
    assert "behaves differently" in result["test_output"] and "get_user(<db>, 'alice')" in result["test_output"]
    assert result["scanner_findings"] == [] and calls == []
    assert details["feedback"].startswith("failed at functional: ") and details["actionable"] is True


def test_steps_run_in_the_fixed_order_whatever_order_required_is_given_in(job, monkeypatch):
    job.set_meta(findings=[SQLI])
    calls = fake_scanner(monkeypatch, while_vulnerable=[SQLI], once_fixed=[SQLI])
    patch = job.patch(generate_unified_diff(SOURCE, BROKEN_FIX, "page.py"))
    result = job.validate(patch, required=("scanner", "functional", "git_apply"), target_cwe="CWE-89")
    assert result["failed_step"] == "functional" and calls == []


def test_a_functional_step_with_no_usable_test_fails_with_a_clear_message(tmp_path, scratch):
    script = b"x = 1\nprint(x)\n"                                   # no function a test could call
    job = Job(tmp_path / "uploads", scratch, source=script, filename="script.py")
    patch = job.patch(generate_unified_diff(script, b"x = 2\nprint(x)\n", "script.py"))
    result, details = job.detailed(patch, required=("git_apply", "functional"))
    assert result["ok"] is False and result["failed_step"] == "functional"
    assert result["test_output"].startswith("no functional test available")
    assert details["functional"]["mode"] == "none" and details["actionable"] is False


def test_a_scanner_step_without_a_target_cwe_fails_with_a_clear_message(job, monkeypatch):
    calls = fake_scanner(monkeypatch, while_vulnerable=[])
    result, details = job.detailed(job.patch(GOOD_PATCH), required=("git_apply", "scanner"))
    assert result["ok"] is False and result["failed_step"] == "scanner"
    assert "no target CWE" in details["feedback"] and calls == []
    assert details["actionable"] is False


def test_a_required_attack_step_fails_when_the_sandbox_is_off(job):
    # The attack test sends real payloads, so it never runs on the host (tests/conftest.py turns
    # the sandbox off). A required step that cannot run fails.
    result, details = job.detailed(job.patch(GOOD_PATCH), required=("git_apply", "attack"))
    assert result["ok"] is False and result["failed_step"] == "attack"
    assert "only runs in the validation sandbox" in result["exploit_output"]
    assert details["feedback"].startswith("failed at attack: ") and details["actionable"] is False


@pytest.mark.parametrize("required", [("functional", "scanner"), ("git_apply", "tests"), (), ("scanner",)])
def test_required_must_include_git_apply_and_only_known_steps(job, required):
    with pytest.raises(ValueError, match="required must include git_apply"):
        validate(job.id, job.patch(GOOD_PATCH), uploads_dir=job.uploads, required=required)
    assert list(job.scratch.iterdir()) == []


def test_ok_is_true_only_for_the_steps_that_were_required(job):
    # Asking for fewer checks gives a pass for fewer checks; the caller owns that decision.
    assert job.validate(job.patch(GOOD_PATCH), required=GIT_ONLY)["ok"] is True
    assert job.validate(job.patch(GOOD_PATCH), required=("git_apply", "attack"))["ok"] is False


def test_the_result_names_the_exact_patch_that_was_validated(job):
    patch = job.patch(GOOD_PATCH)
    _, details = job.detailed(patch)
    assert details["patch_sha256"] == hashlib.sha256(GOOD_PATCH).hexdigest()
    assert job.detailed(job.folder / "patch_attempt_9.diff")[1]["patch_sha256"] == ""


# Feedback for the retry loop

def test_feedback_is_empty_for_a_pass(job):
    _, details = job.detailed(job.patch(GOOD_PATCH))
    assert details["feedback"] == "" and details["actionable"] is False


def test_feedback_names_the_failed_step_and_its_log(scanned, monkeypatch):
    fake_scanner(monkeypatch, while_vulnerable=[dict(SQLI, line=6)])
    result, details = scanned.detailed(scanned.patch(UNFIXED_PATCH), target_cwe="CWE-89")
    assert details["feedback"] == "failed at scanner: CWE-89 is still reported (B608 at line 6)"
    assert details["actionable"] is True
    stale = generate_unified_diff(SOURCE.replace(b"name = '", b"login = '"),
                                  FIXED.replace(b"name = ?", b"login = ?"), "page.py")
    _, details = scanned.detailed(scanned.patch(stale, n=2))
    assert details["feedback"].startswith("failed at git_apply: ")
    assert "patch does not apply" in details["feedback"] and details["actionable"] is True


def test_a_scanner_that_could_not_run_is_not_the_patchs_fault(scanned, monkeypatch):
    fake_scanner(monkeypatch, error=RuntimeError("semgrep did not return JSON"))
    _, details = scanned.detailed(scanned.patch(GOOD_PATCH), target_cwe="CWE-89")
    assert details["feedback"].startswith("failed at scanner: the scanner could not run")
    assert details["actionable"] is False


def test_feedback_for_a_corpus_case_carries_p4s_functional_output(xss):
    patch = xss.patch(generate_unified_diff(XSS_SOURCE, XSS_BROKEN, "source.py"))
    result, details = xss.detailed(patch, case_id="xss_01")
    assert details["feedback"] == f"failed at functional: {result['test_output']}"
    assert "Goodbye Sara" in details["feedback"] and details["functional"]["mode"] == "corpus"


def test_a_corpus_file_is_recognised_by_its_content_without_a_case_id(xss, monkeypatch):
    seen = []
    monkeypatch.setattr(runner, "run_functional", lambda case_id, source, timeout=10: seen.append(case_id) or
                        {"passed": True, "reason": None, "test_output": "ok"})
    result, details = xss.detailed(xss.patch(generate_unified_diff(XSS_SOURCE, XSS_SAFE, "source.py")),
                                   required=("git_apply", "functional"))
    assert seen == ["xss_01"] and result["ok"] is True
    assert details["functional"]["mode"] == "corpus" and details["functional"]["case_id"] == "xss_01"


def test_each_call_returns_a_fresh_result_for_the_retry_loop(job):
    first = job.validate(job.patch(GOOD_PATCH))
    first["scanner_findings"].append("attached elsewhere")
    assert job.validate(job.patch(GOOD_PATCH, n=2))["scanner_findings"] == []


def _dev_cases():
    from training.functional_check import DEV_CASE_REGISTRY
    return sorted(DEV_CASE_REGISTRY)


@needs_gcc
@pytest.mark.parametrize("case", _dev_cases())
def test_p4s_800_character_cap_is_not_reached_by_any_dev_case(case):
    """The retry feedback carries P4's test_output. The cap is 800 characters: check it is enough."""
    source = next((CASES / case).glob("source.*")).read_text()
    output = runner.run_functional(case, source)["test_output"]
    assert len(output) < 800, f"{case}: {len(output)} characters, the cap would cut the log"


# Contract shape (docs/job.md section 5)

def validation_section():
    text = JOB_DOC.read_text(encoding="utf-8")
    sections = dict(re.findall(r"^## \d+\. ([^\n]+)\n(.*?)(?=^## |\Z)", text, re.M | re.S))
    return sections["Validation result schema"]


def test_result_keys_and_step_order_match_job_doc():
    section = validation_section()
    assert re.findall(r"^\| `(\w+)` \|", section, re.M) == list(RESULT_KEYS)
    assert tuple(re.findall(r"^\d+\. `(\w+)`", section, re.M)) == STEPS


def test_documented_validation_results_pass_the_check():
    text = JOB_DOC.read_text(encoding="utf-8")
    jobs = [json.loads(block) for block in re.findall(r"^```json\n(.*?)\n```$", text, re.M | re.S)]
    results = [a["validation_result"] for job in jobs for a in job["attempts"] if a["validation_result"]]
    assert {r["ok"] for r in results} == {True, False}
    for result in results:
        check_result(result)


GOOD = {"ok": True, "failed_step": None, "apply_log": "", "test_output": "",
        "scanner_findings": [], "exploit_output": ""}
FINDING = {"file": "page.py", "line": 2, "cwe": "CWE-79", "severity": "medium",
           "rule_id": "python-html-concat", "language": "python", "owasp": "A03:2021-Injection"}


@pytest.mark.parametrize("bad", [
    None,
    {k: v for k, v in GOOD.items() if k != "exploit_output"},
    dict(GOOD, error="extra key"),
    dict(GOOD, ok="true"),
    dict(GOOD, failed_step="attack"),
    dict(GOOD, ok=False),
    dict(GOOD, ok=False, failed_step="tests"),
    dict(GOOD, ok=False, failed_step="apply"),
    dict(GOOD, test_output=None),
    dict(GOOD, apply_log=None),
    dict(GOOD, scanner_findings=None),
    dict(GOOD, scanner_findings=[{"cwe": "CWE-79"}]),
])
def test_malformed_results_are_refused(bad):
    with pytest.raises(ValueError):
        check_result(bad)


def test_result_with_findings_is_accepted():
    check_result(dict(GOOD, ok=False, failed_step="scanner", scanner_findings=[FINDING]))


def test_result_with_test_output_is_accepted():
    check_result(dict(GOOD, ok=False, failed_step="functional", test_output="1 failed"))


# Step 4: the attack test (validation/attack.py). Its real runs are in tests/test_validation_attack.py.

def attack_in_sandbox(monkeypatch, status, output="attack test: ..."):
    """Turn the sandbox on with a fake functional step and a fake attack step."""
    monkeypatch.setenv("VALIDATION_SANDBOX", "docker")
    monkeypatch.setattr(runner.sandbox, "functional_step",
                        lambda o, p, language, case: {"passed": True, "mode": "generated", "output": "same"})
    calls = []
    monkeypatch.setattr(runner.sandbox, "attack_step", lambda o, p, language, cwes: calls.append(cwes) or {
        "status": status, "passed": status == "passed", "mode": "generated", "output": output,
        "demonstrated": 3, "bypasses": int(status == "failed"), "classes": ["sql_injection"]})
    return calls


def test_the_attack_test_runs_after_the_required_steps_in_the_sandbox(scanned, monkeypatch):
    fake_scanner(monkeypatch, while_vulnerable=[SQLI])
    calls = attack_in_sandbox(monkeypatch, "passed", "attack test: passed: the patch blocks all 3 attack(s)")
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH), required=FULL, target_cwe="CWE-89")
    assert result["ok"] is True and calls == [("CWE-89",)]
    assert result["exploit_output"].startswith("attack test: passed")
    assert details["attack"]["status"] == "passed"


def test_a_bypass_fails_the_validation_at_attack_and_can_be_retried(scanned, monkeypatch):
    fake_scanner(monkeypatch, while_vulnerable=[SQLI])
    attack_in_sandbox(monkeypatch, "failed", "attack test: failed: 1 of 3 attack(s) ...\n  bypass: x")
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH), required=FULL, target_cwe="CWE-89")
    assert result["ok"] is False and result["failed_step"] == "attack"
    assert details["feedback"].startswith("failed at attack: attack test: failed")
    assert details["actionable"] is True


def test_an_attack_test_that_cannot_demonstrate_anything_does_not_block(scanned, monkeypatch):
    fake_scanner(monkeypatch, while_vulnerable=[SQLI])
    attack_in_sandbox(monkeypatch, "not_tested", "attack test: not tested: none of the payloads worked")
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH), required=FULL, target_cwe="CWE-89")
    assert result["ok"] is True and result["exploit_output"].startswith("attack test: not tested")


def test_a_required_attack_test_must_pass(scanned, monkeypatch):
    fake_scanner(monkeypatch, while_vulnerable=[SQLI])
    attack_in_sandbox(monkeypatch, "not_tested", "attack test: not tested: none of the payloads worked")
    result, details = scanned.detailed(scanned.patch(GOOD_PATCH), required=FULL + ("attack",),
                                       target_cwe="CWE-89")
    assert result["ok"] is False and result["failed_step"] == "attack" and details["actionable"] is False


def test_the_attack_test_does_not_run_when_an_earlier_step_fails(scanned, monkeypatch):
    fake_scanner(monkeypatch, while_vulnerable=[SQLI], once_fixed=[SQLI])         # the finding stays
    calls = attack_in_sandbox(monkeypatch, "passed")
    result, _ = scanned.detailed(scanned.patch(GOOD_PATCH), required=FULL, target_cwe="CWE-89")
    assert result["failed_step"] == "scanner" and calls == [] and result["exploit_output"] == ""


def test_the_attack_test_is_not_run_for_a_partial_validation(job, monkeypatch):
    calls = attack_in_sandbox(monkeypatch, "failed")
    assert job.validate(job.patch(GOOD_PATCH), required=GIT_ONLY)["ok"] is True and calls == []
