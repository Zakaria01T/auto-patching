import json
import os
import re
import subprocess
import tempfile
import uuid
from pathlib import Path

import pytest

from patcher.reinsertion import generate_unified_diff
from validation import RESULT_KEYS, STEPS, OriginalChangedError, check_result, validate
from validation import runner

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

    def __init__(self, uploads, scratch, source=SOURCE, filename="page.py", files=None):
        self.id = str(uuid.uuid4())
        self.uploads, self.scratch = uploads, scratch
        self.folder = uploads / self.id
        self.folder.mkdir(parents=True)
        self.original = self.folder / "original"
        if files is None:
            self.original.write_bytes(source)
            (self.folder / "meta.json").write_text(json.dumps(
                {"id": self.id, "filename": filename, "language": "python"}))
        else:
            for name, data in files.items():
                (self.original / name).parent.mkdir(parents=True, exist_ok=True)
                (self.original / name).write_bytes(data)
        self.tree = read_tree(self.original)

    def patch(self, data, n=1):
        path = self.folder / f"patch_attempt_{n}.diff"
        path.write_bytes(data)
        return path

    def validate(self, patch_path):
        """Validate, then check the original upload is unchanged and the temp copy is gone.

        Later tests should call this rather than validate() so they keep both checks.
        """
        result = validate(self.id, patch_path, uploads_dir=self.uploads)
        check_result(result)
        assert read_tree(self.original) == self.tree
        assert list(self.scratch.iterdir()) == []
        return result


@pytest.fixture
def scratch(tmp_path, monkeypatch):
    monkeypatch.setenv("VALIDATION_STUB", "pass")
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
        validate(job.id, job.patch(GOOD_PATCH), uploads_dir=job.uploads)
    assert list(job.scratch.iterdir()) == []


@pytest.mark.parametrize("job_id", ["../escape", "not-a-uuid", str(uuid.uuid4()).upper()])
def test_non_canonical_job_id_is_refused(job, job_id):
    with pytest.raises(ValueError):
        validate(job_id, job.patch(GOOD_PATCH), uploads_dir=job.uploads)


@pytest.mark.parametrize("filename", ["../page.py", "sub/page.py", "/page.py", ".."])
def test_unsafe_upload_name_is_refused(job, filename):
    (job.folder / "meta.json").write_text(json.dumps({"id": job.id, "filename": filename}))
    with pytest.raises(ValueError, match="file name"):
        validate(job.id, job.patch(GOOD_PATCH), uploads_dir=job.uploads)


def test_original_symlink_is_refused(job, tmp_path):
    elsewhere = tmp_path / "elsewhere.py"
    elsewhere.write_bytes(SOURCE)
    job.original.unlink()
    job.original.symlink_to(elsewhere)
    with pytest.raises(ValueError, match="not a link"):
        validate(job.id, job.patch(GOOD_PATCH), uploads_dir=job.uploads)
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
        validate(repo.id, repo.patch(REPO_PATCH), uploads_dir=repo.uploads)
    assert list(repo.scratch.iterdir()) == []


def test_repo_changing_during_the_run_is_an_error(repo, monkeypatch):
    def apply_and_add_a_file(work, filename, patch_path):
        (repo.original / "pkg" / "sneaky.py").write_bytes(b"x = 1\n")
        return True, ""
    monkeypatch.setattr(runner, "apply_patch", apply_and_add_a_file)
    with pytest.raises(OriginalChangedError):
        validate(repo.id, repo.patch(REPO_PATCH), uploads_dir=repo.uploads)
    assert list(repo.scratch.iterdir()) == []


def test_repo_stub_runs_after_a_successful_apply(repo, monkeypatch):
    monkeypatch.setenv("VALIDATION_STUB", "fail:attack")
    result = repo.validate(repo.patch(REPO_PATCH))
    assert result["failed_step"] == "attack"
    assert "Applied patch pkg/page.py cleanly." in result["apply_log"]
    assert repo.validate(repo.patch(b"nope\n", n=2))["failed_step"] == "git_apply"


# Stubbed steps: functional, scanner and attack

def test_stub_can_pass(job):
    result = job.validate(job.patch(GOOD_PATCH))
    assert result["ok"] is True and result["failed_step"] is None
    assert result["test_output"].startswith("[stub]")
    assert result["exploit_output"].startswith("[stub]")
    assert result["scanner_findings"] == []


def test_unset_stub_fails_at_the_first_unverified_step(job, monkeypatch):
    monkeypatch.delenv("VALIDATION_STUB")
    result = job.validate(job.patch(GOOD_PATCH))
    assert result["ok"] is False and result["failed_step"] == "functional"
    assert "Applied patch page.py cleanly." in result["apply_log"]
    assert result["exploit_output"] == ""
    monkeypatch.setenv("VALIDATION_STUB", "fail")
    assert job.validate(job.patch(GOOD_PATCH, n=2)) == result


@pytest.mark.parametrize("step, test_output, exploit_output", [
    ("functional", "reported as failed", ""),
    ("scanner", "reported as passed", ""),
    ("attack", "reported as passed", "reported as failed"),
])
def test_stub_can_fail_at_each_stubbed_step(job, monkeypatch, step, test_output, exploit_output):
    monkeypatch.setenv("VALIDATION_STUB", f"fail:{step}")
    result = job.validate(job.patch(GOOD_PATCH))
    assert result["ok"] is False and result["failed_step"] == step
    assert "Applied patch page.py cleanly." in result["apply_log"]
    assert test_output in result["test_output"]
    assert exploit_output in result["exploit_output"]
    assert bool(result["exploit_output"]) == bool(exploit_output)


def test_failed_apply_wins_over_the_stub(job):
    result = job.validate(job.patch(b"this is not a diff\n"))
    assert result["failed_step"] == "git_apply"
    assert result["test_output"] == "" and result["exploit_output"] == ""


@pytest.mark.parametrize("value", ["ok", "fail:git_apply", "fail:tests", "pass:attack", ""])
def test_unknown_stub_value_is_refused(job, monkeypatch, value):
    monkeypatch.setenv("VALIDATION_STUB", value)
    with pytest.raises(ValueError, match="VALIDATION_STUB"):
        validate(job.id, job.patch(GOOD_PATCH), uploads_dir=job.uploads)


def test_each_call_returns_a_fresh_result_for_the_retry_loop(job, monkeypatch):
    monkeypatch.setenv("VALIDATION_STUB", "fail:scanner")
    first = job.validate(job.patch(GOOD_PATCH))
    first["scanner_findings"].append("attached elsewhere")
    assert job.validate(job.patch(GOOD_PATCH, n=2))["scanner_findings"] == []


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
