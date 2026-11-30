"""P3 patch validation: the docs/job.md section 5 result for one candidate patch.

git_apply runs for real. The functional, scanner and attack steps are still a stub whose
outcome comes from the VALIDATION_STUB environment variable (docs/validation.md).
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from uuid import UUID

UPLOAD_DIR = Path(__file__).resolve().parents[1] / "data" / "uploads"
GIT_TIMEOUT = 10  # seconds

# Wire values of failed_step, in the order the stages run (docs/job.md section 5).
STEPS = ("git_apply", "functional", "scanner", "attack")
STUBBED_STEPS = ("functional", "scanner", "attack")
RESULT_KEYS = ("ok", "failed_step", "apply_log", "test_output", "scanner_findings", "exploit_output")
FINDING_KEYS = frozenset({"file", "line", "cwe", "severity", "rule_id", "language", "owasp"})

# Text field each stubbed stage writes. The scanner stage writes scanner_findings instead.
_LOG_FIELD = {"functional": "test_output", "attack": "exploit_output"}


class OriginalChangedError(RuntimeError):
    """The original upload's bytes changed while a patch was being validated."""


def stub_failed_step():
    """Return the stubbed step to fail at, or None for a pass.

    VALIDATION_STUB is "pass", "fail" (same as "fail:functional") or "fail:<step>" for a
    stubbed step. Unset means "fail": the functional, scanner and attack steps were not verified.
    """
    value = os.environ.get("VALIDATION_STUB", "fail").strip().lower()
    if value == "pass":
        return None
    kind, _, step = value.partition(":")
    step = step or STUBBED_STEPS[0]
    if kind != "fail" or step not in STUBBED_STEPS:
        raise ValueError(f"VALIDATION_STUB must be 'pass', 'fail' or 'fail:<step>' "
                         f"with a step from {', '.join(STUBBED_STEPS)}; got {value!r}")
    return step


def validate(job_id, patch_path, uploads_dir=UPLOAD_DIR):
    """Validate one candidate patch and return the six-key validation result.

    job_id: the job's UUID. The upload is <uploads_dir>/<job_id>/original. For a
        single-file upload that is the file, and its name (used in the patch headers)
        is in meta.json. For a repository upload it is the repository's root directory.
    patch_path: the candidate diff P2 published, <uploads_dir>/<job_id>/patch_attempt_<n>.diff.

    A bad candidate gives ok False. Raises only if the job itself cannot be validated,
    or OriginalChangedError if the original upload changed during the run.
    """
    stub_failed = stub_failed_step()
    if str(UUID(job_id)) != job_id:
        raise ValueError(f"expected a canonical job UUID, got {job_id!r}")
    folder = Path(uploads_dir) / job_id
    original = folder / "original"
    is_repo = stat.S_ISDIR(os.lstat(original).st_mode)
    filename = None if is_repo else upload_name(folder)
    before = tree_sha256(snapshot(original))

    with tempfile.TemporaryDirectory(prefix="p3-validate-") as tmp:
        work = Path(tmp) / "work"
        if is_repo:
            # Not the repository's own .git: its config and attributes must not affect the apply.
            shutil.copytree(original, work, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        else:
            work.mkdir()
            shutil.copyfile(original, work / filename)
        applied, apply_log = apply_patch(work, filename, patch_path)
        result = {"ok": False, "failed_step": "git_apply", "apply_log": apply_log, "test_output": "",
                  "scanner_findings": [], "exploit_output": ""}
        if applied:
            result.update(ok=stub_failed is None, failed_step=stub_failed)
            for step in STUBBED_STEPS:
                outcome = "failed" if step == stub_failed else "passed"
                if step in _LOG_FIELD:
                    result[_LOG_FIELD[step]] = f"[stub] {step}: reported as {outcome}; no check ran."
                if step == stub_failed:
                    break

    if tree_sha256(snapshot(original)) != before:
        raise OriginalChangedError(f"the original upload of job {job_id} changed during validation")
    return result


def apply_patch(work, filename, patch_path):
    """Apply the patch to the copy in work. Return (applied, log).

    filename is the one file of a single-file upload, or None when work is a repository.
    Either way the patch may only change the content of files that already exist.
    """
    try:
        patch = Path(patch_path).read_bytes()
    except OSError:
        return False, f"error: cannot read the patch file {Path(patch_path).name}"
    scope = filename or "the existing files of the repository"
    unpatched = snapshot(work)

    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # Ignore user Git config, and stop Git from treating an enclosing repository as the work tree.
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CEILING_DIRECTORIES=str(work.parent))
    try:
        proc = subprocess.run(["git", "apply", "--verbose", "-"], cwd=work, input=patch,
                              capture_output=True, timeout=GIT_TIMEOUT, env=env)
    except subprocess.TimeoutExpired:
        return False, f"error: git apply timed out after {GIT_TIMEOUT} seconds"
    log = (proc.stdout + proc.stderr).decode("utf-8", "replace").strip()
    if proc.returncode:
        return False, log or f"error: git apply exited with code {proc.returncode}"

    patched = snapshot(work)
    changed = [p for p in patched if p in unpatched and patched[p] != unpatched[p]]
    if set(patched) != set(unpatched):
        problem = f"the patch may only modify {scope}"
    elif any("link" in (patched[p][0], unpatched[p][0]) or patched[p][1] != unpatched[p][1]
             for p in changed):
        problem = "the patch may not change file modes or replace symbolic links"
    elif not changed:
        problem = f"the patch did not change {filename or 'any file'}"
    else:
        return True, log
    return False, f"{log}\nerror: {problem}".strip()


def upload_name(folder):
    """The upload's file name from meta.json, which P2 also uses in the patch headers."""
    name = json.loads((folder / "meta.json").read_text(encoding="utf-8"))["filename"]
    if not isinstance(name, str) or name in ("", ".", "..") or Path(name).name != name:
        raise ValueError(f"unsupported upload file name {name!r}")
    return name


def snapshot(root):
    """Map each file or symbolic link under root to (kind, permission bits, SHA-256).

    root is a file (one entry, named after it) or a directory tree. Links are recorded,
    never followed. Raises ValueError for a root that is a link or for any entry that
    is not a regular file, a directory or a link.
    """
    root = Path(root)
    mode = os.lstat(root).st_mode
    if stat.S_ISREG(mode):
        return {root.name: _entry(root, mode)}
    if not stat.S_ISDIR(mode):
        raise ValueError("an upload must be a regular file or a directory, not a link or special file")
    entries, pending = {}, [root]
    while pending:
        with os.scandir(pending.pop()) as listing:
            for item in listing:
                mode = item.stat(follow_symlinks=False).st_mode
                name = Path(item.path).relative_to(root).as_posix()
                if stat.S_ISDIR(mode):
                    pending.append(Path(item.path))
                elif stat.S_ISREG(mode) or stat.S_ISLNK(mode):
                    entries[name] = _entry(item.path, mode)
                else:
                    raise ValueError(f"unsupported file type in the upload: {name}")
    return entries


def _entry(path, mode):
    if stat.S_ISLNK(mode):
        return ("link", 0, hashlib.sha256(os.fsencode(os.readlink(path))).hexdigest())
    with open(path, "rb") as stream:
        return ("file", stat.S_IMODE(mode), hashlib.sha256(stream.read()).hexdigest())


def tree_sha256(entries):
    """One SHA-256 over a snapshot: any added, removed or changed file changes it."""
    digest = hashlib.sha256()
    for name in sorted(entries):
        digest.update(repr((name, entries[name])).encode("utf-8"))
    return digest.hexdigest()


def check_result(result):
    """Raise ValueError unless result follows the docs/job.md section 5 schema."""
    if not isinstance(result, dict) or set(result) != set(RESULT_KEYS):
        raise ValueError(f"a validation result has exactly the keys {', '.join(RESULT_KEYS)}")
    if not isinstance(result["ok"], bool):
        raise ValueError("ok must be a boolean")
    if result["ok"] != (result["failed_step"] is None):
        raise ValueError("failed_step must be null exactly when ok is true")
    if result["failed_step"] is not None and result["failed_step"] not in STEPS:
        raise ValueError(f"failed_step must be one of {', '.join(STEPS)}")
    for key in ("apply_log", "test_output", "exploit_output"):
        if not isinstance(result[key], str):
            raise ValueError(f"{key} must be a string")
    findings = result["scanner_findings"]
    if not isinstance(findings, list) or not all(
            isinstance(f, dict) and set(f) == FINDING_KEYS for f in findings):
        raise ValueError("scanner_findings must be a list of finding objects (docs/findings.md)")
