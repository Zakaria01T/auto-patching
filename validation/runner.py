"""P3 patch validation: the docs/job.md section 5 result for one candidate patch.

Every required step really runs, in this order, and the run stops at the first failure:
git_apply, functional (validation/functional.py), scanner. Then the attack test
(validation/attack.py) runs in the Docker sandbox:
- "failed" (an attack that works on the original still works on the patch) fails the
  validation at the attack step, even though attack is not a required step;
- "passed" and "not_tested" are reported in exploit_output and do not change the result,
  unless a caller lists attack as required: then only "passed" passes.
The attack test sends real payloads into the upload's code, so it never runs on the host:
with VALIDATION_SANDBOX=off it does not run (or is "not tested" if it is required).
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
from uuid import UUID

from scanner import scan
from validation import functional, sandbox

UPLOAD_DIR = Path(__file__).resolve().parents[1] / "data" / "uploads"
GIT_TIMEOUT = 10  # seconds
FUNCTIONAL_TIMEOUT = 10  # seconds, for P4's functional check

# Wire values of failed_step, in the order the stages run (docs/job.md section 5).
STEPS = ("git_apply", "functional", "scanner", "attack")
REQUIRED_STEPS = ("git_apply", "functional", "scanner")   # the checks a job needs to be accepted
RESULT_KEYS = ("ok", "failed_step", "apply_log", "test_output", "scanner_findings", "exploit_output")
FINDING_KEYS = frozenset({"file", "line", "cwe", "severity", "rule_id", "language", "owasp"})
NO_SANDBOX_ATTACK = "the attack test only runs in the validation sandbox (VALIDATION_SANDBOX is off)"


class OriginalChangedError(RuntimeError):
    """The original upload's bytes changed while a patch was being validated."""


def run_functional(case_id, patched_source, timeout=FUNCTIONAL_TIMEOUT):
    """Step 2 for one corpus case: P4's functional check on the patched source.

    case_id: a case registered in training/functional_check.py (Gold or Dev).
    patched_source: the text of the patched file.
    Returns {"passed": bool, "reason": str or None, "test_output": str}. The reason is
    functional_test_failed, timeout, compile_error, import_error or unknown_case.
    The candidate code runs in a timed child process: this is not a sandbox
    (docs/functional-checks.md). validate() runs it in the Docker sandbox instead
    (validation/sandbox.py); call this directly only on code you trust.
    """
    from training.functional_check import functional_check   # P4's module; loaded only when used
    return functional_check(case_id, patched_source, timeout=timeout)


def run_scanner(patched_file, language, original_findings, target_cwe):
    """Step 3: run the scanners on the patched file and check the original finding is gone.

    patched_file: the patched copy of the upload (never the original).
    language: "python" or "c", as scanner.scan wants it.
    original_findings: the findings of the original upload (docs/findings.md objects).
    target_cwe: the CWE the patch is meant to fix, such as "CWE-120", or a list of them when
        the patch fixes several functions.

    The step passes when none of the original (cwe, rule_id) pairs for the target CWEs is
    reported any more. A finding that only moved to another line still counts as present.
    Returns a dict:
      passed:     bool
      status:     "cleared", "persisted", "no_original_finding" or "error"
      findings:   every post-patch finding. This is the result's scanner_findings.
      remaining:  the post-patch findings that match an original target pair.
      introduced: post-patch findings whose (cwe, rule_id) is not in the original scan.
                  Reported on their own: they never fail the step.
      detail:     one safe line saying what happened, for the job's explanation.
    A scanner that cannot run, or an original with no target finding, is never a pass.
    """
    report = {"passed": False, "status": "error", "findings": [], "remaining": [],
              "introduced": [], "detail": ""}
    pair = lambda finding: (finding["cwe"], finding["rule_id"])
    targets = _cwes(target_cwe)
    label = ", ".join(targets)
    original_pairs = {pair(f) for f in original_findings if f.get("cwe") in targets}
    if not original_pairs:
        report.update(status="no_original_finding",
                      detail=f"the original scan has no {label} finding, so there is nothing to clear")
        return report
    try:
        findings = scan(str(patched_file), language)
    except Exception as exc:   # a missing or failing scanner leaves the step unverified
        report["detail"] = f"the scanner could not run: {type(exc).__name__}: {exc}"[:300]
        return report

    known = {pair(f) for f in original_findings}
    remaining = [f for f in findings if pair(f) in original_pairs]
    introduced = [f for f in findings if pair(f) not in known]
    report.update(passed=not remaining, status="persisted" if remaining else "cleared",
                  findings=findings, remaining=remaining, introduced=introduced)
    notes = []
    if remaining:
        rules = ", ".join(sorted({f"{f['rule_id']} at line {f['line']}" for f in remaining}))
        left = sorted({f["cwe"] for f in remaining})
        notes.append(f"{', '.join(left)} {'is' if len(left) == 1 else 'are'} still reported ({rules})")
        if language == "c":
            notes.append("Flawfinder may still flag a correct fix, so this is a scanner status, "
                         "not proof the fix is wrong")
    else:
        notes.append(f"{label} {'is' if len(targets) == 1 else 'are'} no longer reported")
    if introduced:
        rules = ", ".join(sorted({f"{f['cwe']} {f['rule_id']}" for f in introduced}))
        notes.append(f"findings not in the original scan: {rules}")
    report["detail"] = "; ".join(notes)
    return report


def _cwes(target_cwe):
    """The target CWEs as a tuple: one string or a list of them, without repeats."""
    if not target_cwe:
        return ()
    return (target_cwe,) if isinstance(target_cwe, str) else tuple(dict.fromkeys(target_cwe))


def validate(job_id, patch_path, uploads_dir=UPLOAD_DIR, required=REQUIRED_STEPS,
             case_id=None, target_cwe=None):
    """Validate one candidate patch and return the six-key validation result.

    job_id: the job's UUID. The upload is <uploads_dir>/<job_id>/original. For a
        single-file upload that is the file, and its name (used in the patch headers)
        is in meta.json. For a repository upload it is the repository's root directory.
    patch_path: the candidate diff P2 published, <uploads_dir>/<job_id>/patch_attempt_<n>.diff.
    required: the steps that must run and pass, a subset of STEPS that includes git_apply.
        The default is git_apply, functional and scanner. A required step that cannot run
        (no usable functional test, a scanner that fails, no target_cwe) fails with a message.
        Every step other than git_apply needs a single-file upload for now.
    case_id: optional corpus case id. By default the case is found by the file's content, and
        a file that is not in the corpus gets the generated test (validation/functional.py).
    target_cwe: the CWE the patch should fix, or a list of CWEs when it fixes several
        functions. The scanner step needs it. The original findings
        come from meta.json, or from scanning the original upload if meta.json has none.

    A bad candidate gives ok False. Raises only if the job itself cannot be validated,
    or OriginalChangedError if the original upload changed during the run.
    """
    return validate_detailed(job_id, patch_path, uploads_dir, required, case_id, target_cwe)[0]


def validate_detailed(job_id, patch_path, uploads_dir=UPLOAD_DIR, required=REQUIRED_STEPS,
                      case_id=None, target_cwe=None):
    """Like validate, but return (result, details).

    result is the six-key result. details holds what the contract has no key for:
      scanner:    the run_scanner report, or None if that step did not run
      attack:     the attack test result ({"status": "passed", "failed" or "not_tested",
                  "output", "demonstrated", "bypasses", ...}), or None if it did not run
      functional: {"passed", "mode", "output"} of the functional step, or None. The mode is
                  "corpus" (P4's hand-written test), "generated" or "none" (no usable test).
      patch_sha256: SHA-256 of the patch file that was validated (the job's rules use it to
                  tie the result to one exact diff), or "" if it could not be read
      feedback:   "" when ok, else "failed at <step>: <that step's log>". This is the text a
                  retry loop gives the model.
      actionable: whether another attempt could help. False for a failure that is not the
                  patch's fault: no functional test, a scanner that did not run.
    """
    required = tuple(required)
    if "git_apply" not in required or any(step not in STEPS for step in required):
        raise ValueError(f"required must include git_apply and only use {', '.join(STEPS)}")
    original, filename = _open_upload(job_id, uploads_dir)
    if filename is None and set(required) != {"git_apply"}:
        raise ValueError("only git_apply can check a repository upload for now: the other steps "
                         "check one source file. Use required=('git_apply',)")
    before = tree_sha256(snapshot(original))
    details = {"scanner": None, "functional": None, "attack": None, "feedback": "", "actionable": False,
               "patch_sha256": _patch_sha256(patch_path)}

    with patched_copy(original, filename, patch_path) as (work, applied, apply_log):
        result = {"ok": False, "failed_step": "git_apply", "apply_log": apply_log, "test_output": "",
                  "scanner_findings": [], "exploit_output": ""}
        if applied:
            failed = None
            for step in STEPS[1:]:           # functional, scanner, attack: the order they run
                optional_attack = (step == "attack" and filename is not None and sandbox.enabled()
                                   and set(REQUIRED_STEPS) <= set(required))
                if step not in required and not optional_attack:
                    continue
                if step == "functional":
                    check = details["functional"] = _functional_step(
                        original, work / filename, _language(Path(uploads_dir) / job_id, filename), case_id)
                    result["test_output"] = check["output"]
                    passed = check["passed"]
                elif step == "scanner":
                    report = details["scanner"] = _scanner_step(
                        Path(uploads_dir) / job_id, original, work / filename, target_cwe)
                    result["scanner_findings"] = report["findings"]
                    passed = report["passed"]
                else:                        # attack: only "failed" blocks, unless it is required
                    check = details["attack"] = _attack_step(
                        original, work / filename, _language(Path(uploads_dir) / job_id, filename), target_cwe)
                    result["exploit_output"] = check["output"]
                    passed = check["status"] == "passed" or (
                        "attack" not in required and check["status"] == "not_tested")
                if not passed:
                    failed = step
                    break
            result.update(ok=failed is None, failed_step=failed)

    _assert_unchanged(original, before, job_id)
    details["feedback"] = build_feedback(result, details)
    details["actionable"] = is_actionable(result, details)
    return result, details


def _patch_sha256(patch_path):
    try:
        return hashlib.sha256(Path(patch_path).read_bytes()).hexdigest()
    except OSError:
        return ""


def build_feedback(result, details):
    """The text for the retry loop: "failed at <step>: <log>", or "" for a pass."""
    step = result["failed_step"]
    if step is None:
        return ""
    if step == "git_apply":
        log = result["apply_log"]
    elif step == "functional":
        log = result["test_output"]
    elif step == "scanner":
        report = details.get("scanner")
        log = report["detail"] if report else "the scanner step did not run"
    else:
        log = result["exploit_output"]
    return f"failed at {step}: {log.strip()}"


def is_actionable(result, details):
    """True when a new attempt could fix the failure. A failure that comes from the setup is not."""
    step = result["failed_step"]
    if step is None:
        return False
    if step == "attack":
        return (details.get("attack") or {}).get("status") == "failed"   # a bypass the model can fix
    if step == "functional":
        return (details.get("functional") or {}).get("mode") != "none"
    if step == "scanner":
        return (details.get("scanner") or {}).get("status") in ("persisted", "cleared")
    return True


def _language(folder, filename):
    """python or c: from meta.json, else from the file name."""
    language = json.loads((folder / "meta.json").read_text(encoding="utf-8")).get("language")
    if language in ("python", "c"):
        return language
    return "c" if Path(filename).suffix.lower() == ".c" else "python"


def _functional_step(original, patched_file, language, case_id):
    """Step 2 on the patched file. Return {"passed", "mode", "output"} (and case_id for a corpus case).

    A corpus case (given, or found by the original's content) uses P4's hand-written test.
    Any other file gets the generated differential test. Both run the upload's code, so they
    run in the Docker sandbox (validation/sandbox.py) unless VALIDATION_SANDBOX=off.
    """
    case = case_id or functional.find_case(Path(original).read_bytes())
    if sandbox.enabled():
        return sandbox.functional_step(Path(original).read_bytes(), Path(patched_file).read_bytes(),
                                       language, case)
    if case:
        try:
            source = patched_file.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return {"passed": False, "mode": "corpus", "case_id": case,
                    "output": "the patched file is not valid UTF-8, so the functional test could not run it"}
        check = run_functional(case, source)
        return {"passed": bool(check["passed"]), "mode": "corpus", "case_id": case,
                "output": check["test_output"]}
    return functional.differential_check(original, patched_file, language)


def _attack_step(original, patched_file, language, target_cwe):
    """Step 4: the attack test in the sandbox. Never on the host: it runs real payloads."""
    if not sandbox.enabled():
        return sandbox.attack_not_tested(NO_SANDBOX_ATTACK)
    cwes = _cwes(target_cwe)
    if not cwes:
        return sandbox.attack_not_tested("no target CWE was given, so the test cannot pick the attacks")
    return sandbox.attack_step(Path(original).read_bytes(), Path(patched_file).read_bytes(), language, cwes)


def _scanner_step(folder, original, patched_file, target_cwe):
    """Run the scanner step on the patched file against the upload's original findings."""
    if not target_cwe:
        return {"passed": False, "status": "error", "findings": [], "remaining": [], "introduced": [],
                "detail": "no target CWE was given, so the scanner step cannot tell which finding to clear"}
    meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    language = _language(folder, patched_file.name)
    findings = meta.get("findings")
    if not isinstance(findings, list):
        try:
            findings = scan(str(original), language)
        except Exception as exc:
            return {"passed": False, "status": "error", "findings": [], "remaining": [], "introduced": [],
                    "detail": f"the scanner could not run on the original: {type(exc).__name__}: {exc}"[:300]}
    return run_scanner(patched_file, language, findings, target_cwe)


class PatchNotApplied(Exception):
    """The patch does not apply to the upload. apply_log is the reason."""

    def __init__(self, apply_log):
        super().__init__(apply_log)
        self.apply_log = apply_log


def export_fixed(job_id, patch_path, dest, uploads_dir=UPLOAD_DIR):
    """Write the patched upload into the directory dest and return the paths written.

    A single-file upload gives one file, dest/<its name>. A repository upload gives the
    patched tree without its .git (the repository download will build on this). The patch
    is applied to a temporary copy, as in validate(), so the original upload is never
    touched; its bytes are hashed before and after. Raises PatchNotApplied if the patch
    does not apply.
    """
    original, filename = _open_upload(job_id, uploads_dir)
    before = tree_sha256(snapshot(original))

    with patched_copy(original, filename, patch_path) as (work, applied, apply_log):
        if not applied:
            raise PatchNotApplied(apply_log)
        paths = sorted(snapshot(work))
        shutil.copytree(work, dest, symlinks=True, dirs_exist_ok=True)

    _assert_unchanged(original, before, job_id)
    return paths


def _open_upload(job_id, uploads_dir):
    """Return (the original upload's path, its file name or None for a repository)."""
    if str(UUID(job_id)) != job_id:
        raise ValueError(f"expected a canonical job UUID, got {job_id!r}")
    folder = Path(uploads_dir) / job_id
    original = folder / "original"
    is_repo = stat.S_ISDIR(os.lstat(original).st_mode)
    return original, None if is_repo else upload_name(folder)


def _assert_unchanged(original, before, job_id):
    if tree_sha256(snapshot(original)) != before:
        raise OriginalChangedError(f"the original upload of job {job_id} changed during validation")


@contextlib.contextmanager
def patched_copy(original, filename, patch_path):
    """Copy the upload into a temporary directory and apply the patch to the copy.

    Yields (work, applied, apply_log). work is a directory holding the upload: the file
    called filename for a single-file upload, the repository's files otherwise. The
    directory is removed when the block ends.
    """
    with tempfile.TemporaryDirectory(prefix="p3-validate-") as tmp:
        work = Path(tmp) / "work"
        if filename is None:
            # Not the repository's own .git: its config and attributes must not affect the apply.
            shutil.copytree(original, work, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        else:
            work.mkdir()
            shutil.copyfile(original, work / filename)
        applied, apply_log = apply_patch(work, filename, patch_path)
        yield work, applied, apply_log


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
