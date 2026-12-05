import json
import logging
import uuid
import ast
import os
import tempfile
import textwrap
import time
from urllib.parse import quote

from patcher.model_input.builder import build_model_input
from patcher.model_input.errors import AmbiguousTarget
from patcher.model_input.locator import locate
from patcher.patch_service import (EmptyReplyError, MalformedReplyError, ModelTimeoutError,
                                   PatchError, PatchResult, UnchangedFunctionError,
                                   generate_patch)
from patcher.prompts import PROMPT_VERSION, driver_from_source, select_example
from patcher.retry import build_retry_appendix
from patcher.reinsertion import (FunctionReinsertionError, PatchAssemblyError,
                                 assemble_candidate, reinsert_function, source_text)
from datetime import datetime, timezone
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, Response, UploadFile
from results_log import append_once, model_identity, operational_cohort, operational_record
from scanner import scan
from validation import (PatchNotApplied, check_result, crash_validation, export_fixed,
                        finish_validation, is_pending, validate_detailed)


app = FastAPI(title="Auto-patching")
logger = logging.getLogger(__name__)

UPLOAD_DIR = Path(__file__).resolve().parent.parent / "data" / "uploads"
LANGUAGES = {".py": "python",".c": "c"}
MAX_BYTES = 1_000_000 
MAX_FIXES = 5      # vulnerable functions fixed in one candidate
MAX_ATTEMPTS = 3   # total candidate generations, including the first
RETRYABLE_GENERATION_ERRORS = {"malformed_reply", "empty_generation", "unchanged_function", "reinsertion_failed"}
MAX_ATTEMPTS = 3   # candidate generations, including the first attempt

CONTRACT_FIELDS = [
    "id", "status", "language", "filename",
    "findings", "diff", "explanation", "attempts", "decision",
]
UPLOADED = "uploaded"
SCANNING = "scanning"
CLEAN = "clean"
PATCHING = "patching"
VALIDATING = "validating"
ACCEPTED = "accepted"
NEEDS_HUMAN = "needs_human"
REJECTED = "rejected"

STATUSES = [
    UPLOADED, SCANNING, CLEAN, PATCHING,
    VALIDATING, ACCEPTED, NEEDS_HUMAN, REJECTED,
]

def to_contract(meta: dict) -> dict:
    if meta.get("status") not in STATUSES:
        raise ValueError(f"Invalid status: {meta.get('status')!r}")
    return {field: meta.get(field) for field in CONTRACT_FIELDS}

def read_meta(job_id: str) -> dict:
    return json.loads((UPLOAD_DIR / job_id / "meta.json").read_text())

def write_meta(job_id: str, meta: dict) -> None:
    path = UPLOAD_DIR / job_id / "meta.json"
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(meta))
    tmp.replace(path)

FALLBACK_BEHAVIOR = ("Preserve the function's existing behavior for valid inputs, "
                     "including its return value and intended side effects.")

# First match wins, so keep the specific errors before the general ones.
PATCH_ERRORS = [
    (AmbiguousTarget, "ambiguous_target", "The vulnerable function could not be identified: {}"),
    (ModelTimeoutError, "model_timeout", "The model did not answer in time."),
    (EmptyReplyError, "empty_generation", "The model returned an empty reply."),
    (UnchangedFunctionError, "unchanged_function",
     "The model returned the function unchanged, so there is nothing to apply."),
    (MalformedReplyError, "malformed_reply", "The model reply was malformed and could not be parsed."),
    (FunctionReinsertionError, "reinsertion_failed",
     "The corrected function could not be put back into the file: {}"),
    (PatchAssemblyError, "assembly_failed", "The patch could not be assembled: {}"),
    (ValueError, "invalid_input", "The finding cannot be turned into a prompt: {}"),
]


def describe_failure(exc: Exception) -> tuple[str, str]:
    """Return (code, clear message) for a patching failure."""
    for kind, code, message in PATCH_ERRORS:
        if isinstance(exc, kind):
            return code, message.format(exc)
    return "model_error", "The model could not be reached or returned an incomplete answer."


def expected_behavior(target) -> str:
    """docs/job.md section 6: the function's docstring, else the fixed fallback."""
    if target.language == "python":
        try:
            doc = ast.get_docstring(ast.parse(textwrap.dedent(target.function_source)).body[0])
        except (SyntaxError, IndexError):
            doc = None
        if doc and doc.strip():
            return doc.strip()
    return FALLBACK_BEHAVIOR


def pick_finding(meta: dict) -> dict:
    """The first finding a prompt can be built for.

    One bug can raise several findings, and the scanner may list one first that has no
    training example (a C buffer overflow gives CWE-119 on the declaration, then CWE-120
    on the copy). If none qualifies, return the first so run_patch reports why.
    """
    findings = [{**f, "file": meta["filename"]} for f in meta["findings"]]
    for finding in findings:
        try:
            select_example(finding)
        except ValueError:
            continue
        return finding
    return findings[0]


def plan_fixes(meta: dict, source: str) -> tuple[list[dict], list[dict]]:
    """Choose what the model is asked to fix: one finding for each vulnerable function.

    Returns (plan, unfixed). plan holds the findings to send to the model, ordered from
    the bottom of the file up: fixing a lower function does not move the lines of the
    ones above it, so every finding's line is still right when its turn comes. Two
    findings in one function share one model call; the re-scan after the patch checks the
    rest. unfixed lists the findings the model is not asked about, each with a reason: a
    class with no fix prompt (CWE-119 from Flawfinder), a function that cannot be located,
    or more functions than MAX_FIXES.

    When nothing can be sent, plan is the one finding pick_finding gives, so run_patch
    reports why it cannot be fixed.
    """
    findings = [{**f, "file": meta["filename"]} for f in meta["findings"]]
    chosen, unfixed = {}, []
    for finding in findings:
        try:
            select_example(finding)
            located = locate(meta["language"], source, finding["file"], int(finding["line"]))
        except (ValueError, AmbiguousTarget) as exc:
            unfixed.append({"finding": finding, "reason": f"no fix was attempted: {exc}"})
            continue
        chosen.setdefault((located.class_name, located.name), (located.start_line, finding))
    if not chosen:
        return [pick_finding(meta)], []
    ordered = sorted(chosen.values(), key=lambda item: item[0], reverse=True)
    for _, finding in ordered[MAX_FIXES:]:
        unfixed.append({"finding": finding, "reason": f"more than {MAX_FIXES} vulnerable functions in one file"})
    return [finding for _, finding in ordered[:MAX_FIXES]], unfixed


def combine(results: list[PatchResult]) -> PatchResult:
    """One result for the attempt log from the results of several fixes (in file order)."""
    if len(results) == 1:
        return results[0]
    return PatchResult(
        corrected_function="\n\n".join(r.corrected_function for r in results),
        explanation=" ".join(r.explanation.strip() for r in results),
        includes=tuple(dict.fromkeys(h for r in results for h in r.includes)),
        raw_answer="\n\n".join(r.raw_answer for r in results),
    )


def unfixed_note(unfixed: list[dict]) -> str:
    """The sentence that lists the findings the model was not asked to fix."""
    if not unfixed:
        return ""
    names = ", ".join(f"{u['finding']['cwe']} ({u['finding']['rule_id']}) at line {u['finding']['line']}"
                      for u in unfixed)
    return f" Not fixed automatically: {names}."


def run_patch(job_id: str, meta: dict, retry_appendix: str | None = None, *,
              retry_feedback_step: str | None = None, model_context=None):
    """Generate one candidate from the immutable upload and preserve every attempt."""
    folder = UPLOAD_DIR / job_id
    attempts = meta.setdefault("attempts", [])
    attempt = {
        "attempt_number": len(attempts) + 1, "raw_model_answer": None, "corrected_function": None,
        "diff": None, "validation_result": None,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    attempts.append(attempt)
    record = {"attempt_number": attempt["attempt_number"], "prompt_version": PROMPT_VERSION,
              "model_tag": None, "generation_status": None, "explanation": None}
    if retry_feedback_step is not None:
        record["retry_feedback_step"] = retry_feedback_step
    meta.setdefault("attempt_records", []).append(record)
    write_meta(job_id, meta)

    try:
        # Resolve identity once per job; every retry and target uses the same config and URL.
        if model_context is None:
            identity, config_path, base_url = model_identity()
            model_context = (identity, config_path, base_url)
        else:
            identity, config_path, base_url = model_context
        record.update(identity, cohort_id=operational_cohort(identity, PROMPT_VERSION, validation_protocol()))
        source = source_text((folder / "original").read_bytes(), meta["language"])
        plan, unfixed = plan_fixes(meta, source)
        record["targets"] = [{"cwe": f["cwe"], "rule_id": f["rule_id"], "line": f["line"]} for f in plan]
        record["unfixed"] = [{"cwe": u["finding"]["cwe"], "rule_id": u["finding"]["rule_id"],
                              "line": u["finding"]["line"], "reason": u["reason"]} for u in unfixed]
        steps, results, current = [], [], source
        for finding in plan:
            target = build_model_input(finding, current)
            driver = driver_from_source(target.context + "\n" + target.function_source)
            db_driver, evidence = driver if driver else (None, None)
            model_options = {
                "driver_evidence": evidence,
                "log_path": folder / "generation.jsonl",
                "config_path": config_path,
                "base_url": base_url,
            }
            if retry_appendix is not None:
                model_options["retry_appendix"] = retry_appendix
            result = generate_patch(finding, target.function_source, expected_behavior(target), db_driver,
                                    **model_options)
            current = reinsert_function(current, target, result.corrected_function)
            steps.append((target, result.corrected_function))
            results.append(result)
        combined = combine(results[::-1])
        attempt["raw_model_answer"] = combined.raw_answer
        attempt["corrected_function"] = combined.corrected_function
        candidate = assemble_candidate(job_id, steps[-1][0], combined, attempts, uploads_dir=UPLOAD_DIR,
                                       fixes=steps if len(steps) > 1 else None)
    except Exception as exc:
        code, message = describe_failure(exc)
        if code == "model_error":
            logger.exception("patching failed for job %s", job_id)
        raw = getattr(exc, "raw_answer", None)
        if raw is not None:
            attempt["raw_model_answer"] = raw
        record.update(generation_status=code, explanation=message)
        retryable = code in RETRYABLE_GENERATION_ERRORS and attempt["attempt_number"] < MAX_ATTEMPTS
        meta.update(status=PATCHING if retryable else NEEDS_HUMAN,
                    decision=None if retryable else NEEDS_HUMAN, explanation=message, error=code)
        write_meta(job_id, meta)
        return model_context

    explanation = combined.explanation + unfixed_note(unfixed)
    record.update(generation_status="candidate_ready", explanation=explanation)
    meta.update(status=VALIDATING, diff=candidate["diff"], explanation=explanation,
                attempts=candidate["attempt_log"])
    write_meta(job_id, meta)
    return model_context


def validation_protocol() -> str:
    """The validation policy a run used, for its cohort."""
    from validation import REQUIRED_STEPS, sandbox
    return f"p3-v1:required={','.join(REQUIRED_STEPS)};sandbox={'docker' if sandbox.enabled() else 'off'}"


def log_result(job_id: str, meta: dict, started: float) -> None:
    """Append one eligible terminal run record; logging must not change the job."""
    try:
        run = operational_record(meta, duration_seconds=time.monotonic() - started)
        if run is not None:
            append_once(run)
    except Exception:
        logger.exception("could not write the run record of job %s", job_id)


def run_validation(job_id: str, meta: dict, *, retry_on_actionable: bool = False) -> None:
    """Validate the current candidate once and publish the outcome (docs/job.md sections 6 and 8).

    The required checks are git_apply, functional and scanner, all real; the scanner step
    uses the CWE of the finding the model was asked to fix. The result is bound to the
    attempt it was started for and attached once. Status, decision and result reach
    meta.json in one write. When called by run_scan, an actionable failed result below the
    attempt budget transitions directly to patching, avoiding a transient terminal state.
    A validator crash leaves the result null and is never retried.
    """
    attempt = meta["attempts"][-1]
    number = attempt["attempt_number"]
    if not is_pending(meta, number):
        return                                  # a replay: this attempt is already finished
    patch = UPLOAD_DIR / job_id / f"patch_attempt_{number}.diff"
    try:
        record = meta["attempt_records"][-1]
        cwes = sorted({t["cwe"] for t in record.get("targets") or []}) or [pick_finding(meta)["cwe"]]
        result, details = validate_detailed(job_id, patch, uploads_dir=UPLOAD_DIR, target_cwe=cwes)
        check_result(result)
    except Exception:
        logger.exception("validation failed for job %s", job_id)
        changed = crash_validation(meta, number)
    else:
        changed = finish_validation(meta, number, result, details)
        if changed and result.get("ok") is False and number >= MAX_ATTEMPTS:
            meta["explanation"] = (meta.get("explanation") or "Validation failed.") + (
                f" Retry budget exhausted after {MAX_ATTEMPTS} attempts.")
            meta["decision"] = NEEDS_HUMAN
        if (changed and retry_on_actionable and result.get("ok") is False
                and details.get("actionable") and number < MAX_ATTEMPTS):
            # Publish validating -> patching atomically; needs_human is reserved for
            # exhausted, non-actionable, or untrustworthy validation outcomes.
            meta.update(status=PATCHING, decision=None, diff=None, explanation=None)
    if changed:
        write_meta(job_id, meta)



def patch_and_validate(job_id: str, meta: dict) -> None:
    """Run generation and validation retries under one shared three-attempt budget."""
    retry_appendix = None
    retry_feedback_step = None
    model_context = None

    for attempt_index in range(MAX_ATTEMPTS):
        meta = read_meta(job_id)
        if attempt_index:
            meta.update(status=PATCHING, decision=None, diff=None, explanation=None)
            meta.pop("error", None)
            write_meta(job_id, meta)

        model_context = run_patch(
            job_id, meta, retry_appendix=retry_appendix,
            retry_feedback_step=retry_feedback_step, model_context=model_context,
        )
        meta = read_meta(job_id)

        latest_records = meta.get("attempt_records") or []
        latest_attempt_number = (meta.get("attempts") or [{}])[-1].get("attempt_number")
        latest_record = next((item for item in reversed(latest_records)
                              if item.get("attempt_number") == latest_attempt_number), {})
        code = meta.get("error") or latest_record.get("generation_status")
        if code in RETRYABLE_GENERATION_ERRORS:
            if len(meta.get("attempts") or []) < MAX_ATTEMPTS:
                retry_appendix = build_retry_appendix(
                    len(meta["attempts"]) + 1,
                    {"ok": False, "failed_step": "p2_response_to_candidate",
                     "error_code": code, "error_message": meta.get("explanation", "")},
                )
                if retry_appendix is not None:
                    retry_feedback_step = "p2_response_to_candidate"
                    continue
                reason = "Generation retry feedback could not be prepared safely."
            else:
                reason = f"Generation retry budget exhausted after {MAX_ATTEMPTS} attempts."
            meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN,
                        explanation=(meta.get("explanation") or "Generation failed.") + " " + reason)
            write_meta(job_id, meta)
            return

        if meta.get("status") == NEEDS_HUMAN or meta.get("status") != VALIDATING:
            return

        run_validation(job_id, meta, retry_on_actionable=True)
        meta = read_meta(job_id)
        if meta.get("status") == ACCEPTED:
            return
        if meta.get("status") != PATCHING:
            return

        attempts = meta.get("attempts") or []
        records = meta.get("attempt_records") or []
        if not attempts:
            meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN,
                        explanation="Validation feedback is unavailable; human review is required.")
            write_meta(job_id, meta)
            return
        latest = attempts[-1]
        result = latest.get("validation_result")
        record = next((item for item in records
                       if item.get("attempt_number") == latest.get("attempt_number")), None)
        if (not isinstance(result, dict) or result.get("ok") is not False
                or not record or not record.get("validation_actionable")):
            meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN,
                        explanation="The validation failure cannot be retried safely; human review is required.")
            write_meta(job_id, meta)
            return

        target_cwes = [item.get("cwe") for item in record.get("targets") or []
                       if isinstance(item.get("cwe"), str)]
        retry_appendix = build_retry_appendix(
            latest["attempt_number"] + 1, result, target_cwes=target_cwes
        )
        if retry_appendix is None:
            meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN,
                        explanation="P5 retry feedback could not be prepared safely; human review is required.")
            write_meta(job_id, meta)
            return
        retry_feedback_step = result.get("failed_step")


def run_scan(job_id: str) -> None:
    """Scan once, then log one terminal run after all generation/validation retries."""
    meta = read_meta(job_id)
    meta["status"] = SCANNING
    write_meta(job_id, meta)

    original = UPLOAD_DIR / job_id / "original"
    try:
        findings = scan(str(original), meta["language"])
    except Exception:
        logger.exception("scan failed for job %s", job_id)
        meta["error"] = "scan failed"
        write_meta(job_id, meta)
        return

    meta["findings"] = findings
    if not findings:
        meta["status"] = CLEAN
        write_meta(job_id, meta)
        return

    meta["status"] = PATCHING
    write_meta(job_id, meta)
    started = time.monotonic()
    try:
        patch_and_validate(job_id, meta)
    finally:
        log_result(job_id, read_meta(job_id), started)


def run_scan(job_id: str) -> None:
    """Scan once, then retry actionable validation failures up to MAX_ATTEMPTS."""
    meta = read_meta(job_id)
    meta["status"] = SCANNING
    write_meta(job_id, meta)

    original = UPLOAD_DIR / job_id / "original"
    try:
        findings = scan(str(original), meta["language"])
    except Exception:
        logger.exception("scan failed for job %s", job_id)
        meta["error"] = "scan failed"
        write_meta(job_id, meta)
        return

    meta["findings"] = findings
    if not findings:
        meta["status"] = CLEAN             # nothing found: stop here, no model
        write_meta(job_id, meta)
        return

    meta["status"] = PATCHING
    write_meta(job_id, meta)
    retry_appendix = None

    for attempt_index in range(MAX_ATTEMPTS):
        # A retry starts a fresh candidate against the immutable original upload.
        meta = read_meta(job_id)
        if attempt_index:
            meta.update(status=PATCHING, decision=None, diff=None, explanation=None)
            meta.pop("error", None)
            write_meta(job_id, meta)

        if retry_appendix is None:
            run_patch(job_id, meta)
        else:
            run_patch(job_id, meta, retry_appendix=retry_appendix)
        meta = read_meta(job_id)
        if meta.get("status") != VALIDATING:
            return

        run_validation(job_id, meta, retry_on_actionable=True)
        meta = read_meta(job_id)
        if meta.get("status") == ACCEPTED:
            return
        if meta.get("status") != PATCHING:
            return

        # Only a completed, actionable P3 failure is safe to feed back to the model.
        attempts = meta.get("attempts") or []
        records = meta.get("attempt_records") or []
        if not attempts or not records:
            meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN,
                        explanation="Validation feedback is unavailable; human review is required.")
            write_meta(job_id, meta)
            return
        latest = attempts[-1]
        result = latest.get("validation_result")
        record = next((item for item in records
                       if item.get("attempt_number") == latest.get("attempt_number")), None)
        if (not isinstance(result, dict) or result.get("ok") is not False
                or not record or not record.get("validation_actionable")):
            meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN,
                        explanation="The validation failure cannot be retried safely; human review is required.")
            write_meta(job_id, meta)
            return

        target_cwes = [item.get("cwe") for item in record.get("targets") or []
                       if isinstance(item.get("cwe"), str)]
        retry_appendix = build_retry_appendix(attempt_index + 2, result, target_cwes=target_cwes)
        if retry_appendix is None:
            meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN,
                        explanation="P5 retry feedback could not be prepared safely; human review is required.")
            write_meta(job_id, meta)
            return


@app.get("/health")
def health():
    return {"status": "ok"}
  
@app.post("/jobs")
async def create_job(background_tasks: BackgroundTasks, file: UploadFile = File(...)):
    job_id = str(uuid.uuid4())
    filename = Path(file.filename or "unknown").name   # drop any folder part
    language = LANGUAGES.get(Path(filename).suffix.lower())

    folder = UPLOAD_DIR / job_id
    folder.mkdir(parents=True, exist_ok=True)


    status, message = UPLOADED, None
    if language is None:
        status, message = REJECTED, "Only .py and .c files are accepted."
    else:
        content = await file.read()
        if len(content) > MAX_BYTES:
            status, message = REJECTED, "File too large (max 1 MB)."
        else:
            (folder / "original").write_bytes(content)

    job = {
        "id": job_id,
        "status": status,
        "language": language,
        "filename": filename,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "message": message,
    }
    write_meta(job_id, job)

    if status == UPLOADED:                 
        background_tasks.add_task(run_scan, job_id)
    return to_contract(job)
  
@app.get("/jobs/{job_id}")
def get_job(job_id:str):
  try: 
    uuid.UUID(job_id)
  except ValueError:
    raise HTTPException(status_code=404, detail="job ID not found")
  meta_file = UPLOAD_DIR / job_id / "meta.json"
  if not meta_file.exists():
    raise HTTPException(status_code=404, detail="job ID not found")
  return to_contract(read_meta(job_id))


def download_headers(filename: str) -> dict:
    """Content-Disposition for a download named fixed_<filename>, safe for any upload name."""
    name = f"fixed_{filename}"
    plain = "".join(c if c.isascii() and (c.isalnum() or c in "._-") else "_" for c in name)
    return {"Content-Disposition": f"attachment; filename=\"{plain}\"; filename*=UTF-8''{quote(name)}",
            "X-Content-Type-Options": "nosniff"}


@app.get("/jobs/{job_id}/fixed")
def get_fixed_file(job_id: str):
    """The patched file of an accepted single-file job, rebuilt from the original and the diff.

    Nothing is stored: the patch is applied to a temporary copy, so the original upload
    stays untouched. Only an accepted job has a fixed file.
    """
    try:
        uuid.UUID(job_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="job ID not found")
    if not (UPLOAD_DIR / job_id / "meta.json").exists():
        raise HTTPException(status_code=404, detail="job ID not found")
    meta = read_meta(job_id)
    if meta.get("status") != ACCEPTED or not meta.get("attempts"):
        raise HTTPException(status_code=409, detail="Only an accepted job has a fixed file.")
    patch = UPLOAD_DIR / job_id / f"patch_attempt_{meta['attempts'][-1]['attempt_number']}.diff"
    with tempfile.TemporaryDirectory(prefix="fixed-download-") as tmp:
        try:
            export_fixed(job_id, patch, Path(tmp), uploads_dir=UPLOAD_DIR)
        except PatchNotApplied:
            raise HTTPException(status_code=409, detail="The patch no longer applies to the original file.")
        content = (Path(tmp) / meta["filename"]).read_bytes()
    return Response(content, media_type="application/octet-stream",
                    headers=download_headers(meta["filename"]))
