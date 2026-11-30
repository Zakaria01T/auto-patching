import json
import logging
import uuid
import ast
import os
import textwrap

from patcher.generate import read_config
from patcher.model_input.builder import build_model_input
from patcher.model_input.errors import AmbiguousTarget
from patcher.patch_service import (EmptyReplyError, MalformedReplyError, ModelTimeoutError,
                                   PatchError, UnchangedFunctionError, generate_patch)
from patcher.prompts import PROMPT_VERSION, ROOT, driver_from_source, select_example
from patcher.reinsertion import (FunctionReinsertionError, PatchAssemblyError,
                                 assemble_candidate, source_text)
from datetime import datetime, timezone
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, File, HTTPException, UploadFile
from scanner import scan
from validation import check_result, validate


app = FastAPI(title="Auto-patching")
logger = logging.getLogger(__name__)

UPLOAD_DIR = Path(__file__).resolve().parent.parent / "data" / "uploads"
LANGUAGES = {".py": "python",".c": "c"}
MAX_BYTES = 1_000_000 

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


def run_patch(job_id: str, meta: dict) -> None:
    """Ask the model for a fix for one finding and store the candidate on the job."""
    folder = UPLOAD_DIR / job_id
    finding = pick_finding(meta)
    attempts = meta.setdefault("attempts", [])
    attempt = {
        "attempt_number": len(attempts) + 1, "raw_model_answer": None, "corrected_function": None,
        "diff": None, "validation_result": None,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
    attempts.append(attempt)
    # Private per-attempt record: the public attempt has exactly six keys.
    record = {"attempt_number": attempt["attempt_number"], "prompt_version": PROMPT_VERSION,
              "model_tag": None, "generation_status": None, "explanation": None}
    meta.setdefault("attempt_records", []).append(record)
    write_meta(job_id, meta)

    try:
        record["model_tag"] = read_config(ROOT / os.environ.get("MODEL_CONFIG", "configs/model.yaml"))["tag"]
        source = source_text((folder / "original").read_bytes(), meta["language"])
        target = build_model_input(finding, source)
        driver = driver_from_source(target.context + "\n" + target.function_source)
        db_driver, evidence = driver if driver else (None, None)
        result = generate_patch(finding, target.function_source, expected_behavior(target), db_driver,
                                driver_evidence=evidence, log_path=folder / "generation.jsonl")
        attempt["raw_model_answer"] = result.raw_answer
        attempt["corrected_function"] = result.corrected_function
        candidate = assemble_candidate(job_id, target, result, attempts, uploads_dir=UPLOAD_DIR)
    except Exception as exc:
        code, message = describe_failure(exc)
        if code == "model_error":
            logger.exception("patching failed for job %s", job_id)
        raw = getattr(exc, "raw_answer", None)
        if raw is not None:
            attempt["raw_model_answer"] = raw          # keep what the model said, even if rejected
        record.update(generation_status=code, explanation=message)
        meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN, explanation=message, error=code)
        write_meta(job_id, meta)
        return

    record.update(generation_status="candidate_ready", explanation=result.explanation)
    meta.update(status=VALIDATING, diff=candidate["diff"], explanation=result.explanation,
                attempts=candidate["attempt_log"])
    write_meta(job_id, meta)

def run_validation(job_id: str, meta: dict) -> None:
    """Validate the current candidate once and end the job. Opt-in: VALIDATE_PATCHES=1.

    Test wiring, not the retry loop (P2): a failed validation ends in needs_human, it does
    not go back to patching. Until the functional, scanner and attack steps are real,
    VALIDATION_STUB decides their outcome (docs/validation.md).
    """
    attempt = meta["attempts"][-1]
    patch = UPLOAD_DIR / job_id / f"patch_attempt_{attempt['attempt_number']}.diff"
    try:
        result = validate(job_id, patch, uploads_dir=UPLOAD_DIR)
        check_result(result)
    except Exception:
        logger.exception("validation failed for job %s", job_id)
        meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN, error="validation_error",
                    explanation="Validation could not run, so the patch needs a human review.")
        write_meta(job_id, meta)
        return
    attempt["validation_result"] = result
    if result["ok"]:
        meta.update(status=ACCEPTED, decision=ACCEPTED)
    else:
        meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN,
                    explanation=f"The patch failed validation at {result['failed_step']}.")
    write_meta(job_id, meta)


def run_scan(job_id: str) -> None:
    """Background task: scan the saved upload and record the result."""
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
    run_patch(job_id, meta)
    if meta["status"] == VALIDATING and os.environ.get("VALIDATE_PATCHES") == "1":
        run_validation(job_id, meta)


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
