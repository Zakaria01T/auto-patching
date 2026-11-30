"""Job status rules for a finished validation (docs/job.md sections 6 and 8).

These functions change the job dict in memory and return whether they did. The caller
(P2's pipeline) writes the job once afterwards, so the status, the decision and the
validation result reach the stored job in the same write.

Rules:
- A result belongs to one attempt. It is attached once; a replay (the same call again, or a
  late callback) changes nothing and never overwrites the first result.
- Only the newest attempt of a job that is still `validating` can be finished. A result for
  an older attempt never moves a newer candidate.
- The job is accepted only if the attempt has a diff, the job's diff is that same diff, the
  validated patch file is that same diff (SHA-256 of its bytes), and the result is ok.
- Any other result ends the job in needs_human. P2 may choose another attempt instead of a
  terminal failure once the generator can take the feedback (docs/validation.md).
- A validator that crashed leaves the result null and ends the job in needs_human. So does a
  result for a different patch than the stored one: it is never attached.
"""
import hashlib

VALIDATING = "validating"
ACCEPTED = "accepted"
NEEDS_HUMAN = "needs_human"
EXPLANATION_LIMIT = 500
CRASH_MESSAGE = "Validation could not run, so the patch needs a human review."


def _open_attempt(meta, attempt_number):
    """The attempt a result may still be attached to, or None."""
    attempts = meta.get("attempts") or []
    if meta.get("status") != VALIDATING or not attempts:
        return None
    attempt = attempts[-1]
    if attempt.get("attempt_number") != attempt_number:
        return None                                  # an older attempt, or an unknown one
    if attempt.get("validation_result") is not None:
        return None                                  # one result per attempt
    if not attempt.get("diff") or meta.get("diff") != attempt["diff"]:
        return None
    return attempt


def is_pending(meta, attempt_number):
    """Can a result still be attached to this attempt? False for a replay or a stale call."""
    return _open_attempt(meta, attempt_number) is not None


def _record(meta, attempt_number):
    for record in meta.get("attempt_records") or []:
        if record.get("attempt_number") == attempt_number:
            return record
    return None


def finish_validation(meta, attempt_number, result, details):
    """Attach a validator result to its attempt and publish the matching status and decision.

    meta: the job dict. attempt_number: the attempt the validator was started for.
    result: the six-key result (already checked with check_result).
    details: the second value of validate_detailed. Its patch_sha256 says which patch was
    validated; it must be the hash of the attempt's diff.
    Returns True if the job changed, False if the call was ignored by the rules above.
    """
    attempt = _open_attempt(meta, attempt_number)
    if attempt is None:
        return False
    if details.get("patch_sha256") != hashlib.sha256(attempt["diff"].encode("utf-8")).hexdigest():
        # The result is for a different patch than the stored candidate. Never accept it, and
        # do not leave the job validating forever: a person looks at it.
        return crash_validation(meta, attempt_number, error="patch_mismatch")

    attempt["validation_result"] = result
    record = _record(meta, attempt_number)
    if record is not None:
        record.update(validation_feedback=details.get("feedback", ""),
                      validation_actionable=bool(details.get("actionable")))
    if result["ok"]:
        meta.update(status=ACCEPTED, decision=ACCEPTED)
    else:
        meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN, explanation=_explain(result, details))
    return True


def crash_validation(meta, attempt_number, error="validation_error"):
    """The validator crashed: keep the result null and end the job in needs_human."""
    if _open_attempt(meta, attempt_number) is None:
        return False
    meta.update(status=NEEDS_HUMAN, decision=NEEDS_HUMAN, error=error, explanation=CRASH_MESSAGE)
    record = _record(meta, attempt_number)
    if record is not None:
        record.update(validation_feedback="", validation_actionable=False)
    return True


def _explain(result, details):
    """The job explanation for a failed validation: which step, and its log."""
    step = result["failed_step"]
    log = details.get("feedback", "").partition(": ")[2]
    if len(log) > EXPLANATION_LIMIT:
        log = log[:EXPLANATION_LIMIT] + "..."
    if details.get("actionable"):
        return f"The patch failed validation at {step}. {log}".strip()
    return f"The patch could not be validated at {step}. {log[:1].upper()}{log[1:]}".strip()
