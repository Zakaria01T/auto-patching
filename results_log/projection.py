"""Schema-v1 run records for the metrics dashboard (docs/dashboard.md, section 4).

One record per remediation run: for the API, one job that had a finding to fix. The record
is built once, when the job reaches a terminal status (accepted or needs_human), from what
the job stored on the way:

- the model identity and cohort, captured in run_patch when the model is called
  (model_identity, operational_cohort), never re-read later from the environment;
- the attempts and their validation results (the six-key job shape, unchanged);
- the elapsed time, measured by the API around patching and validation.

Unknown evidence stays null. Null is never a pass (docs/dashboard.md, section 1).
"""
from datetime import datetime, timezone
import hashlib
import inspect
import json
import os
from urllib.parse import urlsplit

from patcher.generate import DEFAULT_BASE_URL, generate, read_config
from patcher.prompts import ROOT

SCHEMA_VERSION = 1
CLASSES = {"CWE-89": "sql_injection", "CWE-79": "xss", "CWE-78": "command_injection",
           "CWE-120": "buffer_overflow"}                     # docs/findings.md
TERMINAL = ("accepted", "needs_human")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}
# Versions of the policies that make two operational runs comparable (section 5, Cohort ID).
# Change one when the policy changes, so old and new runs land in different cohorts.
RETRY_POLICY = "shared-max-3-attempts-v1"  # generation and validation share one three-attempt budget
TIMING_POLICY = "dashboard-v1"                # section 2: model input construction to the final decision
DEFAULT_ENVIRONMENT = "local-api"

# Why the patching step stopped (api/main.py PATCH_ERRORS) -> what that says about valid_output.
REJECTED_OUTPUT = {"malformed_reply", "empty_generation", "unchanged_function",
                   "reinsertion_failed", "assembly_failed"}    # the model answered, the answer was unusable
NO_INVOCATION = {"ambiguous_target", "invalid_input"}         # stopped before the model was called


def canonical(value):
    """Canonical JSON bytes for hashing: sorted keys, no spaces, integral floats as integers.

    This matches RFC 8785 for the values used here (strings, integers, simple floats,
    null, objects).
    """
    def plain(item):
        if isinstance(item, float) and item.is_integer():
            return int(item)
        if isinstance(item, dict):
            return {key: plain(val) for key, val in item.items()}
        if isinstance(item, list):
            return [plain(val) for val in item]
        return item
    return json.dumps(plain(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _endpoint(base_url, deployment):
    """A non-secret name for where the model runs, or None if there is none.

    A local server is named by its URL. A remote one (Modal) is only named by
    MODEL_DEPLOYMENT: its URL works without a key, so it is never stored or hashed.
    """
    if deployment:
        return f"deployment:{deployment}"
    parts = urlsplit(base_url)
    if parts.hostname in LOCAL_HOSTS or (parts.hostname or "").endswith(".localhost"):
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme.lower()}://{parts.hostname.lower()}{port}{parts.path.rstrip('/')}"
    return None


def model_identity(config_path=None, base_url=None):
    """Resolve the model configuration once, as patcher.generate does.

    Returns (identity, config_path, base_url). identity holds only non-secret values:
    model_tag, api and model_config_hash (null when the endpoint has no non-secret name).
    Pass config_path and base_url on to the model call, so the identity is the one of the
    call that really runs.
    """
    path = config_path or ROOT / os.environ.get("MODEL_CONFIG", "configs/model.yaml")
    config = read_config(path)
    url = (base_url or os.environ.get("MODEL_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
    endpoint = _endpoint(url, os.environ.get("MODEL_DEPLOYMENT", "").strip())
    fingerprint = {
        "model_tag": config["tag"], "api": config["api"], "endpoint": endpoint,
        "base_revision": None, "checkpoint_identity": None, "adapter_identity": None,
        "generation_parameters": {"temperature": config["temperature"]},
        "timeout_seconds": inspect.signature(generate).parameters["timeout"].default,
    }
    identity = {"model_tag": config["tag"], "api": config["api"],
                "model_config_hash": sha256(fingerprint) if endpoint else None}
    return identity, path, url


def operational_cohort(identity, prompt_version, validation_protocol):
    """ops-v1:<sha256> of the conditions that make runs comparable, or None if one is unknown."""
    if not identity.get("model_config_hash"):
        return None
    descriptor = {
        "dataset_split": "operational",
        "execution_environment": os.environ.get("RESULTS_ENVIRONMENT", DEFAULT_ENVIRONMENT),
        "model_config_hash": identity["model_config_hash"],
        "prompt_version": prompt_version,
        "validation_protocol_version": validation_protocol,
        "retry_policy_version": RETRY_POLICY,
        "timing_policy_version": TIMING_POLICY,
    }
    return "ops-v1:" + sha256(descriptor)


def evaluation_cohort(split, identity, prompt_version, validation_protocol, dataset_identity, execution_id):
    """eval-v1:<sha256> for one evaluation batch, fixed before it runs (docs/dashboard.md, 5).

    The descriptor adds the pinned dataset and the batch ID to the operational one, so two
    batches are never pooled. None if the model has no comparable identity.
    """
    if not identity.get("model_config_hash"):
        return None
    descriptor = {
        "dataset_split": split,
        "execution_environment": os.environ.get("RESULTS_ENVIRONMENT", DEFAULT_ENVIRONMENT),
        "model_config_hash": identity["model_config_hash"],
        "prompt_version": prompt_version,
        "validation_protocol_version": validation_protocol,
        "retry_policy_version": RETRY_POLICY,
        "timing_policy_version": TIMING_POLICY,
        "dataset_identity": dataset_identity,
        "evaluation_execution_id": execution_id,
    }
    return "eval-v1:" + sha256(descriptor)


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def is_eligible(meta):
    """A run the dashboard counts: a terminal job that had at least one finding to fix."""
    return meta.get("status") in TERMINAL and bool(meta.get("findings")) and bool(meta.get("attempts"))


def _class(meta, record):
    """One class for the run, or None (Unclassified) when the fixed targets span several."""
    cwes = [t["cwe"] for t in (record or {}).get("targets") or []]
    if not cwes:
        cwes = [next((f["cwe"] for f in meta.get("findings") or [] if f.get("cwe") in CLASSES), None)]
    classes = {CLASSES.get(cwe) for cwe in cwes}
    return classes.pop() if len(classes) == 1 else None


def _identity(records):
    """The run's model identity, or all None if the attempts used different ones."""
    keys = ("model_tag", "api", "model_config_hash", "cohort_id")
    seen = {tuple(r.get(k) for k in keys) for r in records}
    if len(seen) != 1:
        return dict.fromkeys(keys)
    return dict(zip(keys, seen.pop()))


def _first_line(text):
    return text.strip().splitlines()[0] if isinstance(text, str) and text.strip() else ""


def outcomes(record, result):
    """The evidence fields from one attempt's record and validation result (Appendix B).

    The validation steps run in order and stop at the first failure, so a later failing step
    proves the earlier ones passed. A step that could not run (no usable functional test, a
    scanner error) leaves its field null, not false.
    """
    out = dict(valid_output=None, functional_test_pass=None, attack_blocked=None,
               scanner_execution=None, scanner_cleared=None)
    status = (record or {}).get("generation_status")
    if status in REJECTED_OUTPUT:
        out["valid_output"] = False
        return out
    if status != "candidate_ready" or result is None:
        return out                       # no candidate, or validation crashed: unknown
    failed, actionable = result["failed_step"], bool((record or {}).get("validation_actionable"))
    if failed == "git_apply":
        out["valid_output"] = False
        return out
    out["valid_output"] = True
    if result["ok"] or failed in ("scanner", "attack"):
        out["functional_test_pass"] = True
    elif failed == "functional" and actionable:
        out["functional_test_pass"] = False
    if result["ok"] or failed == "attack":
        out.update(scanner_execution=True, scanner_cleared=True)
    elif failed == "scanner" and actionable:
        out.update(scanner_execution=True, scanner_cleared=False)
    attack = _first_line(result.get("exploit_output"))
    if attack.startswith("attack test: passed"):
        out["attack_blocked"] = True
    elif attack.startswith("attack test: failed"):
        out["attack_blocked"] = False
    return out


def operational_record(meta, duration_seconds=None, ended_at=None):
    """The schema-v1 record of a terminal job (api/main.py meta), or None if it is not eligible."""
    if not is_eligible(meta):
        return None
    attempts = meta["attempts"]
    records = meta.get("attempt_records") or []
    last = attempts[-1]
    record = next((r for r in records if r.get("attempt_number") == last["attempt_number"]), None)
    invoked = record is not None and record.get("generation_status") not in NO_INVOCATION
    identity = _identity(records) if records else dict.fromkeys(("model_tag", "api", "model_config_hash",
                                                                   "cohort_id"))
    if not invoked:
        identity.update(model_tag=None, api=None, model_config_hash=None)
    run = {
        "schema_version": SCHEMA_VERSION,
        "id": meta["id"],
        "dataset_split": "operational",
        "cohort_id": identity["cohort_id"],
        "model_tag": identity["model_tag"],
        "api": identity["api"],
        "model_config_hash": identity["model_config_hash"],
        "vulnerability_class": _class(meta, record),
        "status": meta["status"],
        "attempts": [{k: a[k] for k in ("attempt_number", "timestamp", "raw_model_answer",
                                        "corrected_function", "diff", "validation_result")} for a in attempts],
        "evaluated_attempt_number": last["attempt_number"] if invoked else None,
        "duration_seconds": round(duration_seconds, 3) if duration_seconds is not None else None,
        "ended_at": ended_at or utc_now(),
        "regression": None,              # no matched before/after evidence is stored yet
        "pr_link": None,
    }
    run.update(outcomes(record, last.get("validation_result")))
    return run
