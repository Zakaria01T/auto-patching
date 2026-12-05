"""Run the holdout set through the pipeline and write one record per case to the results store.

    python evaluation/holdout/run.py                 # every case, with the configured model
    python evaluation/holdout/run.py --calibrate     # check the cases themselves, no model
    python evaluation/holdout/run.py --cases h_sqli_01,h_bof_02

For each case the batch does what the API does with an upload (api/main.py run_scan):
scan, ask the model for a fix, validate it. Then it runs the case's own functional and
exploit tests (checks.py) on the patched file, in a throwaway container, and appends one
schema-v1 record with dataset_split "holdout" (docs/dashboard.md) to the results store.
A case that fails or crashes is still logged, and the batch goes on.

The cases are not the sealed benchmark/ set, and their results must not be used to change
the prompt, the dataset or the model (README.md).
"""
import argparse
import functools
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from results_log import (SCHEMA_VERSION, append_record, evaluation_cohort, model_identity,  # noqa: E402
                         outcomes, results_path, utc_now)

HOLDOUT = Path(__file__).resolve().parent
CASES = HOLDOUT / "cases"
SPLIT = "holdout"
CHECKS_VERSION = "holdout-checks-v1"
CHECK_SECONDS = 120
MARK = "AUTOPATCH-HOLDOUT-RESULT "
FILES = ("meta.json", "case.json", "test.txt")

logger = logging.getLogger("holdout")


# ---------------------------------------------------------------- the cases
def load_cases(only=None):
    """The cases in id order, as dicts: id, language, class, cwe, folder, source, repair."""
    cases = []
    for folder in sorted(p for p in CASES.iterdir() if p.is_dir()):
        meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
        ext = ".c" if meta["language"] == "c" else ".py"
        cases.append(dict(meta, folder=folder, source=folder / f"source{ext}", repair=folder / f"repair{ext}"))
    if only:
        wanted = set(only)
        unknown = wanted - {c["id"] for c in cases}
        if unknown:
            raise SystemExit(f"unknown case(s): {', '.join(sorted(unknown))}")
        cases = [c for c in cases if c["id"] in wanted]
    return cases


def dataset_identity():
    """holdout-v1:<sha256> of every case file, so a changed case is a different dataset."""
    digest = hashlib.sha256()
    for path in sorted(p for p in CASES.rglob("*") if p.is_file()):
        digest.update(path.relative_to(CASES).as_posix().encode() + b"\0" + path.read_bytes() + b"\0")
    return "holdout-v1:" + digest.hexdigest()


# ---------------------------------------------------------------- the case checks
@functools.lru_cache(maxsize=None)
def sandbox_on():
    """VALIDATION_SANDBOX, as for the validation step: docker unless it is "off" (read once)."""
    from validation import sandbox
    return sandbox.enabled()


def check_argv(case, candidate_dir, candidate_name, mode, name):
    """docker run for one check: no network, read-only, nobody, only the holdout folder mounted."""
    from validation import sandbox
    return ["docker", "run", "--rm", "--pull=never", f"--name={name}",
            "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user=65534:65534", "--memory=1g", "--memory-swap=1g", "--cpus=1", "--pids-limit=128",
            "--ulimit", "fsize=16777216", "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=256m",
            "--env", "HOME=/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1", "--workdir", "/tmp",
            "-v", f"{HOLDOUT}:/holdout:ro", "-v", f"{candidate_dir}:/candidate:ro",
            "--entrypoint", "python3", sandbox.image(), "-I", "/holdout/checks.py", mode,
            f"/holdout/cases/{case['id']}", f"/candidate/{candidate_name}"]


def run_check(case, candidate, mode, timeout=CHECK_SECONDS):
    """{"passed", "reason", "log"} of one check, or None if it could not run (unverified)."""
    with tempfile.TemporaryDirectory(prefix="holdout-candidate-") as tmp:
        folder = Path(tmp)
        copy = folder / candidate.name
        shutil.copyfile(candidate, copy)
        folder.chmod(0o755)
        copy.chmod(0o644)
        name = f"autopatch-holdout-{uuid.uuid4().hex[:12]}"
        if sandbox_on():
            if shutil.which("docker") is None:
                logger.error("%s %s: the docker command is not installed", case["id"], mode)
                return None
            argv = check_argv(case, folder, copy.name, mode, name)
        else:
            argv = [sys.executable, "-I", str(HOLDOUT / "checks.py"), mode, str(case["folder"]), str(copy)]
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            if sandbox_on():
                subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=15)
            reason = "attack_not_blocked" if mode == "attack" else "functional_test_failed"
            return {"passed": False, "reason": reason, "log": f"the check did not finish within {timeout} seconds"}
        except OSError as exc:
            logger.error("%s %s: the check could not start: %s", case["id"], mode, exc)
            return None
    # checks.py prints exactly one result line and exits 0; the candidate never writes to this
    # output (it runs in a child process whose output checks.py captures).
    results = [line[len(MARK):] for line in proc.stdout.decode("utf-8", "replace").splitlines()
               if line.startswith(MARK)]
    if proc.returncode == 0 and len(results) == 1:
        try:
            result = json.loads(results[0])
        except ValueError:
            result = None
        if (isinstance(result, dict) and isinstance(result.get("passed"), bool)
                and isinstance(result.get("reason"), str) and isinstance(result.get("log"), str)):
            return result
    logger.error("%s %s: no valid result (exit %s, %d result line(s)): %s", case["id"], mode,
                 proc.returncode, len(results), proc.stderr.decode("utf-8", "replace")[-500:])
    return None


def passed(check):
    return None if check is None else bool(check["passed"])


# ---------------------------------------------------------------- calibration
def calibrate(cases):
    """Control run (the vulnerable source) and gold run (the repair) of every case.

    A good case: the scanner reports its CWE on the source, the source passes the functional
    test and is exploited, and the repair passes both tests. Returns the number of bad cases.
    """
    from scanner import scan
    bad = 0
    print(f"{'case':12} {'scanner':8} {'control functional':19} {'control attack':15} "
          f"{'gold functional':16} {'gold attack':12}")
    for case in cases:
        try:
            found = any(f["cwe"] == case["cwe"] for f in scan(str(case["source"]), case["language"]))
        except Exception as exc:
            logger.error("%s: scan failed: %s", case["id"], exc)
            found = None
        control_f = passed(run_check(case, case["source"], "functional"))
        control_a = passed(run_check(case, case["source"], "attack"))
        gold_f = passed(run_check(case, case["repair"], "functional"))
        gold_a = passed(run_check(case, case["repair"], "attack"))
        good = found is True and control_f is True and control_a is False and gold_f is True and gold_a is True
        bad += not good
        word = {True: "yes", False: "no", None: "unknown"}
        print(f"{case['id']:12} {word[found]:8} {word[control_f]:19} "
              f"{'exploited' if control_a is False else word[control_a]:15} "
              f"{word[gold_f]:16} {'blocked' if gold_a else word[gold_a]:12} {'' if good else '<- BAD'}")
    print(f"\n{len(cases) - bad}/{len(cases)} cases calibrated")
    return bad


# ---------------------------------------------------------------- the batch
class Batch:
    """One holdout run: its cohort is fixed before the first case (docs/dashboard.md, 5)."""

    def __init__(self, store=None):
        from api import main
        self.main = main
        self.execution_id = str(uuid.uuid4())
        self.identity, _, _ = model_identity()
        self.protocol = f"{main.validation_protocol()};{CHECKS_VERSION}"
        self.cohort_id = evaluation_cohort(SPLIT, self.identity, main.PROMPT_VERSION, self.protocol,
                                           dataset_identity(), self.execution_id)
        self.store = results_path(store)
        self.manifest = {"execution_id": self.execution_id, "cohort_id": self.cohort_id,
                         "dataset_identity": dataset_identity(), "model": self.identity,
                         "validation_protocol": self.protocol, "started_at": utc_now(), "cases": []}

    def pipeline(self, case, job_id):
        """api/main.py run_scan for this case, without its operational log line.

        Returns (meta, duration_seconds). The time is counted as for operational runs:
        from after the scan to the pipeline's final decision.
        """
        main = self.main
        folder = main.UPLOAD_DIR / job_id
        folder.mkdir(parents=True)
        (folder / "original").write_bytes(case["source"].read_bytes())
        meta = {"id": job_id, "status": main.SCANNING, "language": case["language"],
                "filename": case["source"].name, "created_at": utc_now(), "message": None}
        main.write_meta(job_id, meta)
        meta["findings"] = main.scan(str(folder / "original"), case["language"])
        if not meta["findings"]:
            meta["status"] = main.CLEAN
            main.write_meta(job_id, meta)
            return meta, None
        meta["status"] = main.PATCHING
        main.write_meta(job_id, meta)
        started = time.monotonic()
        main.patch_and_validate(job_id, meta)     # the API's retry loop, up to MAX_ATTEMPTS attempts
        return main.read_meta(job_id), round(time.monotonic() - started, 3)

    def patched_file(self, job_id, meta, folder):
        """The patched source of the last attempt, written in folder, or None if there is none."""
        attempts = meta.get("attempts") or []
        if not attempts or not attempts[-1].get("diff"):
            return None
        patch = self.main.UPLOAD_DIR / job_id / f"patch_attempt_{attempts[-1]['attempt_number']}.diff"
        try:
            self.main.export_fixed(job_id, patch, folder, uploads_dir=self.main.UPLOAD_DIR)
        except self.main.PatchNotApplied:
            return None
        return folder / meta["filename"]

    def record(self, case, job_id, meta, duration, valid, functional, attack, error=None):
        main = self.main
        attempts = meta.get("attempts") or []
        attempt_records = meta.get("attempt_records") or []
        last = attempt_records[-1] if attempt_records else None
        invoked = last is not None and last.get("model_tag") is not None and \
            last.get("generation_status") not in ("ambiguous_target", "invalid_input")
        same_model = not invoked or last.get("model_config_hash") == self.identity["model_config_hash"]
        evidence = outcomes(last, attempts[-1].get("validation_result")) if attempts else outcomes(None, None)
        run = {
            "schema_version": SCHEMA_VERSION,
            "id": job_id,
            "dataset_split": SPLIT,
            "cohort_id": self.cohort_id if same_model else None,
            "model_tag": last["model_tag"] if invoked and same_model else None,
            "api": last["api"] if invoked and same_model else None,
            "model_config_hash": last["model_config_hash"] if invoked and same_model else None,
            "vulnerability_class": case["class"],
            "evaluated_attempt_number": attempts[-1]["attempt_number"] if attempts and invoked else None,
            "duration_seconds": duration,
            "ended_at": utc_now(),
            # The case's own tests decide the fix (P1 methodology). A run with no patched file is
            # a failed output (valid_output false) and its tests stay null; a crash leaves all null.
            "valid_output": valid,
            "functional_test_pass": functional,
            "attack_blocked": attack,
            "scanner_execution": evidence["scanner_execution"],
            "scanner_cleared": evidence["scanner_cleared"],
            "regression": None,
            "pr_link": None,
        }
        if error is None:
            run["attempts"] = [{k: a[k] for k in ("attempt_number", "timestamp", "raw_model_answer",
                                                  "corrected_function", "diff", "validation_result")}
                               for a in attempts]
        return run

    def run_case(self, case):
        job_id = str(uuid.uuid4())
        entry = {"case_id": case["id"], "job_id": job_id, "class": case["class"]}
        meta, duration, functional, attack, error, candidate_found = {}, None, None, None, None, False
        try:
            meta, duration = self.pipeline(case, job_id)
            with tempfile.TemporaryDirectory(prefix="holdout-patched-") as tmp:
                patched = self.patched_file(job_id, meta, Path(tmp))
                candidate_found = patched is not None
                if patched is not None:
                    f, a = run_check(case, patched, "functional"), run_check(case, patched, "attack")
                    functional, attack = passed(f), passed(a)
                    entry["checks"] = {"functional": f, "attack": a}
        except Exception as exc:                  # the batch goes on; the case is logged as unknown
            logger.exception("case %s crashed", case["id"])
            error = f"{type(exc).__name__}: {exc}"
            entry["error"] = error
        valid = None if error else candidate_found
        run = self.record(case, job_id, meta, duration, valid, functional, attack, error)
        entry.update(status=meta.get("status"), valid_output=run["valid_output"],
                     functional_test_pass=functional, attack_blocked=attack,
                     fix=run["valid_output"] is True and functional is True and attack is True)
        try:
            append_record(run, self.store)
        except Exception as exc:
            logger.exception("could not write the record of case %s", case["id"])
            entry["record_error"] = str(exc)
        self.manifest["cases"].append(entry)
        return entry

    def run(self, cases):
        if self.cohort_id is None:
            logger.warning("the model has no comparable identity (set MODEL_DEPLOYMENT for a remote model): "
                           "the records get cohort_id null")
        print(f"holdout batch {self.execution_id}: {len(cases)} case(s), store {self.store}")
        for case in cases:
            entry = self.run_case(case)
            word = {True: "yes", False: "no", None: "-"}
            print(f"  {case['id']:12} {str(entry['status']):12} valid {word[entry['valid_output']]:3} "
                  f"functional {word[entry['functional_test_pass']]:3} attack {word[entry['attack_blocked']]:3} "
                  f"{'FIX' if entry['fix'] else ''}{'  error: ' + entry['error'] if entry.get('error') else ''}")
        fixes = sum(e["fix"] for e in self.manifest["cases"])
        missing = [e["case_id"] for e in self.manifest["cases"] if e.get("record_error")]
        self.manifest["records_missing"] = missing
        self.manifest["ended_at"] = utc_now()
        folder = self.store.parent / "holdout"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / f"{self.execution_id}.json"
        path.write_text(json.dumps(self.manifest, indent=2) + "\n", encoding="utf-8")
        print(f"\nfix rate {fixes}/{len(cases)}; records in {self.store}, batch details in {path}")
        if missing:
            print(f"ERROR: {len(missing)} record(s) could not be written to {self.store}: "
                  f"{', '.join(missing)}. The batch details keep their results.", file=sys.stderr)
        return self.manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--calibrate", action="store_true",
                        help="run the control and gold checks of the cases, without the model")
    parser.add_argument("--cases", help="comma-separated case ids (default: all)")
    parser.add_argument("--store", help="results file (default: DASHBOARD_RESULTS_PATH or data/results/runs.jsonl)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    cases = load_cases(args.cases.split(",") if args.cases else None)
    if args.calibrate:
        return 1 if calibrate(cases) else 0
    manifest = Batch(args.store).run(cases)
    return 1 if manifest["records_missing"] else 0


if __name__ == "__main__":
    sys.exit(main())
