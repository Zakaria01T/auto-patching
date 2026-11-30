"""Print a job from the running API: the model's answer, the fix, the diff and the validation.

    python scripts/show_job.py <job id>            show it now
    python scripts/show_job.py <job id> --wait     wait until the job stops changing, then show it

The API address is API_URL (default http://localhost:8000), as for the UI.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

API_URL = os.environ.get("API_URL", "http://localhost:8000").rstrip("/")
# A job with a candidate and no validation step turned on stays in `validating`.
DONE = {"accepted", "needs_human", "clean", "rejected", "validating"}


def fetch(job_id):
    try:
        with urllib.request.urlopen(f"{API_URL}/jobs/{job_id}", timeout=15) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        sys.exit(f"The API answered {exc.code} for job {job_id}.")
    except urllib.error.URLError as exc:
        sys.exit(f"Cannot reach the API at {API_URL}: {exc.reason}")


def section(title, text):
    print(f"\n=== {title} " + "=" * max(0, 70 - len(title)))
    print(text if text not in (None, "") else "(none)")


def show(job):
    section("JOB", f"{job['id']}\nstatus: {job['status']}   language: {job['language']}   file: {job['filename']}")
    section("EXPLANATION", job["explanation"])
    section("FINDINGS", "\n".join(
        f"line {f['line']}: {f['cwe']} {f['rule_id']} ({f['severity']})" for f in job["findings"]))
    for attempt in job["attempts"]:
        n = attempt["attempt_number"]
        section(f"ATTEMPT {n}: THE MODEL'S ANSWER, EXACTLY AS RECEIVED", attempt["raw_model_answer"])
        section(f"ATTEMPT {n}: THE CORRECTED FUNCTION", attempt["corrected_function"])
        section(f"ATTEMPT {n}: THE DIFF AGAINST YOUR FILE", attempt["diff"])
        result = attempt["validation_result"]
        section(f"ATTEMPT {n}: VALIDATION", json.dumps(result, indent=2) if result else None)
    if not job["attempts"]:
        section("ATTEMPTS", "(the model has not been asked yet)")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("job_id")
    parser.add_argument("--wait", action="store_true", help="poll until the job reaches a final status")
    parser.add_argument("--timeout", type=int, default=600, help="seconds to wait (default 600)")
    args = parser.parse_args()

    job = fetch(args.job_id)
    deadline = time.monotonic() + args.timeout
    while args.wait and job["status"] not in DONE and time.monotonic() < deadline:
        print(f"status: {job['status']} ...", file=sys.stderr, flush=True)
        time.sleep(5)
        job = fetch(args.job_id)
    show(job)


if __name__ == "__main__":
    main()
