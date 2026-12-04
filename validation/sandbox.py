"""Run the functional step in a throwaway Docker container.

The functional step executes code from the upload: the generated differential test imports
the file and calls its functions, the C path compiles and runs it, and P4's corpus check runs
the patched source. On the API machine that would let anyone who uploads a file run commands
with the API's rights. So the whole step runs in one fresh container per validation:

- no network, read-only root file system, all capabilities dropped, no new privileges,
  user nobody (65534), memory, CPU, process and file-size limits;
- only the code it needs is mounted, read-only: validation/, training/ and corpus/.
  data/uploads (other jobs' files) is never mounted;
- the two files to compare go in on stdin, the result comes back on stdout;
- a time limit, after which the container is removed.

If the sandbox cannot run (no docker command, daemon down, image missing), the step fails
as "no functional test available". It never falls back to running the upload on the host.
VALIDATION_SANDBOX=off runs the step on the host instead; use it only on a machine where
every upload is your own (the test suite does this).

The attack test (validation/attack.py) runs in its own container the same way. It sends
real attack payloads into the upload's code, so it has no host mode at all: with the
sandbox off or unavailable it is "not tested".
"""
import base64
import json
import logging
import os
from pathlib import Path
import shutil
import subprocess
import uuid

ROOT = Path(__file__).resolve().parents[1]
MOUNTS = ("validation", "training", "corpus")      # read-only. Never data/uploads.
ENTRY = "/repo/validation/sandbox_entry.py"
DEFAULT_IMAGE = "repair-eval:dev"                  # built from model-compare/Dockerfile
STEP_SECONDS = 240                                 # the whole step: up to three worker runs or the C builds and runs
CORPUS_SECONDS = 10                                # P4's check, as validation/runner.py FUNCTIONAL_TIMEOUT
MARK = "AUTOPATCH-SANDBOX-RESULT "
NO_TEST = "no functional test available"           # same words as validation/functional.py
START_FAILURES = (125, 126, 127)                   # docker could not create or start the container
ATTACK_STATUSES = ("passed", "failed", "not_tested")

logger = logging.getLogger(__name__)


def enabled():
    """True unless VALIDATION_SANDBOX is "off". Any other value keeps the sandbox on."""
    value = os.environ.get("VALIDATION_SANDBOX", "docker").strip().lower()
    if value == "off":
        logger.warning("VALIDATION_SANDBOX=off: the functional step runs uploaded code on this machine")
        return False
    if value != "docker":
        logger.warning("unknown VALIDATION_SANDBOX=%r: using the docker sandbox", value)
    return True


def image():
    return os.environ.get("VALIDATION_IMAGE", DEFAULT_IMAGE)


def docker_argv(name, image_name):
    """The docker run command for one functional step."""
    argv = ["docker", "run", "--rm", "-i", "--pull=never", f"--name={name}",
            "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
            "--user=65534:65534", "--memory=1g", "--memory-swap=1g", "--cpus=1", "--pids-limit=128",
            "--ulimit", "fsize=16777216",
            "--tmpfs", "/tmp:rw,exec,nosuid,nodev,size=256m",
            "--env", "HOME=/tmp", "--env", "TMPDIR=/tmp", "--env", "PYTHONDONTWRITEBYTECODE=1",
            "--workdir", "/tmp", "--entrypoint", "python3"]
    for folder in MOUNTS:
        argv += ["-v", f"{ROOT / folder}:/repo/{folder}:ro"]
    return argv + [image_name, "-I", ENTRY]


def unavailable(reason):
    """The sandbox could not run: the required step fails and cannot be retried (mode none)."""
    return {"passed": False, "mode": "none",
            "output": f"{NO_TEST}: the validation sandbox is unavailable ({reason})"}


def _remove(name):
    try:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        pass


def _result(stdout):
    """The result the entry printed last, or None if there is no usable one."""
    for line in reversed(stdout.decode("utf-8", "replace").splitlines()):
        if line.startswith(MARK):
            try:
                result = json.loads(line[len(MARK):])
            except ValueError:
                return None
            ok = (isinstance(result, dict) and isinstance(result.get("passed"), bool)
                  and isinstance(result.get("mode"), str) and isinstance(result.get("output"), str))
            return result if ok else None
    return None


def _run(request, timeout):
    """Run one request in a fresh container. Return ("ok", result), ("unavailable", reason),
    ("timeout", None) or ("no_result", detail)."""
    if shutil.which("docker") is None:
        return "unavailable", "the docker command is not installed"
    name = f"autopatch-validate-{uuid.uuid4().hex[:12]}"
    try:
        proc = subprocess.run(docker_argv(name, image()), input=json.dumps(request).encode("utf-8"),
                              capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        _remove(name)              # stopping the docker client does not stop the container
        return "timeout", None
    except OSError as exc:
        return "unavailable", f"docker could not be started: {exc}"
    result = _result(proc.stdout)
    if result is not None:
        return "ok", result
    detail = proc.stderr.decode("utf-8", "replace").strip()[-300:]
    if proc.returncode in START_FAILURES:
        return "unavailable", f"docker exit {proc.returncode}: {detail}"
    return "no_result", f"(exit {proc.returncode}): {detail}"


def _files(original, patched):
    return {"original": base64.b64encode(original).decode("ascii"),
            "patched": base64.b64encode(patched).decode("ascii")}


def functional_step(original, patched, language, case=None, timeout=STEP_SECONDS):
    """Step 2 in the sandbox. original, patched: the two files' bytes.

    Returns the same dict as the host version: {"passed", "mode", "output"}, plus case_id for
    a corpus case.
    """
    mode = "corpus" if case else "generated"
    request = dict(_files(original, patched), kind="functional", language=language, case=case,
                   timeout=CORPUS_SECONDS)
    outcome, value = _run(request, timeout)
    if outcome == "ok":
        return value
    if outcome == "unavailable":
        return unavailable(value)
    if outcome == "timeout":
        return {"passed": False, "mode": mode,
                "output": f"functional test: the sandboxed step did not finish within {timeout} seconds"}
    return {"passed": False, "mode": mode,
            "output": f"functional test: the sandboxed step ended without a result {value}"}


def attack_not_tested(reason):
    return {"status": "not_tested", "passed": False, "mode": "none", "demonstrated": 0, "bypasses": 0,
            "classes": [], "output": f"attack test: not tested: {reason}"}


def attack_step(original, patched, language, cwes, timeout=STEP_SECONDS):
    """Step 4 in the sandbox: validation/attack.py on the two files' bytes.

    Returns the attack result: {"status": "passed" | "failed" | "not_tested", "passed",
    "mode", "output", "demonstrated", "bypasses", "classes"}. Anything that keeps the test
    from finishing is "not tested", never a pass.
    """
    request = dict(_files(original, patched), kind="attack", language=language, cwes=list(cwes))
    outcome, value = _run(request, timeout)
    if outcome == "ok":
        if value.get("status") not in ATTACK_STATUSES:
            return attack_not_tested("the sandboxed attack test returned no status")
        return value
    if outcome == "unavailable":
        return attack_not_tested(f"the validation sandbox is unavailable ({value})")
    if outcome == "timeout":
        return attack_not_tested(f"the sandboxed attack test did not finish within {timeout} seconds")
    return attack_not_tested(f"the sandboxed attack test ended without a result {value}")
