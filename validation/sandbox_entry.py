"""Runs INSIDE the validation container started by validation/sandbox.py. Not for the host.

Reads one request on stdin, with the two files' bytes in base64 ("original", "patched"):
  {"kind": "functional", "language", "case", "timeout", ...}: the functional step, the same
      way validation/runner.py runs it on the host;
  {"kind": "attack", "language", "cwes", ...}: the attack test (validation/attack.py).
It prints one result line that starts with sandbox.MARK.

validation/functional.py and attack.py are loaded by their paths, not as part of the
validation package: the package also imports the scanners, which this container does not
mount.
"""
import base64
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, "/repo")            # for training.functional_check (P4)
MARK = "AUTOPATCH-SANDBOX-RESULT "


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_functional():
    return load("validation_functional", "/repo/validation/functional.py")


def step(request, folder):
    suffix = ".c" if request["language"] == "c" else ".py"
    original, patched = Path(folder) / f"original{suffix}", Path(folder) / f"patched{suffix}"
    original.write_bytes(base64.b64decode(request["original"]))
    patched.write_bytes(base64.b64decode(request["patched"]))
    if request.get("kind") == "attack":
        load_functional()                      # attack.py finds it in sys.modules
        attack = load("validation_attack", "/repo/validation/attack.py")
        return attack.attack_check(original, patched, request["language"], request.get("cwes") or [])
    case = request.get("case")
    if not case:
        return load_functional().differential_check(original, patched, request["language"])
    try:
        source = patched.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return {"passed": False, "mode": "corpus", "case_id": case,
                "output": "the patched file is not valid UTF-8, so the functional test could not run it"}
    from training.functional_check import functional_check
    check = functional_check(case, source, timeout=request["timeout"])
    return {"passed": bool(check["passed"]), "mode": "corpus", "case_id": case,
            "output": check["test_output"]}


def main():
    request = json.loads(sys.stdin.read())
    with tempfile.TemporaryDirectory(prefix="step-") as folder:
        result = step(request, folder)
    sys.stdout.write("\n" + MARK + json.dumps(result) + "\n")


if __name__ == "__main__":
    main()
