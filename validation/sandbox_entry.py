"""Runs INSIDE the validation container started by validation/sandbox.py. Not for the host.

Reads {"language", "case", "timeout", "original", "patched"} (file bytes in base64) on
stdin, runs the functional step the same way validation/runner.py does on the host, and
prints one result line that starts with sandbox.MARK.

validation/functional.py is loaded by its path, not as part of the validation package: the
package also imports the scanners, which this container does not mount.
"""
import base64
import importlib.util
import json
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, "/repo")            # for training.functional_check (P4)
MARK = "AUTOPATCH-SANDBOX-RESULT "


def load_functional():
    spec = importlib.util.spec_from_file_location("validation_functional", "/repo/validation/functional.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def step(request, folder):
    suffix = ".c" if request["language"] == "c" else ".py"
    original, patched = Path(folder) / f"original{suffix}", Path(folder) / f"patched{suffix}"
    original.write_bytes(base64.b64decode(request["original"]))
    patched.write_bytes(base64.b64decode(request["patched"]))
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
