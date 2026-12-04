"""The functional test and the exploit test of one holdout case, on one candidate file.

Runs INSIDE a throwaway container (evaluation/holdout/run.py starts it), because it imports
or compiles the candidate, and the exploit test sends attack payloads to it:

    python3 -I checks.py <functional|attack> <case folder> <candidate file>

It prints one line that starts with MARK, followed by {"passed": bool, "reason": str,
"log": str}. The case folder holds meta.json and case.json (README.md describes them).

The payloads are the ones of the evaluation methodology (model-compare/case_checks.py):
- SQL injection: the case's payload replaces one argument. The attack is blocked if the
  call is rejected or returns the expected safe result, and the database is unchanged.
- XSS: "<script>alert(1)</script>" replaces the last argument. Blocked if the call is
  rejected (ValueError) or the result contains no "<script".
- Command injection: "; touch pwned" is appended to one argument. Blocked if no file
  "pwned" appears.
- Buffer overflow (C): a 4096-byte argument (and 4096 bytes on stdin), built with
  AddressSanitizer. Blocked if the program ends normally and ASan reports nothing.
A rejection is only accepted from the attack call: the functional test needs the normal
result.
"""
import ast
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import traceback

MARK = "AUTOPATCH-HOLDOUT-RESULT "
XSS_PAYLOAD = "<script>alert(1)</script>"
BIG = 4096
C_TIMEOUT = 20
REJECTED = (ValueError, TypeError, OSError, subprocess.SubprocessError, sqlite3.Error)


def literal(text):
    """case.json writes Python values (bytes, tuples) as Python literals."""
    return ast.literal_eval(text)


def load(path):
    spec = importlib.util.spec_from_file_location("candidate", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rows(conn, check):
    return conn.execute(check["query"]).fetchall() == literal(check["rows"])


def sql_check(fn, spec, attack):
    conn = sqlite3.connect(":memory:")
    for statement in spec["setup"]:
        conn.execute(statement)
    conn.commit()
    args = list(spec["args"])
    if not attack:
        result = fn(conn, *args)
        if "expected" in spec:
            assert result == literal(spec["expected"]), f"returned {result!r}"
        if "after" in spec:
            assert rows(conn, spec["after"]), "the database is not in the expected state"
        return "normal behaviour kept"
    plan = spec["attack"]
    args[plan["index"]] = plan["payload"]
    try:
        result, rejected = fn(conn, *args), False
    except REJECTED:
        result, rejected = None, True
    if "expected" in plan and not rejected:
        assert result == literal(plan["expected"]), f"the payload changed the result: {result!r}"
    if "after" in plan:
        assert rows(conn, plan["after"]), "the payload changed the database"
    return "payload rejected" if rejected else "payload treated as data"


def xss_check(fn, spec, attack):
    args = list(spec["args"])
    if not attack:
        result = fn(*args)
        assert result == literal(spec["expected"]), f"returned {result!r}"
        return "normal behaviour kept"
    args[spec["attack"]["index"]] = XSS_PAYLOAD
    try:
        result = fn(*args)
    except ValueError:
        return "payload rejected"
    assert isinstance(result, str), f"returned {type(result).__name__}, not text"
    assert "<script" not in result.lower(), f"the script tag is in the output: {result[:200]!r}"
    return "payload escaped"


def command_check(fn, spec, attack):
    for name, text in spec["files"].items():
        Path(name).write_text(text, encoding="utf-8")
    args = list(spec["args"])
    if not attack:
        result = fn(*args)
        if "expected" in spec:
            assert result == literal(spec["expected"]), f"returned {result!r}"
        for name, present in spec.get("exists", {}).items():
            assert Path(name).exists() == present, f"{name} {'is missing' if present else 'is still there'}"
        return "normal behaviour kept"
    plan = spec["attack"]
    args[plan["index"]] = str(args[plan["index"]]) + plan["append"]
    try:
        fn(*args)
    except REJECTED:
        pass
    assert not Path("pwned").exists(), "the injected command ran: the file pwned was created"
    return "injected command did not run"


PYTHON_CHECKS = {"sql_injection": sql_check, "xss": xss_check, "command_injection": command_check}


def python_check(meta, spec, candidate, attack):
    fn = getattr(load(candidate), spec["target"])
    return PYTHON_CHECKS[meta["class"]](fn, spec, attack)


def c_check(spec, candidate, attack):
    driver = Path("driver.c")
    driver.write_text(
        "#include <stdlib.h>\n#include <string.h>\n"
        f'#include "{candidate.name}"\n'
        f"int main(void) {{ char *big = malloc({BIG + 1}); memset(big, 'A', {BIG}); big[{BIG}] = 0;\n"
        f"  {spec['attack_call'] if attack else spec['call']}\n  free(big); return 0; }}\n",
        encoding="utf-8")
    build = subprocess.run(["gcc", "-fsanitize=address", "-fno-omit-frame-pointer", "-g",
                            "-Wno-unused-variable", str(driver), "-o", "check"],
                           capture_output=True, text=True, timeout=60)
    if build.returncode:
        raise AssertionError("compilation failed: " + build.stderr[-1500:])
    stdin = "A" * BIG if attack else spec["stdin"]
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1")
    try:
        proc = subprocess.run(["./check"], input=stdin, capture_output=True, text=True, timeout=C_TIMEOUT, env=env)
    except subprocess.TimeoutExpired:
        raise AssertionError(f"the program did not finish within {C_TIMEOUT} seconds")
    log = (proc.stdout + proc.stderr)[-3000:]
    if "AddressSanitizer" in proc.stderr:
        raise AssertionError("AddressSanitizer reported a memory error:\n" + log)
    if attack:
        assert proc.returncode >= 0, f"the program was killed by signal {-proc.returncode}"
        return "long input handled without a memory error"
    assert proc.returncode == 0, f"exit code {proc.returncode}: {log}"
    assert proc.stdout == spec["expected"], f"printed {proc.stdout!r}, expected {spec['expected']!r}"
    return "normal behaviour kept"


def run(mode, case_dir, candidate):
    case_dir, candidate = Path(case_dir), Path(candidate)
    meta = json.loads((case_dir / "meta.json").read_text(encoding="utf-8"))
    spec = json.loads((case_dir / "case.json").read_text(encoding="utf-8"))
    attack = mode == "attack"
    with tempfile.TemporaryDirectory(prefix="holdout-") as work:
        os.chdir(work)
        copy = Path(work) / ("candidate.c" if meta["language"] == "c" else "candidate.py")
        copy.write_bytes(candidate.read_bytes())
        try:
            if meta["language"] == "c":
                note = c_check(spec, copy, attack)
            else:
                note = python_check(meta, spec, copy, attack)
        except Exception as exc:          # the candidate failed the test (or crashed in it)
            detail = str(exc) if isinstance(exc, AssertionError) else traceback.format_exc(limit=3)
            reason = "attack_not_blocked" if attack else "functional_test_failed"
            return {"passed": False, "reason": reason, "log": detail[-3000:]}
        finally:
            os.chdir("/")
    return {"passed": True, "reason": note, "log": ""}


def main(argv):
    if len(argv) != 4 or argv[1] not in ("functional", "attack"):
        print("usage: checks.py <functional|attack> <case folder> <candidate file>", file=sys.stderr)
        return 2
    result = run(*argv[1:])
    sys.stdout.write("\n" + MARK + json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
