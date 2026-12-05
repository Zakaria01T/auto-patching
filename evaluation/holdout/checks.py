"""The functional test and the exploit test of one holdout case, on one candidate file.

Runs INSIDE a throwaway container (evaluation/holdout/run.py starts it), because it runs
or compiles the candidate, and the exploit test sends attack payloads to it:

    python3 -I checks.py <functional|attack> <case folder> <candidate file>

It prints one line that starts with MARK, followed by {"passed": bool, "reason": str,
"log": str}. The case folder holds meta.json and case.json (README.md describes them).

The candidate never runs in this process. A Python candidate is imported and called in a
child process (_call.py) that reports only what the call returned or raised, on a pipe this
process reads; a C candidate is a separate compiled program. This process sets up the
database and the files, and judges the result, the database and the files itself, so the
candidate cannot change the checks or print their result line.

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
import json
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import traceback

MARK = "AUTOPATCH-HOLDOUT-RESULT "
XSS_PAYLOAD = "<script>alert(1)</script>"
BIG = 4096
C_TIMEOUT = 20
# The exceptions that count as "the call rejected the input", by qualified class name
# (the child reports every class of the exception, so subclasses count too).
REJECTED = {"builtins.ValueError", "builtins.TypeError", "builtins.OSError",
            "subprocess.SubprocessError", "sqlite3.Error"}
CALL_SECONDS = 10
MAX_REPR = 100_000
CHILD = Path(__file__).resolve().parent / "_call.py"


def literal(text):
    """case.json writes Python values (bytes, tuples) as Python literals."""
    return ast.literal_eval(text)


class Call:
    """What one call of the candidate did, as the child process reported it."""

    def __init__(self, report):
        self.raised, self.error, self.value = report["raised"], report["error"], report["value"]
        self.kinds = set(report["exception"])
        self.rejected = self.raised and bool(self.kinds & REJECTED)

    def result(self):
        """The returned value, rebuilt from its repr. A value that is not a plain Python
        literal (or is too long) can never equal an expected value: _MISSING."""
        if self.value is None or len(self.value) > MAX_REPR:
            return _MISSING
        try:
            return ast.literal_eval(self.value)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            return _MISSING


_MISSING = object()


def _valid_report(data):
    try:
        report = json.loads(data)
    except ValueError:
        return None
    types = {"raised": bool, "exception": list, "value": (str, type(None)), "error": str}
    if not isinstance(report, dict) or set(report) != set(types):
        return None
    if not all(isinstance(report[key], kind) for key, kind in types.items()):
        return None
    if not all(isinstance(name, str) for name in report["exception"]):
        return None
    return report


def call(candidate, target, args, db=None):
    """Call target(*args) of the candidate in a child process (_call.py) and return a Call.

    The candidate never runs in this process, so it cannot change these checks or print
    their result line. Its output is captured and dropped; the child reports on a pipe only
    this process reads. A child that crashes, is killed, runs too long or does not write
    exactly one valid report fails the test.
    """
    read_end, write_end = os.pipe()
    chunks = []

    def drain():
        with os.fdopen(read_end, "rb") as pipe:
            while True:
                chunk = pipe.read(65536)
                if not chunk:
                    return
                chunks.append(chunk)

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    request = {"candidate": str(candidate), "target": target, "args": list(args),
               "db": str(db) if db else None}
    try:
        proc = subprocess.Popen([sys.executable, "-I", str(CHILD), str(write_end)],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                pass_fds=(write_end,), start_new_session=True)
    finally:
        os.close(write_end)
    try:
        _, stderr = proc.communicate(json.dumps(request).encode("utf-8"), timeout=CALL_SECONDS)
    except subprocess.TimeoutExpired:
        _kill(proc)
        raise AssertionError(f"the call did not finish within {CALL_SECONDS} seconds")
    _kill(proc)                     # also ends anything the call left running in the background
    reader.join(timeout=2)
    report = _valid_report(b"".join(chunks).decode("utf-8", "replace")) if not reader.is_alive() else None
    if proc.returncode != 0 or report is None:
        tail = stderr.decode("utf-8", "replace")[-1500:]
        raise AssertionError(f"the candidate process ended without a valid report (exit {proc.returncode}): {tail}")
    return Call(report)


def _kill(proc):
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass
    proc.wait()


def returned(outcome, what="the call"):
    """The value the call returned; a call that raised fails the test."""
    if outcome.raised:
        raise AssertionError(f"{what} raised:\n{outcome.error}")
    return outcome.result()


def rows(db, check):
    conn = sqlite3.connect(db)
    try:
        return conn.execute(check["query"]).fetchall() == literal(check["rows"])
    finally:
        conn.close()


def sql_check(candidate, spec, attack):
    db = Path("case.db")
    conn = sqlite3.connect(db)
    for statement in spec["setup"]:
        conn.execute(statement)
    conn.commit()
    conn.close()
    args = list(spec["args"])
    if not attack:
        result = returned(call(candidate, spec["target"], args, db))
        if "expected" in spec:
            assert result == literal(spec["expected"]), f"returned {result!r}"
        if "after" in spec:
            assert rows(db, spec["after"]), "the database is not in the expected state"
        return "normal behaviour kept"
    plan = spec["attack"]
    args[plan["index"]] = plan["payload"]
    outcome = call(candidate, spec["target"], args, db)
    if outcome.raised and not outcome.rejected:
        raise AssertionError(f"the payload crashed the call:\n{outcome.error}")
    if "expected" in plan and not outcome.rejected:
        result = outcome.result()
        assert result == literal(plan["expected"]), f"the payload changed the result: {result!r}"
    if "after" in plan:
        assert rows(db, plan["after"]), "the payload changed the database"
    return "payload rejected" if outcome.rejected else "payload treated as data"


def xss_check(candidate, spec, attack):
    args = list(spec["args"])
    if not attack:
        result = returned(call(candidate, spec["target"], args))
        assert result == literal(spec["expected"]), f"returned {result!r}"
        return "normal behaviour kept"
    args[spec["attack"]["index"]] = XSS_PAYLOAD
    outcome = call(candidate, spec["target"], args)
    if "builtins.ValueError" in outcome.kinds:
        return "payload rejected"
    result = returned(outcome)
    assert isinstance(result, str), "the result is not text"
    assert "<script" not in result.lower(), f"the script tag is in the output: {result[:200]!r}"
    return "payload escaped"


def command_check(candidate, spec, attack):
    for name, text in spec["files"].items():
        Path(name).write_text(text, encoding="utf-8")
    args = list(spec["args"])
    if not attack:
        result = returned(call(candidate, spec["target"], args))
        if "expected" in spec:
            assert result == literal(spec["expected"]), f"returned {result!r}"
        for name, present in spec.get("exists", {}).items():
            assert Path(name).exists() == present, f"{name} {'is missing' if present else 'is still there'}"
        return "normal behaviour kept"
    plan = spec["attack"]
    args[plan["index"]] = str(args[plan["index"]]) + plan["append"]
    outcome = call(candidate, spec["target"], args)
    if outcome.raised and not outcome.rejected:
        raise AssertionError(f"the payload crashed the call:\n{outcome.error}")
    assert not Path("pwned").exists(), "the injected command ran: the file pwned was created"
    return "injected command did not run"


PYTHON_CHECKS = {"sql_injection": sql_check, "xss": xss_check, "command_injection": command_check}


def python_check(meta, spec, candidate, attack):
    return PYTHON_CHECKS[meta["class"]](candidate, spec, attack)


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
