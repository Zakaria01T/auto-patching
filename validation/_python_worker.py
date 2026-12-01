"""Child process of the generated functional test (validation/functional.py).

Usage: python -I _python_worker.py <spec.json> <result.json>

It loads one Python source file, calls the functions listed in the spec with the
generated arguments, and writes what each call did (return value, printed text, database
and file changes) to the result file. Each call runs in a fresh temporary directory with
a few fixture files, against a fresh in-memory SQLite database built from the spec.

This is process isolation, not a sandbox: the code under test runs with the rights of the
process that started it. The API starts it inside the Docker sandbox (validation/sandbox.py).
"""
import contextlib
import importlib.util
import io
import json
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile

CALL_SECONDS = 3
MEMORY_BYTES = 2 * 1024 ** 3
FIXTURES = {
    "docs/readme.md": "readme\n",
    "notes.txt": "alpha\nbeta\n",
    "app.log": "INFO started\nERROR disk full\n",
    "old.log": "old\n",
}
NAMES = ["alice", "Bob Smith", "carol", "1", "3"]
CANARY_TABLE = "autopatch_canary"
FIXTURE_TIME = 946684800              # 2000-01-01, the modification time of every fixture     # attack test only (validation/attack.py)


class CallTimeout(BaseException):
    """Raised by the alarm. A BaseException so the code under test cannot swallow it."""


def on_alarm(signum, frame):
    raise CallTimeout()


def is_id(column):
    return column == "id" or column.endswith("_id")


def build_db(schema):
    conn = sqlite3.connect(":memory:")
    if schema.get("canary"):
        # A hidden table the code never names: its secret may only come out through an injection.
        conn.execute(f'CREATE TABLE "{CANARY_TABLE}" (secret TEXT)')
        conn.execute(f'INSERT INTO "{CANARY_TABLE}" VALUES (?)', (schema["canary"],))
    columns = schema["columns"]
    for table in schema["tables"]:
        definition = ", ".join(
            f'"{c}" INTEGER' if is_id(c) else f'"{c}" TEXT' for c in columns)
        conn.execute(f'CREATE TABLE "{table}" ({definition})')
        for number, name in enumerate(NAMES, start=1):
            values = [number if is_id(c) else name for c in columns]
            marks = ", ".join("?" for _ in columns)
            conn.execute(f'INSERT INTO "{table}" VALUES ({marks})', values)
    conn.commit()
    return conn


def dump_db(conn):
    try:
        return "\n".join(conn.iterdump())
    except Exception:
        return "<database unavailable>"


def tree(root):
    found = {}
    for folder, _, names in os.walk(root):
        for name in names:
            path = os.path.join(folder, name)
            try:
                with open(path, "rb") as stream:
                    found[os.path.relpath(path, root)] = stream.read(2000).decode("utf-8", "replace")
            except OSError:
                found[os.path.relpath(path, root)] = "<unreadable>"
    return found


def sizes(root):
    found = {}
    for folder, _, names in os.walk(root):
        for name in names:
            path = os.path.join(folder, name)
            try:
                found[os.path.relpath(path, root)] = os.path.getsize(path)
            except OSError:
                found[os.path.relpath(path, root)] = -1
    return found


def describe(value):
    if isinstance(value, sqlite3.Cursor):
        value = value.fetchall()
    if isinstance(value, subprocess.CompletedProcess):
        value = (value.returncode, value.stdout, value.stderr)
    text = repr(value)
    if " at 0x" in text:        # an address differs on every run
        text = type(value).__name__
    return text[:600]


def text_of(value):
    """The raw text a call returned (str or bytes), for the attack oracles. None otherwise."""
    if isinstance(value, subprocess.CompletedProcess):
        value = value.stdout
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return value[:5000] if isinstance(value, str) else None


def real_value(spec, conn):
    return conn if spec["kind"] == "db" else spec["value"]


def run_call(module, call, schema):
    with tempfile.TemporaryDirectory(prefix="diff-call-") as workdir:
        os.chdir(workdir)
        for relative, text in FIXTURES.items():
            os.makedirs(os.path.dirname(relative) or ".", exist_ok=True)
            with open(relative, "w", encoding="utf-8") as stream:
                stream.write(text)
        # The same times on every run: an archive of the fixtures (tar) then has the same bytes.
        for folder, dirs, names in os.walk(workdir):
            for name in names + dirs:
                os.utime(os.path.join(folder, name), (FIXTURE_TIME, FIXTURE_TIME))
        needs_db = any(a["kind"] == "db" for a in call["args"] + list(call["kwargs"].values()))
        conn = build_db(schema) if needs_db and schema else None
        args = [real_value(a, conn) for a in call["args"]]
        kwargs = {k: real_value(v, conn) for k, v in call["kwargs"].items()}
        db_before = dump_db(conn) if conn else ""
        files_before = tree(workdir)

        printed = io.StringIO()
        outcome = {"error": None, "returned": None, "returned_text": None}
        signal.setitimer(signal.ITIMER_REAL, CALL_SECONDS)
        try:
            with contextlib.redirect_stdout(printed), contextlib.redirect_stderr(io.StringIO()):
                value = getattr(module, call["function"])(*args, **kwargs)
            outcome["returned_text"] = text_of(value)
            outcome["returned"] = describe(value)
        except CallTimeout:
            outcome["error"] = "TimeoutError"
        except (Exception, SystemExit) as exc:
            outcome["error"] = type(exc).__name__
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)

        outcome["stdout"] = printed.getvalue()[:3000]
        outcome["db"] = dump_db(conn) if conn else ""
        outcome["db_before"] = db_before
        outcome["files"] = tree(workdir)
        outcome["files_shape"] = sizes(workdir)
        outcome["changed"] = outcome["db"] != db_before or outcome["files"] != files_before
        os.chdir("/")
        return outcome


def main():
    spec_path, result_path = sys.argv[1:3]
    with open(spec_path, encoding="utf-8") as stream:
        spec = json.load(stream)
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY_BYTES, MEMORY_BYTES))
    except (ImportError, ValueError, OSError):
        pass
    signal.signal(signal.SIGALRM, on_alarm)

    result = {"import_error": None, "results": []}
    try:
        module_spec = importlib.util.spec_from_file_location("upload_under_test", spec["source"])
        module = importlib.util.module_from_spec(module_spec)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            module_spec.loader.exec_module(module)
    except BaseException as exc:
        result["import_error"] = f"{type(exc).__name__}: {exc}"[:300]
    else:
        for call in spec["calls"]:
            result["results"].append(run_call(module, call, spec["schema"]))
    with open(result_path, "w", encoding="utf-8") as stream:
        json.dump(result, stream)


if __name__ == "__main__":
    main()
