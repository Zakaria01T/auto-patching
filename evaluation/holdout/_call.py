"""Child process of checks.py: call one function of a Python candidate and report what it did.

    python3 -I _call.py <result fd>     (the request comes as JSON on stdin)

The request is {"candidate", "target", "args", "db"}. When "db" is set, the first argument
is a connection to that SQLite file, committed and closed after the call so the parent can
read it. The report, written once to the result fd (a pipe only the parent reads), is
{"raised": bool, "exception": the qualified names of the exception's classes,
"value": repr of the return value, "error": text}.

This process runs the candidate, so nothing in it is trusted: the parent (checks.py) only
takes the return value or the exception from this report, and it judges the database, the
files and the output itself.
"""
import importlib.util
import json
import os
import sqlite3
import sys
import traceback

MAX_REPR = 100_000


def main(argv):
    fd = int(argv[1])
    request = json.loads(sys.stdin.read())
    report = {"raised": False, "exception": [], "value": None, "error": ""}
    conn = sqlite3.connect(request["db"]) if request.get("db") else None
    try:
        spec = importlib.util.spec_from_file_location("candidate", request["candidate"])
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        args = ([conn] if conn is not None else []) + list(request["args"])
        result = getattr(module, request["target"])(*args)
        report["value"] = repr(result)[:MAX_REPR + 1]
    except Exception as exc:
        report.update(raised=True, error=traceback.format_exc(limit=3)[-3000:],
                      exception=[f"{c.__module__}.{c.__qualname__}" for c in type(exc).__mro__])
    if conn is not None:
        try:
            conn.commit()
            conn.close()
        except sqlite3.Error:
            pass
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        out.write(json.dumps(report))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
