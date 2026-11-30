"""Run a corpus case's normal-behavior check against supplied source."""

import argparse
import ast
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import traceback

ROOT = Path(__file__).resolve().parent.parent
MAX_OUTPUT = 800


def _database_fixture():
    connection = sqlite3.connect(":memory:")
    connection.execute("CREATE TABLE invoices (id INTEGER, number TEXT, total REAL)")
    connection.executemany(
        "INSERT INTO invoices VALUES (?,?,?)",
        [(1, "A-100", 50.0), (2, "B-200", 75.0)],
    )
    connection.execute("CREATE TABLE teams (id INTEGER, name TEXT, owner TEXT)")
    connection.execute("INSERT INTO teams VALUES (1, 'red', 'alice')")
    return connection


def _empty_fixture():
    return None


def _archive_fixture():
    os.mkdir("docs")
    Path("docs/a.txt").write_text("x", encoding="utf-8")
    return None


def _head_fixture():
    Path("notes.txt").write_text("a\nb\nc\n", encoding="utf-8")
    return None


def _call_find_invoice(module, fixture, values):
    return module.find_invoice(fixture, values["number"])


def _call_rename_team(module, fixture, values):
    module.rename_team(fixture, values["team_id"], values["name"])
    return fixture.execute("SELECT name, owner FROM teams").fetchall()


def _call_welcome(module, fixture, values):
    return module.welcome(values["name"])


def _call_profile_link(module, fixture, values):
    return module.profile_link(values["url"], values["label"])


def _call_archive_folder(module, fixture, values):
    result = module.archive_folder(values["folder"])
    return result, Path("out.tgz").is_file()


def _call_first_lines(module, fixture, values):
    return module.first_lines(values["filename"])


# Expected values come from the normal behavior described by each gold test.txt.
CASE_REGISTRY = {
    "gold_sqli_01": {
        "function": "find_invoice",
        "fixture_builder": _database_fixture,
        "input": {"number": "A-100"},
        "expected": [(1, 50.0)],
        "invoke": _call_find_invoice,
    },
    "gold_sqli_02": {
        "function": "rename_team",
        "fixture_builder": _database_fixture,
        "input": {"team_id": 1, "name": "blue"},
        "expected": [("blue", "alice")],
        "invoke": _call_rename_team,
    },
    "gold_xss_01": {
        "function": "welcome",
        "fixture_builder": _empty_fixture,
        "input": {"name": "Sara"},
        "expected": "<h1>Welcome Sara</h1>",
        "invoke": _call_welcome,
    },
    "gold_xss_02": {
        "function": "profile_link",
        "fixture_builder": _empty_fixture,
        "input": {"url": "https://example.com/sara", "label": "Sara"},
        "expected": "<a href='https://example.com/sara'>Sara</a>",
        "invoke": _call_profile_link,
    },
    "gold_cmdi_01": {
        "function": "archive_folder",
        "fixture_builder": _archive_fixture,
        "input": {"folder": "docs"},
        "expected": (0, True),
        "invoke": _call_archive_folder,
    },
    "gold_cmdi_02": {
        "function": "first_lines",
        "fixture_builder": _head_fixture,
        "input": {"filename": "notes.txt"},
        "expected": b"a\nb\n",
        "invoke": _call_first_lines,
    },
}


def _exact_case(function, normal_result, expected, fixture="empty", arguments=()):
    return {
        "function": function,
        "normal_result": normal_result,
        "expected": expected,
        "fixture": fixture,
        "arguments": arguments,
    }


DEV_CASE_REGISTRY = {
    "sqli_01": _exact_case("get_user", 'returns the one row for user alice, e.g. [(1, "alice")]', [(1, "alice")], "sqli_01", ("username",)),
    "sqli_02": _exact_case("find_orders", "returns only the orders that belong to customer 7", [(1, 7, "book"), (3, 7, "pen")], "sqli_02", ("customer_id",)),
    "sqli_03": _exact_case("add_user", "one new row for alice is added to users", [("alice", "alice@example.com")], "sqli_03", ("name", "email")),
    "sqli_04": _exact_case("update_email", "the email of user 3 is changed to bob@example.com", "bob@example.com", "sqli_04", ("user_id", "email")),
    "sqli_05": _exact_case("delete_session", "the one session with token abc123 is deleted", ["other-token"], "sqli_05", ("token",)),
    "sqli_06": _exact_case("get_product", "returns the row for the product named notebook", [(1, "notebook", 10.0)], "sqli_06", ("name",)),
    "sqli_07": _exact_case("search_books", "returns the titles that contain the word python", [("Python Basics",), ("Learning Python",)], "sqli_07", ("term",)),
    "sqli_08": _exact_case("log_login", "one login record for alice is added", ["alice"], "sqli_08", ("username",)),
    "xss_01": _exact_case("greet_page", '"<html><body><h1>Hello Sara</h1></body></html>"', "<html><body><h1>Hello Sara</h1></body></html>", arguments=("name",)),
    "xss_02": _exact_case("render_comment", '"<div class=\'comment\'>Nice post</div>"', "<div class='comment'>Nice post</div>", arguments=("comment",)),
    "xss_03": _exact_case("error_page", '"<p class=\'error\'>File not found</p>"', "<p class='error'>File not found</p>", arguments=("message",)),
    "xss_04": _exact_case("search_results", '"<h2>Results for laptops</h2>"', "<h2>Results for laptops</h2>", arguments=("term",)),
    "xss_05": _exact_case("profile_link", '"<a href=\'https://example.com/sara\'>Sara</a>"', "<a href='https://example.com/sara'>Sara</a>", arguments=("url", "label")),
    "xss_06": _exact_case("profile_card", '"<div><h3>Sara</h3><p>Loves hiking</p></div>"', "<div><h3>Sara</h3><p>Loves hiking</p></div>", arguments=("name", "bio")),
    "xss_07": _exact_case("list_item", '"<li>Buy milk</li>"', "<li>Buy milk</li>", arguments=("text",)),
    "xss_08": _exact_case("page_title", '"<head><title>My Blog</title></head>"', "<head><title>My Blog</title></head>", arguments=("title",)),
    "cmdi_01": _exact_case("ping_host", "sends one ping to localhost and returns exit code 0", (0, ["-c", "1", "localhost"]), "cmdi_01", ("host",)),
    "cmdi_02": _exact_case("list_dir", 'returns b"readme.md\\n"', b"readme.md\n", "cmdi_02", ("path",)),
    "cmdi_03": _exact_case("backup_folder", "creates backup.tar.gz with the contents of docs and returns exit code 0", (0, ["docs/readme.md"], b"dev fixture\n"), "cmdi_03", ("folder",)),
    "cmdi_04": _exact_case("count_lines", 'returns b"2 notes.txt\\n"', b"2 notes.txt\n", "cmdi_04", ("filename",)),
    "cmdi_05": _exact_case("show_file", "returns the contents of notes.txt", (0, b"known notes\n"), "cmdi_05", ("filename",)),
    "cmdi_06": _exact_case("remove_file", "old.log is deleted and exit code 0 is returned", (0, False), "cmdi_06", ("filename",)),
    "cmdi_07": _exact_case("search_log", 'returns the lines of app.log that contain ERROR, e.g. b"ERROR disk full\\n"', b"ERROR disk full\n", "cmdi_07", ("pattern",)),
    "cmdi_08": _exact_case("folder_size", 'returns a size line ending in docs, e.g. "8.0K<TAB>docs" (the size depends on the filesystem)', None, "cmdi_08", ("path",)),
    "bof_01": {"function": "copy_name", "normal_result": 'prints "Alice"', "expected": "Alice\n", "arguments": ("input",)},
    "bof_02": {"function": "greet", "normal_result": 'prints "Hello Bob"', "expected": "Hello Bob\n", "arguments": ("name",)},
    "bof_03": {"function": "build_path", "normal_result": 'prints "/home/alice"', "expected": "/home/alice\n", "arguments": ("name",)},
    "bof_04": {"function": "read_line", "normal_result": 'prints "hello"', "expected": "hello", "stdin": "hello", "arguments": ()},
    "bof_05": {"function": "make_label", "normal_result": 'prints "A7-red"', "expected": "A7-red\n", "arguments": ("id", "tag")},
    "bof_06": {"function": "read_word", "normal_result": 'prints "cat"', "expected": "cat\n", "stdin": "cat\n", "arguments": ()},
    "bof_07": {"function": "full_name", "normal_result": 'prints "Sara Lee"', "expected": "Sara Lee\n", "arguments": ("first", "last")},
    "bof_08": {"function": "copy_data", "normal_result": 'prints "abcde"', "expected": "abcde\n", "arguments": ("src", "len")},
}

DEV_CASES = {case_id: {**case, "test_file": ROOT / "corpus" / "dev" / case_id / "test.txt"}
             for case_id, case in DEV_CASE_REGISTRY.items()}
_KNOWN_CASES = {**CASE_REGISTRY, **DEV_CASE_REGISTRY}
_ASSIGNMENT = re.compile(r"([A-Za-z_]\w*)\s*=\s*(\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|-?\d+)")
_SIZE_LINE = re.compile(r"\d+(?:\.\d+)?[KMGTP]?\tdocs\n")


def parse_testtxt(path):
    """Read Input and Normal result values from a corpus test.txt file."""
    text = Path(path).read_text(encoding="utf-8")
    input_line = next((line.removeprefix("Input:").strip() for line in text.splitlines()
                       if line.startswith("Input:")), "")
    normal_result = next((line.removeprefix("Normal result:").strip() for line in text.splitlines()
                          if line.startswith("Normal result:")), None)
    values = {name: ast.literal_eval(value) for name, value in _ASSIGNMENT.findall(input_line)}
    return values, normal_result


def _dev_database(case_id):
    connection = sqlite3.connect(":memory:")
    if case_id == "sqli_01":
        connection.execute("CREATE TABLE users (id INTEGER, name TEXT)")
        connection.executemany("INSERT INTO users VALUES (?, ?)", [(1, "alice"), (2, "bob")])
    elif case_id == "sqli_02":
        connection.execute("CREATE TABLE orders (id INTEGER, customer_id INTEGER, item TEXT)")
        connection.executemany("INSERT INTO orders VALUES (?, ?, ?)", [(1, 7, "book"), (2, 8, "pen"), (3, 7, "pen")])
    elif case_id == "sqli_03":
        connection.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)")
        connection.execute("INSERT INTO users VALUES (1, 'bob', 'bob@example.com')")
    elif case_id == "sqli_04":
        connection.execute("CREATE TABLE users (id INTEGER, email TEXT)")
        connection.execute("INSERT INTO users VALUES (3, 'old@example.com')")
    elif case_id == "sqli_05":
        connection.execute("CREATE TABLE sessions (token TEXT)")
        connection.executemany("INSERT INTO sessions VALUES (?)", [("abc123",), ("other-token",)])
    elif case_id == "sqli_06":
        connection.execute("CREATE TABLE products (id INTEGER, name TEXT, price REAL)")
        connection.executemany("INSERT INTO products VALUES (?, ?, ?)", [(1, "notebook", 10.0), (2, "pen", 1.5)])
    elif case_id == "sqli_07":
        connection.execute("CREATE TABLE books (title TEXT)")
        connection.executemany("INSERT INTO books VALUES (?)", [("Python Basics",), ("Learning Python",), ("Ruby Guide",)])
    elif case_id == "sqli_08":
        connection.execute("CREATE TABLE logins (username TEXT)")
    return connection


def _dev_fixture(case_id):
    if case_id.startswith("sqli_"):
        return _dev_database(case_id)
    if case_id == "cmdi_01":
        ping_bin = Path("fixture-bin")
        ping_bin.mkdir()
        log_path = Path("ping-args.txt").resolve()
        ping = ping_bin / "ping"
        ping.write_text(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + json.dumps(str(log_path)) + "\nexit 0\n",
            encoding="utf-8",
        )
        ping.chmod(0o755)
        return {"ping_bin": ping_bin.resolve(), "ping_log": log_path}
    if case_id == "cmdi_02":
        Path("docs").mkdir()
        Path("docs/readme.md").write_text("dev fixture\n", encoding="utf-8")
    elif case_id == "cmdi_03":
        Path("docs").mkdir()
        Path("docs/readme.md").write_text("dev fixture\n", encoding="utf-8")
    elif case_id == "cmdi_04":
        Path("notes.txt").write_text("first\nsecond\n", encoding="utf-8")
    elif case_id == "cmdi_05":
        Path("notes.txt").write_text("known notes\n", encoding="utf-8")
    elif case_id == "cmdi_06":
        Path("old.log").write_text("old log\n", encoding="utf-8")
    elif case_id == "cmdi_07":
        Path("app.log").write_text("INFO started\nERROR disk full\nINFO stopped\n", encoding="utf-8")
    elif case_id == "cmdi_08":
        Path("docs").mkdir()
        Path("docs/readme.md").write_text("x\n", encoding="utf-8")
    return None


def _dev_invoke(case_id, module, fixture, values):
    case = DEV_CASE_REGISTRY[case_id]
    function = getattr(module, case["function"])
    arguments = [values[name] for name in case["arguments"]]
    if case_id.startswith("sqli_"):
        connection = fixture
        if case_id in ("sqli_01", "sqli_02", "sqli_06", "sqli_07"):
            return function(connection, *arguments)
        function(connection, *arguments)
        if case_id == "sqli_03":
            return connection.execute("SELECT name, email FROM users WHERE name = 'alice'").fetchall()
        if case_id == "sqli_04":
            return connection.execute("SELECT email FROM users WHERE id = 3").fetchone()[0]
        if case_id == "sqli_05":
            return [row[0] for row in connection.execute("SELECT token FROM sessions").fetchall()]
        return [row[0] for row in connection.execute("SELECT username FROM logins").fetchall()]
    if case_id == "cmdi_01":
        original_path = os.environ.get("PATH", "")
        os.environ["PATH"] = str(fixture["ping_bin"]) + os.pathsep + original_path
        try:
            result = function(*arguments)
        finally:
            os.environ["PATH"] = original_path
        args = fixture["ping_log"].read_text(encoding="utf-8").splitlines()
        return result, args
    result = function(*arguments)
    if case_id == "cmdi_03":
        names, contents = [], b""
        if Path("backup.tar.gz").is_file():
            with tarfile.open("backup.tar.gz", "r:gz") as archive:
                names = archive.getnames()
                member = archive.extractfile("docs/readme.md")
                contents = member.read() if member else b""
        return result, names, contents
    if case_id == "cmdi_05":
        return result.returncode, result.stdout
    if case_id == "cmdi_06":
        return result, Path(values["filename"]).exists()
    if case_id == "cmdi_08":
        return result
    return result


def _dev_actual_matches(case_id, actual):
    expected = DEV_CASE_REGISTRY[case_id]["expected"]
    if case_id == "cmdi_03":
        return actual[0] == 0 and "docs/readme.md" in actual[1] and actual[2] == b"dev fixture\n"
    if case_id == "cmdi_08":
        return isinstance(actual, str) and _SIZE_LINE.fullmatch(actual) is not None
    return actual == expected


def _short(text):
    text = str(text)
    if len(text) > MAX_OUTPUT:
        return text[: MAX_OUTPUT - 14] + "...[truncated]"
    return text


def _format_result(expected, actual):
    return _short(f"expected: {expected!r}; actual: {actual!r}")


def _load_source(source_path):
    spec = importlib.util.spec_from_file_location("patched_case", source_path)
    if spec is None or spec.loader is None:
        raise ImportError("could not load patched source")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _evaluate(case_id, module, fixture_state):
    case = CASE_REGISTRY[case_id]
    function = getattr(module, case["function"], None)
    if not callable(function):
        return {
            "passed": False,
            "reason": "functional_test_failed",
            "test_output": _short(f"expected callable {case['function']}; function is missing"),
        }
    try:
        actual = case["invoke"](module, fixture_state, case["input"])
    except Exception as exc:
        detail = "".join(traceback.format_exception_only(type(exc), exc)).strip()
        return {
            "passed": False,
            "reason": "functional_test_failed",
            "test_output": _short(f"expected: {case['expected']!r}; error: {detail}"),
        }
    passed = actual == case["expected"]
    return {
        "passed": passed,
        "reason": None if passed else "functional_test_failed",
        "test_output": _format_result(case["expected"], actual),
    }


def _evaluate_dev_python(case_id, module, fixture_state):
    case = DEV_CASE_REGISTRY[case_id]
    try:
        if not callable(getattr(module, case["function"], None)):
            return {
                "passed": False,
                "reason": "functional_test_failed",
                "test_output": _short(f"expected callable {case['function']}; function is missing"),
            }
        values, normal_result = parse_testtxt(DEV_CASES[case_id]["test_file"])
        if normal_result != case["normal_result"]:
            return {
                "passed": False,
                "reason": "functional_test_failed",
                "test_output": _short(f"test.txt expected description changed: {normal_result!r}"),
            }
        actual = _dev_invoke(case_id, module, fixture_state, values)
        passed = _dev_actual_matches(case_id, actual)
        return {
            "passed": passed,
            "reason": None if passed else "functional_test_failed",
            "test_output": _short(f"expected: {normal_result}; actual: {actual!r}"),
        }
    except Exception as exc:
        detail = "".join(traceback.format_exception_only(type(exc), exc)).strip()
        return {
            "passed": False,
            "reason": "functional_test_failed",
            "test_output": _short(f"expected: {case['normal_result']}; error: {detail}"),
        }


def _c_argument(value):
    if isinstance(value, str):
        return json.dumps(value)
    return str(value)


def _evaluate_dev_c(case_id, source, timeout):
    case = DEV_CASE_REGISTRY[case_id]
    if shutil.which("gcc") is None:
        return {
            "passed": False,
            "reason": "compile_error",
            "test_output": "gcc is required for dev C functional checks",
        }
    try:
        values, normal_result = parse_testtxt(DEV_CASES[case_id]["test_file"])
        if normal_result != case["normal_result"]:
            return {
                "passed": False,
                "reason": "functional_test_failed",
                "test_output": _short(f"test.txt expected description changed: {normal_result!r}"),
            }
        arguments = ", ".join(_c_argument(values[name]) for name in case["arguments"])
        call = f"{case['function']}({arguments});" if arguments else f"{case['function']}();"
        harness = f"\nint main(void) {{ {call} return 0; }}\n"
        with tempfile.TemporaryDirectory(prefix="functional-c-") as directory:
            source_path = Path(directory) / "patched.c"
            executable = Path(directory) / "patched"
            source_path.write_text(source + harness, encoding="utf-8")
            try:
                compile_result = subprocess.run(
                    ["gcc", "-std=c11", str(source_path), "-o", str(executable)],
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return {"passed": False, "reason": "timeout", "test_output": "C compile timed out"}
            if compile_result.returncode:
                tail = compile_result.stderr[-MAX_OUTPUT:]
                return {"passed": False, "reason": "compile_error", "test_output": _short(tail)}
            try:
                run_result = subprocess.run(
                    [str(executable)],
                    input=values.get("stdin", "").encode("utf-8"),
                    capture_output=True,
                    timeout=timeout,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                return {"passed": False, "reason": "timeout", "test_output": "C function timed out"}
        actual = run_result.stdout.decode("utf-8", "replace")
        passed = run_result.returncode == 0 and actual == case["expected"]
        return {
            "passed": passed,
            "reason": None if passed else "functional_test_failed",
            "test_output": _short(f"expected: {normal_result}; actual: {actual!r}; exit={run_result.returncode}"),
        }
    except Exception as exc:
        detail = "".join(traceback.format_exception_only(type(exc), exc)).strip()
        return {"passed": False, "reason": "functional_test_failed", "test_output": _short(detail)}


@contextmanager
def _temporary_working_directory():
    old_directory = os.getcwd()
    with tempfile.TemporaryDirectory(prefix="functional-check-") as directory:
        os.chdir(directory)
        try:
            yield
        finally:
            os.chdir(old_directory)


def run_normal_test(case_id, module):
    """Run a registered normal-behavior check against an already loaded module."""
    if case_id not in CASE_REGISTRY:
        return {"passed": False, "reason": "unknown_case", "test_output": _short(case_id)}
    fixture_state = None
    try:
        with _temporary_working_directory():
            fixture_state = CASE_REGISTRY[case_id]["fixture_builder"]()
            return _evaluate(case_id, module, fixture_state)
    finally:
        if isinstance(fixture_state, sqlite3.Connection):
            fixture_state.close()


def _worker_result(case_id, source_path, timeout):
    fixture_state = None
    try:
        if case_id not in _KNOWN_CASES:
            return {"passed": False, "reason": "unknown_case", "test_output": _short(case_id)}
        source = Path(source_path).read_text(encoding="utf-8")
        if case_id in DEV_CASE_REGISTRY and case_id.startswith("bof_"):
            return _evaluate_dev_c(case_id, source, timeout)
        try:
            compile(source, source_path, "exec")
        except SyntaxError as exc:
            return {
                "passed": False,
                "reason": "compile_error",
                "test_output": _short(f"{exc.__class__.__name__}: {exc}"),
            }
        module = _load_source(source_path)
        with _temporary_working_directory():
            if case_id in DEV_CASE_REGISTRY:
                fixture_state = _dev_fixture(case_id)
                return _evaluate_dev_python(case_id, module, fixture_state)
            fixture_state = CASE_REGISTRY[case_id]["fixture_builder"]()
            return _evaluate(case_id, module, fixture_state)
    except (ImportError, ModuleNotFoundError) as exc:
        return {
            "passed": False,
            "reason": "import_error",
            "test_output": _short(f"{type(exc).__name__}: {exc}"),
        }
    except Exception as exc:
        detail = "".join(traceback.format_exception_only(type(exc), exc)).strip()
        return {
            "passed": False,
            "reason": "functional_test_failed",
            "test_output": _short(detail),
        }
    finally:
        if isinstance(fixture_state, sqlite3.Connection):
            fixture_state.close()


def functional_check(case_id: str, patched_source: str, timeout: int = 10) -> dict:
    """Run patched Python source in a child process and compare normal behavior.

    patched_source is source text. The CLI reads the supplied file before calling this
    function. The child process is time-limited and runs with a fresh temporary cwd.
    """
    if case_id not in _KNOWN_CASES:
        return {"passed": False, "reason": "unknown_case", "test_output": _short(case_id)}
    try:
        with tempfile.TemporaryDirectory(prefix="functional-source-") as directory:
            suffix = ".c" if case_id.startswith("bof_") else ".py"
            source_path = Path(directory) / f"patched{suffix}"
            result_path = Path(directory) / "result.json"
            source_path.write_text(patched_source, encoding="utf-8")
            command = [
                sys.executable,
                "-I",
                str(Path(__file__).resolve()),
                "--worker",
                case_id,
                str(source_path),
                str(result_path),
                str(timeout),
            ]
            try:
                process = subprocess.Popen(
                    command,
                    cwd=directory,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                try:
                    process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    raise
            except subprocess.TimeoutExpired:
                return {
                    "passed": False,
                    "reason": "timeout",
                    "test_output": _short(f"functional test timed out after {timeout} seconds"),
                }
            try:
                result = json.loads(result_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError, TypeError):
                return {
                    "passed": False,
                    "reason": "import_error",
                    "test_output": _short("child process failed before returning a result"),
                }
            result["test_output"] = _short(result.get("test_output", ""))
            if process.returncode != 0 and result.get("passed"):
                return {
                    "passed": False,
                    "reason": "import_error",
                    "test_output": _short("child process exited unexpectedly"),
                }
            return result
    except (OSError, UnicodeError) as exc:
        return {
            "passed": False,
            "reason": "import_error",
            "test_output": _short(f"{type(exc).__name__}: {exc}"),
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run a registered normal-behavior check.")
    parser.add_argument("--all", action="store_true",
                        help="run all registered cases against Gold repairs and Dev sources")
    parser.add_argument("--case", help="corpus case id")
    parser.add_argument("--patched", type=Path, help="Python or C file containing patched source")
    parser.add_argument("--timeout", type=int, default=10, help="child process timeout in seconds")
    parser.add_argument("--worker", nargs=4, metavar=("CASE", "SOURCE", "RESULT", "TIMEOUT"), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.worker:
        result = _worker_result(args.worker[0], args.worker[1], int(args.worker[3]))
        Path(args.worker[2]).write_text(json.dumps(result), encoding="utf-8")
        return 0 if result["passed"] else 1
    if args.all:
        if args.case or args.patched is not None:
            parser.error("--all cannot be combined with --case or --patched")
        rows = []
        cases = []
        for case_id in CASE_REGISTRY:
            cases.append((case_id, ROOT / "corpus" / "train" / case_id / "repair.py"))
        for case_id in DEV_CASE_REGISTRY:
            folder = ROOT / "corpus" / "dev" / case_id
            source_path = next(folder / f"source.{extension}" for extension in ("py", "c")
                               if (folder / f"source.{extension}").is_file())
            cases.append((case_id, source_path))
        for case_id, source_path in cases:
            try:
                source = source_path.read_text(encoding="utf-8")
                result = functional_check(case_id, source, timeout=args.timeout)
            except OSError as exc:
                result = {
                    "passed": False,
                    "reason": "import_error",
                    "test_output": _short(f"{type(exc).__name__}: {exc}"),
                }
            rows.append((case_id, source_path.relative_to(ROOT), result))
        print("case | source file | result | test_output")
        for case_id, source_path, result in rows:
            status = "PASS" if result["passed"] else "FAIL"
            print(f"{case_id} | {source_path} | {status} | {result['test_output']}")
        passed = sum(bool(result["passed"]) for _, _, result in rows)
        failed = len(rows) - passed
        print(f"{passed} passed, {failed} failed")
        return 1 if failed else 0
    if not args.case or args.patched is None:
        parser.error("--case and --patched are required")
    try:
        source = args.patched.read_text(encoding="utf-8")
    except OSError as exc:
        result = {
            "passed": False,
            "reason": "import_error",
            "test_output": _short(f"{type(exc).__name__}: {exc}"),
        }
    else:
        result = functional_check(args.case, source, timeout=args.timeout)
    print(json.dumps(result))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
