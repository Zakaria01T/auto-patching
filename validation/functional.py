"""Step 2 for any uploaded file: does the patched file still behave like the original?

Two ways to find out, tried in this order:

1. Corpus file. If the upload is byte-for-byte one of our corpus sources (corpus/dev or the
   gold cases), P4's hand-written test for that case runs (runner.run_functional).
2. Any other file. A generated differential test: the original and the patched file are run
   on the same benign inputs and must behave the same. The inputs come from the function
   signatures (a name such as `username`, `path` or `len` picks the value) and, for SQL,
   from the tables and columns the function names. Python functions run in a child
   process; C functions are compiled into a small harness with gcc and AddressSanitizer.

A call only counts when it is informative: it must run cleanly on the original, do
something observable (a return value, printed text, a database or file change) and do the
same thing on two runs of the original. If no call qualifies, there is no usable test, and
the result says "no functional test available". The validation never passes on that: a
required step that cannot run fails (docs/job.md).

Limits: this is a weak oracle. It catches a patch that breaks normal behaviour on the
inputs it can guess. It cannot know what the function is meant to do. The code under test
runs in a timed child process with its own temporary directory: this is process isolation,
not a sandbox (docs/functional-checks.md). The API runs this module inside the Docker
sandbox (validation/sandbox.py); call it directly only on code you trust.
"""
import ast
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
WORKER = Path(__file__).with_name("_python_worker.py")
NO_TEST = "no functional test available"
RUN_SECONDS = 30            # one worker run, or one compile
CALL_SECONDS = 5            # one run of a compiled C harness
MAX_FUNCTIONS = 6
VARIANTS = 2
MAX_LISTED = 5              # calls named in the output
OUTPUT_LIMIT = 1500

DB_NAMES = {"conn", "connection", "db", "database", "cur", "cursor", "con"}
INT_NAMES = {"id", "uid", "n", "num", "number", "count", "limit", "offset", "size", "length", "len",
             "port", "age", "index", "idx", "year", "qty", "quantity", "amount", "max", "capacity"}
LENGTH_NAMES = {"len", "length", "size", "n", "count", "num", "max", "limit", "capacity", "bytes", "nbytes"}
DIR_NAMES = {"dir", "directory", "folder", "dirname", "dir_name"}
FILE_NAMES = {"path", "file", "filename", "fname", "filepath", "file_path", "log", "logfile", "log_file"}
HOST_NAMES = {"host", "hostname", "ip", "addr", "address"}
SEARCH_NAMES = {"pattern", "keyword", "needle", "regex"}
URL_NAMES = {"url", "link", "href", "uri"}
SQL_WORDS = {"select", "from", "where", "and", "or", "not", "null", "set", "values", "like", "in", "as",
             "count", "distinct", "by", "order", "group", "limit", "insert", "into", "update", "delete",
             "join", "on", "is", "asc", "desc", "all"}


# ---------------------------------------------------------------- corpus lookup

def _digest(data):
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


@functools.lru_cache(maxsize=1)
def _corpus_index():
    from training.functional_check import CASE_REGISTRY, DEV_CASE_REGISTRY   # P4's registries
    known = set(CASE_REGISTRY) | set(DEV_CASE_REGISTRY)
    index = {}
    for pattern in ("dev/*/source.*", "train/*/vulnerable.*"):
        for path in sorted((ROOT / "corpus").glob(pattern)):
            if path.parent.name in known and path.suffix in (".py", ".c"):
                index.setdefault(_digest(path.read_bytes()), path.parent.name)
    return index


def find_case(source):
    """The corpus case whose source is exactly this upload (bytes), or None."""
    try:
        return _corpus_index().get(_digest(source))
    except Exception:       # a missing corpus or registry just means there is no known case
        return None


# ---------------------------------------------------------------- entry point

def no_test(reason):
    return {"passed": False, "mode": "none", "output": f"{NO_TEST}: {reason}"}


def differential_check(original, patched, language, timeout=RUN_SECONDS):
    """Compare the patched file with the original on generated inputs.

    original, patched: paths of the two files. language: "python" or "c".
    Returns {"passed": bool, "mode": "generated" or "none", "output": str}. Mode "none" means no
    usable test could be built; the output then starts with "no functional test available".
    """
    try:
        old_text = Path(original).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return no_test("the original file is not readable UTF-8 text")
    try:
        new_text = Path(patched).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return {"passed": False, "mode": "generated",
                "output": "the patched file is not valid UTF-8, so the functional test could not run it"}
    if language == "python":
        result = _python_check(old_text, new_text, timeout)
    elif language == "c":
        result = _c_check(old_text, new_text, timeout)
    else:
        result = no_test(f"{language!r} files are not supported")
    result["output"] = result["output"][:OUTPUT_LIMIT]
    return result


def _verdict(labels, mismatches, kind):
    """Build the result from the labels of the usable calls and a list of mismatch texts."""
    if mismatches:
        lines = [f"functional test (generated inputs): the patched file behaves differently "
                 f"from the original in {len(mismatches)} of {len(labels)} call(s)"]
        lines += mismatches[:MAX_LISTED]
        return {"passed": False, "mode": "generated", "output": "\n".join(lines)}
    shown = ", ".join(labels[:MAX_LISTED]) + (", ..." if len(labels) > MAX_LISTED else "")
    return {"passed": True, "mode": "generated",
            "output": f"functional test (generated inputs): {len(labels)} {kind} call(s) behave like "
                      f"the original: {shown}"}


def _short(value, size=120):
    text = str(value).replace("\n", "\\n")
    return text if len(text) <= size else text[:size] + "..."


def _run_limited(argv, cwd, stdin=b"", timeout=CALL_SECONDS, env=None):
    """Run a process in its own session. Return (returncode, stdout, stderr, timed_out)."""
    if shutil.which("prlimit"):
        argv = ["prlimit", "--cpu=30", "--fsize=16777216", "--"] + list(argv)
    proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, start_new_session=True)
    try:
        out, err = proc.communicate(stdin, timeout=timeout)
        return proc.returncode, out, err, False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (PermissionError, ProcessLookupError):
            proc.kill()
        out, err = proc.communicate()
        return None, out, err, True


def _clean_env(home):
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": home, "LANG": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "0", "ASAN_OPTIONS": "detect_leaks=0"}


# ---------------------------------------------------------------- Python

def _positional(func):
    return func.args.posonlyargs + func.args.args


def _signature(func):
    args = func.args
    return ([a.arg for a in _positional(func)], [a.arg for a in args.kwonlyargs],
            args.vararg.arg if args.vararg else None, args.kwarg.arg if args.kwarg else None)


def _sql_schema(func):
    """Tables and columns named by the SQL strings in a function, or None if it has no SQL."""
    sql = " ".join(n.value for n in ast.walk(func) if isinstance(n, ast.Constant) and isinstance(n.value, str))
    if not re.search(r"\b(select|insert|update|delete)\b", sql, re.I) or re.search(r"create\s+table", sql, re.I):
        return None
    tables = re.findall(r"\b(?:from|into|update|join)\s+([A-Za-z_]\w*)", sql, re.I)
    columns = re.findall(r"\b([A-Za-z_]\w*)\s*(?:=|!=|<>|<=|>=|<|>)", sql)
    columns += re.findall(r"\b([A-Za-z_]\w*)\s+(?:like|in)\b", sql, re.I)
    for group in re.findall(r"\(([^()]*)\)\s*values", sql, re.I):
        columns += group.split(",")
    for group in re.findall(r"\bselect\s+(.*?)\s+from\b", sql, re.I | re.S):
        columns += group.split(",")
    for group in re.findall(r"\b(?:order|group)\s+by\s+([\w, ]+)", sql, re.I):
        columns += group.split(",")
    clean = []
    for column in (c.strip() for c in columns):
        if re.fullmatch(r"[A-Za-z_]\w*", column) and column.lower() not in SQL_WORDS and column not in clean:
            clean.append(column)
    tables = [t for t in dict.fromkeys(tables) if t.lower() not in SQL_WORDS]
    if not tables:
        return None
    return {"tables": tables, "columns": clean or ["id"]}


def _merge_schema(first, second):
    """The tables and columns of two functions together, so one database serves both."""
    if not first or not second:
        return first or second
    return {key: list(dict.fromkeys(first[key] + second[key])) for key in ("tables", "columns")}


def _py_value(name, annotation, variant, shift=0):
    """One generated argument as {"kind": ..., "value": ...} (JSON-safe), or the database.

    variants 0 and 1 are two different benign values. Variants 2 and 3 only differ for a
    parameter whose name suggests a number but has no type: they pass the number as text.
    shift moves a plain text parameter to the next sample value, so that two such
    parameters get different values (a patch that swaps them is then caught).
    """
    lowered, which = name.lower(), variant % 2
    note = ast.unparse(annotation) if annotation is not None else ""
    if lowered in DB_NAMES or "Connection" in note or "Cursor" in note:
        return {"kind": "db"}
    if note == "int":
        return {"kind": "int", "value": [1, 3][which]}
    if note == "" and _number_like(lowered):
        return ({"kind": "int", "value": [1, 3][which]} if variant < 2
                else {"kind": "str", "value": str([1, 3][which])})
    if note == "float":
        return {"kind": "float", "value": [1.5, 2.5][which]}
    if note == "bool":
        return {"kind": "bool", "value": [True, False][which]}
    if note.lower().startswith("list"):
        return {"kind": "list", "value": [["alpha", "beta"], ["gamma"]][which]}
    if note.lower().startswith("dict"):
        return {"kind": "dict", "value": {"key": "value"}}
    if lowered in DIR_NAMES:
        return {"kind": "str", "value": "docs"}
    if lowered in FILE_NAMES:
        return {"kind": "str", "value": ["notes.txt", "app.log"][which]}
    if lowered in HOST_NAMES:
        return {"kind": "str", "value": ["127.0.0.1", "localhost"][which]}
    if lowered in SEARCH_NAMES:
        return {"kind": "str", "value": ["ERROR", "INFO"][which]}
    if lowered in URL_NAMES:
        return {"kind": "str", "value": "https://example.com/page"}
    return {"kind": "str", "value": ["alice", "Bob Smith", "carol"][(which + shift) % 3]}


def _number_like(lowered):
    return lowered in INT_NAMES or lowered.endswith(("_id", "_count"))


def _label(name, args, kwargs):
    show = lambda a: "<db>" if a["kind"] == "db" else repr(a["value"])
    parts = [show(a) for a in args] + [f"{k}={show(v)}" for k, v in kwargs.items()]
    return f"{name}({', '.join(parts)})"


def _py_calls(func):
    """The generated calls for one function: benign arguments, in several variants."""
    positional = _positional(func)
    defaults = [None] * (len(positional) - len(func.args.defaults)) + list(func.args.defaults)
    required = [a for a, default in zip(positional, defaults) if default is None]
    required_kw = [a for a, default in zip(func.args.kwonlyargs, func.args.kw_defaults) if default is None]
    ambiguous = any(a.annotation is None and _number_like(a.arg.lower()) for a in required + required_kw)
    plans = [(0, False), (1, False)]
    if ambiguous:
        plans += [(2, False), (3, False)]
    if sum(_py_value(a.arg, a.annotation, 0).get("value") == "alice" for a in required + required_kw) >= 2:
        plans += [(0, True), (1, True)]          # two plain text parameters: give them different values
    calls = []
    for variant, spread in plans:
        args = [_py_value(a.arg, a.annotation, variant, i if spread else 0) for i, a in enumerate(required)]
        kwargs = {a.arg: _py_value(a.arg, a.annotation, variant, len(required) + i if spread else 0)
                  for i, a in enumerate(required_kw)}
        calls.append({"function": func.name, "args": args, "kwargs": kwargs,
                      "label": _label(func.name, args, kwargs)})
    return calls


def _run_worker(source_path, calls, schema, timeout):
    """Run the Python worker on one file. Return (result dict, None) or (None, problem text)."""
    with tempfile.TemporaryDirectory(prefix="functional-diff-") as tmp:
        spec, out = Path(tmp) / "spec.json", Path(tmp) / "result.json"
        spec.write_text(json.dumps({"source": str(source_path), "calls": calls, "schema": schema}),
                        encoding="utf-8")
        returncode, _, err, timed_out = _run_limited(
            [sys.executable, "-I", str(WORKER), str(spec), str(out)], cwd=tmp, timeout=timeout,
            env=_clean_env(tmp))
        if timed_out:
            return None, f"it did not finish within {timeout} seconds"
        if not out.exists():
            return None, f"the test process died (exit {returncode}): {err.decode('utf-8', 'replace')[-200:]}"
        return json.loads(out.read_text(encoding="utf-8")), None


_FIELD_WORDS = (("error", "raised"), ("returned", "returned"), ("stdout", "printed"),
                ("db", "database"), ("files", "files"),
                ("files_shape", "file names and sizes"))


_EMPTY = (None, "None", "[]", "()", "{}", "''", '""')


def _observable(outcome):
    """Did the call do something a test can see: return a value, print, change data?"""
    return bool(outcome["returned"] not in _EMPTY or outcome["stdout"] or outcome["changed"])


def _stable_fields(a, b):
    """The result fields to compare, from two runs of the original. None if it is not repeatable.

    Output that differs run to run is left out. A file whose bytes change every run (an
    archive with a time stamp) is compared by name and size instead.
    """
    fields = {"error", "returned", "stdout", "db"}
    if any(a[k] != b[k] for k in fields):
        return None
    if a["files"] == b["files"]:
        fields.add("files")
    elif a["files_shape"] == b["files_shape"]:
        fields.add("files_shape")
    else:
        return None
    return fields


def _python_check(old_text, new_text, timeout):
    try:
        old_tree = ast.parse(old_text)
    except SyntaxError:
        return no_test("the original file is not valid Python")
    try:
        new_tree = ast.parse(new_text)
    except SyntaxError as exc:
        return {"passed": False, "mode": "generated",
                "output": f"functional test (generated inputs): the patched file does not compile: "
                          f"line {exc.lineno}: {exc.msg}"}
    old_funcs = {n.name: n for n in old_tree.body if isinstance(n, ast.FunctionDef)}
    new_funcs = {n.name: n for n in new_tree.body if isinstance(n, ast.FunctionDef)}
    if not old_funcs:
        return no_test("the file defines no top-level function to call")

    for name, func in old_funcs.items():
        if name not in new_funcs:
            return {"passed": False, "mode": "generated",
                    "output": f"functional test (generated inputs): the patch removed or renamed {name}()"}
        if _signature(func) != _signature(new_funcs[name]):
            return {"passed": False, "mode": "generated",
                    "output": f"functional test (generated inputs): the patch changed the parameters of "
                              f"{name}() from {_signature(func)[0]} to {_signature(new_funcs[name])[0]}"}

    changed = [n for n in old_funcs if ast.dump(old_funcs[n]) != ast.dump(new_funcs[n])]
    targets = (changed or list(old_funcs))[:MAX_FUNCTIONS]
    schema, calls = None, []
    for name in targets:
        calls += _py_calls(old_funcs[name])
        schema = _merge_schema(schema, _sql_schema(old_funcs[name]))

    with tempfile.TemporaryDirectory(prefix="functional-src-") as tmp:
        old_path, new_path = Path(tmp) / "original_upload.py", Path(tmp) / "patched_upload.py"
        old_path.write_text(old_text, encoding="utf-8")
        new_path.write_text(new_text, encoding="utf-8")
        runs = []
        for path in (old_path, old_path, new_path):    # the original twice: is it deterministic?
            data, problem = _run_worker(path, calls, schema, timeout)
            if problem:
                if path is new_path:
                    return {"passed": False, "mode": "generated",
                            "output": f"functional test (generated inputs): the patched file failed: {problem}"}
                return no_test(f"the original file could not be run: {problem}")
            runs.append(data)
    first, second, patched = runs
    if first["import_error"]:
        return no_test(f"the original file cannot be imported ({first['import_error']})")
    if patched["import_error"]:
        return {"passed": False, "mode": "generated",
                "output": f"functional test (generated inputs): the patched file cannot be imported "
                          f"({patched['import_error']})"}

    usable, mismatches = [], []
    for call, a, b, c in zip(calls, first["results"], second["results"], patched["results"]):
        fields = _stable_fields(a, b)
        if fields is None or a["error"] is not None or not _observable(a):
            continue
        usable.append(call["label"])
        differences = [f"    {word}: original {_short(a[key])}, patched {_short(c[key])}"
                       for key, word in _FIELD_WORDS if key in fields and a[key] != c[key]]
        if differences:
            mismatches.append("  " + call["label"] + "\n" + "\n".join(differences))
    if not usable:
        return no_test("no generated call ran cleanly on the original and did something observable. "
                       "Give this upload a hand-written test (training/functional_check.py)")
    return _verdict(usable, mismatches, "Python")


# ---------------------------------------------------------------- C

_FUNC_HEADER = re.compile(r"^(?P<ret>[\w\s\*]+?)\b(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^()]*)\)$", re.S)
_QUALIFIERS = {"static", "inline", "extern", "const", "volatile", "register", "restrict", "__inline"}
_INT_WORDS = {"int", "long", "short", "unsigned", "signed", "size_t", "ssize_t", "char",
              "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t", "int64_t"}


def _skip_literal(text, i):
    quote, i = text[i], i + 1
    while i < len(text) and text[i] != quote:
        i += 2 if text[i] == "\\" else 1
    return i + 1


def _strip_comments(source):
    out, i = [], 0
    while i < len(source):
        if source.startswith("//", i):
            j = source.find("\n", i)
            i = len(source) if j < 0 else j
        elif source.startswith("/*", i):
            j = source.find("*/", i + 2)
            i = len(source) if j < 0 else j + 2
            out.append(" ")
        elif source[i] in "\"'":
            j = _skip_literal(source, i)
            out.append(source[i:j])
            i = j
        else:
            out.append(source[i])
            i += 1
    return re.sub(r"(?m)^[ \t]*#.*$", "", "".join(out))


def _match_brace(text, start):
    depth, i = 0, start
    while i < len(text):
        if text[i] in "\"'":
            i = _skip_literal(text, i)
            continue
        depth += text[i] == "{"
        depth -= text[i] == "}"
        if depth == 0:
            return i
        i += 1
    return len(text) - 1


def _c_functions(source):
    """Map function name -> {"ret", "params", "text"} for the function definitions in a C file."""
    clean, found = _strip_comments(source), {}
    i = start = 0
    while i < len(clean):
        char = clean[i]
        if char in "\"'":
            i = _skip_literal(clean, i)
        elif char == ";":
            i += 1
            start = i
        elif char == "{":
            end = _match_brace(clean, i)
            header = " ".join(clean[start:i].split())
            match = _FUNC_HEADER.match(header)
            if match and not header.startswith(("typedef", "struct", "union", "enum")):
                found[match["name"]] = {"ret": match["ret"], "params": match["params"],
                                        "text": header + " " + " ".join(clean[i:end + 1].split())}
            i = start = end + 1
        else:
            i += 1
    return found


def _c_words(type_text):
    return [w for w in type_text.replace("*", " * ").split() if w not in _QUALIFIERS]


def _c_return_kind(ret):
    words = _c_words(ret)
    if words == ["void"]:
        return "void"
    if words == ["char", "*"]:
        return "string"
    if "*" not in words and words and all(w in _INT_WORDS for w in words):
        return "int"
    return "other"


def _c_params(params):
    """List of (name, "string" or "int") or None if a parameter type is not supported."""
    text = params.strip()
    if text in ("", "void"):
        return []
    result = []
    for part in text.split(","):
        match = re.match(r"^(.*?)([A-Za-z_]\w*)\s*(\[\s*\])?$", part.strip())
        if not match or not match[1].strip():
            return None
        words = _c_words(match[1] + ("*" if match[3] else ""))
        if words == ["char", "*"]:
            result.append((match[2], "string"))
        elif "*" not in words and words and "char" not in words and all(w in _INT_WORDS for w in words):
            result.append((match[2], "int"))
        else:
            return None
    return result


def _c_value(name, kind, variant, first_string, shift=0):
    lowered = name.lower()
    if kind == "int":
        if lowered in LENGTH_NAMES:
            return len(first_string) if first_string else 5
        return [1, 3][variant]
    if lowered in FILE_NAMES:
        return ["notes.txt", "app.log"][variant]
    if lowered in HOST_NAMES:
        return ["127.0.0.1", "localhost"][variant]
    if lowered in SEARCH_NAMES:
        return ["ERROR", "INFO"][variant]
    return ["Alice", "Bob Smith", "Carol"][(variant + shift) % 3]


def _c_literal(value):
    return json.dumps(value) if isinstance(value, str) else str(value)


def _c_statement(name, kind, args):
    call = f"{name}({', '.join(_c_literal(a) for a in args)})"
    if kind == "void":
        return f"{call};"
    if kind == "int":
        return f'printf("ret=%ld\\n", (long){call});'
    if kind == "string":
        return f'{{ const char *r = (const char *){call}; printf("ret=%s\\n", r ? r : "(null)"); }}'
    return f"(void){call};"


def _c_calls(funcs, targets):
    """Generated harness calls: list of dicts with label and statement."""
    calls = []
    for name in targets:
        info = funcs[name]
        params = _c_params(info["params"])
        if params is None:
            continue
        kind = _c_return_kind(info["ret"])
        plain = [n for n, t in params if t == "string" and n.lower() not in FILE_NAMES | HOST_NAMES | SEARCH_NAMES]
        plans = [(0, False), (1, False)] + ([(0, True), (1, True)] if len(plain) >= 2 else [])
        for variant, spread in plans:
            args, first = [], None
            for index, (pname, ptype) in enumerate(params):
                value = _c_value(pname, ptype, variant, first, index if spread else 0)
                first = first or (value if ptype == "string" else None)
                args.append(value)
            calls.append({"label": f"{name}({', '.join(_c_literal(a) for a in args)})",
                          "statement": _c_statement(name, kind, args)})
    return calls


def _harness(source, calls):
    cases = "\n".join(f"    case {n}: {c['statement']} break;" for n, c in enumerate(calls))
    return (source + "\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#undef main\n"
            "int main(int argc, char **argv) {\n"
            "    int which = argc > 1 ? atoi(argv[1]) : 0;\n"
            f"    switch (which) {{\n{cases}\n    default: break;\n    }}\n"
            "    fflush(stdout);\n    return 0;\n}\n")


def _compile(source, folder, name):
    """Compile source to folder/name. Return (exe path or None, compiler log)."""
    if not shutil.which("gcc"):
        return None, "gcc is not installed"
    src = Path(folder) / f"{name}.c"
    src.write_text(source, encoding="utf-8")
    exe = Path(folder) / name
    log = ""
    for flags in (["-fsanitize=address"], []):
        code, out, err, timed_out = _run_limited(
            ["gcc", "-std=gnu11", "-w", "-g", "-O0", *flags, "-o", str(exe), str(src), "-lm"],
            cwd=folder, timeout=RUN_SECONDS, env=_clean_env(str(folder)))
        log = (out + err).decode("utf-8", "replace").strip()
        if timed_out:
            return None, "the compiler timed out"
        if code == 0:
            return exe, log
        if not flags or not ("sanitize" in log or "asan" in log.lower()):
            break
    return None, log


def _c_outcome(exe, argv, stdin, folder):
    work = Path(tempfile.mkdtemp(prefix="run-", dir=folder))
    (work / "docs").mkdir()
    (work / "docs" / "readme.md").write_text("readme\n")
    (work / "notes.txt").write_text("alpha\nbeta\n")
    (work / "app.log").write_text("INFO started\nERROR disk full\n")
    code, out, err, timed_out = _run_limited([str(exe), *argv], cwd=work, stdin=stdin,
                                             timeout=CALL_SECONDS, env=_clean_env(str(work)))
    shutil.rmtree(work, ignore_errors=True)
    return {"exit": "timeout" if timed_out else code, "stdout": out.decode("utf-8", "replace")[:3000],
            "crash": b"AddressSanitizer" in err}


def _c_check(old_text, new_text, timeout):
    old_funcs, new_funcs = _c_functions(old_text), _c_functions(new_text)
    if not old_funcs:
        return no_test("the file defines no function to call")
    for name, info in old_funcs.items():
        other = new_funcs.get(name)
        if other is None:
            return {"passed": False, "mode": "generated",
                    "output": f"functional test (generated inputs): the patch removed or renamed {name}()"}
        if _c_params(info["params"]) != _c_params(other["params"]) or \
                _c_words(info["ret"]) != _c_words(other["ret"]):
            return {"passed": False, "mode": "generated",
                    "output": f"functional test (generated inputs): the patch changed the signature "
                              f"of {name}()"}
    has_main = "main" in old_funcs
    others = [n for n in old_funcs if n != "main"]
    changed = [n for n in others if old_funcs[n]["text"] != new_funcs[n]["text"]]
    targets = (changed or others)[:MAX_FUNCTIONS]
    calls = _c_calls(old_funcs, targets)
    if calls:
        # Call the functions directly. A program's own main() is renamed so the harness can have one.
        for number, call in enumerate(calls):
            call.update(argv=[str(number)], stdin=b"hello\n")
        rename = "#define main upload_original_main\n" if has_main else ""
        build = lambda text: _harness(rename + text, calls)
    elif has_main:
        # No function can be called on its own: run the whole program with and without an argument.
        runs = [("no arguments", [], b"hello\n"), ("argument 'Alice'", ["Alice"], b"Alice\n")]
        calls = [{"label": label, "argv": argv, "stdin": stdin} for label, argv, stdin in runs]
        build = lambda text: text
    else:
        return no_test("none of the functions takes only strings and numbers, so no call can be generated")

    with tempfile.TemporaryDirectory(prefix="functional-c-") as folder:
        old_exe, log = _compile(build(old_text), folder, "original_upload")
        if old_exe is None:
            return no_test(f"the original file does not compile ({_short(log, 200)})")
        new_exe, log = _compile(build(new_text), folder, "patched_upload")
        if new_exe is None:
            return {"passed": False, "mode": "generated",
                    "output": f"functional test (generated inputs): the patched file does not compile:\n"
                              f"{log[:800]}"}
        usable, mismatches = [], []
        for call in calls:
            a = _c_outcome(old_exe, call["argv"], call["stdin"], folder)
            b = _c_outcome(old_exe, call["argv"], call["stdin"], folder)
            if not (a == b and a["exit"] == 0 and not a["crash"] and a["stdout"].strip()):
                continue
            usable.append(call["label"])
            c = _c_outcome(new_exe, call["argv"], call["stdin"], folder)
            if a != c:
                describe = lambda o: (f"exit {o['exit']}{' (memory error)' if o['crash'] else ''}, "
                                      f"printed '{_short(o['stdout'])}'")
                mismatches.append(f"  {call['label']}\n    original: {describe(a)}\n    patched:  {describe(c)}")
    if not usable:
        return no_test("no generated call ran cleanly on the original and printed something. "
                       "Give this upload a hand-written test (training/functional_check.py)")
    return _verdict(usable, mismatches, "C")
