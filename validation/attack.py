"""Step 4, the attack test: does the patch block attacks that work on the original?

Nobody writes an attack for each upload. The payloads are a small library per class of
vulnerability (validation/payloads.json), and the case decides which ones count:

1. The class comes from the CWE the patch was meant to fix (CWE-78 command injection,
   CWE-89 SQL injection, CWE-79 XSS, CWE-120 buffer overflow in C).
2. The injection points come from the same generated calls as the functional test
   (validation/functional.py): one normal call per changed function, then one parameter
   at a time is replaced by each payload. For C, the payloads are long strings whose
   lengths come from the function's own `char buf[N]` declarations, given as arguments
   and on stdin.
3. Control run: every attack runs on the ORIGINAL file, twice. An attack is "demonstrated"
   only if a fixed oracle fires both times:
     command injection  the marker file is created
     SQL injection      the secret of a hidden table comes out, or the call reads or
                        changes more rows than the same call with a harmless value
     XSS                the HTML, once parsed, runs the marker (script, on*, javascript:)
     buffer overflow    AddressSanitizer reports a memory error (or a signal kills it)
   Payloads that do not fit the case never fire, and are dropped.
4. The demonstrated attacks run on the PATCHED file. Every one must be blocked.

The result is one of three:
  passed      at least one attack was demonstrated, and the patch blocks all of them
  failed      an attack that works on the original still works on the patch (a bypass)
  not_tested  no attack could be demonstrated on the original, or the test could not run.
              This never counts as a pass.

A pass means "the demonstrated attacks are blocked", not "the code is secure": the
library is finite, only one parameter changes at a time, and code the generator cannot
call is not tested. The upload's code runs here, so the API runs this module inside the
Docker sandbox (validation/sandbox.py), like the functional test.
"""
import ast
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import sys
import tempfile
import uuid

# Inside the sandbox, sandbox_entry.py loads functional.py by path (the validation package
# also imports the scanners, which the container does not have) and registers it here.
functional = sys.modules.get("validation_functional")
if functional is None:
    from validation import functional

LIBRARY = Path(__file__).with_name("payloads.json")
RUN_SECONDS = 120            # one worker run on one file (all the attack calls)
MAX_CALLS = 160              # attack calls on one file
MAX_LISTED = 5
OUTPUT_LIMIT = 2000
SAFE_VALUE = "autopatchsafe"  # the harmless value of the SQL reference call
SEEDED_NAMES = ("alice", "Bob Smith", "carol")   # rows of the generated database (_python_worker.NAMES)
CANARY_TABLE = "autopatch_canary"


def load_library(path=LIBRARY):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {name: entry for name, entry in data.items() if not name.startswith("_")}


def classes_for(cwes, language, library=None):
    """The library classes that test these CWEs in this language, in library order."""
    library = library or load_library()
    wanted = set(cwes or ())
    return [name for name, entry in library.items()
            if entry["language"] == language and wanted & set(entry["cwes"])]


def result(status, output, demonstrated=0, bypasses=0, classes=()):
    return {"status": status, "passed": status == "passed", "mode": "generated",
            "output": output[:OUTPUT_LIMIT], "demonstrated": demonstrated, "bypasses": bypasses,
            "classes": list(classes)}


def not_tested(reason, classes=()):
    return result("not_tested", f"attack test: not tested: {reason}", classes=classes)


def attack_check(original, patched, language, cwes, timeout=RUN_SECONDS, library=None):
    """Run the attack test. original, patched: paths of the two files. cwes: the target CWEs.

    Returns {"status": "passed" | "failed" | "not_tested", "passed": bool, "mode": "generated",
    "output": str, "demonstrated": int, "bypasses": int, "classes": [str]}.
    """
    library = library or load_library()
    classes = classes_for(cwes, language, library)
    if not classes:
        return not_tested(f"the attack library has no payloads for {', '.join(cwes or ['this finding'])} "
                          f"in {language}")
    try:
        old_text = Path(original).read_text(encoding="utf-8")
        new_text = Path(patched).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return not_tested("a file is not readable UTF-8 text", classes)
    marker = "autopatch" + uuid.uuid4().hex[:10]
    if language == "python":
        return _python_attack(old_text, new_text, classes, library, marker, timeout)
    if language == "c":
        return _c_attack(old_text, new_text, classes, library, timeout)
    return not_tested(f"{language!r} files are not supported", classes)


# ---------------------------------------------------------------- verdict

def _verdict(attacks, fired_old, fired_old_again, fired_new, classes, library, tried_on):
    """attacks: list of {"cls", "label", "effect"}; fired_*: one bool per attack."""
    demonstrated = [i for i, a in enumerate(attacks) if fired_old[i] and fired_old_again[i]]
    titles = ", ".join(library[c]["title"] for c in classes)
    if not demonstrated:
        return not_tested(f"none of the {len(attacks)} {titles} payload(s) tried on {tried_on} worked "
                          f"on the original file, so the test cannot tell whether the patch blocks anything",
                          classes)
    bypasses = [i for i in demonstrated if fired_new[i]]
    by_class = {}
    for i in demonstrated:
        by_class.setdefault(attacks[i]["cls"], [0, 0])[0] += 1
        by_class[attacks[i]["cls"]][1] += i in bypasses
    counts = "; ".join(f"{library[c]['title']}: {n - b} of {n} blocked" for c, (n, b) in by_class.items())
    if bypasses:
        lines = [f"attack test: failed: {len(bypasses)} of {len(demonstrated)} attack(s) that work on the "
                 f"original still work on the patched file ({counts})"]
        lines += [f"  bypass: {attacks[i]['label']} {attacks[i]['effect']}" for i in bypasses[:MAX_LISTED]]
        if len(bypasses) > MAX_LISTED:
            lines.append(f"  ... and {len(bypasses) - MAX_LISTED} more")
        return result("failed", "\n".join(lines), len(demonstrated), len(bypasses), classes)
    lines = [f"attack test: passed: the patch blocks all {len(demonstrated)} attack(s) that work on the "
             f"original ({counts})"]
    lines += [f"  blocked: {attacks[i]['label']}" for i in demonstrated[:MAX_LISTED]]
    if len(demonstrated) > MAX_LISTED:
        lines.append(f"  ... and {len(demonstrated) - MAX_LISTED} more")
    lines.append(f"  tried {len(attacks)} payload(s) on {tried_on}. This shows these attacks are blocked, "
                 f"not that the code is secure.")
    return result("passed", "\n".join(lines), len(demonstrated), 0, classes)


# ---------------------------------------------------------------- Python oracles

class _HtmlScan(HTMLParser):
    """Finds markup that would run the marker in a browser."""
    RCDATA = ("title", "textarea")
    URL_ATTRS = ("href", "src", "action", "formaction", "data", "xlink:href")

    def __init__(self, marker):
        super().__init__(convert_charrefs=True)
        self.marker, self.hits, self.in_rcdata, self.in_script = marker, [], None, False

    def handle_starttag(self, tag, attrs):
        if self.in_rcdata:
            return                    # inside <title> or <textarea> a tag is only text
        if tag in self.RCDATA:
            self.in_rcdata = tag
        if tag == "script":
            self.in_script = True
        for name, value in attrs:
            value = value or ""
            if self.marker not in value:
                continue
            if name.startswith("on"):
                self.hits.append(f"an {name} attribute on <{tag}>")
            elif name in self.URL_ATTRS and value.strip().lower().startswith("javascript:"):
                self.hits.append(f"a javascript: link in {name}")

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag == "script":
            self.in_script = False

    def handle_endtag(self, tag):
        if self.in_rcdata == tag:
            self.in_rcdata = None
        if tag == "script":
            self.in_script = False

    def handle_data(self, data):
        if self.in_script and self.marker in data and not self.in_rcdata:
            self.hits.append("a <script> element")


def html_runs_marker(text, marker):
    """What in this HTML would run the marker, or None."""
    if not text or marker not in text:
        return None
    scan = _HtmlScan(marker)
    try:
        scan.feed(text)
        scan.close()
    except Exception:
        return None
    return scan.hits[0] if scan.hits else None


def _db_rows(dump):
    return {line for line in dump.splitlines() if line.startswith("INSERT INTO") and CANARY_TABLE not in line}


def _rows_changed(outcome):
    return len(_db_rows(outcome.get("db_before") or "") ^ _db_rows(outcome.get("db") or ""))


def _names_seen(outcome):
    text = (outcome.get("returned") or "") + (outcome.get("stdout") or "")
    return sum(name in text for name in SEEDED_NAMES)


def _fired(attack, outcome, reference, marker, secret):
    """Did this attack work in this run? reference: the SQL call with a harmless value."""
    cls = attack["cls"]
    if cls == "command_injection":
        return marker in (outcome.get("files") or {})
    if cls == "xss":
        hit = html_runs_marker(outcome.get("returned_text"), marker) or \
            html_runs_marker(outcome.get("stdout"), marker)
        return hit is not None
    if cls == "sql_injection":
        visible = (outcome.get("returned") or "") + (outcome.get("stdout") or "")
        if secret in visible or any(secret in row for row in _db_rows(outcome.get("db") or "")):
            return True
        if reference is None:
            return False
        return (_names_seen(outcome) > _names_seen(reference)
                or _rows_changed(outcome) > _rows_changed(reference))
    return False


EFFECTS = {"command_injection": "still creates the marker file",
           "sql_injection": "still leaks the hidden table or reaches extra rows",
           "xss": "still returns HTML that runs the marker"}


# ---------------------------------------------------------------- Python

def _py_attacks(func, classes, library, marker):
    """The attack calls for one function, and the SQL reference calls they compare with."""
    base = functional._py_calls(func)[0]
    slots = [("args", i, v) for i, v in enumerate(base["args"])]
    slots += [("kwargs", k, v) for k, v in base["kwargs"].items()]
    has_db = any(v["kind"] == "db" for _, _, v in slots)
    names = [a.arg for a in functional._positional(func)] + list(base["kwargs"])
    calls, attacks = [], []
    for where, key, value in slots:
        if value["kind"] not in ("str", "int"):
            continue
        param = names[key] if where == "args" else key
        reference = None
        for cls in classes:
            if cls == "sql_injection":
                if not has_db:
                    continue
                if reference is None:
                    safe = {"kind": "str", "value": SAFE_VALUE} if value["kind"] == "str" else value
                    calls.append(_replace(base, where, key, safe, func.name))
                    reference = len(calls) - 1
            for payload in library[cls]["payloads"]:
                text = payload.replace("{marker}", marker)
                calls.append(_replace(base, where, key, {"kind": "str", "value": text}, func.name))
                attacks.append({"cls": cls, "call": len(calls) - 1,
                                "reference": reference if cls == "sql_injection" else None,
                                "label": f"{library[cls]['title']}: {func.name}({param}={text!r})",
                                "effect": EFFECTS[cls]})
    return calls, attacks


def _replace(base, where, key, value, name):
    args, kwargs = list(base["args"]), dict(base["kwargs"])
    if where == "args":
        args[key] = value
    else:
        kwargs[key] = value
    return {"function": name, "args": args, "kwargs": kwargs, "label": functional._label(name, args, kwargs)}


def _python_attack(old_text, new_text, classes, library, marker, timeout):
    try:
        old_tree, new_tree = ast.parse(old_text), ast.parse(new_text)
    except SyntaxError:
        return not_tested("a file is not valid Python", classes)
    old_funcs = {n.name: n for n in old_tree.body if isinstance(n, ast.FunctionDef)}
    new_funcs = {n.name: n for n in new_tree.body if isinstance(n, ast.FunctionDef)}
    if not old_funcs:
        return not_tested("the file defines no top-level function to call", classes)
    changed = [n for n in old_funcs if n in new_funcs and ast.dump(old_funcs[n]) != ast.dump(new_funcs[n])]
    targets = (changed or [n for n in old_funcs if n in new_funcs])[:functional.MAX_FUNCTIONS]

    calls, attacks, schema = [], [], None
    for name in targets:
        more_calls, more_attacks = _py_attacks(old_funcs[name], classes, library, marker)
        for attack in more_attacks:
            attack["call"] += len(calls)
            if attack["reference"] is not None:
                attack["reference"] += len(calls)
        calls += more_calls
        attacks += more_attacks
        schema = functional._merge_schema(schema, functional._sql_schema(old_funcs[name]))
    if not attacks:
        return not_tested(f"no parameter of {', '.join(n + '()' for n in targets)} takes text the "
                          f"payloads could go into", classes)
    if len(calls) > MAX_CALLS:
        attacks = [a for a in attacks if a["call"] < MAX_CALLS and (a["reference"] or 0) < MAX_CALLS]
        calls = calls[:MAX_CALLS]
    secret = "autopatchsecret" + marker[-10:]
    if schema is not None:
        schema = dict(schema, canary=secret)
    tried_on = ", ".join(n + "()" for n in targets)

    with tempfile.TemporaryDirectory(prefix="attack-src-") as tmp:
        old_path, new_path = Path(tmp) / "original_upload.py", Path(tmp) / "patched_upload.py"
        old_path.write_text(old_text, encoding="utf-8")
        new_path.write_text(new_text, encoding="utf-8")
        runs = []
        for path in (old_path, old_path, new_path):
            data, problem = functional._run_worker(path, calls, schema, timeout)
            which = "patched" if path is new_path else "original"
            if problem:
                return not_tested(f"the {which} file could not be run with the attack inputs: {problem}", classes)
            if data["import_error"]:
                return not_tested(f"the {which} file cannot be imported ({data['import_error']})", classes)
            runs.append(data["results"])

    fired = []
    for results in runs:
        fired.append([_fired(a, results[a["call"]],
                             results[a["reference"]] if a["reference"] is not None else None, marker, secret)
                      for a in attacks])
    return _verdict(attacks, *fired, classes, library, tried_on)


# ---------------------------------------------------------------- C

def _buffer_sizes(text):
    return sorted({int(n) for n in re.findall(r"\bchar\s+[A-Za-z_]\w*\s*\[\s*(\d+)\s*\]", text) if int(n) > 0})


def _c_lengths(entry, sizes):
    lengths = set(entry["lengths"])
    for size in sizes:
        lengths |= {size * m for m in entry["multipliers"]} | {size + e for e in entry["extra"]}
    return sorted(n for n in lengths if 0 < n <= 4096)


def _c_attacks(funcs, targets, entry):
    """Harness calls for the buffer overflow attacks: long strings as arguments and on stdin."""
    calls = []
    for name in targets:
        info = funcs[name]
        params = functional._c_params(info["params"])
        if params is None:
            continue
        kind = functional._c_return_kind(info["ret"])
        lengths = _c_lengths(entry, _buffer_sizes(info["text"]))
        strings = [i for i, (_, ptype) in enumerate(params) if ptype == "string"]
        for index in strings:
            for length in lengths:
                args, first = [], None
                for i, (pname, ptype) in enumerate(params):
                    value = "A" * length if i == index else functional._c_value(pname, ptype, 0, first)
                    first = first or (value if ptype == "string" else None)
                    args.append(value)
                calls.append({"label": f"buffer overflow: {name}({params[index][0]}=<{length} x 'A'>)",
                              "statement": functional._c_statement(name, kind, args), "stdin": b"hello\n"})
        args, first = [], None
        for pname, ptype in params:
            value = functional._c_value(pname, ptype, 0, first)
            first = first or (value if ptype == "string" else None)
            args.append(value)
        for length in lengths:
            calls.append({"label": f"buffer overflow: {name}(...) with {length} x 'A' on stdin",
                          "statement": functional._c_statement(name, kind, args), "stdin": b"A" * length + b"\n"})
    return calls


def _c_attack(old_text, new_text, classes, library, timeout):
    entry = library["buffer_overflow"]
    old_funcs, new_funcs = functional._c_functions(old_text), functional._c_functions(new_text)
    others = [n for n in old_funcs if n != "main" and n in new_funcs]
    if not others:
        return not_tested("the file defines no function the test can call", classes)
    changed = [n for n in others if old_funcs[n]["text"] != new_funcs[n]["text"]]
    targets = (changed or others)[:functional.MAX_FUNCTIONS]
    calls = _c_attacks(old_funcs, targets, entry)[:MAX_CALLS]
    if not calls:
        return not_tested(f"none of {', '.join(n + '()' for n in targets)} takes only strings and numbers, "
                          f"so no attack call can be generated", classes)
    for number, call in enumerate(calls):
        call["argv"] = [str(number)]
    rename = "#define main upload_original_main\n" if "main" in old_funcs else ""
    attacks = [{"cls": "buffer_overflow", "label": c["label"],
                "effect": "still causes a memory error"} for c in calls]
    tried_on = ", ".join(n + "()" for n in targets)

    with tempfile.TemporaryDirectory(prefix="attack-c-") as folder:
        old_exe, log = functional._compile(functional._harness(rename + old_text, calls), folder, "original_upload")
        if old_exe is None:
            return not_tested(f"the original file does not compile ({functional._short(log, 200)})", classes)
        new_exe, log = functional._compile(functional._harness(rename + new_text, calls), folder, "patched_upload")
        if new_exe is None:
            return not_tested(f"the patched file does not compile ({functional._short(log, 200)})", classes)
        fired = []
        for exe in (old_exe, old_exe, new_exe):
            row = []
            for call in calls:
                outcome = functional._c_outcome(exe, call["argv"], call["stdin"], folder)
                row.append(outcome["crash"] or (isinstance(outcome["exit"], int) and outcome["exit"] < 0))
            fired.append(row)
    return _verdict(attacks, *fired, classes, library, tried_on)
