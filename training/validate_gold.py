"""Validate gold repairs: normal test, attack blocked, scanner (Python), ASan (C)."""
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TRAIN = ROOT / "corpus" / "train"
sys.path.insert(0, str(Path(__file__).resolve().parent))
from functional_check import run_normal_test


def load(path):
    spec = importlib.util.spec_from_file_location("m", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@contextmanager
def workdir():
    old, d = os.getcwd(), tempfile.mkdtemp()
    os.chdir(d)
    try:
        yield
    finally:
        os.chdir(old)
        shutil.rmtree(d, ignore_errors=True)


def db():
    c = sqlite3.connect(":memory:")
    c.execute("CREATE TABLE invoices (id INTEGER, number TEXT, total REAL)")
    c.executemany("INSERT INTO invoices VALUES (?,?,?)", [(1, "A-100", 50.0), (2, "B-200", 75.0)])
    c.execute("CREATE TABLE teams (id INTEGER, name TEXT, owner TEXT)")
    c.execute("INSERT INTO teams VALUES (1, 'red', 'alice')")
    return c


# Attack checks stay here; normal behavior is shared with functional_check.py.
def sqli_01_attack(m):
    return m.find_invoice(db(), "x' OR '1'='1") == []


def sqli_02_attack(m):
    c = db(); m.rename_team(c, 1, "x', owner = 'evil")
    return c.execute("SELECT owner FROM teams").fetchone()[0] == "alice"


def xss_01_attack(m):
    return "<script>" not in m.welcome("<script>alert(1)</script>")


def xss_02_attack(m):
    return "javascript:" not in m.profile_link("javascript:alert(1)", "x")


def cmdi_01_attack(m):
    with workdir():
        m.archive_folder("docs; touch pwned")
        return not Path("pwned").exists()


def cmdi_02_attack(m):
    with workdir():
        try:
            m.first_lines("notes.txt; touch pwned")
        except Exception:
            pass
        return not Path("pwned").exists()


PY_ATTACK = {"gold_sqli_01": sqli_01_attack, "gold_sqli_02": sqli_02_attack,
             "gold_xss_01": xss_01_attack, "gold_xss_02": xss_02_attack,
             "gold_cmdi_01": cmdi_01_attack, "gold_cmdi_02": cmdi_02_attack}
C = {"gold_bof_01": ("show_path", "a.txt", "/data/a.txt\n", "A" * 100),
     "gold_bof_02": ("greet_user", "Bob", "Hello Bob\n", "B" * 100)}


def c_check(src, func, normal_arg, expected, attack_arg):
    env = {**os.environ, "ASAN_OPTIONS": "detect_leaks=0"}
    with tempfile.TemporaryDirectory() as d:
        exe = str(Path(d) / "t")
        cmd = ["gcc", "-std=c11", "-g", "-fsanitize=address", f'-DSRC="{Path(src).as_posix()}"',
               f"-DFUNC={func}", str(ROOT / "training" / "harness.c"), "-o", exe]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            print(r.stderr)
            return False, False
        n = subprocess.run([exe, normal_arg], capture_output=True, text=True, env=env)
        a = subprocess.run([exe, attack_arg], capture_output=True, text=True, env=env)
        return (n.returncode == 0 and n.stdout == expected,
                a.returncode == 0 and "AddressSanitizer" not in a.stderr)


def scanner_status(vuln, rep, lang, cwe):
    """Is the original finding (highest severity, same CWE) gone from the repair?"""
    try:
        if str(ROOT) not in sys.path:
            sys.path.insert(0, str(ROOT))
        from scanner import scan
        candidates = [finding for finding in scan(str(vuln), lang) if finding.get("cwe") == cwe]
        if not candidates:
            return "skipped (scanner did not report the CWE on the original)"
        severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        orig = max(candidates, key=lambda finding: (
            severity_rank.get(str(finding.get("severity", "")).lower(), 0),
            -int(finding.get("line", 0)),
        ))
        after = scan(str(rep), lang)
        rules = {f["rule_id"] for f in after}
        others = sorted(rules - {orig["rule_id"]})
        if orig["rule_id"] in rules:
            return f"original rule still reported: {orig['rule_id']}"
        note = f" (other findings: {others})" if others else ""
        return f"original finding gone ({orig['rule_id']}){note}"
    except FileNotFoundError as e:
        return f"skipped ({e})"
    except Exception as e:
        return f"skipped ({e})"


def main():
    failed = False
    for d in sorted(TRAIN.glob("gold_*")):
        meta = json.loads((d / "meta.json").read_text(encoding="utf-8"))
        lang, cid = meta["language"], meta["id"]
        ext = "py" if lang == "python" else "c"
        vuln, rep = d / f"vulnerable.{ext}", d / f"repair.{ext}"
        if lang == "python":
            normal = run_normal_test(cid, load(rep))["passed"]
            blocked = PY_ATTACK[cid](load(rep))
            v_normal = run_normal_test(cid, load(vuln))["passed"]
            v_blocked = PY_ATTACK[cid](load(vuln))
        else:
            normal, blocked = c_check(rep, *C[cid])
            v_normal, v_blocked = c_check(vuln, *C[cid])
        scan = scanner_status(vuln, rep, lang, meta["cwe"])
        ok = normal and blocked and v_normal and not v_blocked
        if lang == "python" and scan.startswith("original rule still reported"):
            ok = False
        failed |= not ok
        print(f"{'PASS' if ok else 'FAIL'}  {cid}: normal={normal} attack_blocked={blocked} "
              f"| attack_works_on_original={v_normal and not v_blocked} | scanner: {scan}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
