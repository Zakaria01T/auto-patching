"""The generated functional test for uploads that are not in the corpus (validation/functional.py)."""
import shutil
from pathlib import Path

import pytest

from validation import functional

CORPUS = Path(__file__).resolve().parents[1] / "corpus"
needs_gcc = pytest.mark.skipif(shutil.which("gcc") is None, reason="the C checks need gcc")

SQL = '''import sqlite3


def get_user(conn, name):
    cur = conn.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return cur.fetchall()
'''
SQL_FIXED = SQL.replace('''"SELECT * FROM users WHERE name = '" + name + "'")''',
                        '"SELECT * FROM users WHERE name = ?", (name,))')


def check(tmp_path, old, new, language="python"):
    suffix = ".c" if language == "c" else ".py"
    before, after = tmp_path / f"before{suffix}", tmp_path / f"after{suffix}"
    before.write_text(old, encoding="utf-8")
    after.write_text(new, encoding="utf-8")
    return functional.differential_check(before, after, language)


# Which files have a hand-written test

def test_a_corpus_source_is_found_by_its_content():
    source = (CORPUS / "dev" / "sqli_01" / "source.py").read_bytes()
    assert functional.find_case(source) == "sqli_01"
    assert functional.find_case(source.replace(b"\n", b"\r\n")) == "sqli_01"     # a Windows upload
    assert functional.find_case(b"# edited\n" + source) is None
    gold = (CORPUS / "train" / "gold_sqli_01" / "vulnerable.py").read_bytes()
    assert functional.find_case(gold) == "gold_sqli_01"
    # gold_bof_02 has no hand-written test, so its source is not a known case
    assert functional.find_case((CORPUS / "train" / "gold_bof_02" / "vulnerable.c").read_bytes()) is None


def test_a_file_that_is_not_in_the_corpus_has_no_case():
    assert functional.find_case(SQL.encode()) is None


# Python

def test_a_correct_sql_fix_behaves_like_the_original(tmp_path):
    result = check(tmp_path, SQL, SQL_FIXED)
    assert result["passed"] is True and result["mode"] == "generated"
    assert "get_user(<db>, 'alice')" in result["output"]


def test_a_fix_that_returns_nothing_is_a_behavior_change(tmp_path):
    result = check(tmp_path, SQL, SQL_FIXED.replace("return cur.fetchall()", "return []"))
    assert result["passed"] is False and result["mode"] == "generated"
    assert "behaves differently" in result["output"] and "returned" in result["output"]
    assert "alice" in result["output"]


def test_a_comment_only_patch_keeps_the_behavior(tmp_path):
    assert check(tmp_path, SQL, "# reviewed\n" + SQL)["passed"] is True


def test_the_tables_come_from_the_sql_the_function_runs(tmp_path):
    old = '''def add_item(conn, title, price):
    conn.execute("INSERT INTO items (title, price) VALUES ('" + title + "', '" + price + "')")
    conn.commit()
'''
    new = old.replace('''"INSERT INTO items (title, price) VALUES ('" + title + "', '" + price + "')")''',
                      '"INSERT INTO items (title, price) VALUES (?, ?)", (title, price))')
    assert check(tmp_path, old, new)["passed"] is True
    wrong = new.replace("(title, price))", "(price, title))")                 # stores the values in the wrong columns
    result = check(tmp_path, old, wrong)
    assert result["passed"] is False and "database" in result["output"]


def test_file_and_command_functions_are_called_with_fixture_files(tmp_path):
    old = '''import subprocess


def show_file(path):
    return subprocess.check_output(["cat", path]).decode()
'''
    assert check(tmp_path, old, old.replace('["cat", path]', '["cat", "--", path]'))["passed"] is True
    result = check(tmp_path, old, old.replace('["cat", path]', '["head", "-n", "1", path]'))
    assert result["passed"] is False and "notes.txt" in result["output"]


def test_printed_text_is_compared(tmp_path):
    old = "def hello(name):\n    print('Hello ' + name)\n"
    result = check(tmp_path, old, old.replace("Hello", "Bye"))
    assert result["passed"] is False and "printed" in result["output"]


def test_a_patch_that_removes_or_renames_a_function_fails(tmp_path):
    result = check(tmp_path, SQL, SQL_FIXED.replace("get_user", "fetch_user"))
    assert result["passed"] is False and "removed or renamed get_user()" in result["output"]


def test_a_patch_that_changes_the_parameters_fails(tmp_path):
    result = check(tmp_path, SQL, SQL_FIXED.replace("conn, name", "conn, name, extra"))
    assert result["passed"] is False and "changed the parameters of get_user()" in result["output"]


def test_a_patch_that_does_not_compile_fails(tmp_path):
    result = check(tmp_path, SQL, SQL_FIXED.replace("return cur.fetchall()", "return cur.fetchall("))
    assert result["passed"] is False and "does not compile" in result["output"]


def test_a_patch_that_cannot_be_imported_fails(tmp_path):
    result = check(tmp_path, SQL, "import no_such_module_anywhere\n" + SQL_FIXED)
    assert result["passed"] is False and "cannot be imported" in result["output"]


def test_a_patch_that_raises_where_the_original_did_not_fails(tmp_path):
    old = "def double(n):\n    return n * 2\n"
    result = check(tmp_path, old, "def double(n):\n    return n.missing * 2\n")
    assert result["passed"] is False and "raised" in result["output"]


def test_a_patch_that_hangs_fails_and_the_test_still_finishes(tmp_path):
    old = "def double(n):\n    return n * 2\n"
    result = check(tmp_path, old, "def double(n):\n    while True:\n        pass\n")
    assert result["passed"] is False and "TimeoutError" in result["output"]


def test_output_that_changes_on_every_run_gives_no_test(tmp_path):
    code = "import random\n\n\ndef roll(n):\n    return random.random() * n\n"
    result = check(tmp_path, code, code + "\n# note\n")
    assert result["passed"] is False and result["mode"] == "none"
    assert result["output"].startswith("no functional test available")


def test_a_file_without_a_function_gives_no_test(tmp_path):
    result = check(tmp_path, "print('hi')\n", "print('hello')\n")
    assert result["mode"] == "none" and "no top-level function" in result["output"]


def test_a_function_that_fails_on_the_original_too_gives_no_test(tmp_path):
    code = "def broken(n):\n    raise RuntimeError('no')\n"
    assert check(tmp_path, code, code + "# x\n")["mode"] == "none"


def test_an_original_that_cannot_be_imported_gives_no_test(tmp_path):
    result = check(tmp_path, "import no_such_module_anywhere\ndef f(n):\n    return n\n",
                   "import no_such_module_anywhere\ndef f(n):\n    return n + 0\n")
    assert result["mode"] == "none" and "original file cannot be imported" in result["output"]


def test_a_number_named_parameter_is_also_tried_as_text(tmp_path):
    old = '''def find_invoice(conn, number):
    return conn.execute("SELECT id, total FROM invoices WHERE number = '" + number + "'").fetchall()
'''
    new = old.replace('''"SELECT id, total FROM invoices WHERE number = '" + number + "'")''',
                      '"SELECT id, total FROM invoices WHERE number = ?", (number,))')
    result = check(tmp_path, old, new)
    assert result["passed"] is True and "find_invoice(<db>, '1')" in result["output"]


def test_the_test_never_touches_the_callers_directory(tmp_path, monkeypatch):
    work = tmp_path / "cwd"
    work.mkdir()
    monkeypatch.chdir(work)
    old = "def save(name):\n    open('out.txt', 'w').write(name)\n    return name\n"
    assert check(tmp_path, old, old + "# x\n")["passed"] is True
    assert list(work.iterdir()) == []


def test_a_patched_file_that_is_not_utf8_fails(tmp_path):
    before, after = tmp_path / "a.py", tmp_path / "b.py"
    before.write_text(SQL)
    after.write_bytes(b"# caf\xe9\n" + SQL.encode())
    result = functional.differential_check(before, after, "python")
    assert result["passed"] is False and "not valid UTF-8" in result["output"]


def test_an_unsupported_language_gives_no_test(tmp_path):
    result = check(tmp_path, "x", "y", "ruby")
    assert result["mode"] == "none" and "not supported" in result["output"]


# The corpus: a repair keeps the behavior of every vulnerable source (without P4's per-case tests)

@needs_gcc
@pytest.mark.parametrize("case", sorted(p.name for p in (CORPUS / "train").glob("gold_*")))
def test_a_gold_repair_behaves_like_its_vulnerable_source(case):
    folder = CORPUS / "train" / case
    vulnerable, repair = next(folder.glob("vulnerable.*")), next(folder.glob("repair.*"))
    result = functional.differential_check(vulnerable, repair, "c" if vulnerable.suffix == ".c" else "python")
    assert result["passed"] is True, result["output"]


@needs_gcc
def test_almost_every_dev_source_gets_a_usable_generated_test():
    sources = sorted((CORPUS / "dev").glob("*/source.*"))
    sources = [s for s in sources if s.parent.name != "_template"]
    usable = [s.parent.name for s in sources
              if functional.differential_check(s, s, "c" if s.suffix == ".c" else "python")["mode"] == "generated"]
    assert len(usable) == len(sources), set(s.parent.name for s in sources) - set(usable)


# C

C_GREET = '''#include <stdio.h>

void greet(const char *name) {
    char buf[32];
    sprintf(buf, "Hello %s", name);
    puts(buf);
}
'''
C_SAFE = C_GREET.replace('sprintf(buf, "Hello %s", name)', 'snprintf(buf, sizeof(buf), "Hello %s", name)')


@needs_gcc
def test_a_correct_c_fix_behaves_like_the_original(tmp_path):
    result = check(tmp_path, C_GREET, C_SAFE, "c")
    assert result["passed"] is True and 'greet("Alice")' in result["output"]


@needs_gcc
def test_a_c_fix_that_changes_the_output_fails(tmp_path):
    result = check(tmp_path, C_GREET, C_SAFE.replace("puts(buf);", ""), "c")
    assert result["passed"] is False and "Hello Alice" in result["output"]
    result = check(tmp_path, C_GREET, C_SAFE.replace("Hello", "Bye"), "c")
    assert result["passed"] is False and "Bye Alice" in result["output"]


@needs_gcc
def test_a_c_fix_that_does_not_compile_fails(tmp_path):
    result = check(tmp_path, C_GREET, C_SAFE.replace("puts(buf);", "puts(buf)"), "c")
    assert result["passed"] is False and "does not compile" in result["output"]


@needs_gcc
def test_a_c_fix_that_corrupts_memory_on_normal_input_fails(tmp_path):
    overflow = C_GREET.replace("char buf[32]", "char buf[4]")
    result = check(tmp_path, C_GREET, overflow, "c")
    assert result["passed"] is False and "memory error" in result["output"]


@needs_gcc
def test_a_c_patch_that_removes_a_function_or_changes_its_signature_fails(tmp_path):
    assert "removed or renamed greet()" in check(tmp_path, C_GREET, C_SAFE.replace("greet", "welcome"), "c")["output"]
    assert "changed the signature of greet()" in check(
        tmp_path, C_GREET, C_SAFE.replace("const char *name", "const char *name, int n"), "c")["output"]


@needs_gcc
def test_c_numbers_named_like_a_length_get_the_length_of_the_text(tmp_path):
    old = '''#include <stdio.h>
#include <string.h>

void copy_data(const char *src, size_t len) {
    char dst[64];
    memcpy(dst, src, len);
    dst[len] = 0;
    puts(dst);
}
'''
    result = check(tmp_path, old, old.replace("memcpy(dst, src, len);", "memcpy(dst, src, len > 63 ? 63 : len);"), "c")
    assert result["passed"] is True and 'copy_data("Alice", 5)' in result["output"]


@needs_gcc
def test_a_c_program_with_main_is_run_as_a_command(tmp_path):
    old = '''#include <stdio.h>

int main(int argc, char **argv) {
    printf("hi %s\\n", argc > 1 ? argv[1] : "you");
    return 0;
}
'''
    assert check(tmp_path, old, old + "/* reviewed */\n", "c")["passed"] is True
    result = check(tmp_path, old, old.replace("hi", "bye"), "c")
    assert result["passed"] is False and "argument 'Alice'" in result["output"]


C_CLI = '''#include <stdio.h>
#include <string.h>

void greet(const char *name) {
    char buf[16];
    strcpy(buf, name);
    printf("Hello, %s!\\n", buf);
}

void ping_host(const char *host) {
    printf("would ping %s\\n", host);
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        printf("Usage: %s <greet|ping> <arg>\\n", argv[0]);
        return 1;
    }
    if (strcmp(argv[1], "greet") == 0) greet(argv[2]);
    else ping_host(argv[2]);
    return 0;
}
'''


@needs_gcc
def test_a_c_program_that_needs_arguments_is_tested_through_its_changed_function(tmp_path):
    fixed = C_CLI.replace("strcpy(buf, name);", "strncpy(buf, name, sizeof(buf) - 1);\n    buf[sizeof(buf) - 1] = 0;")
    result = check(tmp_path, C_CLI, fixed, "c")
    assert result["passed"] is True and 'greet("Alice")' in result["output"]
    assert "ping_host" not in result["output"]                        # only the changed function is called
    broken = check(tmp_path, C_CLI, C_CLI.replace("strcpy(buf, name);", 'printf("x");'), "c")
    assert broken["passed"] is False and 'greet("Alice")' in broken["output"]


@needs_gcc
def test_a_c_original_that_does_not_compile_gives_no_test(tmp_path):
    result = check(tmp_path, "void f(void) { oops }\n", "void f(void) { }\n", "c")
    assert result["mode"] == "none" and "does not compile" in result["output"]


@needs_gcc
def test_c_functions_with_unsupported_parameters_give_no_test(tmp_path):
    code = "#include <stdio.h>\nvoid show(FILE *out) { fputs(\"x\", out); }\n"
    result = check(tmp_path, code, code + "/* x */\n", "c")
    assert result["mode"] == "none" and "no call can be generated" in result["output"]


def test_c_function_parser_reads_definitions_and_skips_the_rest():
    funcs = functional._c_functions('''
#include <stdio.h>
/* int fake(void) { } */
struct point { int x; };
static int table[] = {1, 2};
static const char *label(int n, const char *prefix) { return "}"; }
int main(void) { return 0; }
''')
    assert sorted(funcs) == ["label", "main"]
    assert funcs["label"]["params"] == "int n, const char *prefix"


@needs_gcc
def test_two_text_parameters_get_different_values_so_a_swap_is_caught(tmp_path):
    old = '''#include <stdio.h>

void label(const char *first, const char *last) {
    printf("%s, %s\\n", last, first);
}
'''
    result = check(tmp_path, old, old.replace("last, first", "first, last"), "c")
    assert result["passed"] is False and "Bob Smith" in result["output"]
