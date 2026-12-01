# Functional checks

The runner covers all 32 cases under `corpus/dev/`: SQL injection, XSS, command
injection, and C buffer overflow. Every case uses the normal input and expected
result from its own `test.txt`. Since dev cases have no repaired source files,
the checked-in `source.*` file is the baseline example; pass a patched copy in
normal use. The original six gold Python checks remain available as well.

## Coverage vs corpus/dev

Every Dev SQL injection, XSS, and command injection case is covered. These
checks exercise the normal path described by the case's `test.txt`.

| case | class | covered | reason |
| --- | --- | --- | --- |
| `sqli_01` | SQL injection | yes | SQLite fixture and normal row result are checked. |
| `sqli_02` | SQL injection | yes | SQLite fixture and customer order rows are checked. |
| `sqli_03` | SQL injection | yes | SQLite insert and resulting alice row are checked. |
| `sqli_04` | SQL injection | yes | SQLite update and resulting email are checked. |
| `sqli_05` | SQL injection | yes | SQLite delete and remaining session are checked. |
| `sqli_06` | SQL injection | yes | SQLite product lookup result is checked. |
| `sqli_07` | SQL injection | yes | SQLite search result rows are checked. |
| `sqli_08` | SQL injection | yes | SQLite insert and resulting login are checked. |
| `xss_01` | XSS | yes | Returned normal greeting HTML is checked. |
| `xss_02` | XSS | yes | Returned normal comment HTML is checked. |
| `xss_03` | XSS | yes | Returned normal error HTML is checked. |
| `xss_04` | XSS | yes | Returned normal search heading is checked. |
| `xss_05` | XSS | yes | Returned profile link, URL, and label are checked. |
| `xss_06` | XSS | yes | Returned profile card HTML is checked. |
| `xss_07` | XSS | yes | Returned list item HTML is checked. |
| `xss_08` | XSS | yes | Returned page title HTML is checked. |
| `cmdi_01` | command injection | yes | A local ping stub records expected arguments without network access. |
| `cmdi_02` | command injection | yes | Temporary docs fixture and directory listing output are checked. |
| `cmdi_03` | command injection | yes | Temporary docs fixture and archive contents are checked. |
| `cmdi_04` | command injection | yes | Temporary notes file and line count output are checked. |
| `cmdi_05` | command injection | yes | Temporary notes file contents are checked. |
| `cmdi_06` | command injection | yes | Temporary log deletion and return code are checked. |
| `cmdi_07` | command injection | yes | Temporary log search output is checked. |
| `cmdi_08` | command injection | yes | The `du` result is checked by its documented format. |

The eight Dev C buffer overflow cases are also covered by the C harness when
`gcc` is installed. The runner passes each case's normal arguments or stdin and
checks its documented output.

## Dev case commands and fixtures

| case | command | expected normal result | fixture needed |
| --- | --- | --- | --- |
| `sqli_01` | `python training/functional_check.py --case sqli_01 --patched corpus/dev/sqli_01/source.py` | One row for alice, e.g. `[(1, "alice")]` | In-memory SQLite users table |
| `sqli_02` | `python training/functional_check.py --case sqli_02 --patched corpus/dev/sqli_02/source.py` | Only orders for customer 7 | In-memory SQLite orders table with customers 7 and 8 |
| `sqli_03` | `python training/functional_check.py --case sqli_03 --patched corpus/dev/sqli_03/source.py` | One new alice row | In-memory SQLite users table |
| `sqli_04` | `python training/functional_check.py --case sqli_04 --patched corpus/dev/sqli_04/source.py` | User 3 email becomes `bob@example.com` | In-memory SQLite users table with user 3 |
| `sqli_05` | `python training/functional_check.py --case sqli_05 --patched corpus/dev/sqli_05/source.py` | Session `abc123` deleted | In-memory SQLite sessions table |
| `sqli_06` | `python training/functional_check.py --case sqli_06 --patched corpus/dev/sqli_06/source.py` | Product row for `notebook` | In-memory SQLite products table |
| `sqli_07` | `python training/functional_check.py --case sqli_07 --patched corpus/dev/sqli_07/source.py` | Titles containing `python` | In-memory SQLite books table |
| `sqli_08` | `python training/functional_check.py --case sqli_08 --patched corpus/dev/sqli_08/source.py` | One login row for alice | In-memory SQLite logins table |
| `xss_01` | `python training/functional_check.py --case xss_01 --patched corpus/dev/xss_01/source.py` | `<html><body><h1>Hello Sara</h1></body></html>` | None |
| `xss_02` | `python training/functional_check.py --case xss_02 --patched corpus/dev/xss_02/source.py` | `<div class='comment'>Nice post</div>` | None |
| `xss_03` | `python training/functional_check.py --case xss_03 --patched corpus/dev/xss_03/source.py` | `<p class='error'>File not found</p>` | None |
| `xss_04` | `python training/functional_check.py --case xss_04 --patched corpus/dev/xss_04/source.py` | `<h2>Results for laptops</h2>` | None |
| `xss_05` | `python training/functional_check.py --case xss_05 --patched corpus/dev/xss_05/source.py` | `<a href='https://example.com/sara'>Sara</a>` | None |
| `xss_06` | `python training/functional_check.py --case xss_06 --patched corpus/dev/xss_06/source.py` | `<div><h3>Sara</h3><p>Loves hiking</p></div>` | None |
| `xss_07` | `python training/functional_check.py --case xss_07 --patched corpus/dev/xss_07/source.py` | `<li>Buy milk</li>` | None |
| `xss_08` | `python training/functional_check.py --case xss_08 --patched corpus/dev/xss_08/source.py` | `<head><title>My Blog</title></head>` | None |
| `cmdi_01` | `python training/functional_check.py --case cmdi_01 --patched corpus/dev/cmdi_01/source.py` | Calls ping with `-c 1 localhost`, exit code 0 | Local stub records arguments; no ping binary or network needed |
| `cmdi_02` | `python training/functional_check.py --case cmdi_02 --patched corpus/dev/cmdi_02/source.py` | `b"readme.md\n"` | `docs/` containing `readme.md`; `ls` |
| `cmdi_03` | `python training/functional_check.py --case cmdi_03 --patched corpus/dev/cmdi_03/source.py` | Creates archive with docs and returns 0 | `docs/readme.md`; `tar` |
| `cmdi_04` | `python training/functional_check.py --case cmdi_04 --patched corpus/dev/cmdi_04/source.py` | `b"2 notes.txt\n"` | Two-line `notes.txt`; `wc` |
| `cmdi_05` | `python training/functional_check.py --case cmdi_05 --patched corpus/dev/cmdi_05/source.py` | Returns known `notes.txt` contents | `notes.txt`; `cat` |
| `cmdi_06` | `python training/functional_check.py --case cmdi_06 --patched corpus/dev/cmdi_06/source.py` | Deletes `old.log`, returns 0 | Existing `old.log`; `rm` |
| `cmdi_07` | `python training/functional_check.py --case cmdi_07 --patched corpus/dev/cmdi_07/source.py` | `b"ERROR disk full\n"` | `app.log`; `grep` |
| `cmdi_08` | `python training/functional_check.py --case cmdi_08 --patched corpus/dev/cmdi_08/source.py` | `du` size line ending in a tab and `docs` | `docs/readme.md`; `du` |
| `bof_01` | `python training/functional_check.py --case bof_01 --patched corpus/dev/bof_01/source.c` | Prints `Alice` | gcc |
| `bof_02` | `python training/functional_check.py --case bof_02 --patched corpus/dev/bof_02/source.c` | Prints `Hello Bob` | gcc |
| `bof_03` | `python training/functional_check.py --case bof_03 --patched corpus/dev/bof_03/source.c` | Prints `/home/alice` | gcc |
| `bof_04` | `python training/functional_check.py --case bof_04 --patched corpus/dev/bof_04/source.c` | Prints `hello` from stdin | gcc |
| `bof_05` | `python training/functional_check.py --case bof_05 --patched corpus/dev/bof_05/source.c` | Prints `A7-red` | gcc |
| `bof_06` | `python training/functional_check.py --case bof_06 --patched corpus/dev/bof_06/source.c` | Prints `cat` from stdin | gcc |
| `bof_07` | `python training/functional_check.py --case bof_07 --patched corpus/dev/bof_07/source.c` | Prints `Sara Lee` | gcc |
| `bof_08` | `python training/functional_check.py --case bof_08 --patched corpus/dev/bof_08/source.c` | Prints `abcde` | gcc |

Command injection cases need `tar` and `head`; run on Linux or in Docker. C
cases need `gcc`. The runner invokes candidate code in a timed child process with a temporary working directory. This is
process isolation, not a filesystem or network sandbox. The runner makes no
network requests; `cmdi_01` uses a local stub instead of sending a ping. Use
Docker with `--network none` when network isolation is required. In the API,
this check runs inside the validation sandbox ([validation/sandbox.py](../validation/sandbox.py)).

## Results and P3 integration

`functional_check(case_id, patched_source, timeout=10)` returns
`{"passed": bool, "reason": str | null, "test_output": str}`. Reasons include
`functional_test_failed`, `timeout`, `compile_error`, `import_error`, and
`unknown_case`. `test_output` is capped at 800 characters. The CLI prints JSON;
exit code `0` means pass and `1` means fail.

Run every registered case with `python training/functional_check.py --all`.
This checks each Gold case against `repair.py` and each Dev case against its
checked-in `source.*` baseline. It prints a table with case, source file,
result, and `test_output`, followed by a passed/failed summary. It exits 1 if
any case fails.

Run the Gold registry-to-test-file checks and all functional tests with:
`python -m pytest tests/test_functional_check.py tests/test_functional_check_vs_testtxt.py`.

P3's `validate()` should retain `test_output = result["test_output"]`. If
`not result["passed"]`, set `ok=False` and `failed_step="functional"`, as defined
in [the job contract](job.md#5-validation-result-schema).
