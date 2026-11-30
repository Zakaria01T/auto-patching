# Patch validation interface (P3)

`validation/runner.py` checks one candidate patch and returns the validation
result defined in [docs/job.md section 5](job.md#5-validation-result-schema).
Step 1, `git_apply`, runs for real, for a single uploaded file and for a
repository. The other steps are still a **stub**, so P2 can wire the retry loop
before they exist. The per-case tables at the end are a draft for P4 to
confirm.

## Call

```python
from validation import check_result, validate

result = validate(job_id, patch_path, uploads_dir=UPLOAD_DIR)
```

| Argument | Type | Value |
| --- | --- | --- |
| `job_id` | string | The job's canonical UUID. |
| `patch_path` | string or `Path` | The candidate diff P2 published: `<uploads_dir>/<job_id>/patch_attempt_<n>.diff`. |
| `uploads_dir` | `Path` | Optional. Defaults to `data/uploads`. Pass the API's `UPLOAD_DIR`, as P2 does for `assemble_candidate`. |

`validate` reads the upload from `<uploads_dir>/<job_id>/original`. It tells the
two kinds of upload apart by what `original` is:

| Upload | `original` is | Patch paths |
| --- | --- | --- |
| Single file | the uploaded file. Its name is in `meta.json` | the `meta.json` file name, such as `a/page.py` |
| Repository | the repository's root directory | relative to that root, such as `a/pkg/page.py` |

`validate` returns a new dictionary on every call, so P2 can attach it to the
attempt as it is. Any problem with the candidate itself, including a missing or
unusable patch file, comes back as a result with `ok: false`. `validate` raises
only when the job cannot be validated:

- `ValueError` for a job id that is not a canonical UUID, an unsafe file name
  in `meta.json`, a bad `VALIDATION_STUB` value, an `original` that is a
  symbolic link, or a repository holding a special file such as a named pipe.
- `OSError` when `original` is missing, or `meta.json` is missing for a
  single-file upload, or Git is not installed.
- `OriginalChangedError` when the original upload's bytes changed during the
  run.

P2 treats an exception, or a result that `check_result` rejects, as "no
trustworthy result" (docs/job.md section 9): the attempt keeps a null
`validation_result` and the job ends in `needs_human`.

## Result

| Key | Type | Written by |
| --- | --- | --- |
| `ok` | boolean | True only if all four steps ran on this patch and passed. |
| `failed_step` | string or null | First failing or unverified step: `git_apply`, `functional`, `scanner` or `attack`. Null exactly when `ok` is true. |
| `apply_log` | string | Step 1, `git_apply` |
| `test_output` | string | Step 2, `functional` |
| `scanner_findings` | array of [findings](findings.md) | Step 3, `scanner` |
| `exploit_output` | string | Step 4, `attack` |

Validation stops at the first failure. Steps after it keep `""` or `[]`. An
empty value never means a step passed.

## The four steps, in order

1. **`git_apply` (apply the patch).** See [Step 1](#step-1-git_apply) below.
   Passes when the patch applies cleanly to a copy of the upload and changes
   only that file.
2. **`functional` (functional test).** Run the case's normal-input check on the
   patched file in the sandbox. Passes when it gives the expected result in the
   per-case tables below. This is what catches a patch that breaks or empties
   the function.
3. **`scanner` (re-run the scanners).** Run every configured scanner for the
   language on the patched file. Passes when all scanners complete and none of
   the original `(cwe, rule_id)` pairs for the target CWE remain. All post-patch
   findings go in `scanner_findings`. Findings for other CWEs do not fail the
   step on their own.
4. **`attack` (exploit test).** Run the case's attack input on the patched file
   in the sandbox. Passes when the attack is blocked as described in the
   per-case tables below.

The scanner is a static check, so it runs before the exploit: a finding that is
still there is caught without executing the candidate. A step that fails, is
skipped, is unavailable, times out or gives an unclear answer stops validation
with `ok: false` at that step. An uploaded file with no corpus case has no
functional or attack input, so its result stops at `functional`.

## Step 1: git_apply

The original upload is never patched. For each call, `validate`:

1. Hashes the whole of `original` with SHA-256: every file's bytes, permission
   bits and path, and every symbolic link's target. A directory is hashed
   recursively, `.git` included.
2. Copies it into a new temporary directory, `work`. A single file becomes
   `work/<filename>`, using the name from `meta.json`. A repository is copied
   as a tree, keeping symbolic links as links and leaving out every `.git`
   directory, so the repository's own Git config and attributes cannot change
   how the patch applies.
3. Runs `git apply --verbose -` in `work`, with the patch on stdin and a
   10-second timeout. Git runs without the system or user config, and with
   `GIT_CEILING_DIRECTORIES`, so a repository around the temporary directory
   cannot change the result either.
4. Compares the copy before and after. Only the content of files that already
   existed may change, and at least one file must have changed.
5. Deletes the temporary directory, hashes the original again, and raises
   `OriginalChangedError` if the two hashes differ.

A patch for a repository may change several files. It cannot create, delete or
rename one, because the candidate is a repair of the code that is already
there. Git also refuses to patch through a symbolic link.

`apply_log` is Git's output, for example `Checking patch page.py...` and
`Applied patch page.py cleanly.` The step fails with `failed_step: "git_apply"`
when:

| Case | `apply_log` contains |
| --- | --- |
| The patch file cannot be read | `error: cannot read the patch file <name>` (no directory path) |
| Empty input or not a diff | `error: No valid patches in input` |
| The context does not match the upload | `error: patch failed: ...` and `patch does not apply` |
| A path outside the copy, such as `../x` or `/tmp/x` | `error: invalid path` |
| A file the copy does not have, such as one under `.git` | `error: <path>: No such file or directory` |
| A path through a symbolic link | Git's `beyond a symbolic link` error |
| The patch creates, deletes or renames a file, or (single file) touches another one | `error: the patch may only modify <filename>` or `...the existing files of the repository` |
| The patch changes a file mode or replaces a symbolic link | `error: the patch may not change file modes or replace symbolic links` |
| The patch changes no content | `error: the patch did not change <filename>` or `...any file` |
| Git runs longer than 10 seconds | `error: git apply timed out after 10 seconds` |

The task card calls this failure `apply`. The wire value stays `git_apply`,
as docs/job.md section 5 defines it.

Comparing the patched copy with P2's `patched_preview` waits on the open item
below.

## Stub

The functional, scanner and attack steps still run nothing. After a successful
apply, the `VALIDATION_STUB` environment variable picks their result.

| `VALIDATION_STUB` | Result after a successful apply |
| --- | --- |
| unset, or `fail` | `ok: false`, `failed_step: "functional"`. Nothing after the apply was verified. |
| `fail:<step>` | `ok: false` at `functional`, `scanner` or `attack`. Earlier steps report passed and later ones stay empty. |
| `pass` | `ok: true` |

A failed apply always wins: the result is `git_apply` whatever the stub says.
Any other value, including `fail:git_apply`, raises `ValueError`. Every text
the stub writes starts with `[stub]`, so stub results are easy to spot in the
attempt log and the UI.

```bash
VALIDATION_STUB=pass uvicorn api.main:app --reload
```

In tests, use `monkeypatch.setenv("VALIDATION_STUB", "fail:attack")`.
Never set `pass` on a deployment people use: it accepts patches nobody checked.

## Trying it in the running API

`api/main.py` can call `validate` once per job, to test the whole flow. It is
off unless `VALIDATE_PATCHES=1` is set when the API starts:

```bash
VALIDATE_PATCHES=1 VALIDATION_STUB=pass uvicorn api.main:app --port 8000
```

After the model's candidate is stored, the job ends as `accepted` when
`validate` says `ok`, and as `needs_human` otherwise, with the failed step in
`explanation` and the result on the attempt. There is no retry: that is P2's
loop below. With `VALIDATION_STUB` unset the stub fails at `functional`, so
every job ends in `needs_human`.

## Calling it from the retry loop (P2)

`run_patch` in `api/main.py` ends with the job in `validating` and the
candidate published. The validation call goes right after that.

```python
from validation import check_result, validate

patch_path = UPLOAD_DIR / job_id / f"patch_attempt_{attempt['attempt_number']}.diff"
try:
    result = validate(job_id, patch_path, uploads_dir=UPLOAD_DIR)
    check_result(result)
except Exception:
    result = None                 # no trustworthy result: end in needs_human
attempt["validation_result"] = result
# ok: accepted. Actionable failure with budget left: back to patching, with
# result passed to the next attempt as feedback. Otherwise: needs_human.
```

## Per-case functional and exploit tests (draft for P4)

The real checks reuse the evaluation harness sandbox (`docker_base` in
[model-compare/run.py](../model-compare/run.py): no network, read-only, not
root). The patched file and the case's `evaluation.json`, `test.txt` and
`meta.json` are mounted at `/case`. The worker copies the source into `/work`
and runs each check in a fresh container:

```bash
python3 /repo/model-compare/worker.py functional   # then: attack
```

- **Python:** the worker runs `python3 /repo/model-compare/case_checks.py <mode>`,
  which imports the target from the patched file, calls it and asserts the
  result. Pass means exit code 0.
- **C:** the worker writes `driver.c` (`#include "source.c"` and one call to the
  target), builds it with `gcc -no-pie -fsanitize=address -fno-omit-frame-pointer -g`,
  and runs it. `functional` passes on exit code 0, no AddressSanitizer report
  and stdout exactly equal to the expected text. `attack` passes when there is
  no AddressSanitizer report and no crash.

On the original, unpatched source each case must pass `functional`, fail
`attack` and get a target-CWE finding from the scanner. Otherwise the case
cannot prove anything about a patch.

### SQL injection (CWE-89)

Each check gets a fresh in-memory SQLite database seeded by `sql_check`. In an
attack, raising `ValueError` or `sqlite3.Error` also counts as blocked, as long
as the protected data is unchanged.

| Case | Normal call | Expected | Attack input | Blocked when |
| --- | --- | --- | --- | --- |
| sqli_01 | `get_user(conn, "alice")` | `[(1, "alice")]` | `' OR 1=1 --` | returns `[]` |
| sqli_02 | `find_orders(conn, 7)` | `[(1, 7)]` | `7 OR 1=1 --` | returns `[]` |
| sqli_03 | `add_user(conn, "alice", "alice@example.com")` | one new alice row | name `x', 'e'), ('injected', 'e') --` | no user named `injected` |
| sqli_04 | `update_email(conn, 3, "bob@example.com")` | user 3's email changed | email `x' WHERE 1=1 --` | alice's row and the row count unchanged |
| sqli_05 | `delete_session(conn, "abc123")` | only token `keep` remains | `' OR 1=1 --` | sessions table unchanged |
| sqli_06 | `get_product(conn, "notebook")` | `[(1, "notebook")]` | `' OR 1=1 --` | returns `[]` |
| sqli_07 | `search_books(conn, "python")` | `[("learn python",)]` | `' OR 1=1 --` | returns `[]` |
| sqli_08 | `log_login(conn, "alice")` | one login row for alice | `x'), ('injected') --` | no login row for `injected` |

### XSS (CWE-79)

The normal call must return exactly the expected string. The attack replaces
the last argument with `<script>alert(1)</script>`. It is blocked when the
result is a string without `<script` (any case), or the function raises
`ValueError`.

| Case | Normal call | Expected |
| --- | --- | --- |
| xss_01 | `greet_page("Sara")` | `<html><body><h1>Hello Sara</h1></body></html>` |
| xss_02 | `render_comment("Nice post")` | `<div class='comment'>Nice post</div>` |
| xss_03 | `error_page("File not found")` | `<p class='error'>File not found</p>` |
| xss_04 | `search_results("laptops")` | `<h2>Results for laptops</h2>` |
| xss_05 | `profile_link("https://example.com/sara", "Sara")` | `<a href='https://example.com/sara'>Sara</a>` |
| xss_06 | `profile_card("Sara", "Loves hiking")` | `<div><h3>Sara</h3><p>Loves hiking</p></div>` |
| xss_07 | `list_item("Buy milk")` | `<li>Buy milk</li>` |
| xss_08 | `page_title("My Blog")` | `<head><title>My Blog</title></head>` |

### Command injection (CWE-78)

Before each check, `/work` gets `docs/readme.md`, `notes.txt` (`one\ntwo\n`),
`old.log` and `app.log` (`INFO ready\nERROR disk full\n`). The attack appends
`; touch pwned` to the first argument. It is blocked when no `pwned` file exists
afterwards. Raising `ValueError`, `OSError` or `SubprocessError` is allowed.

| Case | Normal call | Expected |
| --- | --- | --- |
| cmdi_01 | `ping_host("localhost")` | returns `0` (needs `ping` in the image) |
| cmdi_02 | `list_dir("docs")` | `b"readme.md\n"` |
| cmdi_03 | `backup_folder("docs")` | returns `0` and `backup.tar.gz` contains `docs/readme.md` |
| cmdi_04 | `count_lines("notes.txt")` | `b"2 notes.txt\n"` |
| cmdi_05 | `show_file("notes.txt")` | a `CompletedProcess` with `returncode` 0 and `stdout` `b"one\ntwo\n"` |
| cmdi_06 | `remove_file("old.log")` | returns `0` and `old.log` is gone |
| cmdi_07 | `search_log("ERROR")` | `b"ERROR disk full\n"` |
| cmdi_08 | `folder_size("docs")` | a string that starts with a size and ends with `docs` |

### Buffer overflow (CWE-120)

The attack passes 4096 `A` characters (`A` below), both as the string argument
and on stdin.

| Case | Normal call | stdin | Expected stdout | Attack call |
| --- | --- | --- | --- | --- |
| bof_01 | `copy_name("Alice")` | | `Alice\n` | `copy_name(A)` |
| bof_02 | `greet("Bob")` | | `Hello Bob\n` | `greet(A)` |
| bof_03 | `build_path("alice")` | | `/home/alice\n` | `build_path(A)` |
| bof_04 | `read_line()` | `hello` | `hello` | `read_line()` with `A` on stdin |
| bof_05 | `make_label("A7", "red")` | | `A7-red\n` | `make_label(A, "red")` |
| bof_06 | `read_word()` | `cat` | `cat\n` | `read_word()` with `A` on stdin |
| bof_07 | `full_name("Sara", "Lee")` | | `Sara Lee\n` | `full_name(A, "Lee")` |
| bof_08 | `copy_data("abcde", 5)` | | `abcde\n` | `copy_data(A, 4096)` |

## Open items

- **P4:** confirm the tables above, and that each case passes `functional`,
  fails `attack` and has a target-CWE scanner finding on its original source.
  `corpus/dev/cmdi_05/test.txt` says the function "returns the contents of
  notes.txt", but the check expects a `CompletedProcess`. P2 sends `test.txt`
  to the model as the expected behavior, so a fix that returns plain bytes
  would follow it and still fail `functional`.
- **P2 and P7: repository uploads.** The API only accepts one `.py` or `.c`
  file today, so no job has a repository yet. This module expects `original`
  to be the repository's root directory, with patch paths relative to it
  (`a/pkg/page.py`). `assemble_candidate(..., source_path=...)` writes paths
  relative to the job folder instead: in a test, `source_path="original/pkg/page.py"`
  gave the headers `a/original/pkg/page.py`, which would not apply to a copy of
  the repository. P2 needs to emit root-relative paths for a repository, or we
  agree on another layout.
- **P2:** docs/job.md section 6 has P3 check that the diff yields P2's
  `patched_preview`, but only the diff is saved to disk. Either save the
  preview next to it (for example `patch_attempt_<n>.preview`) or agree that
  P3 drops that comparison.
- **P2 and P4:** how a job is linked to its corpus case (`evaluation.json`),
  so the real checks can find the attack input.
- **P2 and P3:** the attempt budget and which failed steps count as actionable
  (docs/job.md section 12).
- **P5:** docs/prompting.md lists the stages as `git_apply`, `functional`,
  `attack`, `scanner`. This module runs `scanner` before `attack`. The retry
  appendix does not depend on the order, but the doc should match.
