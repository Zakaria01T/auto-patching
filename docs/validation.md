# Patch validation interface (P3)

`validation/runner.py` checks one candidate patch and returns the validation
result defined in [docs/job.md section 5](job.md#5-validation-result-schema).
Every required step really runs, with no stub and no switch to turn it off:

1. `git_apply`: the patch applies to a copy of the upload.
2. `functional`: the patched file still behaves like the original, for **any**
   uploaded file ([Step 2](#step-2-functional-any-uploaded-file)).
3. `scanner`: the original finding is gone.

Then the attack test runs in the Docker sandbox
([Step 4](#step-4-attack-test)). It is not a required step, but a patch that an
attack still gets through fails at `attack`. A required step that cannot run
fails with a message, never passes. The per-case tables at the end are a draft for P4 to confirm.

## Call

```python
from validation import check_result, validate, validate_detailed

result = validate(job_id, patch_path, uploads_dir=UPLOAD_DIR, target_cwe="CWE-120")
result, details = validate_detailed(job_id, patch_path, target_cwe="CWE-120")   # plus details, below
result = validate(job_id, patch_path, required=("git_apply",))                  # apply check only
```

| Argument | Type | Value |
| --- | --- | --- |
| `job_id` | string | The job's canonical UUID. |
| `patch_path` | string or `Path` | The candidate diff P2 published: `<uploads_dir>/<job_id>/patch_attempt_<n>.diff`. |
| `uploads_dir` | `Path` | Optional. Defaults to `data/uploads`. Pass the API's `UPLOAD_DIR`, as P2 does for `assemble_candidate`. |
| `required` | tuple | The steps that must run and pass. Default `("git_apply", "functional", "scanner")`. Must include `git_apply` and only use `git_apply`, `functional`, `scanner`, `attack`. |
| `case_id` | string | Optional. Force a corpus case for the functional step. Without it, the case is found from the file's content, and any other file gets the generated test. |
| `target_cwe` | string or list of strings | The CWE(s) the patch should fix, such as `CWE-120` or `["CWE-89", "CWE-78"]`. The scanner step checks every one of them. It needs at least one: without it the step fails ("no target CWE was given"). |

Any step besides `git_apply` needs a single-file upload for now: for a
repository, `validate` raises `ValueError` unless `required=("git_apply",)`.

`validate_detailed` takes the same arguments and returns `(result, details)`.
`result` is the six-key result. `details` holds what the contract has no key
for:

| Key | Meaning |
| --- | --- |
| `scanner` | The scanner report ([Step 3](#step-3-scanner-re-run-on-the-patched-file)), or `None` if that step did not run |
| `functional` | `{"passed", "mode", "output"}` of the functional step, or `None`. `mode` is `corpus` (P4's test), `generated` or `none` (no usable test) |
| `patch_sha256` | SHA-256 of the patch file that was validated. The status rules use it to tie a result to one exact diff |
| `feedback` | `""` for a pass, else `failed at <step>: <that step's log>`. This is the text for the retry loop ([below](#feedback-for-the-retry-loop)) |
| `actionable` | Whether another attempt could fix the failure. False when the cause is not the patch (no functional test, a scanner that did not run) |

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
  in `meta.json`, a `required` that is not a list of steps with `git_apply`, an `original` that is a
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
| `ok` | boolean | True only if every required step ran on this patch and passed. |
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
2. **`functional` (functional test).** Run the file's normal-input check on the
   patched file. Passes when it behaves like the original. This is what
   catches a patch that breaks or empties the function.
3. **`scanner` (re-run the scanners).** Run every configured scanner for the
   language on the patched file. Passes when all scanners complete and none of
   the original `(cwe, rule_id)` pairs for the target CWE remain. All post-patch
   findings go in `scanner_findings`. Findings for other CWEs do not fail the
   step on their own.
4. **`attack` (attack test).** See [Step 4](#step-4-attack-test). It is not in
   the default `required` steps, but it runs after them whenever the sandbox is
   on. Its result is `passed`, `failed` or `not_tested`, and the first line of
   `exploit_output` says which. Only `failed` (a bypass) fails the validation.
   If a caller requires `attack`, `not_tested` fails too.

The scanner is a static check, so it runs before the exploit: a finding that is
still there is caught without executing the candidate. A required step that
fails, is skipped, is unavailable, times out or gives an unclear answer stops
validation with `ok: false` at that step. Steps run in this order whatever the
order of `required`.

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

## Step 2: functional (any uploaded file)

The functional step asks one question: does the patched file still do what the
original did on normal input? Two ways to answer, in this order.

**1. A corpus file.** If the upload is byte-for-byte one of the corpus sources
(`corpus/dev/*/source.*`, the Gold `vulnerable.*` files; line endings are
ignored) or a `case_id` is given, P4's hand-written test runs:
`run_functional(case_id, patched_source, timeout=10)` is a thin wrapper around
`functional_check` in `training/functional_check.py` (see
[functional-checks.md](functional-checks.md)). It returns
`{"passed", "reason", "test_output"}`; only `test_output` is kept. A patched
file that is not valid UTF-8 fails the step without running it.

**2. Any other file: a generated differential test**
(`validation/functional.py`). The original and the patched file run on the
same benign inputs and must behave the same.

| | Python | C |
| --- | --- | --- |
| Which functions | Top-level functions; the ones the patch changed (all of them for a comment-only patch), at most 6 | Functions the patch changed (all if none), at most 6; a file with `main` has `main` renamed and its changed functions called directly; only if none can be called is the program run, with and without an argument |
| Inputs | From the parameter names and type hints: `conn`/`db` get an in-memory SQLite database, `id`/`count`... a number (also tried as text), `path`/`file` a fixture file, `dir` a folder, `host` an address, `pattern` a log word, anything else a name. Two text parameters get different values in some calls | Strings and whole numbers only; a number named `len`/`size`/`n` gets the length of the text. Other parameter types: the function is skipped |
| Database | Tables and columns are read from the function's SQL strings (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) and filled with sample rows | none |
| Run | A child process (`validation/_python_worker.py`), a fresh temporary directory per call, 3 s per call | `gcc` with AddressSanitizer, a small generated `main`, 5 s per run |
| Compared | return value, printed text, database after the call, files written, the exception type | exit code, stdout, a memory error report |

A call only counts if it is informative: it runs without an exception on the
original, does something observable (a non-empty return, printed text, a data
or file change), and gives the same answer on two runs of the original.
Anything that differs run to run (time, random numbers) is left out; a file
whose bytes change each run (an archive with a time stamp) is compared by name
and size. The step **passes** when at least one call counts and all counted
calls behave the same on the patched file. It **fails** when a counted call
differs, the patched file does not compile or import, a function was removed,
renamed or got other parameters, or the patched file raises or hangs where the
original did not.

If no call counts, there is no usable test and the step fails with
`no functional test available: ...`. That is never a pass (docs/job.md), and
it is not the patch's fault, so `details["actionable"]` is false: the job ends
in `needs_human`. Typical causes: a file with no function to call, a function
that needs a network, an environment variable or a parameter type we cannot
generate, a file that cannot be imported. The fix is a hand-written test in
`training/functional_check.py`.

**Limits.** This is a weak oracle. It catches a patch that breaks normal
behaviour on the inputs it can guess. It cannot know what the function is meant
to do, so a behaviour change on an input it did not try goes unseen. Against
the corpus: every Dev source gets a usable test, and every Gold repair behaves
like its vulnerable source (`tests/test_functional_generic.py`).

The whole functional step (this generated test, or P4's check for a corpus case)
runs in a throwaway Docker container: no network, read-only, user nobody,
resource limits, only `validation/`, `training/` and `corpus/` mounted read-only
([validation/sandbox.py](../validation/sandbox.py), details in
[validation/README.md](../validation/README.md)). If the sandbox is unavailable,
the step fails with "no functional test available"; it never falls back to the
host. `VALIDATION_SANDBOX=off` runs it on the host, for a machine where every
upload is your own.

## Step 3: scanner (re-run on the patched file)

`run_scanner(patched_file, language, original_findings, target_cwe)` runs
`scanner.scan` on the patched copy, never on the original. The step follows
[docs/job.md section 5](job.md#5-validation-result-schema):

- The original findings are the upload's findings in `meta.json`. If `meta.json`
  has none, the original upload is scanned once with the same scanner.
- The original **pairs** are the `(cwe, rule_id)` of the original findings for
  `target_cwe`. There must be at least one, or the step fails with
  `no_original_finding`: there is nothing to clear.
- The step **passes** when none of those pairs is reported after the patch. A
  finding that only moved to another line is the same pair, so it still fails.
- **All** post-patch findings go in `scanner_findings`, including other CWEs and
  new rules. Only the target pairs can fail the step.
- A scanner that is missing, crashes or times out is `error`: the step fails
  with `scanner_findings: []`, and the report's `detail` says why.

The report that `validate_detailed` returns under `details["scanner"]`:

| Key | Meaning |
| --- | --- |
| `passed` | True when no original target pair is left |
| `status` | `cleared`, `persisted`, `no_original_finding` or `error` |
| `findings` | Every post-patch finding (the result's `scanner_findings`) |
| `remaining` | The post-patch findings that match an original target pair |
| `introduced` | Post-patch findings whose `(cwe, rule_id)` was not in the original scan. Reported on their own: they never fail the step |
| `detail` | One safe line for the job's explanation |

Findings introduced by a patch can also be worked out from the result alone:
compare `scanner_findings` with the job's original `findings`.

**C.** Flawfinder can still flag a correct fix (`docs/training.md`: it keeps
reporting `strncpy`, `memcpy` and fixed-size arrays). For C the report says so
in `detail` when a target finding persists, so the scanner status is read
separately from the fix. The step still gates on the original rule being gone,
as the harness does (`scanner_keys` in `model-compare/run.py`). A persisting C
finding fails the step: whether it should only be advisory is a team decision.

Seen with the real scanners (`tests/test_validation.py`):

| Patch | Target | Result |
| --- | --- | --- |
| `gold_sqli_01` repair | CWE-89 | passes, `scanner_findings: []` |
| `gold_sqli_01` plus a comment, nothing fixed | CWE-89 | fails, the CWE-89 finding is returned one line lower (Semgrep's rule or Bandit `B608`, depending on the machine) |
| `gold_bof_02` repair | CWE-120 | passes, `CWE-119 FF1013` returned (it was there before) |
| `gold_bof_01` repair | CWE-120 | passes (`FF1005` gone), `FF1010` and `FF1022` reported as introduced |
| `snprintf` patch the hosted model wrote for `bof_02` | CWE-120 | passes |

## Required steps and failures

`ok` is true only if every step in `required` ran and passed. A step that
cannot run fails, with its reason in that step's field:

| Required step | Cannot run because | Result |
| --- | --- | --- |
| `functional` | no case and no usable generated test | `failed_step: "functional"`, `test_output` starts `no functional test available` |
| `scanner` | no `target_cwe`, no original finding for it, a scanner that fails | `failed_step: "scanner"`, the report's `detail` says why |
| `attack` | the sandbox is off or unavailable, no target CWE, no payloads for the CWE, or no attack works on the original | `failed_step: "attack"`, `exploit_output` starts `attack test: not tested` |

## Feedback for the retry loop

`details["feedback"]` is `failed at <step>: <log>`, built from the failed step:

| Step | Log |
| --- | --- |
| `git_apply` | Git's `apply_log` |
| `functional` | `test_output`: what was expected and what came back, or the generated test's differences |
| `scanner` | the report's `detail`, e.g. `CWE-89 is still reported (B608 at line 6)` |

P4's `test_output` is capped at 800 characters. That is enough today: the
longest output over all 31 Dev cases is 140 characters, and
`tests/test_validation.py` fails if any Dev case reaches 800. The generated test
caps its output at 1500.

## Status rules

`validation/status.py` applies docs/job.md sections 6 and 8 to the job dict.
`finish_validation(meta, attempt_number, result, details)` and
`crash_validation(meta, attempt_number)` change the dict in memory and return
whether they did; the caller writes `meta.json` once, so status, decision and
result are published together.

- A result belongs to one attempt and is attached once. A replay (the same
  call again, or a late callback) changes nothing; it never overwrites a result
  or adds an attempt.
- Only the newest attempt of a job that is still `validating` can be finished. A
  result for an older attempt never moves a newer candidate.
- **Accepted** only if the attempt has a diff, the job's `diff` is that diff, the
  validated patch file is that diff (`patch_sha256`), and `ok` is true. Status
  and decision are both `accepted`.
- Any other result: `needs_human` for both status and decision, with an
  explanation naming the failed step and its log. `decision` is only set by this
  terminal write. P2 may choose another attempt instead of `needs_human` for an
  actionable failure ([retry loop](#calling-it-from-the-retry-loop-p2)).
- A validator crash, an invalid result, or a result for a different patch file:
  `validation_result` stays `null`, the job ends in `needs_human`, with `error`
  set to `validation_error` or `patch_mismatch`.

The private `attempt_records` entry of the attempt gets `validation_feedback`
and `validation_actionable` for P2's retry loop.

## In the running API

`run_scan` in `api/main.py` calls `run_validation` after every stored
candidate. There is no flag and no stub: restart the API and an upload with a
finding goes upload, scan, model, validate, `accepted` or `needs_human`.
`target_cwe` is the list of CWEs of the findings the model was asked to fix. A failure
shows in the explanation, for example `The patch failed validation at scanner.
CWE-120 is still reported (FF1015 at line 5)`. An upload with no usable
functional test ends in `needs_human` with `no functional test available`. The
retry is not built: the generator takes no feedback, so a retry would repeat the
same prompt.

**Corpus files and SQL.** The corpus SQL sources have no `import sqlite3` line,
so P2's prompt builder cannot name the database driver and refuses them
(`SQL requires an explicit supported database driver`). A real upload has an
import, so this only matters when feeding corpus files to the API.

### Several vulnerabilities in one file

One upload can have several findings. `run_patch` fixes all of them it can:

1. Findings are grouped by the function that contains them (`locate`). Two
   findings in one function are one fix.
2. The model is called once per function. Functions are fixed from the bottom
   of the file up, so a fix that changes the line count does not move the
   lines of the functions still to do. Each call sees the file with the earlier
   fixes already applied.
3. The fixes become one candidate: one combined diff against the original,
   one attempt, one validation. The functional test runs every changed
   function, and the scanner step must clear every targeted `(cwe, rule_id)`
   pair for every targeted CWE.
4. Generation is all or nothing: if any function fails to generate, parse or
   reinsert, the job ends in `needs_human` with no candidate.
5. At most `MAX_FIXES` (5) functions are fixed per job.

Findings that cannot be fixed are not sent to the model: a CWE with no fix
prompt (for example CWE-119) or a function over the `MAX_FIXES` limit. They are
listed in the explanation ("Not fixed automatically: CWE-119 (FF1013) at line
4.") and in the private attempt record as `unfixed`. They do not block
acceptance, because the scanner gate only covers the findings that were
targeted (the record's `targets`). For a multi-function attempt, `corrected_function`
and `raw_model_answer` in the attempt hold the replies of all functions, joined.

The scanner gate compares `(cwe, rule_id)` pairs, not lines, so a fix that
trades one rule of the same CWE for another (FF1001 for FF1008) still fails.

## The fixed file

`export_fixed(job_id, patch_path, dest, uploads_dir=UPLOAD_DIR)` writes the
patched upload into the folder `dest` and returns the paths it wrote. It uses
the same copy-and-apply as `validate`, so the original is never touched, its
bytes are hashed before and after, and the temp copy is removed. If the patch
does not apply it raises `PatchNotApplied`, and `apply_log` says why.

| Upload | What `dest` gets |
| --- | --- |
| Single file | One file, `dest/<upload name>` |
| Repository | The patched tree, without `.git` (the download for a repository will build on this) |

The API serves it for single-file uploads: `GET /jobs/{id}/fixed` returns the
patched file as a download named `fixed_<upload name>`. Only an `accepted` job
has one (`409` otherwise, and `404` for an unknown job). Nothing is stored: the
file is rebuilt from `original` and the accepted attempt's diff on each call. The
UI shows a **Download fixed file** button for an accepted job.

`accepted` means the patch applied, behaves like the original on the generated
(or hand-written) test and cleared the scanner finding, and that no attack that
works on the original gets through it. If the attack test was `not_tested`, the
fix was not tested against an attack at all: the job page says so next to the
accepted banner.

## Step 4: attack test

[validation/attack.py](../validation/attack.py), payloads in
[validation/payloads.json](../validation/payloads.json).

1. **Which attacks.** The target CWE picks a class: CWE-78 command injection,
   CWE-89 SQL injection, CWE-79 XSS (Python), CWE-120 buffer overflow (C).
2. **Where they go.** The same generated call as the functional test, with one
   text parameter at a time replaced by each payload of the class. For C, the
   payloads are strings of `A` whose lengths come from the function's own
   `char buf[N]` (N, N+1, 2N, 4N, 64, 256, 1024), as an argument and on stdin.
3. **Control run.** Every attack runs twice on the original. It is
   *demonstrated* only if its oracle fires both times:

   | Class | Oracle |
   | --- | --- |
   | command injection | the payload's marker file is created |
   | SQL injection | the secret of a hidden `autopatch_canary` table comes out, or the call reads or changes more rows than the same call with a harmless value |
   | XSS | the returned or printed HTML, parsed, has a `<script>`, an `on*` attribute or a `javascript:` link that runs the marker (text inside `<title>` or `<textarea>` is not markup) |
   | buffer overflow | AddressSanitizer reports a memory error, or a signal kills the program |

4. **The patch.** The demonstrated attacks run on the patched file.

| Status | When | Effect on the job |
| --- | --- | --- |
| `passed` | at least one attack was demonstrated and the patch blocks them all | none |
| `failed` | a demonstrated attack still works on the patch (a bypass) | `failed_step: "attack"`, actionable: the retry feedback names the bypass |
| `not_tested` | nothing could be demonstrated, or the test could not run | none, unless `attack` is required |

The payloads really run, so the test **only runs in the sandbox**: with
`VALIDATION_SANDBOX=off` it does not run (and a required `attack` fails).

Limits: a pass means "these attacks are blocked", not "the code is secure". The
library is finite, one parameter changes at a time, and input that does not
come from a parameter (a Flask or Django `request`, a file, the environment) is
not reached, so those files are `not_tested`. Only the four classes above have
payloads.

## Calling it from the retry loop (P2)

`run_patch` in `api/main.py` ends with the job in `validating` and the
candidate published. `run_validation` follows it:

```python
from validation import check_result, crash_validation, finish_validation, validate_detailed

try:
    result, details = validate_detailed(job_id, patch_path, uploads_dir=UPLOAD_DIR, target_cwe=cwe)
    check_result(result)
except Exception:
    crash_validation(meta, number)                  # result null, needs_human
else:
    finish_validation(meta, number, result, details)
write_meta(job_id, meta)                            # one write
```

For a retry, P2 reads `details["actionable"]` and `details["feedback"]` (also
stored as `validation_feedback` in the attempt record) and, with budget left,
starts the next attempt with the feedback in the prompt instead of ending in
`needs_human`. The generator does not accept feedback yet.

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
- **P2 and P3:** the attempt budget (docs/job.md section 12). `actionable` is
  P3's proposal: a failure is actionable unless the cause is the setup (no
  usable functional test, a scanner that did not run, the attack step).
- **P2, P3 and P7: the attack step.** It runs on every validation in the
  sandbox, and a bypass fails the job, but `attack` is still not in the
  default `required` steps, so `not_tested` does not block. docs/job.md
  section 5 says so; it needs the team's sign-off.
- **P5:** docs/prompting.md lists the stages as `git_apply`, `functional`,
  `attack`, `scanner`. This module runs `scanner` before `attack`. The retry
  appendix does not depend on the order, but the doc should match.
