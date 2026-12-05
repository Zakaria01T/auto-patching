# Patch validation (P3)

This folder checks a patch the model wrote before it is shown as accepted.
It started as a stub and now works on **any uploaded Python or C file**, with no
stubs and no environment flags. The full interface is in
[docs/validation.md](../docs/validation.md). This README tells the story: what was
built, in what order, and what we fixed when real uploads broke it.

## What it does

An upload goes through this path:

```
upload -> scan -> model writes a fix -> validation -> accepted | needs_human
```

Validation runs three required steps on the candidate diff. All three must pass:

| Step | What it checks | Where |
|---|---|---|
| `git_apply` | The diff applies to the uploaded file with `git apply --check`, then for real in a temporary copy | `runner.py` |
| `functional` | The patched code still behaves like the original, run in a Docker sandbox | `functional.py`, `_python_worker.py`, `sandbox.py` |
| `scanner` | The scanner no longer reports the findings the patch was meant to fix | `runner.py` |

Then the **attack test** runs (section 9): payloads from a small library are
sent into the original and the patched code, in the sandbox. It is not a
required step, but a patch an attack still gets through fails at `attack`.

## How it was built

### 1. `git_apply` and the result shape
`validate()` and `validate_detailed()` take a job id and the diff path, and return
the six-key result of [docs/job.md](../docs/job.md) (`ok`, `failed_step`,
`apply_log`, `test_output`, `scanner_findings`, `exploit_output`). The checks use a
copy of the upload, so the original file is never touched.

### 2. The fixed file
`GET /jobs/{id}/fixed` returns the patched file for an accepted job. The page has a
"Download fixed file" button.

### 3. Functional test for any file (no stubs)
First there was only a stub, and P4's per-case checks, which work only for the
corpus files. Now `functional.py` does this:

1. If the file is a known corpus case (found by its content hash), run P4's
   `functional_check`.
2. Otherwise **generate a differential test**: call the changed functions of the
   original and of the patched file with generated inputs, and compare results.
   - **Python:** the functions are called in a child process
     (`_python_worker.py`) in a fresh temporary directory, with fixture files and
     an in-memory SQLite database built from the SQL strings in the code.
   - **C:** the parameters are read from the signature, a small `main` is
     generated, and the file is compiled with `gcc` and AddressSanitizer. A
     program's own `main` is renamed so its functions can be called directly.
3. A call only counts if the original runs cleanly twice with the same result
   (the determinism filter) and does something observable.
4. If no call qualifies, the step fails with "no functional test available".
   It never passes by default.

### 4. The sandbox
The functional step runs code from the upload: Python is imported and called, C
is compiled and run, and P4's corpus check runs the patched source. On the API
machine, that would let anyone who uploads a file run commands with the API's
rights. So `sandbox.py` runs the whole step in **one throwaway container per
validation**, using the same rules as the evaluation harness (`docker_base` in
`model-compare/run.py`):

- `--network=none`, `--read-only`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges`, user `65534` (nobody);
- memory 1 GB, 1 CPU, 128 processes, 16 MB file size, a 256 MB `/tmp`;
- only `validation/`, `training/` and `corpus/` are mounted, read-only.
  `data/uploads` (other jobs' files) is never mounted;
- the two files go in on stdin and the result comes back on stdout
  (`sandbox_entry.py` runs inside the container);
- after 240 seconds the container is removed.

If the sandbox cannot run (no `docker` command, daemon stopped, image missing),
the step fails with "no functional test available: the validation sandbox is
unavailable (...)". It never falls back to running the upload on the host.

`VALIDATION_SANDBOX=off` runs the step on the host instead. Use it only on a
machine where every upload is your own. The test suite does this
(`tests/conftest.py`), except in `tests/test_validation_sandbox.py`.

Limit: the code under test and the step's own process share the container, so a
hostile upload could fake its own job's functional result. It cannot reach the
host, the network or other jobs.

The generated test is a weak oracle: it can say "behaves the same on these
inputs", not "is correct". It does catch wrong outputs, crashes and
memory errors.

### 4. Scanner gate
The scanner is run again on the patched file. The original **(cwe, rule_id)
pairs** for the target CWE(s) must all be gone. Other findings are only
reported. There must be at least one original pair, or the step fails.

### 5. Status rules (`status.py`)
- One write of status, decision and result for each validation.
- One result for each attempt.
- A job is `accepted` only if the attempt diff, the job diff and the validated
  patch hash are the same, and the result is `ok`. A mismatch ends in
  `needs_human` with the error `patch_mismatch`.
- A crash in validation ends in `needs_human` with `validation_error`.

### 6. Feedback for a retry
`build_feedback` writes "failed at `<step>`: `<log>`", saved with the attempt
(`validation_feedback`, `validation_actionable`). The retry loop that would use it
is **not built**: the generator takes no feedback yet.

### 7. All the vulnerabilities in a file
The pipeline used to fix only the first finding. Now (`api/main.py`):

- Findings are grouped by the function that contains them. One model call is made
  for each vulnerable function (at most `MAX_FIXES` = 5).
- Fixes are applied from the bottom of the file up, so a fix that changes the line
  count does not move the lines of the next one.
- All the fixes become **one combined diff**, one attempt, one validation.
  The scanner gate covers every targeted CWE.
- If any function fails to generate, the job ends in `needs_human` with no
  patch (all or nothing).
- Findings with no fix prompt (for example CWE-119) are not sent to the model.
  They are named in the explanation ("Not fixed automatically: ...") and do not
  block the job.

`assemble_candidate` in `patcher/reinsertion.py` got a `fixes` option for this.

### 8. The job page
- Each fix is shown as its own Before / After pair ("Fix 2 of 3 (line 25)").
  Changes in one git hunk are split again when they are more than 3 lines apart.
- All findings the scanner reported are listed.

### 9. The attack test
`attack.py` checks that the patch blocks attacks that work on the original.
Nobody writes an attack per upload: `payloads.json` has 10 to 14 payloads per
class (command injection, SQL injection, XSS) and buffer lengths for C, and the
case decides which ones count.

1. The target CWE picks the class.
2. The functional test's generated call is reused, with one text parameter at a
   time replaced by each payload.
3. **Control run:** each attack runs twice on the original. Only the ones whose
   oracle fires both times are kept (a marker file, a hidden table's secret or
   extra rows, HTML that runs the marker, an AddressSanitizer report).
4. The kept attacks run on the patch. Any that still works is a **bypass**.

The result is `passed`, `failed` (fails the job at `attack`, with the bypass in
the retry feedback) or `not_tested` (nothing could be demonstrated; does not
block, and the job page says the attack was not tested).

It runs in its own sandbox container, and never on the host: with
`VALIDATION_SANDBOX=off` it does not run.

Checked on the corpus, in the container:

| Set | Result |
| --- | --- |
| `corpus/dev`, 32 sources | an attack is demonstrated on all 32 |
| `corpus/train/gold_*`, 8 repairs | all 8 pass |
| `own_bof_*`, 35 repairs | 32 pass, 3 not tested |
| `python_cmdi_g*`, `python_xss_g*` (95 repairs) | 47 pass, 48 not tested |
| `python_sqli_*`, 95 repairs | 5 pass, 90 not tested |
| any of the above | **0 failed**: no correct repair is reported as a bypass |

Most "not tested" train files read their input from a Flask or Django
`request`, or use MySQL, so the generated call cannot reach the vulnerable
line. Those files also get no usable functional test, so the job could not be
accepted anyway.

Half-fixes it catches (see `tests/test_validation_attack.py`): removing `;`,
`|` and `&` from a shell command (`$(touch ...)` gets through), removing
` OR ` from a SQL string (`UNION SELECT` gets through), removing `<script>`
(`<img onerror>` gets through) and `strncpy` without a terminator (the read
overflows).

## Problems found with real uploads, and the fixes

| Problem | Cause | Fix |
|---|---|---|
| Only one vulnerability fixed | The job fixed the first finding only | One call per vulnerable function, one combined diff (7) |
| "Only fixes 2 of 3" on the page | Git joins nearby changes into one hunk | The page splits hunks again (8) |
| C file with a `main` always failed "no functional test" | The file was run as a command with no argument, so the program printed a usage error | `main` is renamed and the changed functions are called directly |
| Validation failed on a model fix of `strcat` | The model kept an unchecked `strcat(path, "/")`. We reproduced a real stack overflow with a 31-character directory | Not a validator bug: the scanner was right. The demo file now uses patterns the model fixes well |
| A multi-function Python test called `find_order('alice')` | A parameter named like a number gets numeric variants | Test expectation corrected |

## Limits

- The generated functional test only compares behavior on made-up inputs.
- The scanner gate compares `(cwe, rule_id)` pairs. A fix that trades one rule of
  the same CWE for another (FF1001 for FF1008) still fails.
- Flawfinder FF1013 (a `char buf[N]` declaration) is reported even after a correct
  fix. It is never targeted, because CWE-119 has no fix prompt.
- The model is only trained on CWE-89, 79, 78 (Python) and CWE-120 (C). Other
  findings, such as CWE-78 or CWE-134 in C, are listed as not fixed.
- There is no retry loop: one model attempt for each function.
- The attack test only covers four classes, one parameter at a time, and only
  input that comes in as a parameter. A pass means the demonstrated attacks
  are blocked, not that the code is secure. A hostile upload shares the
  container with the oracle, so it could fake its own job's attack result.

## Run it

Build the sandbox image once, and keep Docker running:

```bash
docker build -t repair-eval:dev -f model-compare/Dockerfile .
```

Then:

```bash
export MODEL_BASE_URL=<the Modal URL, shared privately; never commit it>
export MODEL_CONFIG=configs/model.modal.yaml
uvicorn api.main:app --port 8000
streamlit run ui/app.py
```

`VALIDATION_IMAGE` picks another image (for example a pinned `sha256:` id).
`VALIDATE_PATCHES` and `VALIDATION_STUB` are ignored.

To check that validation really ran, read the job:
`apply_log` ("Applied patch ... cleanly."), `test_output` (starts with
`functional test (generated inputs)` or P4's output) and `scanner_findings`.

## Tests

```bash
.venv/bin/python -m pytest -q
```

667 tests pass (and 3 `model-compare` tests that need a git checkout). The new ones are in `tests/test_validation.py`,
`tests/test_functional_generic.py`, `tests/test_validation_status.py`,
`tests/test_job_validation.py` (the API end to end with the mock model),
`tests/test_reinsertion.py` and `tests/test_ui_job_view.py`. The C tests need
`gcc`. `tests/test_validation_attack.py` tests the attack test: oracles and verdicts
on made-up outcomes on the host, and every real payload run in the container
(skipped without Docker and the image). `tests/test_validation_sandbox.py` tests the sandbox; its last four tests
run real containers and are skipped without Docker and the `repair-eval:dev`
image. One of them checks that an upload sees no network, a read-only code
folder, no `data/uploads` and user 65534.

## For review

`api/main.py` and `patcher/reinsertion.py` belong to P2. The changes there (the
`fixes` option, multi-function planning, validation always running) need P2, P3
and P7 sign-off.
