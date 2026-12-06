# Sprint 4 notes — P1 DEV acceptance smoke evaluation

**Owner:** P1 — Achraf Laaguidi  
**Scope:** `corpus/dev/`, four vulnerability classes  
**Selected model:** `hf-qwen7b-nf4-qlora`  
**Evidence run:** `model-compare/results/dev/20261126T050228-38b4cf5e9834`  
**Evaluation source:** `evaluation/results/development/cases.json`

> **Execution status: PARTIAL — archived DEV model-evaluation evidence is available, but a live Sprint 4 application-pipeline acceptance demo is not verified.** The table below reports the selected model's recorded strict DEV checks; it must not be presented as live `accepted` / `needs_human` job-state evidence.

## Smoke table

Legend: ✓ passed; ✗ failed; — downstream check was not run because an earlier stage failed. “Final status” is the P1 fix-success outcome from the archived evaluation, not an API job status. Attempts are one recorded model-generation invocation per case; the archive does not contain the Sprint 4 retry/attempt log.

| Case | Diff produced | Applies | Functional test passes | Scanner clean | Exploit blocked | Final status | Attempts* |
|---|---:|---:|---:|---:|---:|---|---:|
| bof_01 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| bof_02 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| bof_03 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| bof_04 | ✗ | — | — | — | — | FAIL | 1 |
| bof_05 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| bof_06 | ✓ | ✓ | ✓ | ✗ | ✓ | PASS | 1 |
| bof_07 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| bof_08 | ✓ | ✓ | ✓ | ✗ | ✓ | PASS | 1 |
| cmdi_01 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| cmdi_02 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| cmdi_03 | ✓ | ✓ | ✗ | ✓ | ✓ | FAIL | 1 |
| cmdi_04 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| cmdi_05 | ✓ | ✓ | ✗ | ✓ | ✓ | FAIL | 1 |
| cmdi_06 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| cmdi_07 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| cmdi_08 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| sqli_01 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| sqli_02 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| sqli_03 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| sqli_04 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| sqli_05 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| sqli_06 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| sqli_07 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| sqli_08 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| xss_01 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| xss_02 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| xss_03 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| xss_04 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| xss_05 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| xss_06 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| xss_07 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |
| xss_08 | ✓ | ✓ | ✓ | ✓ | ✓ | PASS | 1 |

*One archived generation invocation per case; not a measured application retry count.

## Per-class and overall results

| Class | Cases | Diff produced | Applies | Functional pass | Scanner clean | Exploit blocked | Fix success |
|---|---:|---:|---:|---:|---:|---:|---:|
| Buffer overflow | 8 | 7/8 | 7/8 | 7/8 | 5/8 | 7/8 | 7/8 |
| Command injection | 8 | 8/8 | 8/8 | 6/8 | 8/8 | 8/8 | 6/8 |
| SQL injection | 8 | 8/8 | 8/8 | 8/8 | 8/8 | 8/8 | 8/8 |
| XSS | 8 | 8/8 | 8/8 | 8/8 | 8/8 | 8/8 | 8/8 |
| **Overall** | **32** | **31/32** | **31/32** | **29/32** | **29/32** | **31/32** | **29/32** |

There is at least one archived fix-success case in every class: buffer overflow 7/8, command injection 6/8, SQL injection 8/8, and XSS 8/8.

## Failure analysis

- `bof_04`: rejected at output/header validation (`INCLUDES contains a non-approved standard header`); no patch-apply or downstream checks.
- `cmdi_03` and `cmdi_05`: patch applied, but the functional test failed.
- Most common failing step among fix failures: **functional validation (2 cases)**. One additional case failed at output/header validation.
- `bof_06` and `bof_08` retained scanner findings. Scanner clearance is recorded independently; those two cases still satisfy the archived `fix_success` field. Do not describe them as scanner-clean.

## Sprint 4 job-state counts and live-demo gap

The archived model-evaluation records do **not** contain Sprint 4 application job states (`accepted`, `needs_human`) or per-job retry logs. Their statuses are `completed` / `model_failure`, which are not interchangeable with those application states.

| Class | Cases in archive | accepted | needs_human | Generation invocations | Sprint 4 attempts/job |
|---|---:|---:|---:|---:|---|
| Buffer overflow | 8 | Not recorded | Not recorded | 8 | Not recorded |
| Command injection | 8 | Not recorded | Not recorded | 8 | Not recorded |
| SQL injection | 8 | Not recorded | Not recorded | 8 | Not recorded |
| XSS | 8 | Not recorded | Not recorded | 8 | Not recorded |
| **Overall** | **32** | **Not recorded** | **Not recorded** | **32** | **Not recorded** |

A separate independent DEV replay attempt (`20261128T220027-51e464e713af`) assigned 96 model/case combinations but stopped before inference because the pinned Docker image was absent; all 96 are recorded as infrastructure errors and quality checks were skipped. The selected-model runtime preflight also failed because PyTorch package metadata was unavailable. Consequently, there is no verified live Sprint 4 acceptance demo or live success per class in the current evidence.

**P1 result:** archived strict DEV evaluation is complete and demonstrates fix successes in all four classes. The live Sprint 4 application-state acceptance criteria remain blocked pending a provisioned runtime and a run that persists `accepted` / `needs_human` plus attempt logs.

## Evidence

- `evaluation/results/development/cases.json`
- `evaluation/reports/development_comparison.md`
- `evaluation/results/development/independent_replay/dev/20261128T220027-51e464e713af/report.md`
- `evaluation/results/development/independent_replay/dev/20261128T220027-51e464e713af/manifest.json`
- `evaluation/results/development/runtime_preflight.log`
- `evaluation/reports/final_evaluation.md`

No files under `benchmark/` were read or used.
