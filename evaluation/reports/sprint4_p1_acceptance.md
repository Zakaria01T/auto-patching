# P1 — Sprint 4 DEV evaluation report

**Date:** 2026-12-06  
**Owner:** P1 — Achraf Laaguidi  
**Result:** Partial; archived DEV evidence evaluated, live application-pipeline demo blocked.

## Objective and method

Reviewed the existing strict DEV evaluation for the selected model, `hf-qwen7b-nf4-qlora`, across the 32 cases in `corpus/dev/` (8 each: buffer overflow, command injection, SQL injection, and XSS). Metrics were taken from the preserved per-case states and corresponding archived run. No gold diff was substituted for model output.

This is a re-analysis of the archived run `20261126T050228-38b4cf5e9834`; it is not a newly executed Sprint 4 application-pipeline demo.

## Results

| Class | Cases | Fix success | Valid diff | Functional pass | Attack blocked | Scanner clean |
|---|---:|---:|---:|---:|---:|---:|
| Buffer overflow | 8 | 7/8 (87.5%) | 7/8 | 7/8 | 7/8 | 5/8 |
| Command injection | 8 | 6/8 (75.0%) | 8/8 | 6/8 | 8/8 | 8/8 |
| SQL injection | 8 | 8/8 (100%) | 8/8 | 8/8 | 8/8 | 8/8 |
| XSS | 8 | 8/8 (100%) | 8/8 | 8/8 | 8/8 | 8/8 |
| **Overall** | **32** | **29/32 (90.625%)** | **31/32 (96.875%)** | **29/32 (90.625%)** | **31/32 (96.875%)** | **29/32 (90.625%)** |

All four classes have at least one successful archived fix. The case-by-case smoke table is in [Sprint 4 notes](../../docs/sprint-4-notes.md).

## Failures and common failing step

- `cmdi_03` and `cmdi_05`: the patch applied but failed functional validation. This is the most common failing step (2 cases).
- `bof_04`: invalid output/header (`INCLUDES contains a non-approved standard header`); no diff was accepted or applied.
- `bof_06` and `bof_08`: scanner findings persisted despite functional tests and exploit checks passing. Scanner status is independent of the archived fix-success metric.

## Required Sprint 4 job counts

The available archived evaluation does not record the application-level `accepted` / `needs_human` states or the Sprint 4 attempt log. It records 29 `completed` and 3 `model_failure` cases for the selected model; these labels must not be silently mapped to `accepted` and `needs_human`.

There is one archived generation invocation for each of the 32 selected-model cases (32 total, 8 per class). This is not equivalent to an application job's retry count. Therefore the requested live counts are:

| Class | accepted | needs_human | generation invocations | attempts/job |
|---|---:|---:|---:|---|
| Buffer overflow | Not recorded | Not recorded | 8 | Not recorded |
| Command injection | Not recorded | Not recorded | 8 | Not recorded |
| SQL injection | Not recorded | Not recorded | 8 | Not recorded |
| XSS | Not recorded | Not recorded | 8 | Not recorded |
| **Overall** | **Not recorded** | **Not recorded** | **32** | **Not recorded** |

## Why the live demo is not claimed

The independent replay run `20261128T220027-51e464e713af` failed at infrastructure preflight: the pinned Docker image was not installed. All 96 model/case assignments were recorded as infrastructure errors; functional, scanner, and exploit checks were skipped. The selected-model runtime preflight separately failed because PyTorch package metadata was missing. No fresh quality result or live Sprint 4 job-state evidence was produced.

## Conclusion

The archived DEV model evaluation passes the “one successful fix per class” check, with 29/32 fixes overall. However, the task's live acceptance criteria for application-level `accepted`, `needs_human`, and attempts per job are **not met by the available evidence**. A live rerun on a correctly provisioned runtime, with the Sprint 4 job store and attempt log enabled, is still required.

No files under `benchmark/` were read or used.
