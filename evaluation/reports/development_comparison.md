# Development comparison — strict P5

**Decision:** hf-qwen7b-nf4-qlora leads on strict DEV Fix Rate: 29/32 (90.625%). This is a re-analysis of executed, archived checks, not fresh GPU inference or a new Docker run.

## Data and method

The declared DEV metadata give buffer_overflow (8), command_injection (8), sql_injection (8), xss (8). Templates and samples are not cases.

Same Qwen2.5-Coder-7B-Instruct NF4 base, no adapter vs PEFT rank 16 and 32. One greedy generation per case, seed 42, context 8192, max 2048 new tokens. No retries. The audit checks raw answers and common prompt/token identities, rebuilds prompts, converts strict functions and applies diffs in temporary Git directories. It then scores the archived baseline and post-patch container evidence. No candidate code executes on the host.

P1 Fix requires a valid, applicable target patch and passing functional and attack checks. Scanner Rate counts clearance of every *original* matched CWE/rule, not a globally clean scan; it is independent of Fix. Valid output includes successful application per P1; raw format and Git application are also recorded separately.

Tests exist for every assigned case; **applicable and all-case denominators coincide**. Skips after invalid format stay in both. No unsupported checks or infrastructure errors in this strict archive. A skipped check is not an observed regression.

## Micro and per-class results

| Class | Tag | Fix | Valid patch | Functional | Attack blocked | Scanner cleared | Not fixed |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Overall | hf-qwen7b-nf4-base | 23/32 (71.875%) | 23/32 (71.875%) | 23/32 (71.875%) | 23/32 (71.875%) | 19/32 (59.375%) | 9 |
| Overall | hf-qwen7b-nf4-qlora | 29/32 (90.625%) | 31/32 (96.875%) | 29/32 (90.625%) | 31/32 (96.875%) | 29/32 (90.625%) | 3 |
| Overall | hf-qwen7b-nf4-rank32 | 28/32 (87.500%) | 31/32 (96.875%) | 29/32 (90.625%) | 30/32 (93.750%) | 29/32 (90.625%) | 4 |
| buffer_overflow | hf-qwen7b-nf4-base | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 4/8 (50.000%) | 0 |
| buffer_overflow | hf-qwen7b-nf4-qlora | 7/8 (87.500%) | 7/8 (87.500%) | 7/8 (87.500%) | 7/8 (87.500%) | 5/8 (62.500%) | 1 |
| buffer_overflow | hf-qwen7b-nf4-rank32 | 6/8 (75.000%) | 7/8 (87.500%) | 7/8 (87.500%) | 6/8 (75.000%) | 5/8 (62.500%) | 2 |
| command_injection | hf-qwen7b-nf4-base | 0/8 (0.000%) | 0/8 (0.000%) | 0/8 (0.000%) | 0/8 (0.000%) | 0/8 (0.000%) | 8 |
| command_injection | hf-qwen7b-nf4-qlora | 6/8 (75.000%) | 8/8 (100.000%) | 6/8 (75.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 2 |
| command_injection | hf-qwen7b-nf4-rank32 | 6/8 (75.000%) | 8/8 (100.000%) | 6/8 (75.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 2 |
| sql_injection | hf-qwen7b-nf4-base | 7/8 (87.500%) | 7/8 (87.500%) | 7/8 (87.500%) | 7/8 (87.500%) | 7/8 (87.500%) | 1 |
| sql_injection | hf-qwen7b-nf4-qlora | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 0 |
| sql_injection | hf-qwen7b-nf4-rank32 | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 0 |
| xss | hf-qwen7b-nf4-base | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 0 |
| xss | hf-qwen7b-nf4-qlora | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 0 |
| xss | hf-qwen7b-nf4-rank32 | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 8/8 (100.000%) | 0 |

## Difference vs prompted (percentage points)

| Class | Tag | Fix | Valid patch | Functional | Attack blocked | Scanner cleared |
| --- | --- | --- | --- | --- | --- | --- |
| Overall | hf-qwen7b-nf4-qlora | +18.750 | +25.000 | +18.750 | +25.000 | +31.250 |
| Overall | hf-qwen7b-nf4-rank32 | +15.625 | +25.000 | +18.750 | +21.875 | +31.250 |
| buffer_overflow | hf-qwen7b-nf4-qlora | -12.500 | -12.500 | -12.500 | -12.500 | +12.500 |
| buffer_overflow | hf-qwen7b-nf4-rank32 | -25.000 | -12.500 | -12.500 | -25.000 | +12.500 |
| command_injection | hf-qwen7b-nf4-qlora | +75.000 | +100.000 | +75.000 | +100.000 | +100.000 |
| command_injection | hf-qwen7b-nf4-rank32 | +75.000 | +100.000 | +75.000 | +100.000 | +100.000 |
| sql_injection | hf-qwen7b-nf4-qlora | +12.500 | +12.500 | +12.500 | +12.500 | +12.500 |
| sql_injection | hf-qwen7b-nf4-rank32 | +12.500 | +12.500 | +12.500 | +12.500 | +12.500 |
| xss | hf-qwen7b-nf4-qlora | +0.000 | +0.000 | +0.000 | +0.000 | +0.000 |
| xss | hf-qwen7b-nf4-rank32 | +0.000 | +0.000 | +0.000 | +0.000 | +0.000 |

## Macro average (unweighted mean of class percentages)

| Tag | Fix | Valid patch | Functional | Attack blocked | Scanner cleared |
| --- | --- | --- | --- | --- | --- |
| hf-qwen7b-nf4-base | 71.875% | 71.875% | 71.875% | 71.875% | 59.375% |
| hf-qwen7b-nf4-qlora | 90.625% | 96.875% | 90.625% | 96.875% | 90.625% |
| hf-qwen7b-nf4-rank32 | 87.500% | 96.875% | 90.625% | 93.750% | 90.625% |

![DEV rates by class](development_rates.svg)

## Check coverage

| Tag | Raw format accepted | Patch applied | Post-patch scanner completed | Scanner errors | Scanner skipped | Executed functional failures |
| --- | --- | --- | --- | --- | --- | --- |
| hf-qwen7b-nf4-base | 23/32 (71.875%) | 23/32 (71.875%) | 23/32 (71.875%) | 0 | 9 | 0 |
| hf-qwen7b-nf4-qlora | 31/32 (96.875%) | 31/32 (96.875%) | 31/32 (96.875%) | 0 | 1 | 2 |
| hf-qwen7b-nf4-rank32 | 31/32 (96.875%) | 31/32 (96.875%) | 31/32 (96.875%) | 0 | 1 | 2 |

## Paired outcomes and uncertainty

Each pair uses identical case IDs. Exact two-sided McNemar conditions on discordant cases; it is descriptive here, with no multiple-comparison correction. Wilson 95% intervals for every metric are in comparison.json. Patterned DEV cases are not a random production sample.

| Left vs right | Both | Left only | Right only | Neither | Exact p |
| --- | --- | --- | --- | --- | --- |
| hf-qwen7b-nf4-base vs hf-qwen7b-nf4-qlora | 22 | 1 | 7 | 2 | 0.0703125 |
| hf-qwen7b-nf4-base vs hf-qwen7b-nf4-rank32 | 21 | 2 | 7 | 2 | 0.1796875 |
| hf-qwen7b-nf4-qlora vs hf-qwen7b-nf4-rank32 | 27 | 2 | 1 | 2 | 1 |

| Tag | Fix Wilson 95% |
| --- | --- |
| hf-qwen7b-nf4-base | 54.63%–84.44% |
| hf-qwen7b-nf4-qlora | 75.78%–96.76% |
| hf-qwen7b-nf4-rank32 | 71.93%–95.03% |

Individual case IDs in all four paired groups are in [comparison.json](../results/development/comparison.json).

## Observed failure reasons (multiple per case)

| Class | Tag | Count and reason |
| --- | --- | --- |
| buffer_overflow | hf-qwen7b-nf4-base | 4 × scanner_finding_persisted |
| buffer_overflow | hf-qwen7b-nf4-qlora | 1 × INCLUDES contains a non-approved standard header; 2 × scanner_finding_persisted |
| buffer_overflow | hf-qwen7b-nf4-rank32 | 1 × INCLUDES contains a non-approved standard header; 2 × scanner_finding_persisted; 1 × sanitizer_error |
| command_injection | hf-qwen7b-nf4-base | 8 × response must contain exactly the target function |
| command_injection | hf-qwen7b-nf4-qlora | 2 × functional_test_failed |
| command_injection | hf-qwen7b-nf4-rank32 | 2 × functional_test_failed |
| sql_injection | hf-qwen7b-nf4-base | 1 × invalid_response_format |
| sql_injection | hf-qwen7b-nf4-qlora | None recorded |
| sql_injection | hf-qwen7b-nf4-rank32 | None recorded |
| xss | hf-qwen7b-nf4-base | None recorded |
| xss | hf-qwen7b-nf4-qlora | None recorded |
| xss | hf-qwen7b-nf4-rank32 | None recorded |

The prompted model had 8 strict format rejections on command-injection cases: cmdi_01, cmdi_02, cmdi_03, cmdi_04, cmdi_05, cmdi_06, cmdi_07, cmdi_08. The selected model failed executed functional checks on cmdi_03, cmdi_05. Scanner clearance may fail even when behavior passes. These outcomes identify where the difference occurs, not why training produced it.

## Limits and reproduction

Only eight observations per class. One case moves the class rate 12.5 pp. The previously published lenient sensitivity study reverses the ranking; it is not pooled here. Inference latency, actual GPU placement and truncation were not recorded per case. The recorded base revision is not a verified training revision. See [original study](../../docs/p5_finetuned_evaluation.md).

Source: `model-compare/results/dev/20261126T050228-38b4cf5e9834/records.jsonl` (SHA-256 `a9d8bafd48f9e2726c365d73a686785441a6286b244ac5b5091b9fbac5922c69`). Case rows link to preserved prompts, raw outputs and diffs; baseline/test/scanner logs are embedded in those original records. Run `python3 evaluation/scripts/evaluate_dev.py`. Selection policy is in `evaluation/configs/selection.json`. Published results predate this audit; the policy is not a retrospective claim of blinding.
