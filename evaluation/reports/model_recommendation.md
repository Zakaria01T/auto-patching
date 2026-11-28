# Model recommendation

**Select hf-qwen7b-nf4-qlora** for the single final evaluation, not for unattended production deployment.

| Class | Best strict fix count (ties retained) |
| --- | --- |
| buffer_overflow | hf-qwen7b-nf4-base |
| command_injection | hf-qwen7b-nf4-qlora, hf-qwen7b-nf4-rank32 |
| sql_injection | hf-qwen7b-nf4-qlora, hf-qwen7b-nf4-rank32 |
| xss | hf-qwen7b-nf4-base, hf-qwen7b-nf4-qlora, hf-qwen7b-nf4-rank32 |

Compared with the prompted model: valid patches 31/32 (96.875%) vs 23/32 (71.875%); functional passes 29/32 (90.625%) vs 23/32 (71.875%). More accepted patches and more verified remediations do not imply fewer observed functional regressions. No comparable per-case inference latency was archived.

The rank-32 candidate is reported, not discarded. P5 strict is primary; a lenient converter, retrying deployment service or different serving precision is a different system. No pre-approved production acceptance threshold was found.

## Final decision

```
Selected Model: hf-qwen7b-nf4-qlora
Selection Date: 2026-11-28 UTC
Development Dataset: corpus/dev/ (strict P5)
Development Fix Rate: 29/32 (90.625%)
Development Attack Blocked Rate: 31/32 (96.875%)
Development Functional Pass Rate: 29/32 (90.625%)
Development Scanner Clearance Rate: 29/32 (90.625%)
Decision Rationale: Highest all-case strict Fix Rate on the complete paired development matrix; no benchmark outcome was used.
Known Limitations: small paired DEV sample; strict-format sensitivity; legacy inference provenance.
Production Recommendation: human-reviewed pilot only after independent final validation; keep per-patch validation and rejection.
```
