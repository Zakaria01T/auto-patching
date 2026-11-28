# Final evaluation — pending authorization and runtime readiness

**Benchmark: SEALED / NOT EXECUTED.** No case counts, fingerprint, benchmark scores, per-class results, security or functional conclusions are available. No benchmark result files have been created.

DEV selected **hf-qwen7b-nf4-qlora**, with 29/32 (90.625%) strict DEV fixes. This is not an estimate of final performance. See [development comparison](development_comparison.md) and [selection rationale](model_recommendation.md).

The decision freeze binds the selected adapter, prompts, reference data, evaluator, configuration and DEV evidence by SHA-256. Verify the manifest before readiness checks. Physical weights and the image must be available on a qualified host; the runtime attestation must be sealed there *before* unsealing. No fallback to Ollama, another adapter, or a rebuilt image. The explicit authorized command checks both freezes, preloads just the selected model, reserves one run, and journals all assigned cases using the same strict P1 procedure. An interrupted/failed run is retained; no automatic recovery.

Reproducibility commands and custody limitations: [evaluation guide](../README.md). DEV is small and format-sensitive; the legacy training revision, exact dtype and per-case inference latency were not established. Do not deploy unreviewed repairs or tune any component using final results.

## Recorded readiness checks

- Decision SHA-256: `1b7b6a116663427d5bbac1e0c33ee0832ea68710bf7221d5f4adcaf21a9c0879`; verification passed and the frozen DEV re-analysis reproduced the stored metrics without rewriting them.
- A separate [fresh DEV replay attempt](../results/development/independent_replay/dev/20261128T220027-51e464e713af/manifest.json) stopped at image inspection. Docker reported the pinned image was not installed. All 96 assignments are retained as infrastructure errors; no fresh quality score exists.
- [Selected-model runtime attestation](../results/development/runtime_preflight.log) stopped on missing torch package metadata. The pinned HF stack, base checkout, adapter files and GPU placement have not been attested; no runtime lock was issued.
- [Automated tests](../results/development/pytest.log) and [missing-authorization gate check](../results/development/gate_check.log) completed without opening the real dataset. The one-shot final flow was exercised only with synthetic cases.

**Next step:** provision and attest the pinned runtime without mounting the benchmark. Obtain separate owner authorization before the single final run.
