# Paired development audit and sealed final evaluation

This is the decision/reporting layer over `model-compare/`, not a new patch validator.
The active study uses the approved Kaggle run1 strict P5 generations. Independent
re-analysis verifies the original Git blobs and checks all case digests, model/prompt
identities, answers, rebuilt prompts, strict normalization, Git application, baseline
calibration and per-check evidence. It does **not** re-run GPU inference, replay
attacks on the host, or count a saved report's percentages as evidence. Both
fine-tuned conditions from the original experiment remain visible. Historical
lenient results, Modal and mock outputs are ineligible for selection.

## Development (no authorization, no benchmark access)

From the repository root, Python 3.11+:

```sh
python3 model-compare/run.py check-dev
sha256sum -c evaluation/configs/selection.sha256
PYTHONPATH=.venv/lib/python3.12/site-packages /usr/bin/python3.12 -m pytest -q evaluation/tests model-compare/tests
python3 evaluation/scripts/evaluate_dev.py
# First time only; exclusive-create, never overwrite:
python3 evaluation/scripts/freeze_evaluation.py freeze
python3 evaluation/scripts/freeze_evaluation.py verify
```

The Python path above is specific to this checkout's mixed-version venv. With a
properly configured environment use `python -m pytest` and the same two explicit
test directories. Avoid the training overlap builder, whole-tree test discovery
and unscoped repo traversal while the final data are sealed.

`results/development/cases.json` contains the case matrix and references to the
original patch artifacts; `comparison.json` has all/applicable rates, separate
state counts, Wilson intervals, per-class and macro metrics, and paired IDs.
No unsupported case occurred in the archived matrix. Archive data and historical
evaluator code are bound to Git commit c741e6104378754c6b1729e07b9f2dd9c3547d6c.
The legacy CLI now rejects benchmark evaluation and scopes its Git status checks.
Its source hashes intentionally differ from the **historical** v3 freeze. For an
independent fresh historical Docker replay on a suitably provisioned host, use
that original revision's harness and frozen config together in a DEV-only
checkout (omit benchmark entirely). Do not edit the v3 hashes to make them pass.
Alternatively, after the decision freeze, `python3 evaluation/scripts/replay_dev.py`
uses the frozen current evaluator, the original generations and the identical
image/tool identity for a fresh DEV Docker replay. Its separate dated artifacts
are never inputs to the recommendation. Missing infrastructure is recorded and
returns exit 2; do not quote its incomplete counts as model scores.
The default audit runs without Docker, GPUs, model weights or external services.
After freezing, rerunning the audit compares results without rewriting them.

## Decision and runtime freeze

`freeze_manifest.json` plus `freeze_manifest.sha256` pin the decision, one model,
its weight identity, configured base revision, prompt and exemplar inventory,
generator, evaluator, scanner, resource limits, policy and DEV evidence. File
hashes bind **working-tree bytes**, including files not yet committed; HEAD is
provenance rather than a substitute for those hashes. Store the printed digest
with the evaluator owner off-machine. These local flags, digests and exclusive
files prevent accidental drift and reruns, not deliberate tampering by someone
with write access. Preserve both locks, reports, logs and the reservation in
durable, access-controlled storage; allow only the final operator to mount the
sealed corpus. Never delete a reservation to retry.

The final provider loads only the selected checkpoint, offline. On the dedicated
Linux evaluation host, supply the pinned Docker image by immutable ID (do not
build a substitute), the versions in `inference_environment`, two Tesla T4s, and:

- `~/.local/share/autopatch-p5/base/`: trusted Git/LFS checkout of the **base
  repository**, at the manifest revision. Materialize tokenizer/config and
  safetensors locally. The verifier checks the Git tree and LFS object digests;
  no remote Python code or pickle weights are accepted.
- `~/.local/share/autopatch-p5/<selected tag>/`: just the genuine
  `adapter_model.safetensors` and `adapter_config.json`. Check training-source
  provenance with the artifact owner. The weights must match the DEV digest and
  the rank/alpha/dropout/targets must match the recipe. Config bytes and actual
  model placement are captured by the runtime attestation.

Before granting benchmark access, run:

```sh
python3 evaluation/scripts/freeze_evaluation.py verify
python3 evaluation/scripts/freeze_evaluation.py attest-runtime
```

This loads the selected model, checks the image/tool versions and writes
`runtime_lock.json` and its digest **without opening the benchmark**. An absent
runtime lock means runtime equivalence has not been attested. The historical
training revision, model dtype and exact GPU placement cannot be recovered from
run1. The final protocol fixes float16 and auto placement explicitly; it does
not claim bitwise equivalence to the legacy GPU run. No fallback backend.

## Final (requires separately recorded owner authorization)

Do **not** run this in development. After both freezes and explicit owner approval:

```sh
python3 evaluation/scripts/evaluate_benchmark.py \
  --freeze-manifest evaluation/freeze_manifest.json \
  --confirm-sealed-evaluation
```

The command verifies both locks and live readiness before exclusively creating
`results/benchmark/` and opening the dataset. One assigned row per case, no
cross-model comparison, no retries. Live inference has an external process
deadline; patched code runs only in the existing constrained containers. Save
journal and original per-case artifacts even if the run fails. Machine-readable
records, CSV, summary and updated final report are emitted for completed
assignments; infrastructure failures suppress publishable rates. A preflight
failure is not an executed benchmark. In case of an interrupted reservation,
preserve its contents and review with the owner; no automatic resume or rerun.
