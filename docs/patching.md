# P2 candidate assembly

On the original upload, build the target with
`patcher.build_model_input(finding, source_text(original_bytes, language))`.
`source_text` is in `patcher.reinsertion` and preserves the uploaded line
endings. Use `patcher.patch_service.generate_patch` (or `parse_reply` for an
existing model answer) to obtain a `PatchResult`.

Once the current attempt has its raw answer and corrected function recorded,
pass its pending log, including earlier attempts, to:

```python
from patcher import assemble_candidate

candidate = assemble_candidate(upload_id, target, patch_result, attempt_log)
```

By default, P2 reads `data/uploads/<id>/original` and uses the basename in
`meta.json` for the Git headers. For a staged nested upload, pass its
upload-relative `source_path` explicitly. The returned snapshot contains only
`diff`, `patched_preview`, and `attempt_log`. The candidate's attempt keeps a
null `validation_result`. The caller owns job metadata, failed attempt
persistence, and P3 dispatch; the current HTTP API is still scan-only.

The module re-locates the finding's function and checks its exact text and the
extracted source fingerprint. It generates a three-context-line Git patch with
`difflib`, runs `git apply --check` in a temporary workspace, then applies the
patch there and checks its bytes against the preview. It publishes those exact
patch bytes to `data/uploads/<id>/patch_attempt_<n>.diff` without replacing any
existing artifact. The original upload is read-only. Applicability is not
functional or security validation.

Supported source is UTF-8 without BOM, with consistent LF or CRLF. Patch paths
use portable ASCII components (letters, digits, underscores, dots and hyphens;
no leading dot or hyphen). Publication requires a POSIX filesystem supporting
directory descriptors, no-follow opens, and hard links. Python candidates must
preserve the function signature and decorators. C reinsertion recognizes
conventional function definitions and checks lexical structure, not complete C
syntax or semantics; it rejects header additions and unsupported function
forms rather than editing outside the target. Handle `FunctionReinsertionError`
or `PatchAssemblyError` using the existing `PatchError` convention. Do not expose
raw Git diagnostics or source in public error messages.
