"""P2 candidate assembly. Source and model output are parsed, never executed."""

import ast
import codecs
from dataclasses import dataclass
import difflib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import tokenize
from typing import Callable, TypedDict
from uuid import UUID, uuid4

from .model_input import AmbiguousTarget, ModelInput
from .model_input.context import slice_function
from .model_input.locator import _mask_c, locate
from .patch_service import PatchError, PatchResult

UPLOAD_DIR = Path(__file__).resolve().parents[1] / "data" / "uploads"


class FunctionReinsertionError(PatchError):
    """The selected function cannot safely be replaced."""


@dataclass(frozen=True)
class GitCheck:
    returncode: int
    stdout: bytes
    stderr: bytes


class PatchAssemblyError(PatchError):
    """Candidate construction or publication failed; code identifies the stage."""

    def __init__(self, code: str, message: str, git_result: GitCheck | None = None):
        super().__init__(message)
        self.code = code
        self.git_result = git_result


class Attempt(TypedDict):
    attempt_number: int
    raw_model_answer: str | None
    corrected_function: str | None
    diff: str | None
    validation_result: dict | None
    timestamp: str


class Candidate(TypedDict):
    diff: str
    patched_preview: str
    attempt_log: list[Attempt]


def source_text(data: bytes, language: str) -> str:
    """Decode supported upload text without translating newlines."""
    try:
        if language == "python":
            encoding = tokenize.detect_encoding(io.BytesIO(data).readline)[0]
            if codecs.lookup(encoding).name not in {"utf-8", "utf-8-sig"}:
                raise ValueError
        text = data.decode("utf-8")
        if text.startswith("\ufeff") or "\x00" in text or "\r" in text.replace("\r\n", ""):
            raise ValueError
        if "\r\n" in text and "\n" in text.replace("\r\n", ""):
            raise ValueError
        return text
    except (UnicodeError, SyntaxError, LookupError, ValueError):
        raise PatchAssemblyError("encoding", "Use UTF-8 without BOM and consistent LF or CRLF") from None


def _signature(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple:
    nodes = [fn.args, fn.returns, *fn.decorator_list, *getattr(fn, "type_params", [])]
    return type(fn), fn.name, tuple(ast.dump(n) if n is not None else None for n in nodes)


def _python_replace(source: str, start: int, end: int, code: str) -> str:
    lines = source.split("\n")
    old = "\n".join(lines[start - 1:end])
    indent = re.match(r"[ \t]*", lines[start - 1])[0]
    # Parse in its original indentation context, without dedenting literal contents.
    old_tree = ast.parse("if True:\n" + old if indent else old)
    nodes = old_tree.body[0].body if indent else old_tree.body
    if len(nodes) != 1 or not isinstance(nodes[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise ValueError("range does not delimit a single function")
    old_fn = nodes[0]
    try:
        new_tree = ast.parse(code)
        new_nodes = new_tree.body
    except IndentationError:
        if not indent or not code.startswith(indent):
            raise
        new_nodes = ast.parse("if True:\n" + code).body[0].body
    else:
        if indent:
            literals = set()
            string_start = []
            for token in tokenize.generate_tokens(io.StringIO(code).readline):
                name = tokenize.tok_name[token.type]
                if token.type == tokenize.STRING:
                    literals.update(range(token.start[0] + 1, token.end[0] + 1))
                elif name in {"FSTRING_START", "TSTRING_START"}:
                    string_start.append(token.start[0])
                elif name in {"FSTRING_END", "TSTRING_END"}:
                    literals.update(range(string_start.pop() + 1, token.end[0] + 1))
            code = "\n".join((indent + line if line and i not in literals else line)
                             for i, line in enumerate(code.split("\n"), 1))
    if len(new_nodes) != 1 or not isinstance(new_nodes[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise ValueError("expected exactly one corrected function")
    new_fn = new_nodes[0]
    if _signature(old_fn) != _signature(new_fn):
        raise ValueError("function identity, signature or decorators changed")
    # AST columns are UTF-8 byte offsets on the last line.
    last = lines[end - 1].encode("utf-8")
    suffix = last[old_fn.end_col_offset:].decode("utf-8")
    replacement = code + suffix
    preview = "\n".join([*lines[:start - 1], replacement, *lines[end:]])
    # Check scope as well as syntax: no siblings can be introduced or moved.
    before, after = ast.parse(source), ast.parse(preview)

    def erase(tree: ast.Module, last_line: int, expected: ast.AST) -> None:
        matches = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                   and min([n.lineno, *(d.lineno for d in n.decorator_list)]) == start
                   and n.end_lineno == last_line]
        if len(matches) != 1 or ast.dump(matches[0]) != ast.dump(expected):
            raise ValueError("replacement changed the function's scope or structure")
        matches[0].body = [ast.Pass()]
    erase(before, end, old_fn)
    erase(after, start + code.count("\n"), new_fn)
    if ast.dump(before) != ast.dump(after):
        raise ValueError("replacement changed surrounding Python code")
    # Parsing alone accepts some invalid statements, e.g. break outside a loop.
    # Compile for syntax and scope checks only; never execute the code object.
    compile(preview, "<candidate>", "exec", dont_inherit=True)
    return preview


def _c_bounds(fragment: str) -> tuple[str, int, int]:
    # The shared locator supplies line ranges. For a C slice, require a
    # standalone conventional definition with a balanced body and no siblings.
    masked = _mask_c(fragment)
    brace = masked.find("{")
    if brace < 0 or not re.fullmatch(
        r"\s*(?:[A-Za-z_]\w*\s+|\*\s*)+[A-Za-z_]\w*\s*\([^{};]*\)\s*",
        masked[:brace],
    ):
        raise ValueError("unsupported C function signature or ambiguous range")
    start = len(masked) - len(masked.lstrip())
    if re.search(r"(?m)^[ \t]*#", fragment[:start]):
        raise ValueError("preprocessor directive precedes C function")
    delimiters = ["}"]
    for i in range(brace + 1, len(masked)):
        ch = masked[i]
        if ch in "{([":
            delimiters.append({"{": "}", "(": ")", "[": "]"}[ch])
        elif ch in "})]" and ch != delimiters.pop():
            break
        if not delimiters:
            if masked[i + 1:].strip():
                break
            return " ".join(re.findall(r"\w+|[^\s]", masked[start:brace])), start, i + 1
    raise ValueError("unbalanced C body or extra code in function range")


def _c_replace(source: str, start: int, end: int, code: str) -> str:
    lines = source.split("\n")
    old = "\n".join(lines[start - 1:end])
    # The C locator handles conventional lexical forms only. Reject forms
    # that can hide directives, glue lines, or change the effective braces.
    if any(token in old or token in code for token in ("??", "<%", "%>", "%:")) or re.search(
        r"\\[ \t]*\n", old + "\n" + code,
    ):
        raise ValueError("unsupported C continuation or alternate token")
    sig, begin, stop = _c_bounds(old)
    new_sig, new_start, new_end = _c_bounds(code)
    if (new_sig != sig or code[:new_start].strip() or code[new_end:].strip()
            or re.search(r"(?m)^[ \t]*#", code)):
        raise ValueError("expected only the original C signature and a replacement body")
    result = old[:begin] + code[new_start:new_end] + old[stop:]
    return "\n".join([*lines[:start - 1], result, *lines[end:]])


def reinsert_function(source: str, target: ModelInput, corrected_function: str) -> str:
    """Re-locate and verify the same extraction before replacing a single range."""
    if not corrected_function.strip() or "\x00" in corrected_function:
        raise FunctionReinsertionError("function reinsertion failed: corrected function is empty or malformed")
    try:
        found = locate(target.language, source, target.file, target.line)
        newline = "\r\n" if "\r\n" in source else "\n"
        line_count = source.count("\n") + bool(source and not source.endswith("\n"))
        start, end = found.start_line, found.end_line
        if not 1 <= start <= target.line <= end <= line_count:
            raise ValueError("invalid source range")
        if (found.name != target.function_name or found.class_name != target.class_name
                or slice_function(source, found) != target.function_source
                or (target.source_digest is not None
                    and hashlib.sha256(source.encode("utf-8")).hexdigest() != target.source_digest)):
            raise ValueError("stale extraction metadata")
        code = corrected_function.replace("\r\n", "\n").strip("\n")
        if "\r" in code:
            raise ValueError("unsupported corrected function line ending")
        normal = source.replace("\r\n", "\n")
        if "\r" in normal or (newline == "\r\n" and "\n" in source.replace("\r\n", "")):
            raise ValueError("unsupported source line endings")
        replace = _python_replace if target.language == "python" else _c_replace
        return replace(normal, start, end, code).replace("\n", newline)
    except (AmbiguousTarget, SyntaxError, ValueError, tokenize.TokenError, RecursionError) as exc:
        if isinstance(exc, AmbiguousTarget):
            message = exc.reason
        elif type(exc) is ValueError:
            message = str(exc)
        else:
            message = "invalid function syntax or unsupported nesting"
        raise FunctionReinsertionError(f"function reinsertion failed: {message}") from None


def _relative(path: str) -> Path:
    # Literal Git headers, no quoting/escaping ambiguity or reserved dot paths.
    if any(not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", p) or p.endswith(".")
           for p in path.split("/")):
        raise PatchAssemblyError("path", "unsafe or unsupported patch path")
    return Path(path)


def _lines(data: bytes) -> list[bytes]:
    chunks = data.split(b"\n")
    return [c + b"\n" for c in chunks[:-1]] + ([chunks[-1]] if chunks[-1] else [])


def generate_unified_diff(original: bytes, preview: bytes, relative_path: str) -> bytes:
    """Generate a deterministic, single-file, three-context-line Git patch."""
    path = _relative(relative_path).as_posix().encode("ascii")
    if original == preview:
        raise PatchAssemblyError("no_change", "corrected function did not change the source")
    diff = difflib.diff_bytes(
        difflib.unified_diff, _lines(original), _lines(preview), b"a/" + path, b"b/" + path, n=3,
    )
    return b"".join(
        line if line.endswith(b"\n") else line + b"\n\\ No newline at end of file\n"
        for line in diff
    )


def check_patch(original: bytes, preview: bytes, relative_path: str, patch: bytes) -> GitCheck:
    """Verify the generated patch and its exact output in a disposable directory."""
    path = _relative(relative_path)
    if patch != generate_unified_diff(original, preview, relative_path):
        raise PatchAssemblyError("patch_mismatch", "patch was not generated from this source and preview")
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
    try:
        with tempfile.TemporaryDirectory(prefix="p2-apply-") as tmp:
            root = Path(tmp)
            work = root / "work"
            staged = work / path
            staged.parent.mkdir(parents=True)
            staged.write_bytes(original)
            diff = root / "candidate.diff"
            diff.write_bytes(patch)
            env["GIT_CEILING_DIRECTORIES"] = str(root)
            result = _git_apply(work, diff, env, "--check")
            _git_apply(work, diff, env)
            if staged.read_bytes() != preview:
                raise PatchAssemblyError("preview_mismatch", "Git output differs from the candidate preview")
            return result
    except OSError:
        raise PatchAssemblyError("workspace", "could not use the isolated Git workspace") from None


def _git_apply(work: Path, patch: Path, env: dict[str, str], *flags: str) -> GitCheck:
    try:
        process = subprocess.run(
            ["git", "apply", *flags, "--", str(patch)],
            cwd=work, capture_output=True, timeout=10, env=env,
        )
    except FileNotFoundError:
        raise PatchAssemblyError("git_missing", "Git executable is unavailable") from None
    except subprocess.TimeoutExpired:
        raise PatchAssemblyError("git_timeout", "Git applicability check timed out") from None
    except OSError:
        raise PatchAssemblyError("git_execution", "could not start Git") from None
    result = GitCheck(process.returncode, process.stdout, process.stderr)
    if result.returncode:
        raise PatchAssemblyError("git_apply", "Git rejected the generated patch", result)
    return result


def _open_directory(path: Path, parent: int | None = None) -> int:
    """Pin a directory beneath a trusted descriptor without following symlinks."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    if parent is None:
        current = os.open(path.anchor, flags)
        parts = path.parts[1:]
    else:
        current = os.dup(parent)
        parts = path.parts
    try:
        for part in parts:
            if part == "..":
                raise OSError("directory traversal is not allowed")
            child = os.open(part, flags, dir_fd=current)
            os.close(current)
            current = child
        return current
    except BaseException:
        os.close(current)
        raise


def _read_upload(folder: int, path: Path) -> bytes:
    """Read a regular file under the pinned job directory, without following links."""
    try:
        current = _open_directory(path.parent, folder)
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=current)
        finally:
            os.close(current)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise OSError("source is not a regular file")
            return stream.read()
    except FileNotFoundError:
        raise PatchAssemblyError("source_missing", "upload file is missing") from None
    except OSError:
        raise PatchAssemblyError("path", "cannot read an unsafe or inaccessible upload file") from None


def _publish(folder: int, name: str, patch: bytes, verify_original: Callable[[], None]) -> None:
    temp = ".patch-" + uuid4().hex
    try:
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(patch)
                stream.flush()
                os.fsync(stream.fileno())
            verify_original()
            # A hard link publishes the complete bytes atomically without
            # replacing any prior file, directory, or symlink at the name.
            os.link(temp, name, src_dir_fd=folder, dst_dir_fd=folder, follow_symlinks=False)
            try:
                verify_original()
            except PatchAssemblyError:
                os.unlink(name, dir_fd=folder)
                raise
        finally:
            os.unlink(temp, dir_fd=folder)
    except FileExistsError:
        raise PatchAssemblyError("artifact_exists", "attempt patch already exists") from None
    except OSError:
        raise PatchAssemblyError("storage", "could not store the validated patch") from None


def assemble_candidate(
    upload_id: str,
    target: ModelInput,
    result: PatchResult,
    attempt_log: list[Attempt],
    *,
    uploads_dir: Path = UPLOAD_DIR,
    source_path: str | None = None,
    fixes: list[tuple[ModelInput, str]] | None = None,
) -> Candidate:
    """Publish a checked P2 candidate and return a snapshot for P3.

    The default reads API storage (original + meta.json). A caller with an
    already-staged nested upload can supply its upload-relative source_path.

    fixes: several corrected functions for one candidate, as (target, corrected_function)
    in the order they are applied. Each target must have been built from the source as
    it is after the fixes before it (the upload's own source for the first). The diff
    is still one diff against the original upload. Without fixes, target and
    result.corrected_function are the one fix. result is then the combined result of
    all fixes (its corrected_function is what the attempt log holds).
    """
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise PatchAssemblyError("storage", "safe patch publication requires POSIX directory descriptors")
    try:
        valid = str(UUID(upload_id)) == upload_id
    except (ValueError, TypeError, AttributeError):
        valid = False
    if not valid:
        raise PatchAssemblyError("upload_id", "expected a canonical upload UUID")
    if not attempt_log or any(
        set(a) != set(Attempt.__annotations__)
        or type(a["attempt_number"]) is not int
        or a["attempt_number"] != i
        for i, a in enumerate(attempt_log, 1)
    ):
        raise PatchAssemblyError("attempt", "expected an ordered attempt log starting at one")
    attempts = [a.copy() for a in attempt_log]
    attempt = attempts[-1]
    if (not isinstance(attempt["timestamp"], str) or not attempt["timestamp"]
            or attempt["diff"] is not None or attempt["validation_result"] is not None
            or attempt["corrected_function"] != result.corrected_function
            or not isinstance(attempt["raw_model_answer"], str)):
        raise PatchAssemblyError("attempt", "expected a pending attempt with the parsed candidate")
    try:
        folder = _open_directory(uploads_dir.absolute() / upload_id)
    except FileNotFoundError:
        raise PatchAssemblyError("source_missing", "upload directory is missing") from None
    except OSError:
        raise PatchAssemblyError("path", "cannot open the upload directory safely") from None
    try:
        if source_path is None:
            try:
                meta = json.loads(_read_upload(folder, Path("meta.json")))
                filename = meta["filename"]
                if meta["id"] != upload_id or meta["language"] != target.language or "/" in filename:
                    raise ValueError
                logical, physical = _relative(filename), Path("original")
            except (ValueError, TypeError, KeyError, UnicodeError):
                raise PatchAssemblyError("path", "invalid upload metadata") from None
        else:
            logical = physical = _relative(source_path)
        steps = list(fixes) if fixes else [(target, result.corrected_function)]
        if any(step.file not in {"original", logical.as_posix()} for step, _ in steps):
            raise FunctionReinsertionError("function reinsertion failed: finding does not identify this source")
        original = _read_upload(folder, physical)
        sha = hashlib.sha256(original).digest()

        def verify_original() -> None:
            try:
                current = _read_upload(folder, physical)
            except PatchAssemblyError:
                raise PatchAssemblyError("integrity", "original upload disappeared or was redirected") from None
            if hashlib.sha256(current).digest() != sha or current != original:
                raise PatchAssemblyError("integrity", "original upload changed during candidate assembly")
        try:
            source = source_text(original, target.language)
            if result.includes:
                existing = set(re.findall(r"(?m)^[ \t]*#[ \t]*include[ \t]+(<[A-Za-z0-9_]+\.h>)[ \t]*\r?$", source))
                if target.language != "c" or not set(result.includes) <= existing:
                    raise FunctionReinsertionError("candidate requires header edits outside the function")
            preview = source
            for step, code in steps:
                preview = reinsert_function(preview, step, code)
            encoded = preview.encode("utf-8")
            diff = generate_unified_diff(original, encoded, logical.as_posix())
            check_patch(original, encoded, logical.as_posix(), diff)
        finally:
            verify_original()
        _publish(folder, f"patch_attempt_{attempt['attempt_number']}.diff", diff, verify_original)
        attempt["diff"] = diff.decode("utf-8")
        return {"diff": attempt["diff"], "patched_preview": preview, "attempt_log": attempts}
    finally:
        os.close(folder)
