import json
from pathlib import Path
import shutil
import subprocess

import pytest

from validation import runner, sandbox


@pytest.fixture
def sandbox_on(monkeypatch):
    monkeypatch.setenv("VALIDATION_SANDBOX", "docker")


def fake_run(returncode=0, stdout=b"", stderr=b"", calls=None):
    def run(argv, **kwargs):
        if calls is not None:
            calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, returncode, stdout, stderr)
    return run


# ---------------------------------------------------------------- switch and command

@pytest.mark.parametrize("value, expected", [(None, True), ("docker", True), ("off", False), (" OFF ", False),
                                             ("yes", True), ("", True)])
def test_sandbox_is_on_unless_explicitly_off(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv("VALIDATION_SANDBOX", raising=False)
    else:
        monkeypatch.setenv("VALIDATION_SANDBOX", value)
    assert sandbox.enabled() is expected


def test_docker_command_is_locked_down_and_mounts_no_uploads():
    argv = sandbox.docker_argv("autopatch-validate-x", "img:tag")
    for flag in ("--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
                 "--security-opt=no-new-privileges", "--user=65534:65534", "--pids-limit=128"):
        assert flag in argv
    mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
    assert mounts == [f"{sandbox.ROOT / f}:/repo/{f}:ro" for f in ("validation", "training", "corpus")]
    assert not any("data" in m.split(":")[0].split("/") for m in mounts)
    assert argv[-3:] == ["img:tag", "-I", sandbox.ENTRY]


def test_image_can_be_chosen(monkeypatch):
    monkeypatch.setenv("VALIDATION_IMAGE", "sha256:abc")
    assert sandbox.image() == "sha256:abc"


# ---------------------------------------------------------------- fails closed

def test_no_docker_command_fails_the_step_without_running_anything(monkeypatch):
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: None)
    monkeypatch.setattr(sandbox.subprocess, "run", lambda *a, **k: pytest.fail("must not run"))
    result = sandbox.functional_step(b"a", b"b", "python")
    assert result["passed"] is False and result["mode"] == "none"
    assert result["output"].startswith("no functional test available: the validation sandbox is unavailable")


@pytest.mark.parametrize("code", [125, 126, 127])
def test_container_that_cannot_start_is_unavailable(monkeypatch, code):
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(sandbox.subprocess, "run", fake_run(code, stderr=b"Unable to find image 'img' locally"))
    result = sandbox.functional_step(b"a", b"b", "c")
    assert result["mode"] == "none" and result["passed"] is False
    assert "Unable to find image" in result["output"]


def test_timeout_removes_the_container_and_fails(monkeypatch):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        if argv[:2] == ["docker", "run"]:
            raise subprocess.TimeoutExpired(argv, kwargs["timeout"])
        return subprocess.CompletedProcess(argv, 0, b"", b"")
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(sandbox.subprocess, "run", run)
    result = sandbox.functional_step(b"a", b"b", "python", timeout=7)
    name = next(a for a in calls[0] if a.startswith("--name=")).split("=", 1)[1]
    assert calls[1] == ["docker", "rm", "-f", name]
    assert result == {"passed": False, "mode": "generated",
                      "output": "functional test: the sandboxed step did not finish within 7 seconds"}


@pytest.mark.parametrize("stdout", [b"", b"hello\n", sandbox.MARK.encode() + b"not json\n",
                                    sandbox.MARK.encode() + b'{"passed": "yes", "mode": "x", "output": ""}\n'])
def test_missing_or_bad_result_fails(monkeypatch, stdout):
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(sandbox.subprocess, "run", fake_run(1, stdout=stdout, stderr=b"Traceback"))
    result = sandbox.functional_step(b"a", b"b", "python", case="sqli_01")
    assert result["passed"] is False and result["mode"] == "corpus"
    assert "ended without a result (exit 1)" in result["output"]


def test_request_and_last_result_line(monkeypatch):
    calls = []
    answer = {"passed": True, "mode": "generated", "output": "ok"}
    stdout = (b"noise\n" + sandbox.MARK.encode() + b'{"passed": false, "mode": "generated", "output": "old"}\n'
              + sandbox.MARK.encode() + json.dumps(answer).encode() + b"\n")
    monkeypatch.setattr(sandbox.shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(sandbox.subprocess, "run", fake_run(0, stdout=stdout, calls=calls))
    assert sandbox.functional_step(b"\xff orig", b"new", "python", case=None) == answer
    request = json.loads(calls[0][1]["input"])
    assert request["original"] == "/yBvcmln" and request["case"] is None and request["language"] == "python"


# ---------------------------------------------------------------- runner wiring

def test_runner_uses_the_sandbox_by_default(tmp_path, monkeypatch, sandbox_on):
    original, patched = tmp_path / "o.py", tmp_path / "p.py"
    original.write_bytes(b"def f(x):\n    return x\n")
    patched.write_bytes(b"def f(x):\n    return str(x)\n")
    seen = []
    monkeypatch.setattr(sandbox, "functional_step",
                        lambda o, p, language, case: seen.append((o, p, language, case)) or
                        {"passed": True, "mode": "generated", "output": "sandboxed"})
    monkeypatch.setattr(runner, "run_functional", lambda *a, **k: pytest.fail("must not run on the host"))
    monkeypatch.setattr(runner.functional, "differential_check", lambda *a, **k: pytest.fail("must not run on the host"))
    assert runner._functional_step(original, patched, "python", None)["output"] == "sandboxed"
    assert seen == [(original.read_bytes(), patched.read_bytes(), "python", None)]


def test_runner_runs_on_host_only_when_off(tmp_path, monkeypatch):
    original, patched = tmp_path / "o.py", tmp_path / "p.py"
    original.write_text("def f(x):\n    return x\n")
    patched.write_text("def f(x):\n    return x\n")
    monkeypatch.setattr(sandbox, "functional_step", lambda *a, **k: pytest.fail("sandbox is off"))
    monkeypatch.setattr(runner.functional, "differential_check",
                        lambda o, p, language: {"passed": True, "mode": "generated", "output": "host"})
    assert runner._functional_step(original, patched, "python", None)["output"] == "host"


# ---------------------------------------------------------------- the real container

def _image_ready():
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(["docker", "image", "inspect", sandbox.image()], capture_output=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


docker_only = pytest.mark.skipif(not _image_ready(), reason="needs docker and the validation image")

PROBE = '''
import os, socket

def probe(name):
    seen = []
    try:
        socket.create_connection(("1.1.1.1", 53), timeout=2).close()
        seen.append("net=open")
    except OSError:
        seen.append("net=blocked")
    try:
        open("/repo/validation/written_by_upload", "w").close()
        seen.append("code=writable")
    except OSError:
        seen.append("code=readonly")
    seen.append("uploads=" + ("visible" if os.path.exists("/repo/data") else "absent"))
    seen.append("uid=" + str(os.getuid()))
    return ";".join(seen)
'''


@docker_only
def test_upload_code_is_contained(sandbox_on):
    patched = PROBE.replace('return ";".join(seen)', 'return "patched"')
    result = sandbox.functional_step(PROBE.encode(), patched.encode(), "python")
    assert result["passed"] is False and result["mode"] == "generated", result
    assert "net=blocked;code=readonly;uploads=absent;uid=65534" in result["output"]
    assert not (sandbox.ROOT / "validation" / "written_by_upload").exists()


@docker_only
def test_python_fix_that_keeps_behaviour_passes_in_the_sandbox(sandbox_on):
    original = b'def greet(name):\n    return "<p>" + name + "</p>"\n'
    patched = b'from html import escape\n\ndef greet(name):\n    return "<p>" + escape(name) + "</p>"\n'
    result = sandbox.functional_step(original, patched, "python")
    assert result["passed"] is True and result["mode"] == "generated", result


@docker_only
def test_c_fix_is_built_and_run_in_the_sandbox(sandbox_on):
    original = (b'#include <stdio.h>\n#include <string.h>\n'
                b'void greet(const char *name) {\n    char buf[32];\n    strcpy(buf, name);\n'
                b'    printf("hi %s\\n", buf);\n}\n')
    patched = original.replace(b"strcpy(buf, name);", b"snprintf(buf, sizeof(buf), \"%s\", name);")
    result = sandbox.functional_step(original, patched, "c")
    assert result["passed"] is True and result["mode"] == "generated", result


@docker_only
def test_corpus_case_runs_p4_check_in_the_sandbox(sandbox_on):
    from validation.functional import find_case
    folder = next(p for p in sorted((sandbox.ROOT / "corpus" / "dev").glob("xss_*")) if (p / "source.py").exists())
    source = (folder / "source.py").read_bytes()
    case = find_case(source)
    assert case == folder.name
    result = sandbox.functional_step(source, source, "python", case=case)
    assert result["mode"] == "corpus" and result["case_id"] == case
    assert isinstance(result["passed"], bool) and result["output"]
