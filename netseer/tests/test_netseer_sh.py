"""Tests for netseer.sh with stub commands, so no real process is touched."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "netseer.sh"
NAMES = ["pgrep", "pkill", "ss", "curl", "sg", "setsid", "systemctl", "sudo", "ps"]
BLOCKED = {"pkill", "setsid", "sg", "sudo"}


@pytest.fixture
def env(tmp_path: Path) -> dict:
    """Copy the script and build stubs that log their name to a calls file."""
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    calls = tmp_path / "calls"
    calls.touch()
    for name in NAMES:
        body = f'echo {name} >> "$CALLS"\n'
        if name == "pgrep":
            body += '[ -n "${STUB_PGREP:-}" ] && { echo "$STUB_PGREP"; exit 0; }\nexit 1\n'
        elif name == "ss":
            body += 'echo "${STUB_SS:-}"\n'
        elif name == "curl":
            body += "exit 1\n"
        elif name == "ps":
            body += "echo 00:42\n"
        f = stubs / name
        f.write_text("#!/bin/sh\n" + body)
        f.chmod(0o755)
    shutil.copy(SCRIPT, tmp_path / "netseer.sh")
    return {**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}", "CALLS": str(calls),
            "DIR": str(tmp_path)}


def run(env: dict, *args: str, **extra: str) -> subprocess.CompletedProcess:
    """Run the copied script with the stub PATH."""
    e = {**env, **extra}
    return subprocess.run(["bash", str(Path(e["DIR"]) / "netseer.sh"), *args],
                          env=e, capture_output=True, text=True, timeout=30)


def calls(env: dict) -> list[str]:
    """Names of stubs called so far."""
    return Path(env["CALLS"]).read_text().split()


@pytest.mark.parametrize("args", [(), ("bogus",), ("start", "stop")])
def test_usage(env: dict, args: tuple) -> None:
    """Bad arguments give usage, exit 2 and call nothing."""
    r = run(env, *args)
    assert r.returncode == 2 and "Usage" in r.stderr
    assert calls(env) == []


def test_start_already_running(env: dict) -> None:
    """A running app is left alone."""
    r = run(env, "start", STUB_PGREP="123")
    assert r.returncode == 0 and "already running" in r.stdout
    assert not BLOCKED & set(calls(env))


@pytest.mark.parametrize("pid,code", [("123", 0), ("", 3)])
def test_status(env: dict, pid: str, code: int) -> None:
    """Status is read-only; exit 0 running, 3 stopped."""
    r = run(env, "status", STUB_PGREP=pid)
    assert r.returncode == code
    assert not BLOCKED & set(calls(env))


def test_start_port_taken(env: dict) -> None:
    """Another program on port 8000 stops the start."""
    r = run(env, "start", STUB_SS="LISTEN 0 128 0.0.0.0:8000")
    assert r.returncode == 1
    assert "setsid" not in calls(env)


def test_start_fails_at_once(env: dict) -> None:
    """A background process that dies immediately is reported."""
    r = run(env, "start")
    assert r.returncode == 1 and "failed to start" in r.stdout
