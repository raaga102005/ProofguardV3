"""Hardened git subprocess calls.

git runs with no user or system configuration, no hooks, no credential helpers,
and HTTPS as the only transport. The repository is cloned bare, so no file from
it is ever checked out by git.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess  # noqa: S404
import sys
import time
from pathlib import Path

from proofguard.ingest.errors import IngestError


def git_executable() -> str:
    found = shutil.which("git")
    if found is None:
        raise IngestError("git is not installed or not on PATH")
    return os.path.abspath(found)


def hardened_env(home: Path) -> dict[str, str]:
    """The caller's environment minus GIT_*, with config and HOME neutralised."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
    env.update(
        {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GCM_INTERACTIVE": "never",
            "GIT_NO_REPLACE_OBJECTS": "1",
            # An empty HOME keeps .netrc credentials and user config out of reach.
            "HOME": str(home),
            "USERPROFILE": str(home),
            "XDG_CONFIG_HOME": str(home),
        }
    )
    return env


def hardened_options() -> list[str]:
    settings = (
        "protocol.allow=never",
        "protocol.https.allow=always",
        f"core.hooksPath={os.devnull}",
        "core.symlinks=false",
        "core.protectNTFS=true",
        "core.protectHFS=true",
        "core.fsmonitor=false",
        "credential.helper=",
        "http.followRedirects=false",
        "transfer.fsckObjects=true",
    )
    return [arg for setting in settings for arg in ("-c", setting)]


def directory_size(path: Path) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                continue  # git renames temp files while we walk
    return total


def _kill_tree(proc: subprocess.Popen[bytes]) -> None:
    """Kill a process we started, including git's helper children."""
    if sys.platform == "win32":
        system_root = os.environ.get("SystemRoot", r"C:\Windows")
        taskkill = os.path.join(system_root, "System32", "taskkill.exe")
        subprocess.run(  # noqa: S603
            [taskkill, "/T", "/F", "/PID", str(proc.pid)], capture_output=True, check=False
        )
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    proc.kill()
    proc.wait()


def run_bounded(
    args: list[str],
    *,
    env: dict[str, str],
    watch_dir: Path,
    max_bytes: int,
    timeout_s: float,
    log_path: Path,
    poll_s: float = 0.2,
) -> None:
    """Run a command, killing it if it exceeds the time or disk budget."""
    deadline = time.monotonic() + timeout_s
    with log_path.open("wb") as log:
        proc = subprocess.Popen(  # noqa: S603
            args,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=log,
            start_new_session=sys.platform != "win32",
        )
        try:
            while proc.poll() is None:
                if time.monotonic() > deadline:
                    raise IngestError(f"clone exceeded {timeout_s:.0f}s")
                if directory_size(watch_dir) > max_bytes:
                    raise IngestError(f"clone exceeded {max_bytes} bytes")
                time.sleep(poll_s)
        finally:
            if proc.poll() is None:
                _kill_tree(proc)
    if proc.returncode != 0:
        message = log_path.read_bytes()[-500:].decode("utf-8", "replace").strip()
        if "could not read Username" in message or "not found" in message:
            raise IngestError("repository not found, or it is private (only public repos)")
        raise IngestError(f"git failed: {message}")
    if directory_size(watch_dir) > max_bytes:
        raise IngestError(f"clone exceeded {max_bytes} bytes")
