"""Past versions of env and key files, read from a full clone."""

from __future__ import annotations

import re
import subprocess  # noqa: S404
import threading
from collections.abc import Callable
from dataclasses import dataclass

from proofguard.ingest.errors import IngestError
from proofguard.ingest.limits import IngestLimits

_SECRET_FILE = re.compile(
    r"(^|/)(\.env[^/]*|[^/]*\.env|[^/]*\.(pem|key|p12)|id_(rsa|ed25519)|"
    r"[^/]*(service[-_]?account|credentials|secrets?)[^/]*\.json)$",
    re.IGNORECASE,
)
_EXAMPLE = re.compile(r"example|sample|template|\.dist$", re.IGNORECASE)


@dataclass(frozen=True)
class FileVersion:
    path: str
    commit: str
    text: str


@dataclass(frozen=True)
class History:
    versions: tuple[FileVersion, ...]  # newest first
    commits: int
    gap: str = ""  # why the search was incomplete, if it was


def read_history(
    command: list[str],
    env: dict[str, str],
    limits: IngestLimits,
    read_blob: Callable[[str], bytes | None],
    printable: Callable[[str], str],
) -> History:
    """`command` is a hardened git prefix; `read_blob` returns None for oversized blobs."""
    args = [*command, "log", "--all", "--no-renames", "--no-abbrev", "--raw", "-z"]
    args += ["--diff-filter=AM", "--format=%H", f"--max-count={limits.max_commits}"]
    try:
        done = subprocess.run(  # noqa: S603
            args, env=env, capture_output=True, timeout=limits.read_timeout_s, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise IngestError("timed out reading the history") from exc
    if done.returncode != 0:
        raise IngestError("could not read the history")

    count = subprocess.run(  # noqa: S603
        [*command, "rev-list", "--all", "--count"],
        env=env,
        capture_output=True,
        timeout=limits.read_timeout_s,
        check=False,
    )
    total = int(count.stdout.decode("ascii").strip() or 0)

    wanted: list[tuple[str, str, str]] = []  # path, commit, blob
    seen: set[tuple[str, str]] = set()
    commit, blob = "", ""
    for record in done.stdout.split(b"\0"):
        item = record.decode("utf-8", "surrogateescape").lstrip("\n")
        if item.startswith(":"):
            mode, blob = item.split()[1], item.split()[3]
            blob = blob if mode.startswith("100") else ""
        elif blob:
            if _SECRET_FILE.search(item) and not _EXAMPLE.search(item.rsplit("/", 1)[-1]):
                if (item, blob) not in seen:
                    seen.add((item, blob))
                    wanted.append((item, commit, blob))
            blob = ""
        elif item:
            commit = item.strip()

    gaps = []
    if total > limits.max_commits:
        gaps.append(f"only the newest {limits.max_commits} of {total} commits were searched")
    if len(wanted) > limits.max_history_files:
        gaps.append(f"only {limits.max_history_files} file versions were read")
    versions: list[FileVersion] = []
    skipped = 0
    for path, commit, blob in wanted[: limits.max_history_files]:
        data = read_blob(blob)
        if data is None:
            skipped += 1
            continue
        versions.append(FileVersion(printable(path), commit, data.decode("utf-8", "replace")))
    if skipped:
        gaps.append(f"{skipped} oversized file version(s) were not read")
    return History(tuple(versions), min(total, limits.max_commits), "; ".join(gaps))


def read_blob_bounded(
    command: list[str], env: dict[str, str], limits: IngestLimits, oid: str
) -> bytes | None:
    watchdog_s = limits.read_timeout_s
    with subprocess.Popen(  # noqa: S603
        [*command, "cat-file", "blob", oid],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        watchdog = threading.Timer(watchdog_s, proc.kill)
        watchdog.start()
        try:
            assert proc.stdout is not None  # noqa: S101
            data = proc.stdout.read(limits.max_file_bytes + 1)
            if len(data) > limits.max_file_bytes:
                proc.kill()
                return None
        finally:
            watchdog.cancel()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace").encode("utf-8")
    return data


__all__ = ["FileVersion", "History", "read_blob_bounded", "read_history"]
