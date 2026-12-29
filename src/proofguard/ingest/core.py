"""Clone, then copy only vetted text files out of the git object database.

Because files are read as blobs and written by us, repository content can never
create symlinks or junctions, escape the output folder, or trigger git filters.
"""

from __future__ import annotations

import codecs
import hashlib
import subprocess  # noqa: S404
import threading
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from proofguard.ingest.errors import IngestError
from proofguard.ingest.gitio import git_executable, hardened_env, hardened_options, run_bounded
from proofguard.ingest.history import History, read_blob_bounded, read_history
from proofguard.ingest.limits import IngestLimits
from proofguard.ingest.safety import parse_github_url, unsafe_path_reason
from proofguard.models import RepoSnapshot, SkippedFile, SourceFile
from proofguard.models.snapshot import SkipReason

_EXCLUDED_ANYWHERE = frozenset({"node_modules", ".next", ".vercel", ".turbo"})
_EXCLUDED_AT_ROOT = frozenset({"dist", "build", "out", "coverage"})
_UTF16_BOMS = (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
_SOURCE_SUFFIXES = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".toml")


@dataclass(frozen=True)
class IngestResult:
    snapshot: RepoSnapshot
    root: Path  # folder holding the vetted text files
    history: History | None = None  # only when asked for


@dataclass(frozen=True)
class _Entry:
    mode: str
    kind: str
    oid: str
    size: int
    path: str


def ingest(
    url: str, workdir: Path, limits: IngestLimits | None = None, *, history: bool = False
) -> IngestResult:
    """Clone (shallow unless `history`) a public GitHub repo, extracting text into `workdir`.

    `workdir` must be empty or absent. The caller owns it and deletes it.
    """
    limits = limits or IngestLimits()
    owner, repo = parse_github_url(url)
    canonical = f"https://github.com/{owner}/{repo}"

    if workdir.exists() and any(workdir.iterdir()):
        raise IngestError("work directory must be empty")
    git_dir, home, template = workdir / "git", workdir / "home", workdir / "template"
    for directory in (git_dir, home, template):
        directory.mkdir(parents=True)

    run_bounded(
        [
            git_executable(),
            *hardened_options(),
            "clone",
            "--bare",
            *(() if history else ("--depth=1", "--single-branch")),
            "--no-tags",
            "--no-recurse-submodules",
            f"--template={template}",
            "--",
            f"{canonical}.git",
            str(git_dir),
        ],
        env=hardened_env(home),
        watch_dir=git_dir,
        max_bytes=limits.max_clone_bytes,
        timeout_s=limits.clone_timeout_s,
        log_path=workdir / "clone.log",
    )
    return snapshot_from_git_dir(git_dir, workdir / "files", canonical, limits, history=history)


def _git_command(git_dir: Path, *args: str) -> list[str]:
    return [git_executable(), *hardened_options(), f"--git-dir={git_dir}", *args]


def _head_commit(git_dir: Path, env: dict[str, str], timeout_s: float) -> str:
    try:
        done = subprocess.run(  # noqa: S603
            _git_command(git_dir, "rev-parse", "--verify", "HEAD^{commit}"),
            env=env,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise IngestError("timed out reading the repository") from exc
    if done.returncode != 0:
        raise IngestError("repository has no commits")
    return done.stdout.decode("ascii").strip()


def _records(stream: IO[bytes]) -> Iterator[bytes]:
    """Split a NUL-delimited stream without loading all of it."""
    pending = b""
    while chunk := stream.read(65536):
        *complete, pending = (pending + chunk).split(b"\0")
        yield from complete
        if len(pending) > 65536:
            raise IngestError("tree entry is implausibly long")


def _list_tree(
    git_dir: Path, commit: str, env: dict[str, str], limits: IngestLimits
) -> list[_Entry]:
    entries: list[_Entry] = []
    with subprocess.Popen(  # noqa: S603
        _git_command(git_dir, "ls-tree", "-r", "-z", "-l", "--full-tree", commit),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    ) as proc:
        watchdog = threading.Timer(limits.read_timeout_s, proc.kill)
        watchdog.start()
        try:
            assert proc.stdout is not None  # noqa: S101
            for record in _records(proc.stdout):
                meta, _, raw_path = record.partition(b"\t")
                mode, kind, oid, size = meta.decode("ascii").split()
                entries.append(
                    _Entry(
                        mode=mode,
                        kind=kind,
                        oid=oid,
                        size=0 if size == "-" else int(size),
                        path=raw_path.decode("utf-8", "surrogateescape"),
                    )
                )
                if len(entries) > limits.max_tracked_paths:
                    proc.kill()
                    raise IngestError(f"more than {limits.max_tracked_paths} tracked paths")
        finally:
            watchdog.cancel()
    if proc.returncode != 0:
        raise IngestError("could not list the repository tree")
    return entries


def _priority(entry: _Entry) -> tuple[int, str]:
    """Security-relevant files go first, so caps cannot be used to push them out."""
    name = entry.path.rsplit("/", 1)[-1].casefold()
    if name.startswith(".env"):
        rank = 0
    elif name.endswith(".sql"):
        rank = 1
    elif name.endswith(_SOURCE_SUFFIXES):
        rank = 2
    else:
        rank = 3
    return rank, entry.path


def _skip_reason(entry: _Entry, limits: IngestLimits) -> SkipReason | None:
    if entry.mode == "120000":
        return "symlink"
    if entry.kind != "blob":
        return "submodule"
    if unsafe_path_reason(entry.path) is not None:
        return "unsafe_name"
    parts = entry.path.split("/")
    directories = [p.casefold() for p in parts[:-1]]
    if _EXCLUDED_ANYWHERE.intersection(directories) or (
        directories and directories[0] in _EXCLUDED_AT_ROOT
    ):
        return "excluded_dir"
    if entry.size > limits.max_file_bytes:
        return "too_large"
    return None


class _BlobReader:
    def __init__(self, git_dir: Path, env: dict[str, str], timeout_s: float) -> None:
        self._proc = subprocess.Popen(  # noqa: S603
            _git_command(git_dir, "cat-file", "--batch"),
            env=env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        self._watchdog = threading.Timer(timeout_s, self._proc.kill)
        self._watchdog.start()

    def read(self, oid: str, size: int) -> bytes:
        stdin, stdout = self._proc.stdin, self._proc.stdout
        assert stdin is not None and stdout is not None  # noqa: S101
        try:
            stdin.write(oid.encode("ascii") + b"\n")
            stdin.flush()
        except OSError as exc:  # the watchdog killed git
            raise IngestError("timed out reading the repository") from exc
        header = stdout.readline().split()
        if len(header) != 3 or header[1] != b"blob" or int(header[2]) != size:
            raise IngestError(f"unexpected git object for {oid}")
        data = stdout.read(size)
        stdout.read(1)  # trailing newline
        if len(data) != size:
            raise IngestError("git output was truncated")
        return data

    def close(self) -> None:
        self._watchdog.cancel()
        self._proc.kill()
        self._proc.communicate()


def _write(root: Path, path: str, data: bytes) -> bool:
    target = root.joinpath(*path.split("/"))
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.parent.resolve().is_relative_to(root):
            return False
        with target.open("xb") as handle:  # never overwrite
            handle.write(data)
    except OSError:
        return False
    return True


def snapshot_from_git_dir(
    git_dir: Path,
    out_dir: Path,
    repo_url: str,
    limits: IngestLimits | None = None,
    *,
    history: bool = False,
) -> IngestResult:
    """Extract the vetted text files of HEAD from a local bare repository."""
    limits = limits or IngestLimits()
    out_dir.mkdir(parents=True, exist_ok=False)
    root = out_dir.resolve()
    env = hardened_env(root.parent)

    commit = _head_commit(git_dir, env, limits.read_timeout_s)
    entries = _list_tree(git_dir, commit, env, limits)

    files: list[SourceFile] = []
    skipped: list[SkippedFile] = []
    seen: set[str] = set()  # case-folded, to catch collisions on Windows and macOS
    total = 0

    def skip(path: str, reason: SkipReason) -> None:
        skipped.append(SkippedFile(path=_printable(path), reason=reason))

    reader = _BlobReader(git_dir, env, limits.read_timeout_s)
    try:
        for entry in sorted(entries, key=_priority):
            reason = _skip_reason(entry, limits)
            if reason is None and entry.path.casefold() in seen:
                reason = "unsafe_name"
            if reason is None and len(files) >= limits.max_files:
                reason = "file_cap"
            if reason is None and total + entry.size > limits.max_total_bytes:
                reason = "total_cap"
            if reason is not None:
                skip(entry.path, reason)
                continue
            data = reader.read(entry.oid, entry.size)
            if data.startswith(_UTF16_BOMS):
                # PowerShell 5.1 writes UTF-16 by default; skipping it would hide secrets.
                try:
                    data = data.decode("utf-16").encode("utf-8")
                except UnicodeError:
                    skip(entry.path, "undecodable")
                    continue
            if b"\0" in data:
                skip(entry.path, "binary")
                continue
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                skip(entry.path, "undecodable")
                continue
            if not _write(root, entry.path, data):
                skip(entry.path, "unsafe_name")
                continue
            seen.add(entry.path.casefold())
            total += entry.size
            files.append(
                SourceFile(path=entry.path, size=len(data), sha256=hashlib.sha256(data).hexdigest())
            )
    finally:
        reader.close()

    snapshot = RepoSnapshot(
        repo_url=repo_url,
        commit=commit,
        files=tuple(sorted(files, key=lambda f: f.path)),
        tracked_paths=tuple(sorted(_printable(e.path) for e in entries)),
        skipped=tuple(sorted(skipped, key=lambda s: s.path)),
    )
    past = None
    if history:
        command = _git_command(git_dir)
        past = read_history(
            command,
            env,
            limits,
            lambda oid: read_blob_bounded(command, env, limits, oid),
            _printable,
        )
    return IngestResult(snapshot=snapshot, root=root, history=past)


def _printable(path: str) -> str:
    """Make a hostile file name safe to store, log and print."""
    return "".join(c if c.isprintable() else f"\\x{ord(c) & 0xFF:02x}" for c in path)
