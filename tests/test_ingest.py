"""Ingest is the trust boundary, so most of these tests are hostile inputs."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from proofguard.ingest import (
    IngestError,
    IngestLimits,
    IngestResult,
    ingest,
    parse_github_url,
    snapshot_from_git_dir,
    unsafe_path_reason,
)
from proofguard.ingest.gitio import (
    git_executable,
    hardened_env,
    hardened_options,
    run_bounded,
)

URL = "https://github.com/owner/repo"


def git(repo: Path, *args: str, stdin: bytes | None = None) -> str:
    done = subprocess.run(
        [git_executable(), f"--git-dir={repo}", *args],
        input=stdin,
        capture_output=True,
        check=True,
        env={
            **hardened_env(repo.parent),
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.test",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.test",
        },
    )
    return done.stdout.decode().strip()


def build_repo(tmp_path: Path, tree: dict[str, object]) -> Path:
    """Create a bare repo from raw tree objects, so hostile names are possible.

    Values: bytes (file), dict (folder), or (mode, bytes) for special entries.
    """
    repo = tmp_path / "src.git"
    subprocess.run(
        [git_executable(), "init", "--bare", "-q", str(repo)],
        check=True,
        env=hardened_env(tmp_path),
    )

    def blob(data: bytes) -> str:
        return git(repo, "hash-object", "-w", "--stdin", stdin=data)

    def mktree(node: dict[str, object]) -> str:
        lines = []
        for name, value in node.items():
            if isinstance(value, dict):
                lines.append(f"040000 tree {mktree(value)}\t{name}")
            elif isinstance(value, tuple):
                mode, data = value
                if mode == "160000":
                    lines.append(f"160000 commit {'1' * 40}\t{name}")
                else:
                    lines.append(f"{mode} blob {blob(data)}\t{name}")
            else:
                assert isinstance(value, bytes)
                lines.append(f"100644 blob {blob(value)}\t{name}")
        payload = "".join(line + "\0" for line in lines).encode()
        return git(repo, "mktree", "-z", "--missing", stdin=payload)

    commit = git(repo, "commit-tree", mktree(tree), "-m", "fixture")
    git(repo, "update-ref", "HEAD", commit)
    return repo


def extract(
    tmp_path: Path, tree: dict[str, object], limits: IngestLimits | None = None
) -> IngestResult:
    return snapshot_from_git_dir(build_repo(tmp_path, tree), tmp_path / "out", URL, limits)


def reasons(result: IngestResult) -> dict[str, str]:
    return {s.path: s.reason for s in result.snapshot.skipped}


def paths(result: IngestResult) -> list[str]:
    return [f.path for f in result.snapshot.files]


@pytest.mark.parametrize(
    "url",
    [URL, URL + ".git", URL + "/", "https://github.com/raaga102005/ProofguardV3"],
)
def test_github_https_urls_are_accepted(url: str) -> None:
    assert parse_github_url(url)[1] in {"repo", "ProofguardV3"}


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "ext::sh -c id",
        "git://github.com/o/r",
        "ssh://git@github.com/o/r",
        "git@github.com:o/r.git",
        "http://github.com/o/r",
        "https://github.com.evil.test/o/r",
        "https://evil.test/https://github.com/o/r",
        "https://user:token@github.com/o/r",
        "https://github.com:8443/o/r",
        "https://github.com/o/r?x=1",
        "https://github.com/o/r#x",
        "https://github.com/o/..",
        "https://github.com/o",
        "https://github.com/o/r/tree/main",
        "https://github.com/-flag/r",
        "https://github.com/o/r\n",
        "https://169.254.169.254/latest/meta-data",
        "--upload-pack=calc",
    ],
)
def test_other_urls_are_rejected(url: str, tmp_path: Path) -> None:
    with pytest.raises(IngestError):
        ingest(url, tmp_path / "work")
    assert not (tmp_path / "work").exists()  # rejected before anything touches disk


@pytest.mark.parametrize(
    "path",
    [
        "../x",
        "a/../../x",
        "/etc/passwd",
        "a//b",
        "a\\..\\b",
        "C:evil",
        "file.ts:stream",
        "CON",
        "src/nul.ts",
        "LPT1.txt",
        "trailing.",
        "trailing ",
        "GIT~1/config",
        ".GIT/config",
        "a\nb",
        "invoice\u202egpj.ts",
    ],
)
def test_unsafe_paths_are_flagged(path: str) -> None:
    assert unsafe_path_reason(path) is not None


@pytest.mark.parametrize(
    "path",
    ["app/api/todos/[id]/route.ts", "app/(auth)/@modal/page.tsx", ".env.local", "console.ts"],
)
def test_nextjs_paths_are_safe(path: str) -> None:
    assert unsafe_path_reason(path) is None


def test_extracts_text_files_with_hashes(tmp_path: Path) -> None:
    result = extract(tmp_path, {"app": {"page.tsx": b"export {}\n"}, ".env": b"A=1\n"})
    assert paths(result) == [".env", "app/page.tsx"]
    assert (result.root / "app" / "page.tsx").read_bytes() == b"export {}\n"
    assert result.snapshot.commit is not None
    assert all(len(f.sha256) == 64 for f in result.snapshot.files)


def test_symlinks_are_never_materialised(tmp_path: Path) -> None:
    result = extract(tmp_path, {"passwd": ("120000", b"/etc/passwd"), "a.ts": b"1"})
    assert reasons(result) == {"passwd": "symlink"}
    assert not (result.root / "passwd").exists()


def test_submodules_are_skipped(tmp_path: Path) -> None:
    result = extract(tmp_path, {"vendored": ("160000", b""), "a.ts": b"1"})
    assert reasons(result) == {"vendored": "submodule"}


def test_hostile_names_are_skipped_not_written(tmp_path: Path) -> None:
    result = extract(tmp_path, {"nul": b"x", "a:b": b"x", "GIT~1": b"x", "ok.ts": b"1"})
    assert paths(result) == ["ok.ts"]
    assert set(reasons(result).values()) == {"unsafe_name"}


def test_case_collisions_do_not_overwrite(tmp_path: Path) -> None:
    result = extract(tmp_path, {"A.ts": b"first", "a.ts": b"second"})
    assert len(paths(result)) == 1
    assert list(reasons(result).values()) == ["unsafe_name"]


def test_binary_undecodable_and_oversized_files_are_logged(tmp_path: Path) -> None:
    result = extract(
        tmp_path,
        {"logo.png": b"\x89PNG\0\0", "latin1.txt": b"caf\xe9", "big.ts": b"x" * 101},
        IngestLimits(max_file_bytes=100),
    )
    assert paths(result) == []
    assert reasons(result) == {
        "logo.png": "binary",
        "latin1.txt": "undecodable",
        "big.ts": "too_large",
    }


def test_utf16_text_is_converted_not_skipped(tmp_path: Path) -> None:
    result = extract(tmp_path, {".env": "KEY=abc\r\n".encode("utf-16")})
    assert paths(result) == [".env"]
    assert (result.root / ".env").read_bytes() == b"KEY=abc\r\n"
    assert result.snapshot.files[0].size == 9


def test_excluded_directories(tmp_path: Path) -> None:
    result = extract(
        tmp_path,
        {
            "node_modules": {"x.js": b"1"},
            "dist": {"y.js": b"1"},
            "app": {"build": {"page.tsx": b"1"}},
        },
    )
    assert paths(result) == ["app/build/page.tsx"]  # "build" is only excluded at the root
    assert set(reasons(result).values()) == {"excluded_dir"}


def test_tracked_paths_include_skipped_files(tmp_path: Path) -> None:
    result = extract(tmp_path, {"node_modules": {".env": b"K=1"}, ".env.local": b"K=\0"})
    assert result.snapshot.tracked_paths == (".env.local", "node_modules/.env")


def test_caps_keep_security_relevant_files(tmp_path: Path) -> None:
    result = extract(
        tmp_path,
        {"aaa.md": b"x", "zzz.ts": b"x", ".env": b"x", "m.sql": b"x"},
        IngestLimits(max_files=2),
    )
    assert paths(result) == [".env", "m.sql"]
    assert set(reasons(result).values()) == {"file_cap"}


def test_total_size_cap(tmp_path: Path) -> None:
    result = extract(
        tmp_path, {"a.ts": b"x" * 60, "b.ts": b"x" * 60}, IngestLimits(max_total_bytes=100)
    )
    assert paths(result) == ["a.ts"]
    assert reasons(result) == {"b.ts": "total_cap"}


def test_too_many_tracked_paths_aborts(tmp_path: Path) -> None:
    with pytest.raises(IngestError, match="tracked paths"):
        extract(tmp_path, {f"{n}.ts": b"1" for n in range(5)}, IngestLimits(max_tracked_paths=3))


def test_git_refuses_non_https_transports(tmp_path: Path) -> None:
    """Defence in depth: even if URL validation were bypassed."""
    repo = build_repo(tmp_path, {"a.ts": b"1"})
    done = subprocess.run(
        [git_executable(), *hardened_options(), "clone", repo.as_uri(), str(tmp_path / "c")],
        capture_output=True,
        env=hardened_env(tmp_path),
        check=False,
    )
    assert done.returncode != 0
    assert b"not allowed" in done.stderr


def test_inherited_git_variables_are_dropped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_SSH_COMMAND", "calc")
    env = hardened_env(tmp_path)
    assert "GIT_SSH_COMMAND" not in env
    assert env["HOME"] == str(tmp_path)


@pytest.mark.parametrize(
    ("max_bytes", "timeout_s", "message"), [(1000, 30.0, "bytes"), (10**9, 0.5, "s$")]
)
def test_runaway_process_is_killed(
    tmp_path: Path, max_bytes: int, timeout_s: float, message: str
) -> None:
    watched = tmp_path / "watched"
    watched.mkdir()
    script = f"import time; open(r'{watched / 'f'}', 'wb').write(b'x' * 5000); time.sleep(60)"
    with pytest.raises(IngestError, match=message):
        run_bounded(
            [sys.executable, "-c", script],
            env=dict(hardened_env(tmp_path)),
            watch_dir=watched,
            max_bytes=max_bytes,
            timeout_s=timeout_s,
            log_path=tmp_path / "log",
        )


def test_non_empty_workdir_is_refused(tmp_path: Path) -> None:
    (tmp_path / "keep.txt").write_text("mine")
    with pytest.raises(IngestError, match="empty"):
        ingest(URL, tmp_path)
