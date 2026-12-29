"""End to end from git objects to report, plus verdict rules and hostile rendering."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from proofguard import cli
from proofguard.ingest import IngestError, IngestLimits
from proofguard.models import Coverage, Finding, NotChecked, Report
from proofguard.registry import load_registry
from proofguard.report import render, verdict_for
from proofguard.scan import scan_ingested
from tests.test_detectors import CLIENT, SERVICE, STRIPE
from tests.test_ingest import extract
from tests.test_models import make_finding

VULNERABLE_APP: dict[str, object] = {
    "package.json": b"{}",
    ".env": f"STRIPE_SECRET_KEY={STRIPE}\n".encode(),
    "app": {"page.tsx": CLIENT.encode()},
    "lib": {"db.ts": f'export const k = "{SERVICE}"\n'.encode()},
    "supabase": {"migrations": {"1.sql": b"create table profiles (id uuid);\n"}},
}


def report_for(
    tmp_path: Path, tree: dict[str, object], limits: IngestLimits | None = None
) -> Report:
    return scan_ingested(extract(tmp_path, tree, limits), load_registry())


def test_vulnerable_app_fails_end_to_end(tmp_path: Path) -> None:
    report = report_for(tmp_path, VULNERABLE_APP)
    assert report.verdict == "FAIL"
    assert {f.check_id for f in report.findings} == {
        "ENV-001",
        "ENV-002",
        "GIT-001",
        "RLS-001",
    }
    for style in ("text", "json", "markdown"):
        output = render(report, load_registry(), style)
        assert SERVICE not in output and STRIPE not in output
        assert "RLS-001" in output and "Not checked" in output.replace("not_checked", "Not checked")


def test_clean_app_has_gaps_not_a_pass(tmp_path: Path) -> None:
    report = report_for(tmp_path, {"a.ts": b"export {}\n"})
    assert report.verdict == "PASS-WITH-GAPS"
    assert report.coverage.ran == 3  # ENV-001, ENV-002, GIT-001
    assert report.coverage.total == len(load_registry())
    assert report.score is None


def test_unread_files_withdraw_the_secret_passes(tmp_path: Path) -> None:
    report = report_for(tmp_path, {"data.json": b"x" * 200}, IngestLimits(max_file_bytes=100))
    assert {p.check_id for p in report.passed} == {"GIT-001"}
    assert {"ENV-001", "ENV-002"} <= {n.check_id for n in report.not_checked}
    assert report.notes == ("1 file(s) skipped: too_large",)


def test_large_lock_files_are_not_a_gap(tmp_path: Path) -> None:
    report = report_for(
        tmp_path, {"package-lock.json": b"x" * 200}, IngestLimits(max_file_bytes=100)
    )
    assert "ENV-002" in {p.check_id for p in report.passed}


@pytest.mark.parametrize(
    ("severity", "confidence", "expected"),
    [
        ("critical", "medium", "FAIL"),
        ("high", "certain", "FAIL"),
        ("high", "high", "WARN"),
        ("medium", "certain", "WARN"),
    ],
)
def test_verdict_tiers(severity: str, confidence: str, expected: str) -> None:
    finding = make_finding(severity=severity, confidence=confidence)
    assert verdict_for([finding], []) == expected


def test_pass_requires_no_gaps() -> None:
    gap = NotChecked(check_id="RLS-001", reason="x")
    assert verdict_for([], []) == "PASS"
    assert verdict_for([], [gap]) == "PASS-WITH-GAPS"


def hostile_report() -> Report:
    finding: Finding = make_finding(
        file="a\x1b[2J<img src=x>.ts",
        snippet_redacted="x ``` <script>alert(1)</script> \x1b]0;pwn\x07 \u202e",
    )
    return Report(
        repo_url="https://github.com/o/r",
        verdict="FAIL",
        findings=(finding,),
        not_checked=(NotChecked(check_id="RLS-001", reason="[click](http://evil.test) @someone"),),
        coverage=Coverage(ran=1, total=10),
    )


@pytest.mark.parametrize("style", ["text", "json", "markdown"])
def test_no_control_characters_reach_the_output(style: str) -> None:
    output = render(hostile_report(), load_registry(), style)
    assert not [c for c in output if not (c.isprintable() or c == "\n")]


def test_markdown_from_the_repository_is_inert() -> None:
    output = render(hostile_report(), load_registry(), "markdown")
    outside_code = output.split("````")[0] + output.split("````")[-1]
    assert "<img" not in outside_code and "<script" not in outside_code
    assert "[click](http" not in output
    assert "@someone" not in output
    assert output.count("````") == 2  # the fence outgrows backticks in the snippet


def test_json_is_valid_and_carries_fix_text() -> None:
    data = json.loads(render(hostile_report(), load_registry(), "json"))
    assert data["verdict"] == "FAIL"
    assert data["findings"][0]["fix"]


@pytest.mark.parametrize(("verdict", "code"), [("FAIL", 1), ("WARN", 0), ("PASS-WITH-GAPS", 0)])
def test_exit_codes(
    verdict: str, code: int, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    report = hostile_report().model_copy(update={"verdict": verdict})
    monkeypatch.setattr(cli, "scan", lambda url, registry, judge, history: report)
    target = tmp_path / "report.md"
    args = ["scan", report.repo_url, "--format", "markdown", "--output", str(target)]
    assert cli.main(args) == code
    assert target.read_text(encoding="utf-8").startswith("# Proofguard")


def test_scan_failure_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(url: str, registry: object, judge: object, history: bool) -> Report:
        raise IngestError("nope")

    monkeypatch.setattr(cli, "scan", broken)
    assert cli.main(["scan", "https://github.com/o/r"]) == 2


def test_unread_migration_means_rls_is_not_checked(tmp_path: Path) -> None:
    tree: dict[str, object] = {
        "supabase": {
            "migrations": {
                "1.sql": b"create table a (id int); alter table a enable row level security;",
                "2.sql": b"-- " + b"x" * 200,
            }
        }
    }
    report = report_for(tmp_path, tree, IngestLimits(max_file_bytes=100))
    assert {"RLS-001", "RLS-002"} <= {n.check_id for n in report.not_checked}
