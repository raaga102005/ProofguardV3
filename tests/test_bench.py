"""The benchmark is only useful if every case is what its label says it is."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from proofguard.bench import run
from proofguard.bench.cases import cases
from proofguard.bench.run import (
    Outcome,
    clustered_interval,
    evaluate,
    main,
    paired_difference,
    precision_at,
    prepare,
    summarise,
)
from proofguard.inventory import build_inventory
from proofguard.llm import JudgeError
from tests.test_llm import NO_ISSUE, FakeJudge, claim

ALL = cases()


def test_balanced_pairs_with_unique_names() -> None:
    assert len(ALL) == 198
    assert sum(c.vulnerable for c in ALL) == 99
    assert sum(c.split == "v0" for c in ALL) == 90
    assert len({c.name for c in ALL}) == 198
    assert not [c.name for c in ALL if any("TABLE" in t or "OWNER" in t for t in c.files.values())]


@pytest.mark.parametrize("case", ALL, ids=lambda c: c.name)
def test_each_case_is_one_parseable_route(tmp_path: Path, case: object) -> None:
    inventory = build_inventory(prepare(case, tmp_path))  # type: ignore[arg-type]
    assert len(inventory.routes) == 1
    assert inventory.parse_incomplete == ()
    assert inventory.sql.parse_errors == ()


def test_pairs_really_differ() -> None:
    for vulnerable, safe in zip(ALL[::2], ALL[1::2], strict=True):
        assert vulnerable.files != safe.files, vulnerable.name


def test_each_gate_is_scored_from_the_same_answers() -> None:
    case = next(c for c in ALL if c.name == "read-by-id/todos/vulnerable")
    invented = claim(quote="this text is nowhere in the file")
    got = {o.condition: o.flagged for o in evaluate(case, 0, FakeJudge(invented))}
    assert got == {
        "facts-only": True,
        "bundled:claim": True,
        "bundled:anchor": False,
        "bundled:anchor+confirm": False,
        "tools:claim": False,  # the fake has only one scripted answer
        "tools:anchor": False,
        "tools:anchor+confirm": False,
        "whole-file-baseline": False,
    }


def test_summary_counts_recall_false_alarms_and_errors() -> None:
    rows = [
        Outcome("a", "p", True, 0, "c", True),
        Outcome("b", "p", False, 0, "c", False),
        Outcome("c", "q", True, 0, "c", None),
    ]
    assert summarise(rows).splitlines()[1].split()[:2] == ["c", "100%"]
    assert precision_at(1.0, 0.05, 0.05) == pytest.approx(0.5128, abs=1e-3)
    both = rows[:2] + [
        Outcome("a", "p", True, 0, "d", False),
        Outcome("b", "p", False, 0, "d", False),
    ]
    assert "accuracy -50.0%" in paired_difference(both, "c", "d")
    assert summarise(rows).endswith("1")
    assert clustered_interval(rows[:1], lambda _: 0.5) == (0.5, 0.5)


def test_model_run_needs_explicit_confirmation(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--model", "--provider", "claude"]) == 2
    assert "--yes" in capsys.readouterr().out


def test_stopped_model_run_is_saved_and_resumed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    judges: list[FakeJudge] = []

    def make_judge(provider: str) -> FakeJudge:
        # The first judge dies on the second case; the next one answers everything.
        first = not judges
        judge = FakeJudge(*([NO_ISSUE] * 3 + [JudgeError("no credit", fatal=True)] * first))
        judges.append(judge)
        return judge

    monkeypatch.setattr(run, "make_judge", make_judge)
    target = tmp_path / "model.json"
    args = ["--model", "--yes", "--limit", "2", "--output", str(target)]
    assert main(args) == 2
    saved = json.loads(target.read_text("utf-8"))["outcomes"]
    assert {o["case"] for o in saved} == {ALL[0].name}
    assert main(args) == 0
    finished = json.loads(target.read_text("utf-8"))["outcomes"]
    assert finished[: len(saved)] == saved
    assert {o["case"] for o in finished} == {ALL[0].name, ALL[1].name}


def test_results_from_other_settings_are_not_mixed(tmp_path: Path) -> None:
    target = tmp_path / "old.json"
    target.write_text('{"model": "other", "outcomes": []}', encoding="utf-8")
    assert main(["--model", "--yes", "--output", str(target)]) == 2
    assert "other" in target.read_text("utf-8")
