"""The benchmark is only useful if every case is what its label says it is."""

from __future__ import annotations

from pathlib import Path

import pytest

from proofguard.bench.cases import cases
from proofguard.bench.run import Outcome, clustered_interval, evaluate, main, prepare, summarise
from proofguard.inventory import build_inventory
from tests.test_llm import FakeJudge, claim

ALL = cases()


def test_thirty_balanced_pairs_with_unique_names() -> None:
    assert len(ALL) == 60
    assert sum(c.vulnerable for c in ALL) == 30
    assert len({c.name for c in ALL}) == 60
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
        "claim": True,
        "anchor": False,
        "anchor+confirm": False,
        "whole-file-baseline": False,
    }


def test_summary_counts_recall_false_alarms_and_errors() -> None:
    rows = [
        Outcome("a", "p", True, 0, "c", True),
        Outcome("b", "p", False, 0, "c", False),
        Outcome("c", "q", True, 0, "c", None),
    ]
    assert summarise(rows).splitlines()[1].split()[:2] == ["c", "100%"]
    assert summarise(rows).endswith("1")
    assert clustered_interval(rows[:1], lambda _: 0.5) == (0.5, 0.5)


def test_model_run_needs_explicit_confirmation(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--model"]) == 2
    assert "--yes" in capsys.readouterr().out
