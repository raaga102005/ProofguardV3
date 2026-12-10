import pytest

from proofguard.cli import main
from proofguard.registry import RegistryError, load_registry, parse_registry
from tests.test_models import make_finding


def test_bundled_registry_loads() -> None:
    registry = load_registry()
    assert len(registry) >= 8
    assert "ENV-001" in registry
    assert "AUTHZ-001" in registry


def test_v1_slice_is_all_deterministic() -> None:
    registry = load_registry()
    v1 = registry.for_milestone("v1")
    assert v1
    assert all(c.detector == "deterministic" for c in v1)


def test_llm_checks_are_v1_1() -> None:
    registry = load_registry()
    llm = [registry.get(i) for i in registry.ids() if registry.get(i).detector == "llm"]
    assert llm
    assert all(c.milestone == "v1.1" for c in llm)


def test_every_check_has_fix_and_explanation() -> None:
    registry = load_registry()
    for check_id in registry.ids():
        check = registry.get(check_id)
        assert check.fix.strip()
        assert check.explanation.strip()


def test_unknown_id_is_refused() -> None:
    with pytest.raises(RegistryError):
        load_registry().get("NOPE-999")


def test_duplicate_ids_are_rejected() -> None:
    entry = (
        "- {id: ENV-001, title: t, severity: low, detector: deterministic, milestone: v1,"
        " evidence: e, explanation: x, fix: f}\n"
    )
    with pytest.raises(RegistryError, match="duplicate"):
        parse_registry(entry * 2)


def test_illegal_severity_is_rejected() -> None:
    bad = (
        "- {id: ENV-001, title: t, severity: catastrophic, detector: deterministic,"
        " milestone: v1, evidence: e, explanation: x, fix: f}\n"
    )
    with pytest.raises(RegistryError):
        parse_registry(bad)


def test_malformed_id_is_rejected() -> None:
    bad = (
        "- {id: env1, title: t, severity: low, detector: deterministic, milestone: v1,"
        " evidence: e, explanation: x, fix: f}\n"
    )
    with pytest.raises(RegistryError):
        parse_registry(bad)


def test_non_list_registry_is_rejected() -> None:
    with pytest.raises(RegistryError):
        parse_registry("id: ENV-001")


def test_finding_must_match_registry() -> None:
    registry = load_registry()
    registry.validate_finding(make_finding())
    with pytest.raises(RegistryError, match="severity"):
        registry.validate_finding(make_finding(severity="low"))
    with pytest.raises(RegistryError, match="unknown check id"):
        registry.validate_finding(make_finding(check_id="NOPE-999"))
    with pytest.raises(RegistryError, match="template"):
        registry.validate_finding(make_finding(fix_template_id="NOPE-999"))


def test_cli_lists_checks(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["checks"]) == 0
    out = capsys.readouterr().out
    assert "ENV-001" in out
    assert "AUTHZ-001" in out
