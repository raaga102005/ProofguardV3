import pytest
from pydantic import ValidationError

from proofguard.models import (
    Candidate,
    Coverage,
    Finding,
    Inventory,
    RepoSnapshot,
    RouteFact,
    SourceFile,
)
from proofguard.redact import redact_in_text, redact_secret, sha256_hex

H = "a" * 64


def make_finding(**overrides: object) -> Finding:
    base: dict[str, object] = {
        "check_id": "ENV-001",
        "severity": "critical",
        "file": "lib/supabase.ts",
        "line": 3,
        "snippet_redacted": "createClient(url, eyJh…abcd[REDACTED:200])",
        "snippet_hash": H,
        "explanation_template_id": "ENV-001",
        "fix_template_id": "ENV-001",
        "detector": "deterministic",
        "gates_passed": ("deterministic",),
        "confidence": "certain",
    }
    base.update(overrides)
    return Finding.model_validate(base)


def test_severity_is_a_closed_vocabulary() -> None:
    with pytest.raises(ValidationError):
        make_finding(severity="catastrophic")


def test_unknown_fields_are_rejected() -> None:
    with pytest.raises(ValidationError):
        make_finding(surprise="x")


def test_models_are_immutable() -> None:
    finding = make_finding()
    with pytest.raises(ValidationError):
        finding.line = 99  # type: ignore[misc]


def test_line_must_be_positive() -> None:
    with pytest.raises(ValidationError):
        make_finding(line=0)


def test_deterministic_finding_requires_deterministic_provenance() -> None:
    with pytest.raises(ValidationError):
        make_finding(gates_passed=("schema",))


def test_llm_finding_requires_schema_and_anchor_gates() -> None:
    with pytest.raises(ValidationError):
        make_finding(detector="llm", gates_passed=("schema",))
    ok = make_finding(detector="llm", gates_passed=("schema", "anchor", "confirm"))
    assert ok.detector == "llm"


def test_model_note_is_length_capped() -> None:
    with pytest.raises(ValidationError):
        make_finding(model_note="x" * 501)


def test_candidate_range_must_be_ordered() -> None:
    with pytest.raises(ValidationError):
        Candidate(
            check_id="AUTHZ-001",
            detector="llm",
            file="a.ts",
            snippet_redacted="x",
            snippet_hash=H,
            cited_range=(9, 3),
        )


def test_coverage_cannot_exceed_total() -> None:
    with pytest.raises(ValidationError):
        Coverage(ran=5, total=4)


def test_route_fact_defaults_are_unknown_not_safe() -> None:
    route = RouteFact(
        method="GET",
        pattern="/api/todos/[id]",
        handler_file="app/api/todos/[id]/route.ts",
        kind="api_route",
    )
    assert route.compares_owner == "unknown"
    assert route.db_client == "unknown"


def test_empty_inventory_has_no_migrations() -> None:
    assert Inventory().sql.migrations_found is False


def test_snapshot_rejects_bad_hash() -> None:
    with pytest.raises(ValidationError):
        SourceFile(path="a.ts", size=1, sha256="short")
    snap = RepoSnapshot(repo_url="https://github.com/o/r")
    assert snap.files == ()


def test_redact_secret_hides_the_middle() -> None:
    secret = "sk_live_" + "A1b2C3d4" * 4
    out = redact_secret(secret)
    assert secret not in out
    assert out.startswith("sk_l")
    assert out.endswith(f"[REDACTED:{len(secret)}]")


def test_short_values_are_fully_masked() -> None:
    assert redact_secret("hunter2") == "[REDACTED]"


def test_redact_in_text_removes_every_occurrence() -> None:
    secret = "ghp_" + "x9Y8" * 9
    text = f"a={secret}; b={secret}"
    out = redact_in_text(text, [secret])
    assert secret not in out
    assert out.count("[REDACTED:") == 2


def test_sha256_is_stable() -> None:
    assert sha256_hex("abc") == sha256_hex("abc")
    assert sha256_hex("abc") != sha256_hex("abd")
    assert len(sha256_hex("abc")) == 64
