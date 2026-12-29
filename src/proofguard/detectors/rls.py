"""RLS-001 (security off), RLS-002 (open policy) and RLS-003 (writes weaker than reads)."""

from __future__ import annotations

import re

from proofguard.detectors.base import Context, Detection, candidate
from proofguard.models import NotChecked
from proofguard.models.inventory import SqlPolicy, SqlTable

_OWNER_COLUMN = re.compile(
    r"^(user|owner|author|creator|customer|profile|account|member|tenant|org|organization|team)"
    r"_id$|^created_by$|^email$",
    re.IGNORECASE,
)
_PERSONAL_TABLE = re.compile(r"^(users?|profiles?|customers?|accounts?|members?)$", re.IGNORECASE)


def _is_personal(table: SqlTable | None) -> bool:
    return table is not None and (
        bool(_PERSONAL_TABLE.match(table.name))
        or any(_OWNER_COLUMN.match(c) for c in table.columns)
    )


def _is_open(policy: SqlPolicy) -> bool:
    return (
        policy.permissive
        and "." not in policy.table  # only the API-exposed public schema
        and policy.roles != ("service_role",)
        and (policy.using_true or policy.check_true)
    )


def _applies(policy: SqlPolicy, table: str) -> bool:
    return policy.table == table and policy.roles != ("service_role",)


def _expressions(policy: SqlPolicy) -> list[tuple[bool, bool, bool]]:
    """(is literally true, references the caller, is opaque) for each expression it has."""
    found = []
    if policy.has_using and policy.command != "insert":
        found.append((policy.using_true, policy.using_uses_auth, policy.using_opaque))
    if policy.has_check and policy.command != "select":
        found.append((policy.check_true, policy.check_uses_auth, policy.check_opaque))
    return found


def _weak_writes(context: Context, detection: Detection, tables: list[SqlTable]) -> str:
    """Flag writes that ignore the caller on tables whose reads depend on the caller."""
    unclear: list[str] = []
    for table in tables:
        if not table.rls_enabled:
            continue  # RLS-001 already covers it
        policies = [p for p in context.inventory.sql.policies if _applies(p, table.name)]
        reads = [p for p in policies if p.permissive and p.command in {"select", "all"}]
        if not reads or not all(p.using_uses_auth and not p.using_true for p in reads):
            continue
        for policy in policies:
            if not policy.permissive or policy.command == "select":
                continue
            guarded = any(
                not other.permissive
                and other.command in {policy.command, "all"}
                and (other.using_uses_auth or other.check_uses_auth)
                for other in policies
            )
            weak = [e for e in _expressions(policy) if not e[0] and not e[1]]  # true is RLS-002
            if guarded or not weak:
                continue
            if any(opaque for _, _, opaque in weak):
                unclear.append(policy.name)
                continue
            detection.candidates.append(
                candidate(context, "RLS-003", policy.source_file, policy.line, "high")
            )
    if not unclear:
        return ""
    return f"policies relying on a database function were not judged: {', '.join(unclear[:5])}"


def detect_rls(context: Context) -> Detection:
    detection = Detection()
    sql = context.inventory.sql
    reason = ""
    if not sql.migrations_found:
        reason = "no Supabase migrations in the repository"
    elif sql.parse_errors:
        reason = f"migrations could not be fully analysed: {sql.parse_errors[0][:120]}"
    public = [t for t in sql.tables if "." not in t.name]
    if not reason and not public:
        reason = "migrations create no tables"
    if reason:
        detection.not_checked += [
            NotChecked(check_id=c, reason=reason) for c in ("RLS-001", "RLS-002", "RLS-003")
        ]
        return detection

    for table in public:
        if not table.rls_enabled:
            detection.candidates.append(
                candidate(context, "RLS-001", table.source_file, table.line, "certain")
            )

    tables = {t.name: t for t in public}
    public_read: list[str] = []
    for policy in sql.policies:
        if not _is_open(policy):
            continue
        read_only = policy.command == "select"
        if read_only and not _is_personal(tables.get(policy.table)):
            public_read.append(policy.table)  # a public catalogue is usually intentional
            continue
        detection.candidates.append(
            candidate(
                context,
                "RLS-002",
                policy.source_file,
                policy.line,
                "high" if read_only else "certain",
            )
        )

    gap = _weak_writes(context, detection, public)
    detection.conclude("RLS-003", "no write policy is weaker than its table's read policy", gap)
    detection.conclude("RLS-001", f"row-level security is on for all {len(public)} tables")
    detail = "no open policy on personal data"
    if public_read:
        detail += f"; public read assumed intentional on {', '.join(sorted(set(public_read)))}"
    detection.conclude("RLS-002", detail)
    return detection
