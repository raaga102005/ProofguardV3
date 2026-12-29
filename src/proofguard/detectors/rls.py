"""RLS-001 (row-level security off) and RLS-002 (policy that matches every row)."""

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
            NotChecked(check_id=c, reason=reason) for c in ("RLS-001", "RLS-002")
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

    detection.conclude("RLS-001", f"row-level security is on for all {len(public)} tables")
    detail = "no open policy on personal data"
    if public_read:
        detail += f"; public read assumed intentional on {', '.join(sorted(set(public_read)))}"
    detection.conclude("RLS-002", detail)
    return detection
