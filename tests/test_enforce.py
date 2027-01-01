"""Only a comparison that changes what happens counts as an ownership check."""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.test_inventory import make

ROUTE = "app/api/x/[id]/route.ts"
MINE = "row.user_id === user.id"
THEIRS = "row.user_id !== user.id"


def compares(tmp_path: Path, body: str) -> str:
    source = (
        'import { createClient } from "@supabase/supabase-js"\n'
        "const db = createClient(process.env.URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!)\n"
        "export async function GET(req: Request, { params }: any) {\n"
        "  const { data: { user } } = await db.auth.getUser()\n"
        "  const { data: row } = await db.from('t').select().eq('id', params.id).single()\n"
        f"  {body}\n}}\n"
    )
    (route,) = make(tmp_path, {ROUTE: source}).routes
    return route.compares_owner


@pytest.mark.parametrize(
    "body",
    [
        f"if ({THEIRS}) return new Response(null, {{ status: 403 }}); return Response.json(row)",
        f"if (!row || {THEIRS}) throw new Error(); return Response.json(row)",
        f"if (row && {THEIRS}) notFound(); return Response.json(row)",
        f"const ok = {MINE}; if (!ok) return new Response(); return Response.json(row)",
        f"if ({MINE}) {{ return Response.json(row) }} return new Response()",
        f"return {MINE} ? Response.json(row) : new Response()",
        f"assert({MINE}); return Response.json(row)",
        "const own = [row].filter((r) => r.user_id === user.id); return Response.json(own)",
        "const own = [row].find((r) => r.user_id === user.id); return Response.json(own)",
    ],
)
def test_enforced(tmp_path: Path, body: str) -> None:
    assert compares(tmp_path, body) == "yes"


@pytest.mark.parametrize(
    "body",
    [
        f"if ({THEIRS}) console.warn('x'); return Response.json(row)",
        f"console.log({MINE}); return Response.json(row)",
        f"const ok = {MINE}; return Response.json({{ row, ok }})",
        f"const ok = {MINE}; return Response.json(row)",
        f"if (user.email && {THEIRS}) return new Response(); return Response.json(row)",
        f"{MINE}; return Response.json(row)",
        "const own = [row].filter((r) => r.user_id === user.id); return Response.json(row)",
    ],
)
def test_not_enforced(tmp_path: Path, body: str) -> None:
    assert compares(tmp_path, body) == "no"
