"""Replay Supabase migrations with the real Postgres parser.

Anything that cannot be analysed is recorded in `parse_errors`, which makes the
RLS checks "Not checked" instead of guessing.
"""

from __future__ import annotations

import re
from typing import Any, cast

import postgast
from google.protobuf.json_format import MessageToDict

from proofguard.models import SqlModel, SqlPolicy, SqlTable, SqlView
from proofguard.models.inventory import PolicyCommand

_MIGRATION = re.compile(r"(^|/)supabase/migrations/[^/]+\.sql$", re.IGNORECASE)
_DYNAMIC = re.compile(r"row\s+level\s+security|\bpolicy\b|\bexecute\b", re.IGNORECASE)

_LEADING = re.compile(rb"(?:\s+|--[^\n]*|/\*(?:[^*]|\*(?!/))*\*/)*")

Node = dict[str, Any]


def is_migration(path: str) -> bool:
    return _MIGRATION.search(path) is not None


def _qualified(schema: str | None, name: str) -> str:
    return name if schema in (None, "", "public") else f"{schema}.{name}"


def _relation(node: Node) -> str:
    return _qualified(node.get("schemaname"), node.get("relname", ""))


def _dotted(item: Node) -> list[str]:
    return [part["string"]["sval"] for part in item["list"]["items"]]


def _walk(value: object) -> list[Node]:
    found: list[Node] = []
    stack = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            found.append(current)
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)
    return found


def _always_true(expression: Node | None) -> bool:
    if not expression:
        return False
    constant = expression.get("a_const")
    return bool(constant and constant.get("boolval", {}).get("boolval"))


def _uses_auth(expression: Node | None) -> bool:
    for node in _walk(expression):
        call = node.get("func_call")
        if call:
            name = [p.get("string", {}).get("sval") for p in call.get("funcname", [])]
            if name[:1] == ["auth"] and name[-1] in {"uid", "jwt", "email"}:
                return True
    return False


def _calls(expression: Node | None) -> set[str]:
    found: set[str] = set()
    for node in _walk(expression):
        call = node.get("func_call")
        if call:
            parts = [p.get("string", {}).get("sval", "") for p in call.get("funcname", [])]
            found.add(parts[-1] if parts else "")
    return found


class _Replay:
    def __init__(self) -> None:
        self.tables: dict[str, Node] = {}
        self.policies: dict[tuple[str, str], Node] = {}
        self.views: dict[str, Node] = {}
        self.errors: list[str] = []
        self.functions: set[str] = set()
        self.line = 1  # of the statement being applied

    def table(self, name: str, source: str) -> Node:
        return self.tables.setdefault(
            name,
            {
                "name": name,
                "columns": [],
                "rls_enabled": False,
                "rls_forced": False,
                "source_file": source,
                "line": self.line,
            },
        )

    def apply(self, statement: Node, source: str) -> None:
        for kind, body in statement.items():
            handler = getattr(self, f"_{kind}", None)
            if handler is not None:
                handler(body, source)

    def _create_stmt(self, body: Node, source: str) -> None:
        table = self.table(_relation(body["relation"]), source)
        for element in body.get("table_elts", []):
            column = element.get("column_def")
            if column and column["colname"] not in table["columns"]:
                table["columns"].append(column["colname"])

    def _create_table_as_stmt(self, body: Node, source: str) -> None:
        if body.get("objtype") == "OBJECT_TABLE":
            self.table(_relation(body["into"]["rel"]), source)

    def _alter_table_stmt(self, body: Node, source: str) -> None:
        name = _relation(body["relation"])
        for command in body.get("cmds", []):
            cmd = command.get("alter_table_cmd", {})
            subtype = cmd.get("subtype")
            if body.get("objtype") == "OBJECT_VIEW":
                if name in self.views and subtype == "AT_SetRelOptions":
                    self.views[name]["security_invoker"] |= _invoker(
                        cmd.get("def", {}).get("list", {}).get("items", [])
                    )
            elif subtype in {"AT_EnableRowSecurity", "AT_DisableRowSecurity"}:
                self.table(name, source)["rls_enabled"] = subtype == "AT_EnableRowSecurity"
            elif subtype in {"AT_ForceRowSecurity", "AT_NoForceRowSecurity"}:
                self.table(name, source)["rls_forced"] = subtype == "AT_ForceRowSecurity"
            elif subtype == "AT_AddColumn" and name in self.tables:
                self.tables[name]["columns"].append(cmd["def"]["column_def"]["colname"])

    def _create_policy_stmt(self, body: Node, source: str) -> None:
        table = _relation(body["table"])
        qual, check = body.get("qual"), body.get("with_check")
        self.policies[(table, body["policy_name"])] = {
            "table": table,
            "name": body["policy_name"],
            "command": cast(PolicyCommand, body.get("cmd_name", "all")),
            "permissive": body.get("permissive", False),
            "roles": tuple(r["role_spec"].get("rolename", "public") for r in body.get("roles", [])),
            "using_true": _always_true(qual),
            "check_true": _always_true(check),
            "has_using": qual is not None,
            "has_check": check is not None,
            "using_uses_auth": _uses_auth(qual),
            "using_calls": _calls(qual),
            "check_calls": _calls(check),
            "check_uses_auth": _uses_auth(check),
            "source_file": source,
            "line": self.line,
        }

    def _alter_policy_stmt(self, body: Node, source: str) -> None:
        policy = self.policies.get((_relation(body["table"]), body["policy_name"]))
        if policy is None:
            self.errors.append(f"{source}: ALTER POLICY on a policy not created in migrations")
            return
        for key, prefix in (("qual", "using"), ("with_check", "check")):
            if key in body:
                policy[f"{prefix}_true"] = _always_true(body[key])
                policy[f"{prefix}_uses_auth"] = _uses_auth(body[key])
                policy[f"has_{prefix}"] = True
                policy[f"{prefix}_calls"] = _calls(body[key])
        if "roles" in body:
            policy["roles"] = tuple(r["role_spec"].get("rolename", "public") for r in body["roles"])

    def _create_function_stmt(self, body: Node, source: str) -> None:
        parts = [p.get("string", {}).get("sval", "") for p in body.get("funcname", [])]
        if parts:
            self.functions.add(parts[-1])

    def _view_stmt(self, body: Node, source: str) -> None:
        name = _relation(body["view"])
        self.views[name] = {
            "name": name,
            "security_invoker": _invoker(body.get("options", [])),
            "source_file": source,
        }

    def _drop_stmt(self, body: Node, source: str) -> None:
        kind = body.get("remove_type")
        for item in body.get("objects", []):
            parts = _dotted(item) if "list" in item else []
            if not parts:
                continue
            if kind == "OBJECT_POLICY":
                *relation, policy = parts
                schema = relation[-2] if len(relation) > 1 else None
                self.policies.pop((_qualified(schema, relation[-1]), policy), None)
                continue
            name = _qualified(parts[-2] if len(parts) > 1 else None, parts[-1])
            if kind == "OBJECT_TABLE":
                self.tables.pop(name, None)
                self.policies = {k: v for k, v in self.policies.items() if k[0] != name}
            elif kind == "OBJECT_VIEW":
                self.views.pop(name, None)

    def _rename_stmt(self, body: Node, source: str) -> None:
        if "relation" not in body:
            return
        old = _relation(body["relation"])
        kind = body.get("rename_type")
        if kind == "OBJECT_TABLE" and old in self.tables:
            new = _qualified(body["relation"].get("schemaname"), body["newname"])
            self.tables[new] = {**self.tables.pop(old), "name": new}
            for key in [k for k in self.policies if k[0] == old]:
                self.policies[(new, key[1])] = {**self.policies.pop(key), "table": new}
        elif kind == "OBJECT_POLICY" and (old, body.get("subname", "")) in self.policies:
            policy = self.policies.pop((old, body["subname"]))
            self.policies[(old, body["newname"])] = {**policy, "name": body["newname"]}

    def _do_stmt(self, body: Node, source: str) -> None:
        if any(_DYNAMIC.search(n.get("sval", "")) for n in _walk(body)):
            self.errors.append(f"{source}: DO block changes security settings dynamically")


def _invoker(options: list[Node]) -> bool:
    for option in options:
        element = option.get("def_elem", {})
        if element.get("defname") == "security_invoker":
            arg = element.get("arg")
            if arg is None:
                return True
            value = arg.get("string", {}).get("sval") or arg.get("integer", {}).get("ival")
            boolean = arg.get("boolean", {}).get("boolval")
            return boolean is True or str(value).lower() in {"on", "true", "1", "yes"}
    return False


def _line_at(source: bytes, offset: int) -> int:
    """Line of the first real token at or after a statement's byte offset."""
    start = _LEADING.match(source, offset)
    return source.count(b"\n", 0, start.end() if start else offset) + 1


def _policy(fields: Node, functions: set[str]) -> SqlPolicy:
    values = {k: v for k, v in fields.items() if k not in {"using_calls", "check_calls"}}
    for prefix in ("using", "check"):
        values[f"{prefix}_opaque"] = bool(fields[f"{prefix}_calls"] & functions)
    return SqlPolicy(**values)


def build_sql_model(texts: dict[str, str], unreadable: list[str]) -> SqlModel:
    """`unreadable` are migration files ingest had to skip."""
    migrations = sorted(
        (p for p in texts if is_migration(p)), key=lambda p: (p.rsplit("/", 1)[-1], p)
    )
    replay = _Replay()
    replay.errors += [f"{p}: migration was not ingested" for p in sorted(unreadable)]
    for path in migrations:
        try:
            parsed = postgast.parse(texts[path].removeprefix("\ufeff"))
            raw = texts[path].removeprefix("\ufeff").encode("utf-8")
            statements = [
                (
                    _line_at(raw, s.stmt_location),
                    MessageToDict(s.stmt, preserving_proto_field_name=True),
                )
                for s in parsed.stmts
            ]
        except (postgast.PgQueryError, ValueError, RecursionError) as exc:
            replay.errors.append(f"{path}: {str(exc)[:200]}")
            continue
        for line, statement in statements:
            replay.line = line
            try:
                replay.apply(statement, path)
            except (KeyError, IndexError, TypeError):
                replay.errors.append(f"{path}: statement could not be analysed")
    return SqlModel(
        migrations_found=bool(migrations or unreadable),
        parse_errors=tuple(replay.errors),
        tables=tuple(
            SqlTable(**{**t, "columns": tuple(t["columns"])})
            for _, t in sorted(replay.tables.items())
        ),
        policies=tuple(_policy(p, replay.functions) for _, p in sorted(replay.policies.items())),
        views=tuple(SqlView(**v) for _, v in sorted(replay.views.items())),
    )
