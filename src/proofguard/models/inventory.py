"""Stage 2 output: structured facts about the repository.

Detectors read these facts; they never touch the filesystem.
"""

from __future__ import annotations

from typing import Literal

from pydantic import Field

from proofguard.models.common import StrictModel

HttpMethod = Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
ClientKind = Literal["user_jwt", "service_role", "unknown", "none"]
EnvBinding = Literal["server_only", "public_prefixed", "unknown"]
Tri = Literal["yes", "no", "unknown"]


class ImportEdge(StrictModel):
    source: str
    target: str
    dynamic: bool = False  # non-literal import(): reachability becomes uncertain


class ImportGraph(StrictModel):
    edges: tuple[ImportEdge, ...] = ()
    client_entries: tuple[str, ...] = ()  # files marked "use client" (plus Pages Router pages)
    client_reachable: tuple[str, ...] = ()
    reachability_uncertain: tuple[str, ...] = ()  # files reached only via dynamic imports


class RouteFact(StrictModel):
    """One row of the route table: the factual spine of the system."""

    method: HttpMethod
    pattern: str
    handler_file: str
    kind: Literal["api_route", "server_action", "page_api"]
    authenticates: Tri = "unknown"
    uses_request_id: Tri = "unknown"
    touches_db: Tri = "unknown"
    compares_owner: Tri = "unknown"
    checks_role: Tri = "unknown"
    # Which Supabase client the handler uses decides whether RLS protects the route.
    db_client: ClientKind = "unknown"
    table_names: tuple[str, ...] = ()


class EnvRef(StrictModel):
    name: str
    file: str
    line: int = Field(ge=1)
    binding: EnvBinding = "unknown"
    client_reachable: bool = False


class SqlPolicy(StrictModel):
    table: str
    name: str
    command: Literal["all", "select", "insert", "update", "delete"]
    using_true: bool = False
    check_true: bool = False
    source_file: str


class SqlTable(StrictModel):
    name: str
    rls_enabled: bool = False
    rls_forced: bool = False
    source_file: str


class SqlModel(StrictModel):
    """Result of replaying migrations in filename order."""

    migrations_found: bool = False
    parse_errors: tuple[str, ...] = ()  # any entry makes RLS checks 'Not checked'
    tables: tuple[SqlTable, ...] = ()
    policies: tuple[SqlPolicy, ...] = ()


class Inventory(StrictModel):
    import_graph: ImportGraph = ImportGraph()
    routes: tuple[RouteFact, ...] = ()
    env_refs: tuple[EnvRef, ...] = ()
    tracked_files: tuple[str, ...] = ()  # output of `git ls-files`
    sql: SqlModel = SqlModel()
