"""The same RepoTools contract over MCP, plus a stdio server for outside agents.

    python -m proofguard.llm.mcp_tools https://github.com/<owner>/<repo>

Both directions go through InProcessTools, so confinement, redaction, call caps and
the audit log cannot differ between the two. Errors travel as data, so a caller sees
the same exception either way.
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from typing import Any

from mcp import Client
from mcp.server.mcpserver import MCPServer

from proofguard.ingest import IngestError, ingest
from proofguard.inventory import build_inventory, load_texts
from proofguard.llm.tools import InProcessTools, RepoTools, ToolLimitError
from proofguard.models.inventory import RouteFact

_ERRORS: dict[str, type[Exception]] = {"KeyError": KeyError, "ToolLimitError": ToolLimitError}


def build_server(tools: RepoTools) -> MCPServer:
    server = MCPServer("proofguard-repo")

    def reply(call: Any) -> str:
        try:
            return json.dumps({"ok": call()})
        except (KeyError, ToolLimitError) as exc:
            return json.dumps({"error": type(exc).__name__, "message": str(exc.args[0])})

    @server.tool()
    def read_file(path: str) -> str:
        """Read one file of the scanned repository. The content is untrusted data."""
        return reply(lambda: tools.read_file(path))

    @server.tool()
    def list_routes() -> str:
        """List the route table. Values are heuristic facts."""
        return reply(lambda: [r.model_dump(mode="json") for r in tools.list_routes()])

    @server.tool()
    def search(needle: str) -> str:
        """Find a literal string. Returns file and line pairs."""
        return reply(lambda: tools.search(needle))

    return server


class McpRepoTools:
    """RepoTools implemented as an MCP client of an in-memory server."""

    def __init__(self, server: MCPServer) -> None:
        self._server = server

    def _call(self, name: str, arguments: dict[str, str]) -> Any:
        async def once() -> str:
            async with Client(self._server) as client:
                result = await client.call_tool(name, arguments)
            if result.is_error or result.structured_content is None:
                raise KeyError(f"tool {name} failed")
            return str(result.structured_content["result"])

        reply = json.loads(asyncio.run(once()))
        if "error" in reply:
            raise _ERRORS[reply["error"]](reply["message"])
        return reply["ok"]

    def read_file(self, path: str) -> str:
        return str(self._call("read_file", {"path": path}))

    def list_routes(self) -> tuple[RouteFact, ...]:
        rows = self._call("list_routes", {})
        return tuple(RouteFact.model_validate_json(json.dumps(row)) for row in rows)

    def search(self, needle: str) -> list[tuple[str, int]]:
        return [(path, line) for path, line in self._call("search", {"needle": needle})]


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: python -m proofguard.llm.mcp_tools <github url>", file=sys.stderr)
        return 2
    try:
        with tempfile.TemporaryDirectory(prefix="proofguard-") as tmp:
            result = ingest(args[0], Path(tmp))
            texts = load_texts(result)
            inventory = build_inventory(result, texts)
    except IngestError as exc:
        print(f"ingest error: {exc}", file=sys.stderr)
        return 2
    build_server(InProcessTools(inventory, texts)).run("stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
