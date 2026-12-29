"""Read-only access to the scanned code. One contract, so an MCP adapter can follow.

Only files that ingest vetted exist here: there is no filesystem access to escape from.
Everything returned is redacted, calls are capped, and each call is logged.
"""

from __future__ import annotations

from typing import Protocol

from proofguard.detectors.secrets import mask
from proofguard.models import Inventory
from proofguard.models.inventory import RouteFact


class ToolLimitError(Exception):
    pass


class RepoTools(Protocol):
    def read_file(self, path: str) -> str: ...

    def list_routes(self) -> tuple[RouteFact, ...]: ...

    def search(self, needle: str) -> list[tuple[str, int]]: ...


class InProcessTools:
    def __init__(self, inventory: Inventory, texts: dict[str, str], max_calls: int = 500) -> None:
        self._inventory = inventory
        self._texts = texts
        self._max_calls = max_calls
        self.log: list[tuple[str, str]] = []

    def _record(self, tool: str, argument: str) -> None:
        if len(self.log) >= self._max_calls:
            raise ToolLimitError("repository tool call limit reached")
        self.log.append((tool, argument))

    def read_file(self, path: str) -> str:
        self._record("read_file", path)
        if path not in self._texts:
            raise KeyError("no such file in this repository")
        return mask(self._texts[path])

    def list_routes(self) -> tuple[RouteFact, ...]:
        self._record("list_routes", "")
        return self._inventory.routes

    def search(self, needle: str) -> list[tuple[str, int]]:
        """Literal substring only: a caller-supplied pattern could stall a regex engine."""
        self._record("search", needle)
        hits = [
            (path, number)
            for path, text in sorted(self._texts.items())
            for number, line in enumerate(text.split("\n"), start=1)
            if needle and needle in line
        ]
        return hits[:100]
