"""Project roots and module specifier resolution (relative paths and tsconfig aliases)."""

from __future__ import annotations

import json
import posixpath
import re
from dataclasses import dataclass

from proofguard.inventory.ts import CODE_SUFFIXES

_JSONC = re.compile(r'("(?:\\.|[^"\\\n])*")|//[^\n]*|/\*.*?\*/', re.DOTALL)
_TRAILING_COMMA = re.compile(r'("(?:\\.|[^"\\\n])*")|,(?=\s*[}\]])')


def load_jsonc(source: str) -> object:
    """tsconfig allows comments and trailing commas; strings are left untouched."""
    without_comments = _JSONC.sub(lambda m: m[1] or "", source)
    return json.loads(_TRAILING_COMMA.sub(lambda m: m[1] or "", without_comments))


@dataclass(frozen=True)
class Alias:
    pattern: str
    targets: tuple[str, ...]  # repo-relative, may contain one "*"


class Resolver:
    def __init__(self, texts: dict[str, str]) -> None:
        self._files = set(texts)
        self.roots = sorted(
            {posixpath.dirname(p) for p in texts if posixpath.basename(p) == "package.json"} | {""},
            key=len,
            reverse=True,
        )
        self._aliases: dict[str, list[Alias]] = {}
        self._base: dict[str, str] = {}
        for root in self.roots:
            for name in ("tsconfig.json", "jsconfig.json"):
                config = posixpath.join(root, name)
                if config in texts:
                    self._load_config(root, config, texts)
                    break

    def project_root(self, path: str) -> str:
        return next(r for r in self.roots if not r or path.startswith(r + "/"))

    def _load_config(self, root: str, config: str, texts: dict[str, str]) -> None:
        seen: set[str] = set()
        current: str | None = config
        while current is not None and current in texts and current not in seen:
            seen.add(current)
            try:
                data = load_jsonc(texts[current])
            except (ValueError, RecursionError):
                return
            if not isinstance(data, dict):
                return
            options = data.get("compilerOptions")
            options = options if isinstance(options, dict) else {}
            folder = posixpath.dirname(current)
            base = options.get("baseUrl")
            paths = options.get("paths")
            if isinstance(base, str):
                self._base.setdefault(root, _join(folder, base))
            if isinstance(paths, dict) and root not in self._aliases:
                anchor = _join(folder, base) if isinstance(base, str) else folder
                self._aliases[root] = [
                    Alias(
                        str(key),
                        tuple(_join(anchor, t) for t in value if isinstance(t, str)),
                    )
                    for key, value in paths.items()
                    if isinstance(value, list)
                ]
            extends = data.get("extends")
            current = None
            if isinstance(extends, str) and extends.startswith("."):
                current = _join(folder, extends)
                if current not in texts:
                    current += ".json"

    def is_local(self, importer: str, specifier: str) -> bool:
        """Does the specifier look like project code (whether or not it resolves)?"""
        if specifier.startswith("."):
            return True
        root = self.project_root(importer)
        return any(
            _match(a.pattern, specifier) is not None for a in self._aliases.get(root, [])
        ) or specifier.startswith(("@/", "~/"))

    def resolve(self, importer: str, specifier: str) -> str | None:
        if specifier.startswith("."):
            return self._file(_join(posixpath.dirname(importer), specifier))
        root = self.project_root(importer)
        candidates: list[str] = []
        for alias in sorted(
            self._aliases.get(root, []), key=lambda a: len(a.pattern), reverse=True
        ):
            star = _match(alias.pattern, specifier)
            if star is not None:
                candidates.extend(t.replace("*", star, 1) for t in alias.targets)
                break
        if root in self._base:
            candidates.append(_join(self._base[root], specifier))
        if specifier.startswith(("@/", "~/")):
            candidates += [_join(root, specifier[2:]), _join(root, "src/" + specifier[2:])]
        return next((f for c in candidates if (f := self._file(c)) is not None), None)

    def _file(self, path: str) -> str | None:
        if path in self._files:
            return path
        options = [path + s for s in CODE_SUFFIXES]
        stem, suffix = posixpath.splitext(path)
        if suffix in {".js", ".jsx", ".mjs"}:  # TS projects import "./x.js" for x.ts
            options += [stem + ".ts", stem + ".tsx"]
        options += [posixpath.join(path, "index" + s) for s in CODE_SUFFIXES]
        return next((o for o in options if o in self._files), None)


def _join(folder: str, relative: str) -> str:
    joined = posixpath.normpath(posixpath.join(folder, relative))
    return "" if joined == "." else joined


def _match(pattern: str, specifier: str) -> str | None:
    if "*" not in pattern:
        return "" if pattern == specifier else None
    head, _, tail = pattern.partition("*")
    if len(specifier) >= len(head) + len(tail) and specifier.startswith(head):
        if specifier.endswith(tail):
            return specifier[len(head) : len(specifier) - len(tail)]
    return None
