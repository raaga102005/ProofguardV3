"""Reading .env files. Values are only inspected, never stored or shown."""

from __future__ import annotations

import re
from dataclasses import dataclass

from proofguard.detectors.secrets import find_secrets, is_placeholder
from proofguard.inventory.env import PUBLIC_PREFIXES

_ASSIGNMENT = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)")
_SENSITIVE = re.compile(r"SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE|SERVICE_?ROLE|_KEY$|APIKEY")
_URL_WITH_PASSWORD = re.compile(r"://[^/\s:@]*:[^/\s@]+@")
_EXAMPLE_SUFFIXES = (".example", ".sample", ".template", ".dist", ".defaults")
_LOCAL_DEFAULTS = frozenset({"postgres", "password", "root", "secret", "test", ""})


@dataclass(frozen=True)
class Assignment:
    name: str
    value: str
    line: int

    @property
    def masked(self) -> str:
        return f"{self.name}={'[REDACTED]' if self.value else ''}"

    @property
    def is_public(self) -> bool:
        return self.name.startswith(PUBLIC_PREFIXES)

    @property
    def looks_secret(self) -> bool:
        if find_secrets(self.value):
            return True
        if self.value.casefold() in _LOCAL_DEFAULTS or is_placeholder(self.value):
            return False
        if _URL_WITH_PASSWORD.search(self.value):
            return "localhost" not in self.value and "127.0.0.1" not in self.value
        return not self.is_public and bool(_SENSITIVE.search(self.name.upper()))


def is_env_file(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].casefold()
    return name == ".env" or name.startswith(".env.")


def is_example_file(path: str) -> bool:
    return path.casefold().endswith(_EXAMPLE_SUFFIXES)


def assignments(text: str) -> list[Assignment]:
    found: list[Assignment] = []
    for number, line in enumerate(text.split("\n"), start=1):
        match = _ASSIGNMENT.match(line.rstrip("\r"))
        if match is None:
            continue
        value = match[2].strip()
        if value[:1] in {'"', "'"}:
            value = value[1:].split(value[0], 1)[0]
        else:
            value = value.split(" #", 1)[0].strip()
            if value.startswith("#"):
                value = ""
        found.append(Assignment(match[1], value, number))
    return found
