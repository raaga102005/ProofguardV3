"""The one place that talks to a model. The model gets no tools and returns fixed JSON."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

import anthropic
from pydantic import BaseModel, ConfigDict, ValidationError

MODEL = "claude-opus-5-6"
_PRICE_IN, _PRICE_OUT = 4.00, 20.00  # USD per million tokens for MODEL
_FALLBACK_BETA = "server-side-fallback-2026-07-01"


class Verdict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    verdict: Literal["issue", "no_issue"]
    check_id: Literal["AUTHZ-001"]
    file: str
    start_line: int
    end_line: int
    quote: str
    claim: str


_SCHEMA: dict[str, object] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "verdict": {"type": "string", "enum": ["issue", "no_issue"]},
        "check_id": {"type": "string", "enum": ["AUTHZ-001"]},
        "file": {"type": "string"},
        "start_line": {"type": "integer"},
        "end_line": {"type": "integer"},
        "quote": {"type": "string"},
        "claim": {"type": "string"},
    },
    "required": ["verdict", "check_id", "file", "start_line", "end_line", "quote", "claim"],
}


@dataclass
class Usage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def estimated_usd(self) -> float:
        return (self.input_tokens * _PRICE_IN + self.output_tokens * _PRICE_OUT) / 1_000_000


class JudgeError(Exception):
    """No usable answer. `fatal` means further calls would fail the same way."""

    def __init__(self, reason: str, *, fatal: bool = False) -> None:
        super().__init__(reason)
        self.fatal = fatal


class Judge(Protocol):
    usage: Usage

    def ask(self, system: str, prompt: str) -> Verdict: ...


class ClaudeJudge:
    def __init__(self, client: anthropic.Anthropic | None = None) -> None:
        self._client = client or anthropic.Anthropic()
        self.usage = Usage()

    def ask(self, system: str, prompt: str) -> Verdict:
        try:
            response = self._client.beta.messages.create(
                model=MODEL,
                max_tokens=16000,
                system=system,
                messages=[{"role": "user", "content": prompt}],
                output_config={
                    "effort": "high",
                    "format": {"type": "json_schema", "schema": _SCHEMA},
                },
                betas=[_FALLBACK_BETA],
                fallbacks="default",  # retry on another model if this one declines
            )
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError) as exc:
            raise JudgeError("the API rejected the credentials", fatal=True) from exc
        except anthropic.NotFoundError as exc:
            raise JudgeError(f"model {MODEL} is not available", fatal=True) from exc
        except anthropic.APIStatusError as exc:
            raise JudgeError(f"API error {exc.status_code}") from exc
        except anthropic.APIConnectionError as exc:
            raise JudgeError("could not reach the API", fatal=True) from exc
        except (anthropic.AnthropicError, TypeError) as exc:
            # The SDK raises these when no credential is configured at all.
            raise JudgeError("no usable API credential is configured", fatal=True) from exc

        self.usage.calls += 1
        self.usage.input_tokens += response.usage.input_tokens
        self.usage.output_tokens += response.usage.output_tokens
        if response.stop_reason != "end_turn":
            raise JudgeError(f"the model did not finish ({response.stop_reason})")
        text = "".join(block.text for block in response.content if block.type == "text")
        try:
            return Verdict.model_validate_json(text)
        except ValidationError as exc:
            raise JudgeError("the model's answer did not match the schema") from exc
