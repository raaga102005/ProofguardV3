"""The same Judge contract on Google's Gemini API (Interactions, stateless).

On the unpaid tier Google may use what is sent to improve its products, and human
reviewers may read it. Only public repositories can be scanned, secrets of known
shapes are redacted first, and the choice is always explicit (`--llm`).
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

from google import genai
from google.genai import types

from proofguard.llm.client import (
    _MAX_TURNS,
    TOOLS,
    AnswerT,
    JudgeError,
    Usage,
    _run_tool,
    _schema,
)
from proofguard.llm.tools import RepoTools

DEFAULT_MODEL = "gemini-3.5-flash-lite"
_BUSY = frozenset({429, 500, 502, 503, 504})
_WAITS = (5, 15, 45, 90, 180)  # seconds; the free tier is often briefly overloaded
_TOOLS = [
    {
        "type": "function",
        "name": tool["name"],
        "description": tool["description"],
        "parameters": tool["input_schema"],
    }
    for tool in TOOLS
]


def model_name() -> str:
    return os.environ.get("PROOFGUARD_GEMINI_MODEL", DEFAULT_MODEL)


class GeminiJudge:
    def __init__(self, client: Any = None, sleep: Callable[[float], None] = time.sleep) -> None:
        if client is None:
            try:
                client = genai.Client(
                    http_options=types.HttpOptions(
                        retry_options=types.HttpRetryOptions(attempts=1)  # we retry below
                    )
                )
            except ValueError as exc:
                raise JudgeError("GEMINI_API_KEY is not set", fatal=True) from exc
        self._client = client
        self._sleep = sleep
        self.model = model_name()
        self.usage = Usage(price_in=0.0, price_out=0.0)

    def ask(self, system: str, prompt: str, answer: type[AnswerT]) -> AnswerT:
        response = self._send(system, [_user(prompt)], _schema(answer))
        return self._parse(response, answer)

    def investigate(
        self, system: str, prompt: str, answer: type[AnswerT], tools: RepoTools
    ) -> tuple[AnswerT, dict[str, str]]:
        history: list[Any] = [_user(prompt)]
        read: dict[str, str] = {}
        for _ in range(_MAX_TURNS):
            response = self._send(system, history, _schema(answer), _TOOLS)
            calls = [s for s in response.steps if s.type == "function_call"]
            if not calls:
                return self._parse(response, answer), read
            # Stateless: every step, thoughts included, goes back unchanged.
            history += [s.model_dump(mode="json", exclude_none=True) for s in response.steps]
            for call in calls:
                block = SimpleNamespace(id=call.id, name=call.name, input=call.arguments)
                outcome = _run_tool(block, tools, read)
                history.append(
                    {
                        "type": "function_result",
                        "name": call.name,
                        "call_id": call.id,
                        "is_error": bool(outcome.get("is_error")),
                        "result": [{"type": "text", "text": str(outcome["content"])}],
                    }
                )
        raise JudgeError("the model used too many tool turns")

    def _send(
        self,
        system: str,
        history: list[Any],
        schema: dict[str, object],
        tools: list[dict[str, Any]] | None = None,
    ) -> Any:
        request: dict[str, Any] = {
            "model": self.model,
            "system_instruction": system,
            "input": history,
            "store": False,
            "generation_config": {"thinking_level": "high"},
            "response_format": {"type": "text", "mime_type": "application/json", "schema": schema},
        }
        if tools:
            request["tools"] = tools
        for wait in (*_WAITS, None):
            try:
                response = self._client.interactions.create(**request, timeout=180)
                break
            except Exception as exc:  # the SDK's error classes are private
                status = getattr(exc, "status_code", None)
                reason = f"Gemini API error {status or type(exc).__name__}"
                if status is not None and status not in _BUSY:
                    raise JudgeError(reason, fatal=True) from exc
                if wait is None:
                    raise JudgeError(f"{reason}: busy or out of quota", fatal=True) from exc
                self._sleep(wait)
        self.usage.calls += 1
        usage = response.usage
        self.usage.input_tokens += usage.total_input_tokens or 0
        self.usage.output_tokens += (usage.total_output_tokens or 0) + (
            usage.total_thought_tokens or 0
        )
        return response

    @staticmethod
    def _parse(response: Any, answer: type[AnswerT]) -> AnswerT:
        if response.status != "completed":
            raise JudgeError(f"the model did not finish ({response.status})")
        try:
            return answer.model_validate_json(response.output_text or "")
        except ValueError as exc:
            raise JudgeError("the model's answer did not match the schema") from exc


def _user(text: str) -> dict[str, object]:
    return {"type": "user_input", "content": [{"type": "text", "text": text}]}
