"""The Gemini judge against a stand-in client: no network, no key."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from proofguard.llm import JudgeError, Verdict
from proofguard.llm.gemini import GeminiJudge
from proofguard.llm.tools import InProcessTools
from tests.test_inventory import make
from tests.test_llm import NO_ISSUE, project


class Step:
    def __init__(self, kind: str, **fields: object) -> None:
        self.type = kind
        self.__dict__.update(fields)

    def model_dump(self, **_: object) -> dict[str, object]:
        return dict(self.__dict__)


class Reply:
    def __init__(self, text: str = "", status: str = "completed", *steps: Step) -> None:
        self.output_text, self.status, self.steps = text, status, list(steps)
        self.usage = type(
            "U",
            (),
            {"total_input_tokens": 10, "total_output_tokens": 2, "total_thought_tokens": None},
        )()


class Busy(Exception):
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code


class Client:
    def __init__(self, *replies: Reply | Exception) -> None:
        self.replies, self.requests = list(replies), []
        self.interactions = self

    def create(self, **request: Any) -> Reply:
        self.requests.append(request | {"input": list(request["input"])})
        reply = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
        if isinstance(reply, Exception):
            raise reply
        return reply


ANSWER = Reply(NO_ISSUE.model_dump_json())


def judge(client: Client, waits: list[float] | None = None) -> GeminiJudge:
    return GeminiJudge(client, sleep=(waits if waits is not None else []).append)


def test_request_keeps_nothing_and_is_free() -> None:
    client = Client(ANSWER)
    one = judge(client)
    assert one.ask("system", "prompt", Verdict) == NO_ISSUE
    (request,) = client.requests
    assert request["store"] is False and "tools" not in request
    assert request["response_format"]["schema"]["required"]
    assert (one.usage.calls, one.usage.estimated_usd) == (1, 0.0)


def test_busy_service_is_retried_then_stops_the_run() -> None:
    waits: list[float] = []
    assert judge(Client(Busy(503), Busy(429), ANSWER), waits).ask("s", "p", Verdict) == NO_ISSUE
    assert len(waits) == 2
    with pytest.raises(JudgeError, match="quota") as caught:
        judge(Client(Busy(429)), waits).ask("s", "p", Verdict)
    assert caught.value.fatal


def test_bad_key_is_not_retried() -> None:
    client = Client(Busy(403))
    with pytest.raises(JudgeError) as caught:
        judge(client).ask("s", "p", Verdict)
    assert caught.value.fatal and len(client.requests) == 1


@pytest.mark.parametrize("reply", [Reply("", "failed"), Reply('{"verdict": "maybe"}')])
def test_unusable_answers_raise(reply: Reply) -> None:
    with pytest.raises(JudgeError) as caught:
        judge(Client(reply)).ask("s", "p", Verdict)
    assert not caught.value.fatal


def test_tool_loop_returns_results_and_history(tmp_path: Path) -> None:
    call = Step("function_call", id="c1", name="read_file", arguments={"path": "lib/server.ts"})
    client = Client(Reply("", "requires_action", Step("thought", signature="x"), call), ANSWER)
    files = project()
    tools = InProcessTools(make(tmp_path, files), files)
    answer, read = judge(client).investigate("s", "p", Verdict, tools)
    assert answer == NO_ISSUE and list(read) == ["lib/server.ts"]
    history = client.requests[1]["input"]
    assert [s["type"] for s in history] == [
        "user_input",
        "thought",
        "function_call",
        "function_result",
    ]
    assert history[-1]["call_id"] == "c1" and "1| " in history[-1]["result"][0]["text"]
