"""The MCP adapter must behave exactly like the in-process tools, and the tool loop
must survive whatever arguments a model sends."""

from __future__ import annotations

import json
from pathlib import Path

import anthropic
import httpx2
import pytest

from proofguard.llm import ClaudeJudge, JudgeError, Verdict
from proofguard.llm.mcp_tools import McpRepoTools, build_server
from proofguard.llm.tools import InProcessTools, RepoTools, ToolLimitError
from tests.test_detectors import STRIPE
from tests.test_inventory import make
from tests.test_llm import NO_ISSUE, message, project


def pair(tmp_path: Path, max_calls: int = 500) -> tuple[RepoTools, RepoTools]:
    files = project(**{"lib/pay.ts": f'export const k = "{STRIPE}"\n'})
    inventory = make(tmp_path, files)
    direct = InProcessTools(inventory, files, max_calls)
    remote = McpRepoTools(build_server(InProcessTools(inventory, files, max_calls)))
    return direct, remote


def test_both_adapters_answer_identically(tmp_path: Path) -> None:
    direct, remote = pair(tmp_path)
    assert remote.list_routes() == direct.list_routes()
    assert remote.search("from(") == direct.search("from(")
    for path in ("lib/pay.ts", "lib/server.ts"):
        assert remote.read_file(path) == direct.read_file(path)
    assert STRIPE not in remote.read_file("lib/pay.ts")


def test_both_adapters_fail_identically(tmp_path: Path) -> None:
    for tools in pair(tmp_path, max_calls=2):
        for path in ("../secret", "C:/Windows/win.ini"):
            with pytest.raises(KeyError, match="no such file"):
                tools.read_file(path)
        with pytest.raises(ToolLimitError):
            tools.list_routes()


def turn(name: str, arguments: dict[str, object]) -> dict[str, object]:
    block = {"type": "tool_use", "id": "toolu_1", "name": name, "input": arguments}
    return message("tool_use", "") | {"content": [block]}


def judge_with(replies: list[dict[str, object]], seen: list[dict[str, object]]) -> ClaudeJudge:
    def handle(request: httpx2.Request) -> httpx2.Response:
        seen.append(json.loads(request.content))
        return httpx2.Response(200, json=replies[min(len(seen), len(replies)) - 1])

    transport = anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(handle))
    return ClaudeJudge(anthropic.Anthropic(api_key="test", http_client=transport, max_retries=0))


def test_tool_loop_reads_then_answers(tmp_path: Path) -> None:
    seen: list[dict[str, object]] = []
    replies = [
        turn("read_file", {"path": "lib/server.ts"}),
        turn("read_file", {"path": "../../etc/passwd"}),
        turn("rm", {}),
        message("end_turn", NO_ISSUE.model_dump_json()),
    ]
    answer, read = judge_with(replies, seen).investigate("s", "p", Verdict, pair(tmp_path)[0])
    assert answer == NO_ISSUE and list(read) == ["lib/server.ts"]
    results = [json.dumps(body["messages"]) for body in seen]
    assert "1| " in results[1] and "no such file" in results[2] and "unknown tool" in results[3]
    assert all(tool["strict"] for tool in seen[0]["tools"])  # type: ignore[attr-defined]


def test_tool_loop_is_bounded(tmp_path: Path) -> None:
    seen: list[dict[str, object]] = []
    with pytest.raises(JudgeError, match="too many tool turns"):
        judge_with([turn("list_routes", {})], seen).investigate(
            "s", "p", Verdict, pair(tmp_path)[0]
        )
    assert len(seen) == 8
