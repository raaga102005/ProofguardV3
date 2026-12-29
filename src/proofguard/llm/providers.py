"""Which model service does the review."""

from __future__ import annotations

from proofguard.llm.client import MODEL, ClaudeJudge, Judge
from proofguard.llm.gemini import GeminiJudge, model_name

PROVIDERS = ("gemini", "claude")


def make_judge(provider: str) -> Judge:
    return ClaudeJudge() if provider == "claude" else GeminiJudge()


def model_for(provider: str) -> str:
    return MODEL if provider == "claude" else model_name()
