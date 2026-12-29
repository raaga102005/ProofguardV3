"""Stage 3b: the fact-gated, model-backed ownership check (AUTHZ-001). Opt-in."""

from proofguard.llm.client import ClaudeJudge, Judge, JudgeError, Usage, Verdict
from proofguard.llm.idor import LlmResult, detect_idor, gate

__all__ = [
    "ClaudeJudge",
    "Judge",
    "JudgeError",
    "LlmResult",
    "Usage",
    "Verdict",
    "detect_idor",
    "gate",
]
