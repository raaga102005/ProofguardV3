"""Render a report as text, JSON or Markdown.

File names, snippets and error messages come from the scanned repository, so
every one is treated as hostile: control characters (which could rewrite a
terminal) are removed, and Markdown/HTML is escaped.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable

from proofguard.models import Report
from proofguard.registry import Registry

_CAVEAT = (
    "This verdict covers only the checks that ran, on the latest commit. "
    "It is not proof the application is secure."
)
_MARKDOWN = re.compile(r"([\\`*_{}\[\]()#+!|~-])")
_ENTITIES = str.maketrans({"&": "&amp;", "<": "&lt;", ">": "&gt;", "@": "&#64;"})


def _clean(value: str) -> str:
    return "".join(c if c.isprintable() else " " for c in value)


def _md(value: str) -> str:
    # Entities first would have their "#" escaped, so escape Markdown first.
    return (
        _MARKDOWN.sub(r"\\\1", _clean(value).replace("&", "\0"))
        .translate(_ENTITIES)
        .replace("\0", "&amp;")
    )


def _code_block(value: str) -> list[str]:
    body = _clean(value)
    longest = max((len(run) for run in re.findall(r"`+", body)), default=0)
    fence = "`" * max(3, longest + 1)
    return [fence, body, fence]


def render_text(report: Report, registry: Registry) -> str:
    lines = [
        f"Proofguard scan: {_clean(report.repo_url)} @ {report.commit or 'unknown'}",
        f"VERDICT: {report.verdict}",
        f"Checks fully run: {report.coverage.ran} of {report.coverage.total}",
        "",
        f"Findings ({len(report.findings)})",
    ]
    for f in report.findings:
        check = registry.get(f.check_id)
        lines += [
            "",
            f"[{f.severity.upper()}] {f.check_id} {check.title} ({f.confidence})",
            f"  {_clean(f.file)}:{f.line}",
            f"  {_clean(f.snippet_redacted)}",
            *([f"  model says: {_clean(f.model_note)}"] if f.model_note else []),
            f"  why: {check.explanation.strip()}",
            f"  fix: {check.fix.strip()}",
        ]
    lines += ["", "Passed"]
    lines += [f"  {p.check_id}  {_clean(p.detail)}" for p in report.passed] or ["  none"]
    lines += ["", "Not checked"]
    lines += [f"  {n.check_id}  {_clean(n.reason)}" for n in report.not_checked] or ["  none"]
    if report.notes:
        lines += ["", "Notes"] + [f"  {_clean(n)}" for n in report.notes]
    return "\n".join([*lines, "", _CAVEAT])


def render_markdown(report: Report, registry: Registry) -> str:
    lines = [
        f"# Proofguard: {report.verdict}",
        "",
        f"{_md(report.repo_url)} at {report.commit or 'unknown'}",
        "",
        f"Checks fully run: {report.coverage.ran} of {report.coverage.total}",
        "",
        f"## Findings ({len(report.findings)})",
    ]
    for f in report.findings:
        check = registry.get(f.check_id)
        lines += [
            "",
            f"### {f.severity.upper()}: {_md(check.title)} ({f.check_id}, {f.confidence})",
            "",
            f"{_md(f.file)}, line {f.line}",
            "",
            *_code_block(f.snippet_redacted),
            "",
            *([f"**Model says:** {_md(f.model_note)}", ""] if f.model_note else []),
            f"**Why:** {check.explanation.strip()}",
            "",
            f"**Fix:** {check.fix.strip()}",
        ]
    lines += ["", "## Passed", ""]
    lines += [f"- {p.check_id}: {_md(p.detail)}" for p in report.passed] or ["None."]
    lines += ["", "## Not checked", ""]
    lines += [f"- {n.check_id}: {_md(n.reason)}" for n in report.not_checked] or ["None."]
    if report.notes:
        lines += ["", "## Notes", ""] + [f"- {_md(n)}" for n in report.notes]
    return "\n".join([*lines, "", _CAVEAT])


def render_json(report: Report, registry: Registry) -> str:
    data = report.model_dump(mode="json")
    for finding in data["findings"]:
        check = registry.get(finding["check_id"])
        finding["title"] = check.title
        finding["explanation"] = check.explanation.strip()
        finding["fix"] = check.fix.strip()
    return json.dumps(data, indent=2, ensure_ascii=True)


FORMATS: dict[str, Callable[[Report, Registry], str]] = {
    "text": render_text,
    "json": render_json,
    "markdown": render_markdown,
}


def render(report: Report, registry: Registry, style: str = "text") -> str:
    return FORMATS[style](report, registry)
