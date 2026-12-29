"""ENV-001 (privileged key reaches the browser) and ENV-002 (secret in source)."""

from __future__ import annotations

import re

from proofguard.detectors.base import Context, Detection, candidate
from proofguard.detectors.dotenv import assignments, is_env_file, is_example_file
from proofguard.detectors.secrets import find_secrets, is_placeholder
from proofguard.inventory.env import PUBLIC_PREFIXES

_PUBLIC_NAME = re.compile(r"(?<![A-Za-z0-9_])(?:" + "|".join(PUBLIC_PREFIXES) + r")[A-Z0-9_]+")
_PRIVILEGED_NAME = re.compile(r"SERVICE_?ROLE|SECRET")


def detect_env(context: Context) -> Detection:
    detection = Detection()
    reachable = set(context.inventory.import_graph.client_reachable)
    exposed: dict[tuple[str, int], bool] = {}  # location -> proven by value

    for path, text in context.texts.items():
        lines = text.split("\n")
        for secret in find_secrets(text):
            public = bool(_PUBLIC_NAME.search(lines[secret.line - 1]))
            if secret.privileged and (path in reachable or public):
                exposed[(path, secret.line)] = True
            else:
                detection.candidates.append(
                    candidate(context, "ENV-002", path, secret.line, "certain")
                )
        if is_env_file(path):
            for item in assignments(text):
                filled = item.value and not is_placeholder(item.value)
                if (
                    item.is_public
                    and _PRIVILEGED_NAME.search(item.name)
                    and filled
                    and not is_example_file(path)
                ):
                    exposed.setdefault((path, item.line), False)

    # A public-prefixed privileged name is inlined into the bundle wherever it is read.
    for ref in context.inventory.env_refs:
        if ref.binding == "public_prefixed" and _PRIVILEGED_NAME.search(ref.name):
            if ref.client_reachable:
                exposed.setdefault((ref.file, ref.line), False)

    for (path, line), by_value in sorted(exposed.items()):
        detection.candidates.append(
            candidate(context, "ENV-001", path, line, "certain" if by_value else "high")
        )
    detection.candidates = list(
        {(c.check_id, c.file, c.line): c for c in detection.candidates}.values()
    )

    unread = context.inventory.parse_incomplete
    gaps = f"{len(unread)} file(s) could not be fully analysed" if unread else ""
    dynamic = context.inventory.import_graph.reachability_uncertain
    detection.conclude(
        "ENV-001",
        "no privileged key found in browser-reachable code or public variables",
        gaps or ("non-literal import() in client code" if dynamic else ""),
    )
    detection.conclude("ENV-002", "no known secret shape found in the latest commit", gaps)
    return detection
