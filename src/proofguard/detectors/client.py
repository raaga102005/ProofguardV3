"""CLI-001: the handler believes a role or user id that the client sent."""

from __future__ import annotations

from proofguard.detectors.base import Context, Detection, candidate
from proofguard.models import Confidence, NotChecked


def detect_client(context: Context) -> Detection:
    detection = Detection()
    inventory = context.inventory
    if not inventory.routes:
        detection.not_checked.append(
            NotChecked(check_id="CLI-001", reason="no request handlers found")
        )
        return detection
    for item in inventory.client_trust:
        confidence: Confidence = "high" if item.db_client == "service_role" else "medium"
        detection.candidates.append(candidate(context, "CLI-001", item.file, item.line, confidence))
    unread = inventory.parse_incomplete
    detection.conclude(
        "CLI-001",
        f"{len(inventory.routes)} handler(s) rely on no role or user id sent by the client "
        "(helpers they call are not followed)",
        f"{len(unread)} file(s) could not be fully analysed" if unread else "",
    )
    return detection
