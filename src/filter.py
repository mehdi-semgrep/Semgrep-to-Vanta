"""
filter.py — pure filtering functions. No I/O, no side effects.

Three gates applied in order after Semgrep pre-filter (severity + triage_state):
  1. Reachability gate  — SCA findings only: drops unreachable findings.
  2. Confidence gate    — all findings: drops below-threshold confidence.
  3. AI verdict gate    — all findings: drops AI-confirmed false positives.

Everything else passes through.
"""
from __future__ import annotations

import logging
from typing import Any

from .config import Settings

log = logging.getLogger(__name__)

_UNREACHABLE = {"unreachable"}
_AI_REJECT   = {"false_positive"}


def apply_filters(findings: list[dict[str, Any]], settings: Settings) -> list[dict[str, Any]]:
    """
    Return the subset of findings that should be pushed to Vanta.

    Logs a one-line summary of how many were dropped by each gate.
    """
    total = len(findings)
    after_reachability = _reachability_gate(findings)
    after_confidence   = _confidence_gate(after_reachability, settings)
    after_ai           = _ai_verdict_gate(after_confidence)

    dropped_reachability = total - len(after_reachability)
    dropped_confidence   = len(after_reachability) - len(after_confidence)
    dropped_ai           = len(after_confidence) - len(after_ai)

    log.info(
        "Filter result: %d/%d passed  "
        "(dropped %d unreachable, %d below-confidence, %d AI false-positives)",
        len(after_ai), total,
        dropped_reachability, dropped_confidence, dropped_ai,
    )
    return after_ai


def _reachability_gate(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop SCA findings where reachability == unreachable. SAST findings pass through."""
    result = []
    for f in findings:
        issue_type = f.get("issue_type", "sast")
        if issue_type == "sca":
            reachability = f.get("reachability", "no_reachability_analysis")
            if reachability in _UNREACHABLE:
                log.debug("Drop finding %s: unreachable SCA", f.get("issue_id"))
                continue
        result.append(f)
    return result


def _confidence_gate(
    findings: list[dict[str, Any]],
    settings: Settings,
) -> list[dict[str, Any]]:
    """
    Drop findings whose confidence level is not in settings.min_confidence.

    Findings with absent or None confidence pass through — absence means
    Semgrep has not evaluated confidence, which is distinct from low confidence.

    The Semgrep API returns confidence as an uppercase string ("HIGH", "MEDIUM",
    "LOW") inside the metadata object. Config values use lowercase for
    readability; comparison is normalised to uppercase on both sides.

    VERIFY: field path metadata.confidence is inferred from Semgrep JSON export
    docs. Confirm against a live API findings response if filtering behaviour is
    unexpected — the REST API response shape may differ from the SARIF export.
    """
    if not settings.min_confidence:
        return findings

    threshold = {v.upper() for v in settings.min_confidence}
    result = []
    for f in findings:
        confidence = (f.get("metadata") or {}).get("confidence")
        if confidence is None or confidence.upper() in threshold:
            result.append(f)
        else:
            log.debug(
                "Drop finding %s: confidence=%s not in threshold %s",
                f.get("issue_id"), confidence, threshold,
            )
    return result


def _ai_verdict_gate(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop findings where Semgrep Multimodal returned false_positive."""
    result = []
    for f in findings:
        verdict = f.get("assistant_decision")  # None means no verdict yet — include
        if verdict in _AI_REJECT:
            log.debug("Drop finding %s: AI verdict=%s", f.get("issue_id"), verdict)
            continue
        result.append(f)
    return result
