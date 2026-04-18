"""
mapper.py — translate Semgrep findings into Vanta resource records.

Two output types:
  - VulnerableComponent records  (pushed first, mandatory)
  - StaticAnalysisCodeVulnerabilityConnectors  (SAST)
  - PackageVulnerabilityConnectors             (SCA)

uniqueId values must be stable across syncs. They are derived deterministically
from immutable finding properties, never from mutable ones like triage_state.
"""
from __future__ import annotations

import logging
from typing import Any

log = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high":     "HIGH",
    "medium":   "MEDIUM",
    "low":      "LOW",
    "warning":  "LOW",
}


def build_component_records(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Build VulnerableComponent records — one per unique component.

    Multiple findings may share a component (same rule firing on the same file
    at different lines, or the same CVE in the same package). Duplicates are
    deduplicated by uniqueId to prevent Vanta from receiving duplicate keys in
    the sync_all payload. First-seen wins.
    Must be synced to Vanta before the vulnerability records.
    """
    seen: set[str] = set()
    records = []
    for f in findings:
        uid = _component_id(f)
        if uid in seen:
            log.debug(
                "Skipping duplicate component %s (finding %s)", uid, f.get("issue_id")
            )
            continue
        seen.add(uid)
        records.append({
            "uniqueId":      uid,
            "displayName":   _component_display_name(f),
            "componentType": "CODE_REPOSITORY",
            "externalUrl":   _finding_url(f),
        })
    return records


def build_vuln_records(findings: list[dict[str, Any]]) -> tuple[list[dict], list[dict]]:
    """
    Split findings into SAST and SCA vuln records.
    Returns (sast_records, sca_records).
    """
    sast_records: list[dict] = []
    sca_records:  list[dict] = []

    for f in findings:
        issue_type = f.get("issue_type", "sast")
        severity = _SEVERITY_MAP.get(f.get("severity", "").lower(), "HIGH")
        location = f.get("location", {})

        base = {
            "uniqueId":         str(f["issue_id"]),
            "componentUniqueId": _component_id(f),
            "severity":         severity,
            "discoveredAt":     f.get("first_seen_scan_at", ""),
            "externalUrl":      _finding_url(f),
        }

        if issue_type == "sca":
            dep = f.get("dependency", {})
            record = {
                **base,
                "cveId":          (f.get("cve_ids") or [""])[0],
                "packageName":    dep.get("package", ""),
                "packageVersion": dep.get("version", ""),
                "fixedVersion":   dep.get("safe_version", ""),
            }
            sca_records.append(record)
        else:
            file_path = location.get("file_path", "")
            line      = location.get("line", "")
            record = {
                **base,
                "title":           f.get("rule_name", ""),
                "description":     f.get("rule_message", ""),
                "affectedFilePath": f"{file_path}:{line}" if line else file_path,
            }
            sast_records.append(record)

    return sast_records, sca_records


# ── Internal helpers ──────────────────────────────────────────────────────────

def _component_id(f: dict[str, Any]) -> str:
    """Stable uniqueId for VulnerableComponent. Based only on immutable fields."""
    issue_type = f.get("issue_type", "sast")
    repo       = (f.get("repository") or {}).get("name", "unknown")

    if issue_type == "sca":
        pkg = (f.get("dependency") or {}).get("package", "")
        cve = (f.get("cve_ids") or [""])[0]
        return f"semgrep-sca-{repo}-{pkg}-{cve}".replace("/", "-")

    rule = f.get("rule_name", "")
    path = (f.get("location") or {}).get("file_path", "")
    return f"semgrep-{repo}-{rule}-{path}".replace("/", "-")


def _component_display_name(f: dict[str, Any]) -> str:
    issue_type = f.get("issue_type", "sast")
    if issue_type == "sca":
        dep = f.get("dependency") or {}
        cve = (f.get("cve_ids") or ["no-cve"])[0]
        return f"{dep.get('package', 'unknown')}@{dep.get('version', '?')} ({cve})"
    path = (f.get("location") or {}).get("file_path", "unknown")
    return f"{f.get('rule_name', 'unknown')} in {path}"


def _finding_url(f: dict[str, Any]) -> str:
    repo = (f.get("repository") or {}).get("name", "")
    org  = repo.split("/")[0] if "/" in repo else ""
    issue_id = f.get("issue_id", "")
    return f"https://semgrep.dev/orgs/{org}/findings/{issue_id}"
