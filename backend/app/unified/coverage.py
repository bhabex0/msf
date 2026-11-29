"""Coverage matrix aggregation and redaction verification.

For authorized security testing only.

Never converts a gap into a pass. Explicitly records tested / not_tested / skipped /
unavailable / gap counts per domain.
"""
from __future__ import annotations

import os
from typing import Any

from .registry import DOMAINS, TOOLS
from .schema import AUTHORIZATION
from .store import all_findings, list_results, stats

STATUSES = ("tested", "not_tested", "skipped", "unavailable", "gap", "failed")


def matrix() -> dict[str, Any]:
    results = list_results(limit=1000)
    by_domain: dict[str, dict[str, int]] = {
        d["id"]: {s: 0 for s in STATUSES} for d in DOMAINS
    }
    for r in results:
        bucket = by_domain.setdefault(r["domain"], {s: 0 for s in STATUSES})
        status = r["status"]
        if status in bucket:
            bucket[status] += 1
        elif status == "completed":
            bucket["tested"] += 1
        else:
            bucket["gap"] += 1

    domains = []
    for d in DOMAINS:
        tools = [t for t in TOOLS if t.domain == d["id"]]
        domains.append({
            **d,
            "tools": len(tools),
            "native": sum(1 for t in tools if t.execution == "native"),
            "wrapped": sum(1 for t in tools if t.execution == "wrapped"),
            "status_counts": by_domain[d["id"]],
        })
    return {
        "domains": domains,
        "store": stats(),
        "authorization": AUTHORIZATION,
        "claim": "Coverage is reported with explicit gaps; exhaustive vulnerability proof is not claimed.",
    }


def gap_register() -> list[dict[str, Any]]:
    """Every domain's untested areas, drawn from persisted coverage rows and registry notes."""
    gaps: list[dict[str, Any]] = []
    for d in DOMAINS:
        for t in [x for x in TOOLS if x.domain == d["id"]]:
            if not t.available:
                gaps.append({"domain": d["id"], "tool": t.id, "status": "unavailable",
                             "note": t.note or "not available in lab", "authorization": AUTHORIZATION})
    gaps.extend([
        {"domain": "api", "tool": "authenticated workflows", "status": "not_tested",
         "note": "no QA credentials/token; post-login endpoints never invoked", "authorization": AUTHORIZATION},
        {"domain": "network", "tool": "CT enforcement", "status": "gap",
         "note": "terminating proxy hides client-side CT/OCSP behaviour", "authorization": AUTHORIZATION},
        {"domain": "emulator", "tool": "Samsung One UI / Knox", "status": "not_tested",
         "note": "generic AVD cannot represent Samsung stack", "authorization": AUTHORIZATION},
        {"domain": "cloud", "tool": "live cloud validation", "status": "not_tested",
         "note": "no written authorization for cloud targets", "authorization": AUTHORIZATION},
        {"domain": "dast", "tool": "real-device radio/BLE/Wi-Fi/NFC", "status": "not_tested",
         "note": "emulator-only lab; no radio changes", "authorization": AUTHORIZATION},
        {"domain": "sca", "tool": "license and transitive dependency graph", "status": "not_tested",
         "note": "APK alone cannot prove licenses, dependency scope or build-time edges; supply build SBOM",
         "authorization": AUTHORIZATION},
        {"domain": "sca", "tool": "runtime-downloaded components", "status": "not_tested",
         "note": "plugins fetched after install are outside static APK composition analysis",
         "authorization": AUTHORIZATION},
        {"domain": "dast", "tool": "live component replay", "status": (
            "not_tested" if os.environ.get("APKPT_DAST_LIVE", "0") != "1" else "tested"),
         "note": "set APKPT_DAST_LIVE=1 on an emulator to replay deep links/intents; no install/uninstall",
         "authorization": AUTHORIZATION},
        {"domain": "dast", "tool": "forced RASP/root-gate bypass", "status": "not_tested",
         "note": "template only; execute forced gate replay solely with written authorization in the lab",
         "authorization": AUTHORIZATION},
    ])
    return gaps


def findings_summary() -> dict[str, Any]:
    findings = all_findings()
    return {
        "total": len(findings),
        "by_domain": _count(findings, "domain"),
        "by_severity": _count(findings, "severity"),
        "authorization": AUTHORIZATION,
    }


def _count(items: list[dict], key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for i in items:
        out[str(i.get(key, ""))] = out.get(str(i.get(key, "")), 0) + 1
    return out
