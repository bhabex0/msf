"""Native automated pipeline orchestration.

For authorized security testing only.
"""
from __future__ import annotations

from ..registry import Tool
from ..schema import Finding, ToolResult
from .runner_bridge import run_many

PIPELINE = [
    "native_sast_manifest", "native_sast_sources", "native_sca", "native_sca_advanced",
    "native_cloud", "native_network", "native_webappsec", "native_api_inventory",
    "native_interceptor", "native_dast_runtime", "native_dast_advanced",
    "native_emulator_ctl", "native_manual",
]


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_automated", "automated", "native", target=target)
    selected = list(options.get("pipeline", PIPELINE))
    jobs = run_many(selected, target)
    res.stdout = f"queued={len(jobs)}"
    res.cover("Pipeline dispatch", "tested", f"{len(jobs)} modules queued in order")
    for tid, jid in jobs:
        res.cover(f"queued {tid}", "tested", f"job {jid}")
    res.add(Finding("AUTO-001", "Automated pipeline is asynchronous",
                    "informational", "orchestration",
                    f"{len(jobs)} jobs queued; poll /api/workbench/jobs for outcomes",
                    "Do not treat queued jobs as completed tests."))
    return res.finish()
