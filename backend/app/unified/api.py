"""Unified workbench API router — mounted non-destructively at /api/workbench.

For authorized security testing only.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from . import coverage as cov
from . import reporting, runner
from .registry import DOMAINS, TOOLS, get_tool, summary
from .schema import AUTHORIZATION
from .store import all_coverage, all_findings, get_result, list_results, stats
from .wrappers.generic import status as wrapped_status

router = APIRouter(prefix="/api/workbench", tags=["unified-workbench"])

# Only these generated analysis artifacts are exposed; no arbitrary storage path traversal.
ARTIFACTS = {
    "sca_advanced_sbom.json",
    "dast_advanced_plan.json",
    "dast_advanced_hooks/tls_pinning.js",
    "dast_advanced_hooks/webview.js",
    "dast_advanced_hooks/root_gate.js",
    "dast_advanced_hooks/biometric_gate.js",
    "dast_advanced_hooks/gate_override_template.js",
}


class RunRequest(BaseModel):
    target: str = ""
    options: dict[str, Any] = Field(default_factory=dict)


class PipelineRequest(BaseModel):
    tools: list[str] = Field(default_factory=list)
    target: str = ""


@router.get("/authorization")
def authorization():
    return {"notice": AUTHORIZATION}


@router.get("/domains")
def domains():
    return {"domains": DOMAINS, "summary": summary(), "authorization": AUTHORIZATION}


@router.get("/tools")
def tools(domain: str | None = None):
    items = TOOLS if not domain else [t for t in TOOLS if t.domain == domain]
    if domain and not items:
        raise HTTPException(404, f"unknown domain {domain!r}")
    return {"tools": [t.to_dict() for t in items], "authorization": AUTHORIZATION}


@router.get("/tools/status")
def tool_status(domain: str | None = None):
    """Resolved configuration status for every wrapped tool (never hides gaps)."""
    items = [t for t in TOOLS if t.execution == "wrapped"]
    if domain:
        items = [t for t in items if t.domain == domain]
    return {"tools": [wrapped_status(t) for t in items], "authorization": AUTHORIZATION}


@router.post("/tools/{tool_id}/run")
def run_tool(tool_id: str, body: RunRequest):
    tool = get_tool(tool_id)
    if not tool:
        raise HTTPException(404, f"unknown tool {tool_id!r}")
    job_id = runner.run_tool(tool_id, body.target, **body.options)
    return {"job_id": job_id, "tool_id": tool_id, "status": "queued",
            "authorization": AUTHORIZATION}


@router.post("/pipeline/run")
def run_pipeline(body: PipelineRequest):
    if not body.tools:
        raise HTTPException(400, "tools list must not be empty")
    pipeline_id = runner.run_pipeline(body.tools, body.target)
    return {"pipeline_id": pipeline_id, "status": "queued",
            "authorization": AUTHORIZATION}


@router.get("/jobs")
def jobs():
    return {"jobs": runner.list_jobs(), "authorization": AUTHORIZATION}


@router.get("/jobs/{job_id}")
def job(job_id: str):
    record = runner.get_job(job_id)
    if not record:
        raise HTTPException(404, "unknown job")
    if record.get("result_id"):
        record["result"] = (get_result(int(record["result_id"])) or None)
        if record["result"]:
            record["result"] = record["result"].to_dict()
    return {"job": record, "authorization": AUTHORIZATION}


@router.get("/results")
def results(domain: str | None = None, tool_id: str | None = None, limit: int = 200):
    return {"results": list_results(domain, tool_id, limit), "authorization": AUTHORIZATION}


@router.get("/steps")
def steps(domain: str | None = None, limit: int = 500):
    rows = all_coverage(limit)
    if domain:
        rows = [r for r in rows if r["domain"] == domain]
    return {"steps": rows, "authorization": AUTHORIZATION}


@router.get("/findings")
def findings(domain: str | None = None, severity: str | None = None):
    return {"findings": all_findings(domain, severity), "authorization": AUTHORIZATION}


@router.get("/artifacts")
def artifacts():
    base = reporting.OUT.parent
    rows = []
    for name in sorted(ARTIFACTS):
        path = base / name
        if path.exists():
            rows.append({"name": name, "size": path.stat().st_size})
    return {"artifacts": rows, "authorization": AUTHORIZATION}


@router.get("/artifacts/{name:path}")
def artifact(name: str):
    if name not in ARTIFACTS:
        raise HTTPException(404, f"artifact {name!r} is not exposed")
    path = reporting.OUT.parent / name
    if not path.exists():
        raise HTTPException(404, f"artifact {name!r} has not been generated")
    return FileResponse(str(path), media_type="application/json" if name.endswith(".json")
                        else "text/plain", filename=name.rsplit("/", 1)[-1])


@router.get("/coverage")
def coverage():
    return cov.matrix()


@router.get("/gaps")
def gaps():
    return {"gaps": cov.gap_register(), "authorization": AUTHORIZATION}


@router.get("/stats")
def statistics():
    return stats()


@router.post("/report/build")
def build_report():
    try:
        return reporting.build_pdf()
    except Exception as exc:
        raise HTTPException(500, f"report build failed: {type(exc).__name__}: {exc}")


@router.get("/report/download")
def download_report():
    path = reporting.OUT
    if not path.exists():
        raise HTTPException(404, "no report built yet; call /report/build first")
    return FileResponse(str(path), media_type="application/pdf",
                        filename="unified_workbench_report.pdf")
