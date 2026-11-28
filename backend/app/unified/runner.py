"""Dispatch and execute registered tools, normalising their results.

For authorized security testing only.

Unavailable and failed tools are recorded as visible rows; nothing is silently skipped.
"""
from __future__ import annotations

import importlib
import threading
import traceback
import uuid
from pathlib import Path
from typing import Any

from .registry import TOOLS, Tool, get_tool
from .schema import AUTHORIZATION, ToolResult
from .store import save_result

JOBS: dict[str, dict[str, Any]] = {}
_JOB_LOCK = threading.RLock()

BASE = Path(__file__).resolve().parents[2]
STORAGE = BASE / "storage"
TOOLS_META = STORAGE / "tools" / "meta"


def _load_executor(tool: Tool):
    # Relative to this package (backend/app/unified). Works whether `backend` or its
    # parent is on sys.path because the package name is resolved at call time.
    return importlib.import_module(f".{tool.module}", package=__package__)


def available(tool: Tool) -> tuple[bool, str]:
    if not tool.available:
        return False, tool.note or "marked unavailable"
    if tool.execution == "wrapped" and tool.meta_file and tool.meta_file != "meta":
        p = TOOLS_META / tool.meta_file
        if not p.exists():
            return False, f"missing metadata {p.name}"
    return True, ""


def run_tool(tool_id: str, target: str = "", **options: Any) -> str:
    """Start a tool asynchronously and return a job id."""
    tool = get_tool(tool_id)
    job_id = uuid.uuid4().hex[:12]
    if tool is None:
        with _JOB_LOCK:
            JOBS[job_id] = {"id": job_id, "tool_id": tool_id, "status": "error",
                            "error": f"unknown tool {tool_id!r}"}
        return job_id

    ok, reason = available(tool)
    with _JOB_LOCK:
        JOBS[job_id] = {"id": job_id, "tool_id": tool_id, "domain": tool.domain,
                        "target": target, "status": "queued", "result_id": None,
                        "error": ""}

    def worker() -> None:
        if not ok:
            result = ToolResult(tool_id, tool.domain, tool.execution, target=target)
            result.status = "unavailable"
            result.error = reason
            result.cover(tool.name, "unavailable", reason)
        else:
            try:
                executor = _load_executor(tool)
                entry = getattr(executor, "run", None) or getattr(executor, "execute", None)
                if entry is None:
                    raise RuntimeError(f"executor {executor.__name__} has no run()/execute()")
                result = entry(target=target, tool=tool, options=options)
                if not isinstance(result, ToolResult):
                    raise RuntimeError("executor did not return a ToolResult")
                result.tool_id = tool.id
                result.domain = tool.domain
                result.execution = tool.execution
            except Exception as exc:  # record failures visibly
                result = ToolResult(tool_id, tool.domain, tool.execution, target=target)
                result.status = "failed"
                result.error = f"{type(exc).__name__}: {exc}"
                result.stdout = traceback.format_exc(limit=4)
                result.cover(tool.name, "gap", result.error)
        result.authorization = AUTHORIZATION
        result_id = save_result(result)
        with _JOB_LOCK:
            JOBS[job_id].update({"status": result.status, "result_id": result_id,
                                 "error": result.error, "finished": result.finished})

    threading.Thread(target=worker, name=f"tool-{tool_id}-{job_id}", daemon=True).start()
    return job_id


def get_job(job_id: str) -> dict[str, Any] | None:
    with _JOB_LOCK:
        job = JOBS.get(job_id)
        return dict(job) if job else None


def list_jobs() -> list[dict[str, Any]]:
    with _JOB_LOCK:
        return [dict(j) for j in JOBS.values()]


def run_pipeline(tool_ids: list[str], target: str = "") -> str:
    """Queue several tools in order and return a pipeline job id."""
    pipeline_id = uuid.uuid4().hex[:12]
    with _JOB_LOCK:
        JOBS[pipeline_id] = {"id": pipeline_id, "tool_id": "pipeline", "status": "queued",
                             "tools": tool_ids, "jobs": []}

    def worker() -> None:
        for tid in tool_ids:
            jid = run_tool(tid, target)
            with _JOB_LOCK:
                JOBS[pipeline_id]["jobs"].append(jid)
        with _JOB_LOCK:
            JOBS[pipeline_id]["status"] = "submitted"

    threading.Thread(target=worker, name=f"pipeline-{pipeline_id}", daemon=True).start()
    return pipeline_id
