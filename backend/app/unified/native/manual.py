"""Guided manual-testing state module.

For authorized security testing only.

Stores checklist progress and evidence references. Never invents a pass: unexecuted steps are
recorded as `not_tested`.
"""
from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from ..registry import Tool
from ..schema import AUTHORIZATION, ToolResult
from .common import STORAGE

STATE_DIR = STORAGE / "manual_sessions"


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_manual", "manual", "native", target=target)
    session_id = str(options.get("session_id", "")) or uuid.uuid4().hex[:12]
    steps = list(options.get("steps", [])) or _default_steps()
    statuses = options.get("statuses", {})

    STATE_DIR.mkdir(parents=True, exist_ok=True)
    out = STATE_DIR / f"{session_id}.json"
    recorded = []
    for step in steps:
        sid = step if isinstance(step, str) else str(step.get("id", "STEP"))
        status = statuses.get(sid, "not_tested")
        recorded.append({"id": sid, "status": status,
                         "note": statuses.get(f"{sid}_note", "")})
        res.cover(sid, status if status in ("tested", "gap", "skipped") else "not_tested",
                  statuses.get(f"{sid}_note", ""))
    payload = {"session_id": session_id, "target": target, "steps": recorded,
               "authorization": AUTHORIZATION}
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    res.stdout = f"session={session_id} file={out.name} steps={len(recorded)}"
    res.cover("Manual session persistence", "tested", out.name)
    return res.finish()


def load_session(session_id: str) -> dict[str, Any] | None:
    p = STATE_DIR / f"{session_id}.json"
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return None


def _default_steps() -> list[str]:
    return [
        "MAN-01 manifest review", "MAN-02 local storage review", "MAN-03 logcat review",
        "MAN-04 root/RASP gate", "MAN-05 tamper gate", "MAN-06 deep links",
        "MAN-07 exported components", "MAN-08 traffic interception", "MAN-09 TLS checks",
        "MAN-10 authenticated workflow",
    ]
