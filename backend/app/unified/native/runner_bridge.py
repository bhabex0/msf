"""Late-binding bridge to the job runner (avoids a native -> runner -> native import cycle).

For authorized security testing only.
"""
from __future__ import annotations

from typing import Any


def run_many(tool_ids: list[str], target: str) -> list[tuple[str, str]]:
    from ..runner import run_tool  # imported at call time
    return [(tid, run_tool(tid, target)) for tid in tool_ids]
