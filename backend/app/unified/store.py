"""SQLite-backed findings/job store for the unified workbench.

For authorized security testing only.

Every written value passes through redaction first. Unavailable/skipped tools are persisted as
rows with their status, never dropped.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

from .redaction import redact
from .schema import AUTHORIZATION, ToolResult, result_from_dict

DB_PATH = Path(__file__).resolve().parents[2] / "storage" / "unified_findings.db"
_LOCK = threading.RLock()


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(DB_PATH), check_same_thread=False)
    con.row_factory = sqlite3.Row
    return con


def init_db() -> None:
    with _LOCK, _connect() as con:
        con.executescript(
            """
            CREATE TABLE IF NOT EXISTS results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tool_id TEXT NOT NULL,
                domain TEXT NOT NULL,
                execution TEXT NOT NULL,
                status TEXT NOT NULL,
                target TEXT,
                started TEXT,
                finished TEXT,
                payload TEXT NOT NULL,
                authorization TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_results_domain ON results(domain);
            CREATE INDEX IF NOT EXISTS idx_results_tool ON results(tool_id);
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                result_id INTEGER NOT NULL,
                finding_id TEXT NOT NULL,
                domain TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                evidence TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                research_refs TEXT NOT NULL DEFAULT '[]',
                redacted INTEGER NOT NULL DEFAULT 1,
                authorization TEXT NOT NULL,
                FOREIGN KEY(result_id) REFERENCES results(id)
            );
            CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
            """
        )
        cols = {r["name"] for r in con.execute("PRAGMA table_info(findings)")}
        if "research_refs" not in cols:
            con.execute("ALTER TABLE findings ADD COLUMN research_refs TEXT NOT NULL DEFAULT '[]'")


def save_result(result: ToolResult) -> int:
    init_db()
    clean = result.to_dict()
    clean["stdout"] = redact(clean["stdout"])
    clean["error"] = redact(clean["error"])
    for f in clean["findings"]:
        f["title"] = redact(f["title"])
        f["evidence"] = redact(f["evidence"])
        f["recommendation"] = redact(f["recommendation"])
        f["redacted"] = True
    for c in clean["coverage"]:
        c["note"] = redact(c["note"])
    payload = json.dumps(clean, ensure_ascii=False)
    with _LOCK, _connect() as con:
        cur = con.execute(
            "INSERT INTO results(tool_id,domain,execution,status,target,started,finished,payload,authorization) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (clean["tool_id"], clean["domain"], clean["execution"], clean["status"],
             clean["target"], clean["started"], clean["finished"], payload, AUTHORIZATION),
        )
        result_id = cur.lastrowid
        for f in clean["findings"]:
            con.execute(
                "INSERT INTO findings(result_id,finding_id,domain,severity,title,evidence,recommendation,research_refs,redacted,authorization) "
                "VALUES(?,?,?,?,?,?,?,?,?,?)",
                (result_id, f["id"], clean["domain"], f["severity"], f["title"],
                 f["evidence"], f["recommendation"],
                 json.dumps(f.get("references", [])), 1, AUTHORIZATION),
            )
    return int(result_id)


def get_result(result_id: int) -> ToolResult | None:
    with _LOCK, _connect() as con:
        row = con.execute("SELECT payload FROM results WHERE id=?", (result_id,)).fetchone()
    return result_from_dict(json.loads(row["payload"])) if row else None


def list_results(domain: str | None = None, tool_id: str | None = None,
                 limit: int = 200) -> list[dict[str, Any]]:
    init_db()
    q = "SELECT id,tool_id,domain,execution,status,target,started,finished FROM results WHERE 1=1"
    args: list[Any] = []
    if domain:
        q += " AND domain=?"
        args.append(domain)
    if tool_id:
        q += " AND tool_id=?"
        args.append(tool_id)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with _LOCK, _connect() as con:
        return [dict(r) for r in con.execute(q, args).fetchall()]


def all_findings(domain: str | None = None, severity: str | None = None) -> list[dict[str, Any]]:
    init_db()
    q = ("SELECT finding_id,domain,severity,title,evidence,recommendation,research_refs,redacted "
         "FROM findings WHERE 1=1")
    args: list[Any] = []
    if domain:
        q += " AND domain=?"
        args.append(domain)
    if severity:
        q += " AND severity=?"
        args.append(severity)
    q += " ORDER BY id DESC"
    with _LOCK, _connect() as con:
        rows = [dict(r) for r in con.execute(q, args).fetchall()]
    for r in rows:
        r["redacted"] = bool(r["redacted"])
        try:
            r["references"] = json.loads(r.pop("research_refs", "[]") or "[]")
        except Exception:
            r["references"] = []
    return rows


def all_coverage(limit: int = 500) -> list[dict[str, Any]]:
    """Flatten every persisted coverage step into one row per (tool, step)."""
    init_db()
    with _LOCK, _connect() as con:
        rows = con.execute(
            "SELECT id,tool_id,domain,status,payload FROM results ORDER BY id DESC LIMIT ?",
            (limit,)).fetchall()
    steps: list[dict[str, Any]] = []
    for row in rows:
        try:
            payload = json.loads(row["payload"])
        except Exception:
            continue
        for item in payload.get("coverage", []):
            steps.append({
                "result_id": row["id"], "tool_id": row["tool_id"], "domain": row["domain"],
                "tool_status": row["status"], "name": item.get("name", ""),
                "status": item.get("status", ""), "note": item.get("note", ""),
            })
    return steps


def stats() -> dict[str, Any]:
    init_db()
    with _LOCK, _connect() as con:
        total_results = con.execute("SELECT COUNT(*) FROM results").fetchone()[0]
        total_findings = con.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        by_domain = {r["domain"]: r["n"] for r in con.execute(
            "SELECT domain,COUNT(*) n FROM results GROUP BY domain")}
        by_severity = {r["severity"]: r["n"] for r in con.execute(
            "SELECT severity,COUNT(*) n FROM findings GROUP BY severity")}
    return {
        "results": total_results,
        "findings": total_findings,
        "by_domain": by_domain,
        "by_severity": by_severity,
        "authorization": AUTHORIZATION,
    }
