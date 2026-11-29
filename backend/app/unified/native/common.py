"""Shared helpers for native modules.

For authorized security testing only.

No third-party requirement: everything falls back to stdlib and fails visibly when an external
binary (aapt/adb) is not configured.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Iterable

BACKEND = Path(__file__).resolve().parents[3]  # backend/
STORAGE = BACKEND / "storage"
TOOLS = STORAGE / "tools"
META = TOOLS / "meta"
SDK = TOOLS / "android-sdk"
PLATFORM_TOOLS = SDK / "platform-tools"
BUILD_TOOLS = SDK / "build-tools"

CAPTURE_RAW = "capture.mitm"
CAPTURE_REDACTED = "http_capture_redacted.txt"


def _first_existing(paths: Iterable[Path]) -> Path | None:
    for p in paths:
        if p and p.exists():
            return p
    return None


def adb() -> Path | None:
    env = os.environ.get("APKPT_ADB", "")
    candidates = [Path(env)] if env else []
    candidates += [PLATFORM_TOOLS / ("adb.exe" if os.name == "nt" else "adb")]
    found = _first_existing(candidates)
    if found:
        return found
    found = shutil.which("adb")
    return Path(found) if found else None


def aapt() -> Path | None:
    env = os.environ.get("APKPT_AAPT", "")
    candidates = [Path(env)] if env else []
    if BUILD_TOOLS.exists():
        candidates += sorted(BUILD_TOOLS.glob("*/aapt.exe"), reverse=True)
        candidates += sorted(BUILD_TOOLS.glob("*/aapt"), reverse=True)
    found = _first_existing(candidates)
    if found:
        return found
    found = shutil.which("aapt")
    return Path(found) if found else None


def run_cmd(args: list[str], timeout: int = 60) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                              errors="replace")
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"


def find_apk(target: str) -> Path | None:
    """Resolve a target to an APK path: direct path, scan dir, or evidence dir."""
    if not target:
        return None
    p = Path(target)
    if p.is_file():
        return p
    if p.is_dir():
        apks = list(p.rglob("*.apk"))
        return apks[0] if apks else None
    return None


def manifest_tree(apk: Path) -> tuple[str, str]:
    tool = aapt()
    if not tool:
        return "", "aapt not found (set APKPT_AAPT or install build-tools)"
    code, out, err = run_cmd([str(tool), "dump", "xmltree", str(apk), "AndroidManifest.xml"])
    return out if code == 0 else "", err or f"aapt exit {code}"


def read_meta(name: str) -> dict:
    import json
    p = META / name
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def serial() -> str:
    return os.environ.get("APKPT_DAST_SERIAL", "emulator-5556")


def adb_cmd(*args: str, timeout: int = 60) -> tuple[int, str, str]:
    tool = adb()
    if not tool:
        return 127, "", "adb not found (set APKPT_ADB)"
    return run_cmd([str(tool), "-s", serial(), *args], timeout=timeout)


def parse_flows(path: Path) -> list[dict]:
    """Parse the curated redacted capture text into lightweight flow records.

    Supports the actual evidence format:
      `>>> REQ GET https://host/path ...`
      `<<< RES 200 https://host/path ...`
      `    H header-name: value`
      `     << HTTP/2.0 200 OK ...`
      `127.0.0.1:port: GET https://host/path HTTP/2.0`
    The raw mitmproxy binary flow is handled by the wrapper adapter. This parser is tolerant
    of truncated/redacted evidence and never treats evidence text as instructions.
    """
    if not path.exists():
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    flows: list[dict] = []
    current: dict | None = None

    def new_flow(method: str, url: str, status: int = 0) -> dict:
        f = {"method": method, "url": url, "status": status, "headers": {}}
        flows.append(f)
        return f

    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"^>>> REQ\s+([A-Z]+)\s+(\S+)", line)
        if m:
            current = new_flow(m.group(1), m.group(2))
            continue
        m = re.match(r"^<<<\s+RES\s+(\d{3})\s+(\S+)", line)
        if m:
            current = next((f for f in reversed(flows) if f["url"] == m.group(2)), None)
            if current is None:
                current = new_flow("GET", m.group(2), int(m.group(1)))
            current["status"] = int(m.group(1))
            continue
        m = re.match(r"^\d{1,3}(?:\.\d{1,3}){3}:\d+:\s+([A-Z]+)\s+(\S+)\s+HTTP/", line)
        if m:
            current = new_flow(m.group(1), m.group(2))
            continue
        m = re.match(r"^H\s+([A-Za-z0-9\-]+):\s*(.*)$", line)
        if m and current is not None:
            current["headers"][m.group(1).lower()] = m.group(2)
            continue
        m = re.match(r"^<<\s+HTTP/\S+\s+(\d{3})", line)
        if m and current is not None and not current["status"]:
            current["status"] = int(m.group(1))
            continue
    return flows


def evidence_dir() -> Path:
    configured = os.environ.get("APKPT_EVIDENCE_DIR", "").strip()
    return Path(configured) if configured else STORAGE / "reports" / "evidence"
