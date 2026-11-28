"""Native cloud-misconfiguration scanner for mobile clients.

For authorized security testing only.
"""
from __future__ import annotations

import os
import re
import zipfile
from pathlib import Path

from ..registry import Tool
from ..schema import Finding, ToolResult

CLOUD_SIGS: list[tuple[str, re.Pattern[str], str, str, str]] = [
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "critical", "credential",
     "Rotate immediately; never ship cloud keys in a mobile binary."),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "medium", "credential",
     "Restrict the key by API, app and IP in the cloud console."),
    ("Firebase database URL", re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com", re.I), "high",
     "configuration", "Verify database rules deny unauthenticated read/write."),
    ("S3 bucket URL", re.compile(r"https?://[\w.\-]+\.s3[.\-][\w.\-]+", re.I), "medium",
     "configuration", "Verify bucket policy blocks public access."),
    ("Azure storage", re.compile(r"https?://[\w.\-]+\.blob\.core\.windows\.net", re.I), "medium",
     "configuration", "Verify SAS tokens and container ACL."),
    ("GCP storage", re.compile(r"https?://storage\.googleapis\.com/[\w.\-]+", re.I), "medium",
     "configuration", "Verify IAM and public access prevention."),
    ("Firebase remote config", re.compile(r"firebaseremoteconfig|google.firebase.remoteconfig", re.I),
     "low", "sdk", "Review remote config for security-sensitive flags."),
]


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_cloud", "cloud", "native", target=target)
    apk = _resolve(target)
    if not apk:
        res.status = "skipped"
        res.error = "no APK supplied"
        res.cover("Cloud secret scan", "skipped", res.error)
        return res.finish()

    text = _strings(apk)
    res.stdout = f"apk={apk.name} chars={len(text)}"
    res.cover("APK string extraction", "tested", f"{len(text)} characters")
    for name, pattern, sev, cat, rec in CLOUD_SIGS:
        hits = pattern.findall(text)
        if hits:
            evidence = f"{len(hits)} match(es) for {name} — value intentionally omitted"
            res.add(Finding(f"CLOUD-{len(res.findings)+1:03d}", name, sev, cat,
                            evidence, rec, references=["MASVS-NETWORK"]))
        else:
            res.cover(f"signature {name}", "tested", "no match")
    res.cover("Live cloud validation", "not_tested",
              "no outbound probes: no written authorization for cloud targets")
    return res.finish()


def _strings(apk: Path) -> str:
    parts: list[str] = []
    try:
        with zipfile.ZipFile(apk) as z:
            for n in z.namelist():
                if n.endswith(".dex") or n.endswith(".json") or n.endswith(".properties"):
                    parts.append(z.read(n).decode("latin-1", "replace"))
    except Exception:
        pass
    env = os.environ.get("APKPT_SOURCE_DIR", "")
    if env and Path(env).is_dir():
        for p in list(Path(env).rglob("*.java"))[:3000]:
            try:
                parts.append(p.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                pass
    return "\n".join(parts)


def _resolve(target: str) -> Path | None:
    if target and Path(target).is_file():
        return Path(target)
    env = os.environ.get("APKPT_APK", "")
    if env and Path(env).is_file():
        return Path(env)
    p = Path(__file__).resolve().parents[4] / "sample-vulnerable.apk"
    return p if p.exists() else None
