"""Native rule-based scanner for decompiled sources.

For authorized security testing only.

Pure-stdlib heuristic rules. Findings are leads for manual confirmation, not proof.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from ..registry import Tool
from ..schema import Finding, ToolResult

RULES: list[tuple[str, str, str, str, str]] = [
    ("webview_js", r"setJavaScriptEnabled\s*\(\s*true\s*\)", "high",
     "WebView JavaScript enabled", "Disable JavaScript or restrict to trusted origins."),
    ("webview_file", r"setAllowFileAccess\s*\(\s*true\s*\)", "medium",
     "WebView file access enabled", "Disable file access."),
    ("trust_all", r"checkServerTrusted\s*\([^)]*\)\s*\{\s*\}", "critical",
     "Empty checkServerTrusted implementation", "Use platform default trust validation."),
    ("hostname_all", r"verify\s*\([^)]*\)\s*\{\s*return\s+true", "high",
     "HostnameVerifier always returns true", "Use the default strict verifier."),
    ("log_sensitive", r"Log\.(?:d|v|i|w|e)\s*\([^)]*(?:token|password|secret|phi|patient)", "medium",
     "Sensitive value written to logcat", "Remove sensitive logging before release."),
    ("md5", r"MessageDigest\.getInstance\(\s*[\"']MD5[\"']", "low",
     "Weak hash MD5 used", "Use SHA-256 for integrity, Argon2/bcrypt for passwords."),
    ("aes_ecb", r"Cipher\.getInstance\(\s*[\"']AES/ECB/", "high",
     "AES in ECB mode", "Use AES-GCM with a random IV."),
    ("insecure_random", r"new\s+Random\s*\([^)]*\)\s*.*(?:token|key|nonce)", "medium",
     "java.util.Random used for security value", "Use SecureRandom."),
    ("external_storage", r"getExternalStorageDirectory\s*\(", "medium",
     "External storage path used", "Use app-private storage for sensitive data."),
    ("sql_raw", r"rawQuery\s*\(\s*[\"'][^\"']*\+", "medium",
     "SQL built by concatenation", "Use parameterised queries."),
    ("exported_pending", r"FLAG_IMMUTABLE|FLAG_UPDATE_CURRENT", "low",
     "PendingIntent flags review", "Set FLAG_IMMUTABLE where update is not required."),
    ("webview_js_iface", r"addJavascriptInterface\s*\(", "high",
     "JavaScript interface exposed to WebView", "Avoid addJavascriptInterface on untrusted content."),
]


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_sast_sources", "sast", "native", target=target)
    root = Path(options.get("source_dir", "")) or _default_source()
    if not root or not root.is_dir():
        res.status = "skipped"
        res.error = f"source directory not available: {root}"
        res.cover("Source rule scan", "skipped", res.error)
        return res.finish()

    files = [p for p in root.rglob("*.java") if p.is_file()]
    limit = int(options.get("max_files", 4000))
    files = files[:limit]
    res.stdout = f"root={root} files={len(files)}"
    res.cover("Source rule scan", "tested", f"{len(files)} Java files, {len(RULES)} rules")

    hits = {rid: 0 for rid, *_ in RULES}
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        rel = path.relative_to(root).as_posix()
        for rid, pattern, sev, title, rec in RULES:
            if re.search(pattern, text, re.I | re.S):
                hits[rid] += 1
                if hits[rid] <= 5:  # cap noise, keep evidence count
                    res.add(Finding(
                        f"SAST-SRC-{len(res.findings)+1:03d}", title, sev, "insecure-api",
                        f"{rel}: matched rule {rid}",
                        rec, references=["MASVS-CODE"],
                    ))
    for rid, count in hits.items():
        if count > 5:
            res.cover(f"rule {rid}", "tested", f"{count} files matched (first 5 recorded)")
    return res.finish()


def _default_source() -> Path | None:
    env = os.environ.get("APKPT_SOURCE_DIR", "")
    if env and Path(env).is_dir():
        return Path(env)
    p = Path(os.environ.get("TEMP", "/tmp")) / "fullsrc" / "sources"
    return p if p.is_dir() else None
