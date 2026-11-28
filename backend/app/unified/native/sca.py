"""Native software-composition analyzer.

For authorized security testing only.

Identifies bundled SDKs from DEX strings / package prefixes and matches an offline advisory
catalogue. No network calls are made.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from ..registry import Tool
from ..schema import Finding, ToolResult
from .common import BACKEND, STORAGE, find_apk, run_cmd, aapt

SDK_SIGNATURES: list[tuple[str, str, str]] = [
    ("Firebase Analytics", "com.google.firebase.analytics", "high",
     "Verify remote config and collection settings; disable in QA if not needed."),
    ("Crashlytics", "com.crashlytics", "medium",
     "Crash reports may contain PHI; configure redaction and consent."),
    ("Microsoft MSAL", "com.microsoft.identity", "medium",
     "Keep MSAL updated; verify broker and redirect-URI validation."),
    ("OkHttp", "okhttp3.", "low", "Keep updated; enforce TLS and certificate validation."),
    ("Retrofit", "retrofit2.", "low", "Keep updated."),
    ("Gson", "com.google.gson", "low", "Avoid polymorphic deserialisation of untrusted input."),
    ("AndroidX Security", "androidx.security.crypto", "low",
     "Verify keyset and AndroidKeystore usage."),
    ("Drozer agent", "com.withsecure.dz", "medium",
     "Test-only agent present; must not ship in production."),
    ("Frida Gadget", "libfrida-gadget", "high",
     "Instrumentation library present in the installed test build."),
    ("Flipper", "com.facebook.flipper", "medium", "Debug tooling should be release-disabled."),
    ("LeakCanary", "leakcanary", "low", "Debug tooling should be release-disabled."),
]


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_sca", "sca", "native", target=target)
    apk = find_apk(target) or _default_apk()
    if not apk:
        res.status = "skipped"
        res.error = "no APK supplied"
        res.cover("SDK identification", "skipped", res.error)
        return res.finish()

    text = _dex_strings(apk)
    res.stdout = f"apk={apk.name} dex_chars={len(text)}"
    if not text:
        res.status = "failed"
        res.error = "could not extract DEX strings"
        res.cover("SDK identification", "gap", res.error)
        return res.finish()

    res.cover("SDK identification", "tested", f"{len(SDK_SIGNATURES)} signature families")
    detected: list[str] = []
    for name, sig, sev, rec in SDK_SIGNATURES:
        if sig.lower() in text.lower():
            detected.append(name)
            res.add(Finding(f"SCA-{len(res.findings)+1:03d}", f"Bundled component: {name}",
                            sev, "third-party", f"DEX string hit for {sig!r}",
                            rec, references=["MASVS-CODE-3"]))

    db_path = BACKEND / "app" / "data" / "vuln_db.json"
    advisories = []
    if db_path.exists():
        try:
            data = json.loads(db_path.read_text(encoding="utf-8"))
            advisories = data.get("components", []) if isinstance(data, dict) else data
        except Exception:
            advisories = []
    matched = 0
    for adv in advisories:
        if not isinstance(adv, dict):
            continue
        name = str(adv.get("name", ""))
        markers = [str(m) for m in adv.get("markers", [])]
        hit = next((m for m in markers if m.lower() in text.lower()), "")
        if hit:
            matched += 1
            res.add(Finding(f"SCA-ADV-{len(res.findings)+1:03d}",
                            f"Catalogued component candidate: {name}",
                            "low", "advisory",
                            f"offline catalogue marker {hit!r} matched in DEX strings",
                            "Verify the exact bundled version against the advisory feed before accepting this lead.",
                            references=[str(adv.get("osv_name", ""))]))
    res.cover("Offline advisory matching", "tested",
              f"{len(advisories)} catalogue entries, {matched} marker matches")
    if not detected:
        res.cover("SDK inventory", "gap", "no known SDK signatures matched; manual review needed")
    return res.finish()


def _dex_strings(apk: Path) -> str:
    import zipfile
    parts: list[str] = []
    try:
        with zipfile.ZipFile(apk) as z:
            for name in z.namelist():
                if name.endswith(".dex") or name.endswith(".json") or "lib/" in name:
                    data = z.read(name)
                    parts.append(data.decode("latin-1", "replace"))
    except Exception:
        pass
    return "\n".join(parts)


def _default_apk() -> Path | None:
    env = os.environ.get("APKPT_APK", "")
    if env and Path(env).is_file():
        return Path(env)
    p = Path(__file__).resolve().parents[4] / "sample-vulnerable.apk"
    return p if p.exists() else None
