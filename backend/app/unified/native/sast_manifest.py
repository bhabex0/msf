"""Native manifest attack-surface scanner.

For authorized security testing only.
"""
from __future__ import annotations

import re
from pathlib import Path

from ..registry import Tool
from ..schema import Finding, ToolResult
from .common import find_apk, manifest_tree


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_sast_manifest", "sast", "native", target=target)
    apk = find_apk(target) or _default_apk()
    if not apk:
        res.status = "skipped"
        res.error = "no APK supplied and no installed base.apk found"
        res.cover("Manifest scan", "skipped", res.error)
        return res.finish()

    tree, err = manifest_tree(apk)
    if not tree:
        res.status = "failed"
        res.error = err
        res.cover("Manifest decode", "gap", err)
        return res.finish()

    res.stdout = f"apk={apk.name} lines={len(tree.splitlines())}"
    res.cover("Manifest decode", "tested", f"aapt xmltree, {len(tree.splitlines())} lines")

    # exported components with intent filters
    for block in _components(tree):
        name, kind, exported = block
        if exported and kind in ("activity", "service", "receiver", "provider"):
            # launcher activity is expected; everything else deserves a look
            res.add(Finding(
                id=f"SAST-MAN-{len(res.findings)+1:03d}",
                title=f"Exported {kind}: {name}",
                severity="low" if kind == "activity" else "medium",
                category="attack-surface",
                evidence=f"{kind} {name} android:exported=true; verify intent-filter and permission",
                recommendation="Set exported=false unless externally required; protect with a signature permission.",
                references=["MASVS-PLATFORM-1"],
            ))

    checks = [
        ("allowBackup=true", r"allowBackup[^\n]*0xffffffff", "high",
         "Backup allowed; app-private data may be extractable.", "Set android:allowBackup=false."),
        ("debuggable=true", r"debuggable[^\n]*0xffffffff", "high",
         "Debuggable build; runtime tampering is trivial.", "Disable debuggable in release."),
        ("cleartext allowed", r"usesCleartextTraffic[^\n]*0xffffffff", "high",
         "Cleartext traffic permitted by manifest.", "Remove the attribute and enforce TLS."),
        ("taskAffinity set", r"taskAffinity=", "low",
         "Custom taskAffinity may permit task hijacking.", "Use default affinity or validate launch.")
    ]
    for label, pattern, sev, evidence, rec in checks:
        if re.search(pattern, tree, re.I):
            res.add(Finding(f"SAST-MAN-{len(res.findings)+1:03d}", label, sev, "configuration",
                            evidence, rec))
        else:
            res.cover(label, "tested", "not present in manifest")

    if "<pin-set" in tree or "pin-set" in tree:
        res.cover("Certificate pinning declaration", "tested", "pin-set present")
    else:
        res.cover("Certificate pinning declaration", "gap",
                  "no pin-set in manifest-referenced NSC (verify via network module)")
    return res.finish()


def _components(tree: str):
    """Yield (name, kind, exported) for component blocks in aapt xmltree output."""
    cur_kind, cur_name, cur_exported = None, None, False
    for line in tree.splitlines():
        s = line.strip()
        m = re.match(r"E: (activity|service|receiver|provider)\b", s)
        if m:
            if cur_kind and cur_name:
                yield cur_name, cur_kind, cur_exported
            cur_kind, cur_name, cur_exported = m.group(1), None, False
            continue
        if cur_kind:
            n = re.search(r'A: android:name\([^)]*\)="([^"]+)"', s)
            if n:
                cur_name = n.group(1)
            e = re.search(r"android:exported\([^)]*\)=\(type 0x12\)0xffffffff", s)
            if e:
                cur_exported = True
    if cur_kind and cur_name:
        yield cur_name, cur_kind, cur_exported


def _default_apk() -> Path | None:
    import os
    env = os.environ.get("APKPT_APK", "")
    if env and Path(env).is_file():
        return Path(env)
    p = Path(__file__).resolve().parents[4] / "sample-vulnerable.apk"
    return p if p.exists() else None
