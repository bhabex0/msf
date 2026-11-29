"""Advanced software composition analysis for the unified workbench.

For authorized security testing only.

Builds on the platform's offline advisory engine and public OSV enrichment, then adds an
SBOM artifact, version-confidence accounting, release-contamination checks, native-library
inventory and explicit composition gaps. Nothing here installs dependencies or probes a
third-party application endpoint.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from ... import config
from ...scanner.apk import ApkPackage
from ...scanner.sca import load_vuln_db, run_sca
from ..redaction import redact
from ..registry import Tool
from ..schema import SEVERITIES, Finding, ToolResult
from .common import STORAGE, find_apk

ARTIFACT = STORAGE / "reports" / "sca_advanced_sbom.json"

DEBUG_TOOLING = [
    ("Frida Gadget", r"libfrida-gadget|frida-gadget", "high",
     "Instrumentation library in an analyzed build; confirm it is test-only and absent from release artifacts."),
    ("Drozer agent", r"com\.withsecure\.dz|drozer", "medium",
     "Remove the Drozer agent from production builds."),
    ("LeakCanary", r"leakcanary", "medium",
     "Disable memory-leak tooling in release builds."),
    ("Flipper", r"com\.facebook\.flipper", "medium",
     "Disable Flipper and its debug bridge in release builds."),
    ("Stetho", r"com\.facebook\.stetho", "medium",
     "Disable Stetho database inspection in release builds."),
]

PACKER_MARKERS = [
    r"com\.stub\.StubApp", r"com\.secneo\.apkwrapper", r"libjiagu\.so",
    r"libdexjni\.so", r"com\.qihoo360\.replugin", r"com\.tencent\.stub",
]

NATIVE_MARKERS = [
    (r"frida", "Frida runtime symbols"),
    (r"substrate|substrate\.so", "Substrate hooking symbols"),
    (r"xposed", "Xposed framework symbols"),
    (r"anti[_-]?debug|ptrace", "anti-debug / ptrace symbols"),
    (r"emulator|genymotion", "emulator-detection symbols"),
    (r"magisk|rootbeer|rootbeer", "root-detection symbols"),
]


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_sca_advanced", "sca", "native", target=target)
    apk = find_apk(target) or _default_apk()
    if not apk:
        res.status = "skipped"
        res.error = "no APK supplied and APKPT_APK is not set"
        res.cover("Composition inventory", "skipped", res.error)
        return res.finish()

    pkg: ApkPackage | None = None
    try:
        pkg = ApkPackage(apk)
        strings = list(pkg.all_strings)
        names = list(pkg.names)
    except Exception as exc:
        res.status = "failed"
        res.error = f"APK parsing failed: {type(exc).__name__}: {exc}"
        res.cover("Composition inventory", "gap", res.error)
        return res.finish()

    try:
        res.cover("APK inventory", "tested",
                  f"entries={len(names)} strings={len(strings)} sha256={pkg.sha256[:16]}")
        joined = "\n".join(strings[:200_000])

        online = options.get("online")
        if online is None:
            online = bool(getattr(config, "SCA_ONLINE_LOOKUP", False))
        online = bool(online)

        components, advisory_findings, meta = run_sca(strings, names, online=online)
        res.cover("Component identification", "tested",
                  f"{len(components)} catalogued components matched")
        res.cover("Advisory matching", "tested",
                  f"{len(advisory_findings)} advisory findings from db {meta.get('db_version') or 'unknown'}")
        res.cover("OSV enrichment", "tested" if online else "skipped",
                  f"online={online}; {meta.get('online_results', 0)} online advisories"
                  if online else "set options.online=true or APKPT_SCA_ONLINE=1 to enable")

        for i, item in enumerate(advisory_findings, 1):
            _add_advisory(res, item, i)

        versioned = sum(1 for c in components if c.get("version"))
        res.cover("Version confidence", "tested" if components else "gap",
                  f"{versioned}/{len(components)} components have an extracted version")
        if components and versioned < len(components):
            res.add(Finding(
                "ADV-SCA-VER-001", "Component versions not fully resolved", "low", "low",
                "SCA", f"{len(components) - versioned} component(s) matched without a version string",
                "Treat unversioned component advisories as leads, not confirmed vulnerabilities. "
                "Supply build manifests (Gradle.lockfile / CycloneDX from the build system) for exact resolution.",
                ["MASVS-CODE-3"]))

        _check_release_hygiene(res, joined)
        _check_packers(res, joined)
        native_libs = _native_libraries(names)
        _check_native_libraries(res, pkg, native_libs)
        _record_gaps(res, components)

        sbom = _build_sbom(apk, pkg, components, advisory_findings, native_libs, meta, online)
        ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
        ARTIFACT.write_text(json.dumps(_redact_obj(sbom), indent=2, ensure_ascii=False),
                            encoding="utf-8")
        res.cover("SBOM artifact", "tested", str(ARTIFACT.relative_to(
            ARTIFACT.parents[2]) if len(ARTIFACT.parents) > 2 else ARTIFACT.name))
        res.stdout = (f"apk={apk.name} sha256={pkg.sha256[:16]} entries={len(names)} "
                      f"components={len(components)} advisories={len(advisory_findings)} "
                      f"sbom={ARTIFACT.name} online={online}")
    finally:
        if pkg is not None:
            pkg.close()
    return res.finish()


def _add_advisory(res: ToolResult, item: dict[str, Any], index: int) -> None:
    severity = _severity(item.get("severity"))
    refs = _references(item)
    res.add(Finding(
        _finding_id(f"ADV-SCA-{index:03d}-{item.get('id', 'ADV')}"),
        str(item.get("title", "Third-party component advisory")),
        severity,
        str(item.get("confidence") or "medium"),
        "SCA",
        str(item.get("evidence") or f"component={item.get('component', 'unknown')}"),
        str(item.get("remediation") or "Upgrade the affected dependency and re-scan the build."),
        refs,
    ))


def _check_release_hygiene(res: ToolResult, joined: str) -> None:
    lowered = joined.lower()
    hits: list[str] = []
    for name, marker, severity, rec in DEBUG_TOOLING:
        if re.search(marker, lowered, re.I):
            hits.append(name)
            res.add(Finding(
                f"ADV-SCA-DEBUG-{len(hits):03d}", f"Debug/test tooling present: {name}",
                severity, "medium", "SCA",
                f"string marker matched for {marker}", rec, ["MASVS-CODE-3"]))
    res.cover("Release-hygiene markers", "tested" if hits else "tested",
              ", ".join(hits) if hits else "no known debug/test tooling marker observed")


def _check_packers(res: ToolResult, joined: str) -> None:
    hits = [m for m in PACKER_MARKERS if re.search(m, joined, re.I)]
    if hits:
        res.add(Finding(
            "ADV-SCA-PACKER-001", "Packer or anti-tamper layer detected", "medium", "low",
            "SCA", "markers: " + ", ".join(hits[:5]),
            "Analyze the unpacked DEX in the controlled lab; static composition from the outer APK "
            "may be incomplete.", ["MASVS-RESILIENCE-4"]))
        res.cover("Packing / anti-tamper", "gap",
                  "DEX inventory may be incomplete until the unpacked artifact is analyzed")
    else:
        res.cover("Packing / anti-tamper", "tested", "no common packer marker observed")


def _native_libraries(names: list[str]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name in names:
        match = re.match(r"^lib/([^/]+)/(.+\.so)$", name)
        if match:
            out.setdefault(match.group(1), []).append(match.group(2))
    return out


def _check_native_libraries(res: ToolResult, pkg: ApkPackage, libs: dict[str, list[str]]) -> None:
    count = sum(len(v) for v in libs.values())
    if not libs:
        res.cover("Native library inventory", "tested", "no ELF libraries in APK")
        return
    abis = ", ".join(f"{abi}:{len(items)}" for abi, items in sorted(libs.items()))
    res.cover("Native library inventory", "tested", f"{count} libraries ({abis})")
    hits: list[str] = []
    for abi, items in sorted(libs.items()):
        for name in items[:12]:
            data = pkg.read(f"lib/{abi}/{name}", 2 * 1024 * 1024)
            if not data:
                continue
            blob = data.lower()
            for marker, label in NATIVE_MARKERS:
                if re.search(marker.encode(), blob) and label not in hits:
                    hits.append(label)
    if hits:
        res.add(Finding(
            "ADV-SCA-NATIVE-001", "Security-relevant native-library indicators", "medium", "low",
            "SCA", ", ".join(hits[:6]),
            "Confirm the symbols belong to expected SDKs; anti-analysis or hooking runtime symbols "
            "can change runtime behaviour and invalidate static conclusions.", ["MASVS-RESILIENCE-4"]))
    else:
        res.cover("Native symbol triage", "tested", "no known hooking/anti-analysis marker observed")


def _record_gaps(res: ToolResult, components: list[dict[str, Any]]) -> None:
    if not components:
        res.cover("Composition inventory", "gap",
                  "no catalogued component matched; supply build-time SBOM for authoritative inventory")
    res.cover("License compliance", "gap",
              "APK does not carry a reliable license manifest; legal review needs build metadata")
    res.cover("Transitive dependency graph", "gap",
              "bytecode markers cannot prove build-time dependency edges or scope")
    res.cover("Dynamic-loaded components", "gap",
              "plugins downloaded at runtime are outside static APK composition analysis")


def _build_sbom(
    apk: Path, pkg: ApkPackage, components: list[dict[str, Any]],
    findings: list[dict[str, Any]], libs: dict[str, list[str]], meta: dict[str, Any],
    online: bool,
) -> dict[str, Any]:
    db = load_vuln_db()
    coordinates = {
        str(c.get("name")): str(c.get("osv_name") or c.get("name"))
        for c in db.get("components", []) if isinstance(c, dict)
    }
    advisories_by_component: dict[str, list[str]] = {}
    for f in findings:
        name = str(f.get("component", ""))
        if name:
            advisories_by_component.setdefault(name, []).append(str(f.get("vulnerability_id") or f.get("id", "")))

    sbom_components = []
    for c in components:
        name = str(c.get("name", "unknown"))
        version = c.get("version")
        coord = coordinates.get(name, name)
        ecosystem = "maven" if ":" in coord or "." in coord else "generic"
        sbom_components.append({
            "type": "library",
            "bom-ref": f"pkg:{ecosystem}/{coord}@{version or 'unknown'}",
            "name": name,
            "version": version,
            "versionConfidence": "high" if version else "unknown",
            "evidence": c.get("evidence", ""),
            "source": c.get("source", "offline-db"),
            "advisories": advisories_by_component.get(name, []),
        })

    return {
        "bomFormat": "CycloneDX-like",
        "specVersion": "1.5-workbench",
        "authorization": "For authorized security testing only.",
        "metadata": {
            "component": {
                "type": "application", "name": apk.name,
                "hashes": [{"alg": "SHA-256", "content": pkg.sha256}],
                "size": apk.stat().st_size,
            },
            "analysis": {
                "offlineDbVersion": meta.get("db_version"),
                "offlineComponents": meta.get("offline_components"),
                "osvEnabled": online,
                "osvResults": meta.get("online_results", 0),
                "method": "DEX/resource string markers plus native-library names",
            },
        },
        "components": sbom_components,
        "vulnerabilities": [
            {
                "id": f.get("vulnerability_id") or f.get("id"),
                "component": f.get("component"),
                "version": f.get("version"),
                "severity": _severity(f.get("severity")),
                "source": f.get("source", "offline-db"),
                "references": f.get("references", []),
            }
            for f in findings
        ],
        "nativeLibraries": [{"abi": abi, "libraries": sorted(items)} for abi, items in sorted(libs.items())],
        "gaps": [
            "license metadata unavailable from APK alone",
            "transitive graph and dependency scope require build manifests",
            "runtime-downloaded components are not represented",
            "unversioned component matches are leads, not confirmed vulnerabilities",
        ],
    }


def _redact_obj(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _redact_obj(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact_obj(v) for v in value]
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact(str(value))


def _severity(value: Any) -> str:
    v = str(value or "medium").strip().lower()
    if v == "info":
        return "informational"
    return v if v in SEVERITIES else "medium"


def _references(item: dict[str, Any]) -> list[str]:
    refs: list[str] = []
    for value in list(item.get("references") or []) + [
        item.get("cwe"), item.get("owasp_masvs"), item.get("source")
    ]:
        text = str(value or "").strip()
        if text and text not in refs:
            refs.append(text)
    return refs[:8]


def _finding_id(value: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-")
    return cleaned[:90] or "ADV-SCA-UNKNOWN"


def _default_apk() -> Path | None:
    env = os.environ.get("APKPT_APK", "")
    if env and Path(env).is_file():
        return Path(env)
    p = Path(__file__).resolve().parents[4] / "sample-vulnerable.apk"
    return p if p.exists() else None
