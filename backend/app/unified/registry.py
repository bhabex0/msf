"""Central tool registry covering all mobile-pentest domains.

For authorized security testing only.

Both native (from-scratch) and wrapped (existing tool) entries live here. Every entry is always
visible to the dashboard and the report, including unavailable/licensed ones.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

DOMAINS: list[dict[str, str]] = [
    {"id": "sast", "name": "Static Analysis (SAST)", "color": "#2563eb",
     "description": "Manifest, source, DEX strings and binary analysis of the APK without running it."},
    {"id": "dast", "name": "Dynamic Analysis (DAST)", "color": "#dc2626",
     "description": "Runtime behaviour, RASP/root gates, hooks and on-device probes."},
    {"id": "emulator", "name": "Emulator / Device Lab", "color": "#7c3aed",
     "description": "AVD lifecycle, root shell, app install/launch, screenshots and UI dumps."},
    {"id": "sca", "name": "Software Composition Analysis", "color": "#0891b2",
     "description": "Third-party SDK identification, versions and known-vulnerability mapping."},
    {"id": "api", "name": "API Security Testing", "color": "#db2777",
     "description": "Endpoint inventory from traffic, authz, verb and input fuzzing."},
    {"id": "manual", "name": "Manual Testing", "color": "#ea580c",
     "description": "Guided test steps, evidence capture and checklist state."},
    {"id": "automated", "name": "Automated Testing", "color": "#16a34a",
     "description": "Pipeline orchestration chaining modules in dependency order."},
    {"id": "interceptor", "name": "Interception Proxy", "color": "#ca8a04",
     "description": "mitmproxy / Burp control, CA status, flow capture and redaction."},
    {"id": "webappsec", "name": "Web Application Security", "color": "#4f46e5",
     "description": "Security headers, cookies, redirects and browser-facing surfaces."},
    {"id": "network", "name": "Network Analysis", "color": "#0d9488",
     "description": "Cleartext detection, TLS parameters and traffic-flow analysis."},
    {"id": "cloud", "name": "Cloud Configuration", "color": "#9333ea",
     "description": "Cloud SDK keys, storage buckets, Firebase config and hardcoded endpoints."},
]

DOMAIN_IDS = {d["id"] for d in DOMAINS}


@dataclass
class Tool:
    id: str
    name: str
    domain: str
    execution: str  # native | wrapped
    description: str
    module: str  # python import path for native, adapter key for wrapped
    meta_file: str = ""  # backend/storage/tools/meta/<file> for wrapped tools
    available: bool = True
    note: str = ""
    tags: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.domain not in DOMAIN_IDS:
            raise ValueError(f"unknown domain {self.domain!r}")
        if self.execution not in ("native", "wrapped"):
            raise ValueError(f"unknown execution {self.execution!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "name": self.name, "domain": self.domain,
            "execution": self.execution, "description": self.description,
            "available": self.available, "note": self.note, "tags": self.tags,
            "meta_file": self.meta_file,
        }


def _native(id: str, name: str, domain: str, module: str, desc: str, tags: list[str]) -> Tool:
    return Tool(id, name, domain, "native", desc, module, tags=tags)


def _wrapped(id: str, name: str, domain: str, meta: str, desc: str, tags: list[str],
             available: bool = True, note: str = "") -> Tool:
    # All wrapped tools share the generic adapter; it dispatches on tool.id and reads the
    # per-tool metadata file, so one implementation covers every wrapped entry.
    return Tool(id, name, domain, "wrapped", desc, "generic",
                meta_file=meta, available=available, note=note, tags=tags)


TOOLS: list[Tool] = [
    # SAST
    _native("native_sast_manifest", "Manifest Attack-Surface Scanner", "sast",
            "native.sast_manifest", "Exported components, intents, backup/cleartext flags.",
            ["manifest", "axml", "exported"]),
    _native("native_sast_sources", "Decompiled Source Rule Scanner", "sast",
            "native.sast_sources", "Rule-based scan for insecure API usage in decompiled code.",
            ["source", "rules", "webview", "crypto"]),
    _wrapped("mobsf", "MobSF", "sast", "mobsf.json", "Static + dynamic mobile security framework.",
             ["static", "dynamic", "web"]),
    _wrapped("apkhunt", "APKHunt", "sast", "apkhunt.json", "OWASP MASVS-oriented static scanner.",
             ["masvs"]),
    _wrapped("apkleaks", "APKLeaks", "sast", "apkleaks.json", "Endpoint and secret leak scanner.",
             ["secrets", "endpoints"]),
    _wrapped("qark", "QARK", "sast", "qark.json", "Android security assessment (Windows path issues).",
             ["static"], available=False, note="Blocked by dex2jar/Windows-path shlex.split"),
    _wrapped("apkid", "APKiD", "sast", "apkid.json", "Compiler/packer/anti-tamper identification.",
             ["packer", "dex"]),

    # DAST
    _native("native_dast_runtime", "Runtime Security Probe", "dast",
            "native.dast_runtime", "ADB-driven runtime checks of root/debug/flags and app state.",
            ["runtime", "adb", "rasp"]),
    _native("native_dast_advanced", "Advanced Dynamic Analysis", "dast",
            "native.dast_advanced", "Emulator-only attack-surface mapping, gated intent replay, "
            "log correlation and Frida hook planning.",
            ["dast", "emulator", "rasp", "frida", "runtime", "advanced"]),
    _wrapped("frida", "Frida", "dast", "meta", "Dynamic instrumentation and gate bypass replay.",
             ["hooks", "instrumentation"]),
    _wrapped("drozer", "Drozer", "dast", "meta", "Android IPC/exported-component dynamic testing.",
             ["ipc", "components"]),
    _wrapped("trashdroid", "TrashDroid", "dast", "trashdroid.json", "Automated dynamic analysis via ADB.",
             ["dynamic"]),
    _wrapped("mobsf_dynamic", "MobSF Dynamic", "dast", "mobsf.json", "MobSF on-device dynamic analyser.",
             ["dynamic"], available=False, note="MobSF Dynamic unavailable in this lab"),

    # Emulator
    _native("native_emulator_ctl", "Emulator Controller", "emulator",
            "native.emulator_ctl", "AVD lifecycle, root shell, install/launch, screenshot/UI dump.",
            ["avd", "adb", "lifecycle"]),
    _wrapped("scrcpy", "scrcpy", "emulator", "meta", "Screen mirroring and input fallback.",
             ["display", "input"]),

    # SCA
    _native("native_sca", "SDK / Dependency Analyzer", "sca",
            "native.sca", "Identify bundled SDKs from DEX/package prefixes and map local CVEs.",
            ["sdk", "cve", "dependencies"]),
    _native("native_sca_advanced", "Advanced SCA & SBOM", "sca",
            "native.sca_advanced", "Full APK composition, OSV enrichment, CycloneDX-like SBOM, "
            "version confidence and release-contamination checks.",
            ["sbom", "osv", "cve", "dependencies", "advanced"]),

    # API
    _native("native_api_inventory", "API Endpoint Inventory & Probe", "api",
            "native.api_inventory", "Derive endpoints from flows and run local auth/TLS/verb checks.",
            ["endpoints", "authz", "fuzz"]),
    _wrapped("zap_api", "OWASP ZAP", "api", "zaproxy.json", "API scanning and active checks.",
             ["api", "fuzz"]),

    # Manual
    _native("native_manual", "Guided Manual Testing", "manual",
            "native.manual", "Step-by-step checklist state with evidence attachments.",
            ["checklist", "evidence"]),

    # Automated
    _native("native_automated", "Automated Pipeline Runner", "automated",
            "native.automated", "Chain native/wrapped modules in dependency order.",
            ["pipeline", "orchestration"]),

    # Interceptor
    _native("native_interceptor", "Flow Capture & Redaction", "interceptor",
            "native.interceptor", "Parse mitmproxy flows, redact secrets, preserve evidence.",
             ["flows", "redaction"]),
    _wrapped("mitmproxy", "mitmproxy", "interceptor", "mitmproxy.json",
             "Interception proxy with user-CA capture.", ["proxy", "tls"]),
    _wrapped("burp", "Burp Suite Community", "interceptor", "meta",
             "Official free Community edition; no activator/crack.", ["proxy", "fuzz"]),

    # Web app sec
    _native("native_webappsec", "Response Hardening Analyzer", "webappsec",
            "native.webappsec", "Offline analysis of captured responses for headers/cookies.",
            ["headers", "cookies"]),

    # Network
    _native("native_network", "Traffic & TLS Analyzer", "network",
            "native.network", "Cleartext detection and TLS/cipher analysis from flows.",
            ["cleartext", "tls"]),
    _wrapped("nmap", "Nmap", "network", "meta", "Network discovery (not installed).",
             ["scan"], available=False, note="nmap not installed in lab"),

    # Cloud
    _native("native_cloud", "Cloud Misconfiguration Scanner", "cloud",
            "native.cloud", "Cloud keys, buckets, Firebase config and hardcoded endpoints.",
            ["aws", "gcp", "firebase", "secrets"]),
]


_BY_ID = {t.id: t for t in TOOLS}


def get_tool(tool_id: str) -> Tool | None:
    return _BY_ID.get(tool_id)


def tools_for_domain(domain: str) -> list[Tool]:
    return [t for t in TOOLS if t.domain == domain]


def summary() -> dict[str, Any]:
    return {
        "domains": len(DOMAINS),
        "tools": len(TOOLS),
        "native": sum(1 for t in TOOLS if t.execution == "native"),
        "wrapped": sum(1 for t in TOOLS if t.execution == "wrapped"),
        "unavailable": [t.id for t in TOOLS if not t.available],
    }
