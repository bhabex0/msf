# Unified Mobile Security Workbench — Architecture

For authorized security testing only.

## 1. Objective

Provide **one platform** (single backend API, single dashboard, single findings store, single report
pipeline) covering every domain that appears in a modern mobile pentest:

| # | Domain | ID |
|---|--------|----|
| 1 | Static Application Security Testing | `sast` |
| 2 | Dynamic Application Security Testing | `dast` |
| 3 | Emulator / device lab | `emulator` |
| 4 | Software Composition Analysis | `sca` |
| 5 | API security testing | `api` |
| 6 | Manual testing | `manual` |
| 7 | Automated testing / orchestration | `automated` |
| 8 | Interception proxy | `interceptor` |
| 9 | Web application security | `webappsec` |
| 10 | Network analysis | `network` |
| 11 | Cloud configuration | `cloud` |

## 2. Dual execution model (user-selected: approach 1 + 2)

Every tool in the registry declares `execution`:

- `wrapped` — the platform launches and normalises an existing installed tool
  (MobSF, Frida, Drozer, ZAP, Burp Community, mitmproxy, APKHunt, APKLeaks, QARK, APKiD,
  RMS, apktool, jadx, ADB, scrcpy).
- `native` — an original module implemented in this platform with no third-party dependency
  (pure Python / standard library where possible).

Both feed the **same** normalised result schema, so the dashboard and report do not care which
kind produced a finding.

## 3. Layers

```
┌─────────────────────────────────────────────────────────────┐
│ Dashboard (React / static SPA)                              │
│  - 11 domain cards, tool inventory, run controls            │
│  - findings table, gap register, report download           │
└───────────────────────────┬─────────────────────────────────┘
                            │ REST
┌───────────────────────────▼─────────────────────────────────┐
│ Unified API (FastAPI router, mounted at /api/workbench)     │
│  GET  /domains                                              │
│  GET  /tools?domain=                                        │
│  POST /tools/{id}/run        -> job                         │
│  GET  /jobs/{id}                                            │
│  GET  /findings              (filter by domain/severity)    │
│  GET  /coverage              (tested / gap matrix)          │
│  POST /report/build          -> PDF path                    │
└───────────────────────────┬─────────────────────────────────┘
                            │
┌───────────────────────────▼─────────────────────────────────┐
│ Core: registry.py, runner.py, findings.py, coverage.py,     │
│       redaction.py, reporting.py                            │
└──────────┬──────────────────────────────┬────────────────────┘
           │                              │
┌──────────▼────────────┐   ┌─────────────▼──────────────────┐
│ Native modules        │   │ Wrapped tool adapters          │
│ (native/*.py)         │   │ (wrappers/*.py)                │
│ sast, sca, api,       │   │ mobsf, zap, frida, drozer,     │
│ cloud, network,       │   │ mitmproxy, burp, apkhunt,      │
│ webappsec, manual,    │   │ apkid, apkleaks, qark, rms,    │
│ automated             │   │ adb/avd, apktool, jadx         │
└───────────────────────┘   └────────────────────────────────┘
           │                              │
┌──────────▼──────────────────────────────▼────────────────────┐
│ Storage: SQLite findings, JSON job records, evidence dirs,  │
│          PDF reports (all with authorization notice)        │
└─────────────────────────────────────────────────────────────┘
```

## 4. Normalised result schema

```json
{
  "tool_id": "native_sast_manifest",
  "domain": "sast",
  "execution": "native",
  "target": "com.example.app",
  "started": "2026-11-29T00:00:00Z",
  "finished": "2026-11-29T00:00:03Z",
  "status": "completed",
  "findings": [
    {
      "id": "SAST-MAN-001",
      "title": "Exported activity without permission",
      "severity": "medium",
      "confidence": "high",
      "evidence": "AndroidManifest.xml: activity X exported=true",
      "recommendation": "Set exported=false or protect with a permission",
      "redacted": true
    }
  ],
  "coverage": {"tested": [...], "gaps": [...]},
  "authorization": "For authorized security testing only."
}
```

Every adapter returns this shape. `runner.py` validates it before persistence.

## 5. Native modules (built from scratch)

| Domain | Module | Capability |
|--------|--------|------------|
| sast | `native/sast_manifest.py` | Parse binary AXML via aapt, flag exported components, backup, cleartext, debuggable, task hijacking |
| sast | `native/sast_sources.py` | Rule-based scan of decompiled Java/smali for insecure APIs, logging, WebView, crypto |
| sca | `native/sca.py` | Identify bundled SDKs from DEX/package prefixes and match a local CVE catalogue |
| api | `native/api_inventory.py` | Derive endpoint inventory from captured flows, test auth/TLS/verb weaknesses locally |
| cloud | `native/cloud.py` | Detect cloud SDK keys, bucket URLs, hardcoded endpoints, unsafe firebase config |
| network | `native/network.py` | Analyse captured flows for cleartext, weak TLS, header hardening |
| webappsec | `native/webappsec.py` | Offline analysis of captured HTTP responses for security headers / cookie flags |
| manual | `native/manual.py` | Guided test steps, checklist state, evidence attachment, note capture |
| automated | `native/automated.py` | Pipeline runner chaining modules in dependency order |
| dast | `native/dast_runtime.py` | ADB-driven runtime state probes (root/debugger/flags) and app lifecycle |
| interceptor | `native/interceptor.py` | mitmproxy process control, CA status, flow parsing and redaction |

## 6. Wrapped tools

Existing metadata in `backend/storage/tools/meta/*.json` is the source of truth for paths/versions.
Adapters never hardcode absolute paths; they read the meta file and fail visibly with an explicit
"unavailable" row when a tool is missing (unavailable tools are never silently hidden).

## 7. Safety and authorization invariants

- Emulator-only lab. No real phone, radio, firmware, bootloader, BIOS, system partition or verified
  boot changes. No Samsung/Knox conclusions from a generic AVD.
- No live brute-force or third-party probing beyond app-generated traffic.
- Redaction runs on every finding before persistence and before PDF generation.
- `For authorized security testing only.` appears in every report, in the dashboard, and in the
  terminal footer.
- Explicit gaps are always recorded; exhaustive "every vulnerability" is never claimed.
- Unavailable / skipped / licensed tools are shown, never hidden.

## 8. Non-destructive integration

The platform is added as a new package and router. Existing gates (`APKPT_*`), `TOOL_GROUPS` IDs,
colour map, static dashboard default, React source, port map (8000–8005), open-all behaviour and
shell auto-hide are left unchanged. No existing file is deleted or rewritten to make room.

## 9. Deliverables

1. Working integrated FastAPI API + dashboard with all 11 domains.
2. This architecture + runnable scaffolding.
3. Full native/wrapped module code and regenerated consolidated PDF documentation.
