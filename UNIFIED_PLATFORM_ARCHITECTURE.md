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

- `wrapped` — an adapter normalises an existing installed tool behind the same schema. All
  wrapped entries use `wrappers/generic.py`, which reads
  `backend/storage/tools/meta/*.json` for paths and versions; manual/licensed tools are never
  auto-executed. Covered: MobSF, APKHunt, APKLeaks, QARK, APKiD, Frida, Drozer, TrashDroid,
  MobSF Dynamic, scrcpy, OWASP ZAP, mitmproxy and Burp Community.
- `native` — an original module implemented in this platform with no third-party dependency
  (pure Python / standard library where possible).

Both feed the **same** normalised result schema, so the dashboard and report do not care which
kind produced a finding.

## 3. Layers

```
┌─────────────────────────────────────────────────────────────┐
│ Dashboard: /workbench (additive static SPA; React source     │
│ preserved but not used by this view)                        │
│  - 11 domain cards, tool inventory/config status, controls  │
│  - findings, tested steps, gap register, report download    │
│  - linked from the default dashboard sidebar                │
│  - authorization notice in header and terminal footer      │
└───────────────────────────┬─────────────────────────────────┘
                            │ REST
┌───────────────────────────▼─────────────────────────────────┐
│ Unified API (FastAPI router, mounted at /api/workbench)     │
│  GET  /domains | /tools?domain= | /tools/status              │
│  POST /tools/{id}/run | /pipeline/run        -> job          │
│  GET  /jobs/{id} | /results | /steps | /findings             │
│  GET  /coverage | /gaps | /stats | /artifacts                │
│  GET  /artifacts/{name}                -> SBOM / DAST plan   │
│  POST /report/build | GET /report/download    -> PDF         │
└───────────────────────────┬─────────────────────────────────┘
                            │
┌───────────────────────────▼─────────────────────────────────┐
│ Core: registry.py, schema.py, store.py, runner.py,          │
│       redaction.py, coverage.py, reporting.py               │
└──────────┬──────────────────────────────┬────────────────────┘
           │                              │
┌──────────▼────────────┐   ┌─────────────▼──────────────────┐
│ Native modules        │   │ Wrapped tool adapter           │
│ (native/*.py)         │   │ (wrappers/generic.py)          │
│ sast x2, dast,        │   │ meta-driven; missing/licensed  │
│ emulator, sca, api,   │   │ tools => visible rows          │
│ manual, automated,    │   │                                │
│ interceptor,          │   │                                │
│ webappsec, network,   │   │                                │
│ cloud                 │   │                                │
└───────────────────────┘   └────────────────────────────────┘
           │                              │
┌──────────▼──────────────────────────────▼────────────────────┐
│ Storage: SQLite results/findings, JSON manual sessions,     │
│          evidence dirs, PDF reports (authorization footer)  │
└─────────────────────────────────────────────────────────────┘
```

## 4. Normalised result schema

```json
{
  "tool_id": "native_sast_manifest",
  "domain": "sast",
  "execution": "native",
  "target": "com.example.app",
  "started": "2026-11-29T00:00:00+00:00",
  "finished": "2026-11-29T00:00:03+00:00",
  "status": "completed",
  "findings": [
    {
      "id": "SAST-MAN-001",
      "title": "Exported activity without permission",
      "severity": "medium",
      "confidence": "high",
      "category": "manifest",
      "evidence": "AndroidManifest.xml: activity X exported=true",
      "recommendation": "Set exported=false or protect with a permission",
      "references": ["MASVS-PLATFORM-1"],
      "redacted": true
    }
  ],
  "coverage": [
    {"name": "Exported components", "status": "tested", "note": "4 activities reviewed"},
    {"name": "Authenticated workflow", "status": "not_tested", "note": "no QA credentials"}
  ],
  "stdout": "",
  "error": "",
  "authorization": "For authorized security testing only."
}
```

`schema.py` defines and validates the shape; `store.py` redacts all free text before writing to
SQLite (`results` and `findings` tables). Coverage statuses are `tested`, `not_tested`, `skipped`,
`unavailable` or `gap` — a gap is never converted into a pass.

## 5. Native modules (built from scratch)

| Domain | Module | Capability |
|--------|--------|------------|
| sast | `native/sast_manifest.py` | aapt AXML tree: exported components, backup, cleartext, debuggable, task affinity, pin-set |
| sast | `native/sast_sources.py` | Decompiled Java rules: WebView, TrustManager, HostnameVerifier, logging, crypto, SQL, PendingIntent |
| dast | `native/dast_runtime.py` | Read-only ADB probes: boot state, version, ABI, root UID, debuggable, test-only packages; no forced gate values |
| dast | `native/dast_advanced.py` | Emulator-only attack-surface map, read-only runtime/log/flow correlation, opt-in Intent replay, Frida observation hooks and a JSON plan artifact; no install/uninstall/proxy/CA changes |
| emulator | `native/emulator_ctl.py` | ADB binary/devices, boot/version/ABI/root; launch requests gated by `APKPT_EMULATOR_AUTO` |
| sca | `native/sca.py` | SDK signatures and offline catalogue markers over DEX/JSON strings |
| sca | `native/sca_advanced.py` | Full APK string/native inventory, offline + OSV advisory matching, version confidence, release-hygiene checks and CycloneDX-like SBOM artifact |
| api | `native/api_inventory.py` | Endpoint inventory from redacted flows; sensitive endpoints without Authorization header; authenticated gap |
| manual | `native/manual.py` | Checklist state persisted under `backend/storage/manual_sessions/` |
| automated | `native/automated.py` | Queues modules in order through the shared job runner |
| interceptor | `native/interceptor.py` | Capture/redaction inventory, residual-secret verification, proxy adapter status |
| webappsec | `native/webappsec.py` | HSTS, X-Content-Type-Options, X-Frame-Options, CSP, Referrer-Policy and cookie flags |
| network | `native/network.py` | Cleartext app flows, TLS versions/ciphers, weak parameters |
| cloud | `native/cloud.py` | Cloud keys, bucket URLs and Firebase signatures; no live cloud validation |

Shared helpers: `native/common.py` (APK/ADB/evidence/flow parsing) and `native/runner_bridge.py`
(late binding to avoid an import cycle with `runner.py`).

### 5.1 Advanced engine data flow

`native_sca_advanced` uses `scanner/apk.py` for the authoritative APK inventory and calls the
existing `scanner/sca.py` engine for offline/OSV advisory matching. It adds SBOM generation,
version-confidence and release-hygiene analysis, then persists a redacted artifact to
`backend/storage/reports/sca_advanced_sbom.json`. Advisory findings are normalised into the
workbench `Finding` schema so research references survive into the PDF.

`native_dast_advanced` intentionally does **not** call `scanner/dast.py:run_dast`, because that
legacy engine installs/uninstalls the APK and mutates proxy state. Instead it reuses only its pure
manifest helpers (`_deep_link_targets`, `_fuzz_targets`, Frida WebView script) and performs
emulator-gated read-only checks itself. Live component replay and Frida attachment are guarded by
`APKPT_DAST_LIVE` / `APKPT_DAST_FRIDA`; forced gate overrides remain an unexecuted template. The
runtime map, hook paths and coverage rows are written to `backend/storage/reports/dast_advanced_plan.json`.

## 6. Wrapped tools

Existing metadata in `backend/storage/tools/meta/*.json` is the source of truth for paths/versions.
`wrappers/generic.py` serves every wrapped entry: it never hardcodes absolute paths. When a meta file
marks a tool as a Python package, the matching console script is resolved from the active
interpreter's `Scripts` directory or `PATH`; tools without a meta file can be supplied via
`APKPT_TOOL_<ID>`. A resolved path is required before a tool is reported available, so missing
configuration is never mislabelled as readiness. `GET /tools/status` exposes executable, availability
and reason for every wrapped tool. Burp, Nmap, QARK, MobSF Dynamic and TrashDroid are
manual/licensed/blocked and are never auto-executed. `options.execute=true` runs a safe version
probe; `options.scan=true` runs verified non-interactive APKLeaks/APKiD scans; `options.command`
accepts an operator-supplied argv. Unavailable rows always carry a reason and are never hidden.

## 7. Safety and authorization invariants

- Emulator-only lab. No real phone, radio, firmware, bootloader, BIOS, system partition or verified
  boot changes. No Samsung/Knox conclusions from a generic AVD.
- No live brute-force or third-party probing beyond app-generated traffic.
- Redaction runs on every finding and generated artifact before persistence and before PDF generation.
- Advanced DAST allows only `emulator-*` serials and never installs/uninstalls, changes proxy settings,
  pushes a CA, reboots or flashes. Live replay and Frida attach are opt-in; gate overrides are templates.
- `For authorized security testing only.` appears in the workbench header and live-terminal footer,
  in every generated report (body and page footer), in `TOOLS_README.md` and in the user guide.
- Explicit gaps are always recorded; exhaustive "every vulnerability" is never claimed.
- Unavailable / skipped / licensed tools are shown, never hidden.

## 8. Non-destructive integration

The platform is added as a new package and router. Existing gates (`APKPT_*`), `TOOL_GROUPS` IDs,
colour map, static dashboard default, React source, port map (8000–8005), open-all behaviour and
shell auto-hide are left unchanged. No existing file is deleted or rewritten to make room.

## 9. Deliverables

1. Working integrated FastAPI API + dashboard with all 11 domains.
2. This architecture + runnable scaffolding.
3. Full native/wrapped module code, advanced DAST/SCA artifacts and regenerated PDF documentation:
   `UNIFIED_PLATFORM_USER_GUIDE.pdf` (focused guide) and `PLATFORM_DOCUMENTATION.pdf` (consolidated
   README, tools reference, architecture and user guide).
