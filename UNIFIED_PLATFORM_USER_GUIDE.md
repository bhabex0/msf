# Unified Mobile Security Workbench — User Guide

For authorized security testing only.

## 1. What this is

One platform for every domain that appears in a mobile pentest. It extends the existing
`apk-pentest-platform` with an additive `/api/workbench` layer and a single dashboard at
**http://127.0.0.1:8000/workbench**. Existing routes, gates, `TOOL_GROUPS` IDs, colour map,
static dashboard default, React source, port map (8000–8005), open-all URL-only behaviour and
shell auto-hide are unchanged.

Two execution models feed one result schema:

- **native** — original from-scratch modules written for this platform (no third-party dependency).
- **wrapped** — adapters that read `backend/storage/tools/meta/*.json` and drive installed tools
  (MobSF, Frida, Drozer, ZAP, Burp Community, mitmproxy, APKHunt, APKLeaks, APKiD, RMS, apktool,
  jadx, ADB/AVD, scrcpy).

Unavailable, licensed, manual-only and blocked tools are always shown with their reason. Nothing is
silently hidden. Coverage is reported with explicit gaps; exhaustive "every vulnerability" is never
claimed.

## 2. Quick start

```bash
python run.py --port 8000
# open http://127.0.0.1:8000/workbench
# or click "Unified security workbench" in the default dashboard sidebar
```

If the lab web tools are needed, run `backend\storage\tools\start_lab_tools.ps1` separately. The
workbench does not start services merely by opening URLs.

## 3. The 11 domains and their tools

| Domain | Native modules | Wrapped tools |
|--------|----------------|---------------|
| SAST | `native_sast_manifest`, `native_sast_sources` | MobSF, APKHunt, APKLeaks, QARK (unavailable), APKiD |
| DAST | `native_dast_runtime` | Frida, Drozer, TrashDroid, MobSF Dynamic (unavailable) |
| Emulator | `native_emulator_ctl` | scrcpy |
| SCA | `native_sca` | — |
| API | `native_api_inventory` | OWASP ZAP |
| Manual | `native_manual` | — |
| Automated | `native_automated` | — |
| Interceptor | `native_interceptor` | mitmproxy, Burp Community (manual) |
| Web app sec | `native_webappsec` | — |
| Network | `native_network` | Nmap (not installed) |
| Cloud | `native_cloud` | — |

### 3.1 What each native module does

- **Manifest scanner** — aapt XML tree: exported activities/services/receivers/providers,
  `allowBackup`, `debuggable`, cleartext flag, task affinity, pin-set declaration.
- **Source rule scanner** — decompiled Java: WebView JS/file access, empty TrustManager, always-true
  HostnameVerifier, sensitive logging, MD5, AES-ECB, insecure Random, external storage, raw SQL,
  PendingIntent flags, JavaScript interfaces.
- **SDK analyzer** — DEX/JSON strings matched against bundled SDK signatures and the offline
  catalogue at `backend/app/data/vuln_db.json`.
- **Cloud scanner** — AWS/GCP keys, Firebase database URL, S3/Azure/GCP storage URLs, remote config.
  No live cloud validation without written authorization.
- **Network analyzer** — parses the curated capture: cleartext requests (Chrome connectivity probes
  separated from app traffic), TLS versions/ciphers, weak parameters.
- **Web app security analyzer** — HSTS, X-Content-Type-Options, X-Frame-Options, CSP, Referrer-Policy
  and cookie flags from captured responses.
- **API inventory** — unique method+path pairs from flows, sensitive endpoints without an
  Authorization header, authenticated-workflow gap.
- **Interceptor controller** — capture file inventory, redaction verification, residual-secret check.
- **Runtime probe** — read-only ADB checks: boot state, Android version, ABI, root UID, debuggable
  package, test-only instrumentation. No forced gate values.
- **Emulator controller** — ADB binary, attached devices, boot/version/ABI/root state; launch requests
  are blocked unless `APKPT_EMULATOR_AUTO=1`.
- **Manual testing** — checklist step states and evidence references persisted under
  `backend/storage/manual_sessions/`.
- **Automated pipeline** — queues all modules in dependency order through the same job system.

### 3.2 Wrapped tool behaviour

Paths come from `backend/storage/tools/meta/*.json`. If a meta file marks a Python package, the
console script is discovered from the active interpreter's `Scripts` directory or `PATH`; an explicit
`APKPT_TOOL_<ID>` override is also accepted. Tools without a path or console script are shown as
`unavailable` with a missing-configuration reason — they are never silently labelled available.
`GET /tools/status` exposes the resolved availability, executable and reason for every wrapped tool.

By default the adapter reports readiness, configured URL and version; it does not execute a tool.
`options.execute=true` runs a safe version probe for tools that support one and
`options.scan=true` runs verified non-interactive scans for APKLeaks and APKiD against the supplied
APK. `options.command` accepts an explicit argv for any other operator-approved invocation.
Manual/licensed tools (Burp, Nmap, QARK, MobSF Dynamic, TrashDroid) are never auto-executed.

## 4. API reference (all under `/api/workbench`)

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/authorization` | Authorization notice |
| GET | `/domains` | 11 domains plus registry summary |
| GET | `/tools?domain=` | Tool inventory, native/wrapped, availability |
| GET | `/tools/status?domain=` | Resolved wrapped-tool executable, availability and gap reasons |
| POST | `/tools/{id}/run` | Queue a tool; returns `job_id` |
| POST | `/pipeline/run` | Queue an ordered list of tools |
| GET | `/jobs`, `/jobs/{id}` | Job status and stored result |
| GET | `/results` | Result rows with status |
| GET | `/findings?domain=&severity=` | Normalised findings with research references |
| GET | `/steps?domain=&limit=` | Every persisted tested step/coverage row |
| GET | `/coverage` | Coverage matrix per domain |
| GET | `/gaps` | Explicit gap register |
| GET | `/stats` | Store statistics |
| POST | `/report/build` | Build unified PDF and return metrics |
| GET | `/report/download` | Download the built PDF |

## 5. Reports

`POST /report/build` writes
`backend/storage/reports/unified_workbench_report.pdf`. Every PDF includes:

- authorization notice in the document and in the page footer;
- 11-domain coverage table with tested/gap/skip/unavailable counts;
- every tool execution with status, timing, finding count and error/skip reason;
- every tested-step row with its status and note;
- findings by severity and the research basis (OWASP MASVS/MASTG/ASVS/API Top 10);
- gap register (never hidden);
- detailed findings with evidence, recommendations and research references;
- automatic redaction verification (residual pattern count must be 0).

## 6. Safety invariants

- Emulator only. No real phone, radio, firmware, bootloader, BIOS, system partition or verified boot
  changes. No Samsung One UI/Knox conclusions from a generic AVD.
- No live brute-force or third-party probing beyond app-generated traffic.
- Redaction is applied before persistence and before PDF generation.
- Frida/drozer/root-gate/BLE shims are controlled test instrumentation, not evidence that the app
  weakens its own controls.
- Unavailable/skipped/manual/licensed tools are recorded as rows with reasons.
- No commit or push is made automatically.

## 7. Known gaps

Authenticated target app APIs, session timeout/logout, PHI handling, server-side authorization/audit logs,
real Samsung/Knox behaviour, BLE/Wi-Fi/NFC/USB OTA capture, client-side CT enforcement through a
terminating proxy, licensed tools (HCL AppScan, Burp Pro, ReC Manager), and live cloud validation
are not tested. These are listed in `/gaps` and in every report.

For authorized security testing only.
