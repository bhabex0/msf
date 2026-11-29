"""Advanced, emulator-only dynamic analysis for the unified workbench.

For authorized security testing only.

This module performs non-destructive runtime mapping and log correlation by default. Live
component replay and Frida attachment are opt-in through APKPT_DAST_LIVE / options.live and
APKPT_DAST_FRIDA. It never installs or uninstalls an APK, changes proxy settings, pushes a CA,
reboots, flashes, or touches a physical device.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ...scanner import dast as legacy_dast
from ...scanner.apk import ApkPackage
from ..redaction import redact
from ..registry import Tool
from ..schema import Finding, ToolResult
from .common import STORAGE, adb, evidence_dir, find_apk, parse_flows, run_cmd

ARTIFACT = STORAGE / "reports" / "dast_advanced_plan.json"
HOOK_DIR = STORAGE / "reports" / "dast_advanced_hooks"

SENSITIVE_RE = re.compile(
    r"(password|passwd|token|secret|api[_-]?key|authorization|credit card|phi|patient)", re.I)
CRASH_RE = re.compile(r"FATAL EXCEPTION|AndroidRuntime.*Exception", re.I)

FRIDA_TLS_OBSERVE = r"""
// For authorized security testing only. Observation only; no return values are changed.
Java.perform(function () {
  console.log("[APKPT] TLS observation hook installed");
  try {
    var TM = Java.use("javax.net.ssl.X509TrustManager");
    TM.checkServerTrusted.overload("[Ljava.security.cert.X509Certificate;", "java.lang.String").implementation =
      function (chain, authType) {
        console.log("[APKPT] X509TrustManager.checkServerTrusted invoked");
        return this.checkServerTrusted(chain, authType);
      };
  } catch (e) {
    console.log("[APKPT] X509TrustManager hook unavailable: " + e);
  }
});
"""

FRIDA_ROOT_GATE_OBSERVE = r"""
// For authorized security testing only. Observation only; gate results are not forced.
Java.perform(function () {
  console.log("[APKPT] root-gate observation hook installed");
  var targets = [
    ["com.scottyab.rootbeer.RootBeer", "isRooted"],
    ["com.scottyab.rootbeer.RootBeer", "isRootedLibRootJava"],
    ["com.nethmere.rootbeer.RootBeer", "isRooted"]
  ];
  for (var i = 0; i < targets.length; i++) {
    try {
      var cls = Java.use(targets[i][0]);
      var method = cls[targets[i][1]];
      if (method && method.overload) {
        method.overload().implementation = function () {
          console.log("[APKPT] root gate invoked: " + targets[i][0] + "." + targets[i][1]);
          return method.overload().apply(this, arguments);
        };
      }
    } catch (e) {}
  }
});
"""

FRIDA_BIOMETRIC_OBSERVE = r"""
// For authorized security testing only. Observation only; authentication is not bypassed.
Java.perform(function () {
  console.log("[APKPT] biometric observation hook installed");
  var names = ["androidx.biometric.BiometricPrompt", "android.biometrics.BiometricPrompt"];
  for (var i = 0; i < names.length; i++) {
    try {
      Java.use(names[i]);
      console.log("[APKPT] biometric API present: " + names[i]);
    } catch (e) {
      console.log("[APKPT] biometric API absent: " + names[i]);
    }
  }
});
"""

GATE_OVERRIDE_TEMPLATE = r"""
// TEMPLATE ONLY - not executed by this module.
// For authorized security testing only. Enable forced gate replay solely in a controlled,
// emulator-only engagement with written authorization and record it in the report.
Java.perform(function () {
  // var RootBeer = Java.use("com.scottyab.rootbeer.RootBeer");
  // RootBeer.isRooted.overload().implementation = function () { return false; };
  // var BiometricPrompt = Java.use("androidx.biometric.BiometricPrompt");
  // hook onAuthenticationSucceeded only with a dedicated test account and logged intent.
});
"""


def run(target: str = "", tool: Tool | None = None, options: dict | None = None) -> ToolResult:
    options = options or {}
    res = ToolResult("native_dast_advanced", "dast", "native", target=target)
    res.cover("Destructive operations", "not_tested",
              "install/uninstall, proxy changes, CA pushes, reboot and firmware operations are outside this module")
    plan: dict[str, Any] = {
        "authorization": "For authorized security testing only.",
        "serial": "", "package": "", "live_enabled": False, "frida_enabled": False,
        "hooks": [], "findings": [], "coverage": [],
    }

    devices, device_error = _devices()
    res.cover("ADB device discovery", "tested" if not device_error else "unavailable",
              device_error or f"{len(devices)} device(s) visible")
    if device_error:
        res.status = "unavailable"
        res.error = device_error
        _write_plan(res, plan)
        return res.finish()

    explicit = os.environ.get("APKPT_DAST_SERIAL", "").strip()
    if explicit and not explicit.startswith("emulator-"):
        res.status = "skipped"
        res.error = "emulator-only lab: APKPT_DAST_SERIAL must start with 'emulator-'"
        res.cover("Emulator-only target policy", "skipped", res.error)
        _write_plan(res, plan)
        return res.finish()
    emulators = [d for d in devices if d.startswith("emulator-")]
    selected = explicit or (emulators[0] if emulators else "")
    if not selected:
        res.status = "skipped"
        res.error = "no emulator attached; start the local AVD before advanced DAST"
        res.cover("Emulator-only target policy", "skipped", res.error)
        _write_plan(res, plan)
        return res.finish()
    if selected not in devices:
        res.status = "skipped"
        res.error = f"selected emulator {selected} is not connected"
        res.cover("Emulator-only target policy", "skipped", res.error)
        _write_plan(res, plan)
        return res.finish()
    res.cover("Emulator-only target policy", "tested",
              f"selected {selected}; {len(emulators)} emulator(s), {len(devices) - len(emulators)} other device(s)")
    plan["serial"] = selected
    res.stdout = f"serial={selected}"

    pkg, summary, apk = _resolve_package(target)
    if not pkg:
        res.cover("Package resolution", "gap", "no package name from target, APK manifest or APKPT_PACKAGE")
    else:
        res.stdout += f" package={pkg}"
        res.cover("Package resolution", "tested", pkg)

    plan = _attack_surface(summary, pkg)
    res.cover("Manifest attack surface", "tested" if summary else "gap",
              f"{len(plan['component_probes'])} component probe candidate(s), "
              f"{len(plan['deep_links'])} deep link(s)")
    _runtime_checks(res, selected, pkg, plan)
    _flow_correlation(res)

    live = bool(options.get("live", False)) or os.environ.get("APKPT_DAST_LIVE", "0") == "1"
    frida = bool(options.get("frida", False)) or os.environ.get("APKPT_DAST_FRIDA", "0") == "1"
    hook_paths = _write_hooks()
    res.cover("Frida hook planning", "tested",
              f"{len(hook_paths)} observation script(s) written; gate-override template is not executed")

    if live:
        _live_component_replay(res, selected, pkg, plan, options)
    else:
        res.cover("Live component replay", "not_tested",
                  "set APKPT_DAST_LIVE=1 or options.live=true on an emulator to replay deep links/intents")

    if frida:
        _run_frida(res, pkg, hook_paths)
    else:
        res.cover("Frida instrumentation", "not_tested",
                  "set APKPT_DAST_FRIDA=1 and install frida-tools to attach controlled hooks")

    plan["package"] = pkg
    plan["live_enabled"] = live
    plan["frida_enabled"] = frida
    plan["hooks"] = [str(p.relative_to(HOOK_DIR)) for p in hook_paths.values()]
    _write_plan(res, plan)
    res.cover("Runtime plan artifact", "tested", "dast_advanced_plan.json")
    return res.finish()


def _write_plan(res: ToolResult, plan: dict[str, Any]) -> None:
    payload = dict(plan)
    payload["findings"] = [f.to_dict() for f in res.findings]
    payload["coverage"] = [c.__dict__ for c in res.coverage]
    ARTIFACT.parent.mkdir(parents=True, exist_ok=True)
    ARTIFACT.write_text(json.dumps(_redact_obj(payload), indent=2, ensure_ascii=False),
                        encoding="utf-8")


def _devices() -> tuple[list[str], str]:
    exe = adb()
    if not exe:
        return [], "adb not found (set APKPT_ADB or install platform-tools)"
    code, out, err = run_cmd([str(exe), "devices"], timeout=20)
    if code != 0:
        return [], (err or f"adb devices exit {code}").strip()[:200]
    devices = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            devices.append(parts[0])
    return devices, ""


def _adb(serial: str, *args: str, timeout: int = 45) -> tuple[int, str, str]:
    exe = adb()
    if not exe:
        return 127, "", "adb not found"
    return run_cmd([str(exe), "-s", serial, *args], timeout=timeout)


def _resolve_package(target: str) -> tuple[str, dict[str, Any], Path | None]:
    apk = find_apk(target)
    summary: dict[str, Any] = {}
    pkg = ""
    if target and "." in target and "/" not in target and not str(target).endswith(".apk"):
        pkg = target
    if apk:
        instance: ApkPackage | None = None
        try:
            instance = ApkPackage(apk)
            summary = instance.manifest_summary()
            pkg = str(summary.get("package") or pkg)
        except Exception:
            summary = {}
        finally:
            if instance is not None:
                instance.close()
    if not pkg:
        pkg = os.environ.get("APKPT_PACKAGE", "")
    return pkg, summary, apk


def _attack_surface(summary: dict[str, Any], pkg: str) -> dict[str, Any]:
    try:
        deep_links = [
            {"activity": activity, "uri": uri}
            for activity, uri in legacy_dast._deep_link_targets(summary)
        ]
        probes = [
            {"kind": kind, "component": name, "permission": permission}
            for kind, name, permission in legacy_dast._fuzz_targets(summary)
        ]
    except Exception:
        deep_links, probes = [], []
    providers = []
    for provider in summary.get("providers", []) or []:
        if provider.get("authorities"):
            providers.append({
                "authorities": provider.get("authorities"),
                "grantUriPermissions": bool(provider.get("grant_uri_permissions")),
            })
    return {
        "package": pkg,
        "exported_count": sum(
            1 for key in ("activities", "services", "receivers", "providers")
            for component in summary.get(key, []) or []
            if component.get("exported") is True
            or (component.get("exported") is None and component.get("intent_filters"))
        ),
        "deep_links": deep_links[:5],
        "component_probes": probes[:5],
        "providers": providers[:5],
    }


def _runtime_checks(res: ToolResult, serial: str, pkg: str, plan: dict[str, Any]) -> None:
    def probe(name: str, args: list[str], note_ok: str = "observed") -> str:
        code, out, err = _adb(serial, *args)
        text = (out or err).strip()
        res.cover(name, "tested" if code == 0 else "gap",
                  (note_ok + ": " + redact(text[:150])) if code == 0 and text
                  else (note_ok if code == 0 else redact(text[:150] or "no output")))
        return text if code == 0 else ""

    android_version = probe("Android version", ["shell", "getprop", "ro.build.version.release"])
    model = probe("Device model", ["shell", "getprop", "ro.product.model"])
    system_debuggable = probe("System debuggable property", ["shell", "getprop", "ro.debuggable"])
    if system_debuggable.strip() == "1":
        res.add(Finding("ADV-DAST-SYSDBG-001", "Emulator system property ro.debuggable=1",
                        "informational", "high", "DAST",
                        "ro.debuggable=1 on the controlled test emulator",
                        "Expected in a lab image; do not project this onto a production device.",
                        ["MASVS-RESILIENCE-2"]))

    agent_list = probe("Installed test agents", ["shell", "pm", "list", "packages", "-3"])
    if re.search(r"frida|drozer|withsecure|apkpt", agent_list, re.I):
        res.add(Finding("ADV-DAST-AGENT-001", "Test instrumentation packages present on emulator",
                        "low", "high", "DAST",
                        redact("\n".join([l for l in agent_list.splitlines()
                                          if re.search(r"frida|drozer|withsecure|apkpt", l, re.I)][:6])),
                        "Confirm agents exist only in the authorized test image and never in production builds.",
                        ["MASVS-RESILIENCE-4"]))

    proxy = probe("Interception proxy state", ["shell", "settings", "get", "global", "http_proxy"],
                  "proxy setting")
    res.cover("Proxy mutation", "not_tested",
              "read-only check; this module never writes the global http_proxy setting")

    if pkg:
        dumpsys = probe("Runtime package flags", ["shell", "dumpsys", "package", pkg],
                        "dumpsys read")
        if re.search(r"DEBUGGABLE", dumpsys, re.I):
            res.add(Finding("ADV-DAST-DEBUGGABLE-001", "Target package is debuggable at runtime",
                            "high", "high", "DAST", "dumpsys package flags contain DEBUGGABLE",
                            "Ship a release build with android:debuggable=false; do not rely on emulator state.",
                            ["CWE-489", "MASVS-RESILIENCE-2"]))
        activities = probe("Foreground activity", ["shell", "dumpsys", "activity", "activities"],
                           "activity dump")
        resumed = next((l for l in activities.splitlines() if "mResumedActivity" in l), "")
        if resumed:
            res.cover("Resumed component", "tested", redact(resumed.strip()[:150]))

    logcat = probe("Logcat capture", ["shell", "logcat", "-d", "-v", "threadtime"],
                   "logcat read")
    lines = logcat.splitlines()[-400:]
    crash_lines = [l for l in lines if CRASH_RE.search(l)]
    if crash_lines:
        res.add(Finding("ADV-DAST-CRASH-001", "Runtime crash observed in logcat",
                        "high", "high", "DAST", redact("\n".join(crash_lines[:8])),
                        "Investigate the stack trace and add defensive input validation.",
                        ["CWE-248", "MASVS-CODE-2"]))
    cleartext = [l for l in lines if "http://" in l.lower() and "localhost" not in l.lower()]
    if cleartext:
        res.add(Finding("ADV-DAST-CLEARTEXT-001", "Cleartext URL observed at runtime",
                        "medium", "medium", "DAST", redact("\n".join(cleartext[:6])),
                        "Enforce TLS for every endpoint and verify with captured flows.",
                        ["CWE-319", "MASVS-NETWORK-1"]))
    sensitive = [l for l in lines if SENSITIVE_RE.search(l)]
    if sensitive:
        res.add(Finding("ADV-DAST-LOG-001", "Sensitive-looking data in runtime logs",
                        "low", "low", "DAST", redact("\n".join(sensitive[:6])),
                        "Remove credential, token and PHI logging from release builds.",
                        ["CWE-532", "MASVS-STORAGE-2"]))

    if plan["exported_count"] and crash_lines and cleartext:
        res.add(Finding("ADV-DAST-CHAIN-001", "Attack chain indicators: exported surface + crash + cleartext",
                        "high", "medium", "DAST",
                        f"exported_candidates={plan['exported_count']}; crash_lines={len(crash_lines)}; "
                        f"cleartext_lines={len(cleartext)}",
                        "Correlate the crashing component, its Intent inputs and the cleartext endpoint "
                        "before rating exploitability; this is a lead, not proof.",
                        ["MASVS-PLATFORM-1", "MASVS-NETWORK-1"]))

    res.stdout += f" android={android_version.strip()[:20]} model={model.strip()[:30]}"


def _flow_correlation(res: ToolResult) -> None:
    candidate = None
    directory = evidence_dir()
    if directory.exists():
        candidates = sorted(directory.glob("*http_capture_redacted*.txt")) or sorted(directory.glob("*.txt"))
        for path in candidates[:6]:
            try:
                if ">>> REQ" in path.read_text(encoding="utf-8", errors="replace")[:8000]:
                    candidate = path
                    break
            except Exception:
                continue
    if candidate is None:
        res.cover("Traffic-to-surface correlation", "gap", "no redacted flow capture found")
        return
    flows = parse_flows(candidate)
    hosts = sorted({urlparse(f.get("url", "")).hostname or "" for f in flows} - {""})
    res.cover("Traffic-to-surface correlation", "tested",
              f"{candidate.name}: {len(flows)} flows, {len(hosts)} host(s)")
    http_hosts = sorted({urlparse(f.get("url", "")).hostname or "" for f in flows
                         if str(f.get("url", "")).lower().startswith("http://")} - {""})
    if http_hosts:
        res.add(Finding("ADV-DAST-FLOW-001", "Cleartext host observed in captured flows",
                        "medium", "high", "DAST", ", ".join(http_hosts[:8]),
                        "Re-test the affected endpoint with TLS enforced and confirm no cleartext fallback.",
                        ["CWE-319", "MASVS-NETWORK-1"]))


def _write_hooks() -> dict[str, Path]:
    HOOK_DIR.mkdir(parents=True, exist_ok=True)
    scripts = {
        "tls_pinning.js": FRIDA_TLS_OBSERVE,
        "webview.js": legacy_dast.FRIDA_WEBVIEW_SCRIPT,
        "root_gate.js": FRIDA_ROOT_GATE_OBSERVE,
        "biometric_gate.js": FRIDA_BIOMETRIC_OBSERVE,
        "gate_override_template.js": GATE_OVERRIDE_TEMPLATE,
    }
    paths: dict[str, Path] = {}
    for name, body in scripts.items():
        path = HOOK_DIR / name
        path.write_text(body, encoding="utf-8")
        paths[name] = path
    return paths


def _live_component_replay(res: ToolResult, serial: str, pkg: str, plan: dict[str, Any],
                           options: dict[str, Any]) -> None:
    if not pkg:
        res.cover("Live component replay", "skipped", "no package; manifest targets unavailable")
        return
    try:
        max_targets = max(1, min(10, int(options.get("max_targets", 4))))
    except (TypeError, ValueError):
        max_targets = 4
    targets: list[tuple[str, list[str]]] = []
    for item in plan["deep_links"][:max_targets]:
        targets.append((f"deep link {item['activity']}", [
            "shell", "am", "start", "-a", "android.intent.action.VIEW",
            "-d", item["uri"], f"{pkg}/{item['activity']}",
        ]))
    for item in plan["component_probes"][:max_targets]:
        verb = {"activity": "start", "service": "startservice", "receiver": "broadcast"}.get(
            item["kind"], "start")
        targets.append((f"{item['kind']} {item['component']}", [
            "shell", "am", verb, "-n", f"{pkg}/{item['component']}",
            "--es", "APKPT_FUZZ", "A" * 4096,
        ]))
    if not targets:
        res.cover("Live component replay", "skipped", "no exported/deep-link candidate in manifest")
        return

    for label, args in targets:
        before = _adb(serial, "shell", "logcat", "-d", "-v", "threadtime", "-t", "200")[1]
        code, out, err = _adb(serial, *args)
        after = _adb(serial, "shell", "logcat", "-d", "-v", "threadtime", "-t", "200")[1]
        before_lines = set(before.splitlines())
        new_lines = [l for l in after.splitlines() if l not in before_lines]
        crashed = any(CRASH_RE.search(l) for l in new_lines)
        status = "tested" if code == 0 and not crashed else "gap"
        detail = redact((out or err or "no output").strip()[:120])
        if crashed:
            detail += "; crash after replay"
            res.add(Finding("ADV-DAST-LIVE-CRASH-001", f"Crash after replay: {label}",
                            "high", "high", "DAST",
                            redact("\n".join([l for l in new_lines if CRASH_RE.search(l)][:8])),
                            "Validate Intent/data inputs and add regression coverage for this component.",
                            ["CWE-20", "MASVS-PLATFORM-1"]))
        res.cover(f"live {label}", status, detail)


def _run_frida(res: ToolResult, pkg: str, hooks: dict[str, Path]) -> None:
    exe = shutil.which("frida")
    if not exe:
        res.cover("Frida instrumentation", "unavailable", "frida-tools not installed")
        return
    if not pkg:
        res.cover("Frida instrumentation", "skipped", "no package to attach to")
        return
    for name, path in hooks.items():
        if name == "gate_override_template.js":
            continue
        code, out, err = run_cmd(
            [exe, "-U", "-f", pkg, "-l", str(path), "--no-pause"], timeout=30)
        hits = [line.strip() for line in (out or "").splitlines() if "[APKPT]" in line][:20]
        res.cover(f"frida {name}", "tested" if hits else "gap",
                  redact(" | ".join(hits[:3]) or (err or f"exit {code}").strip()[:150]))
        if hits and name in ("tls_pinning.js", "webview.js"):
            res.add(Finding("ADV-DAST-FRIDA-001", f"Security API usage observed by {name}",
                            "medium", "medium", "DAST", redact("\n".join(hits[:8])),
                            "Review the captured call sites and remove unsafe configurations.",
                            ["MASVS-NETWORK-3", "MASVS-PLATFORM-2"]))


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
