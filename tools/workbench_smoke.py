"""Smoke-test the unified 11-domain workbench end to end.

For authorized security testing only.

Checks the API, async execution, visible wrapped-tool configuration gaps, dashboard
discoverability, tested-step exposure and the required PDF report sections.
"""
from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402
from app.unified import registry, reporting  # noqa: E402
from app.unified.schema import AUTHORIZATION  # noqa: E402


def wait_for_job(client: TestClient, job_id: str) -> str:
    status = "submitted"
    for _ in range(50):
        status = client.get(f"/api/workbench/jobs/{job_id}").json()["job"]["status"]
        if status in {"completed", "failed", "skipped", "unavailable", "error"}:
            break
        time.sleep(0.1)
    return status


def main() -> int:
    client = TestClient(app)
    checks: list[tuple[str, bool]] = []

    domain_count = len(registry.DOMAINS)
    checks.append(("11 domains", domain_count == 11))
    checks.append(("registry size >= 20", len(registry.TOOLS) >= 20))
    checks.append(("both execution models",
                   registry.summary()["native"] > 0 and registry.summary()["wrapped"] > 0))

    for path in ("/api/workbench/domains", "/api/workbench/tools",
                 "/api/workbench/tools/status", "/api/workbench/coverage",
                 "/api/workbench/gaps", "/api/workbench/steps",
                 "/api/workbench/stats", "/workbench"):
        checks.append((f"GET {path}", client.get(path).status_code == 200))

    index_html = client.get("/").text
    checks.append(("dashboard links to workbench", 'href="/workbench"' in index_html))
    workbench_html = client.get("/workbench").text
    checks.append(("workbench shows test steps view", 'id="v-steps"' in workbench_html))

    status_rows = client.get("/api/workbench/tools/status").json()["tools"]
    by_id = {r["id"]: r for r in status_rows}
    checks.append(("wrapped status covers registry",
                   len(status_rows) == registry.summary()["wrapped"]))
    checks.append(("unavailable rows explain why",
                   all(r["available"] or r["reason"] for r in status_rows)))
    checks.append(("available rows have executables",
                   all((not r["available"]) or r["executable"] for r in status_rows)))
    checks.append(("manual tools remain visible",
                   sum(1 for r in status_rows if r["manual"]) >= 3))
    checks.append(("unavailable tools remain visible",
                   sum(1 for r in status_rows if not r["available"]) >= 2))
    for tool_id in ("apkleaks", "apkid"):
        row = by_id.get(tool_id, {})
        checks.append((f"{tool_id} console script resolved", bool(row.get("executable"))))

    job = client.post("/api/workbench/tools/native_network/run", json={"target": ""}).json()
    status = wait_for_job(client, job["job_id"])
    checks.append(("async tool run", status in {"completed", "skipped"}))

    checks.append(("advanced SCA registered",
                   registry.get_tool("native_sca_advanced") is not None))
    checks.append(("advanced DAST registered",
                   registry.get_tool("native_dast_advanced") is not None))

    sample = str(ROOT / "sample-vulnerable.apk")
    for tool_id, target, opts, allowed in (
        ("native_sca_advanced", sample, {"online": False}, {"completed", "skipped"}),
        ("native_dast_advanced", "", {}, {"completed", "skipped", "unavailable"}),
    ):
        adv_job = client.post(f"/api/workbench/tools/{tool_id}/run",
                              json={"target": target, "options": opts}).json()
        adv_status = wait_for_job(client, adv_job["job_id"])
        checks.append((f"{tool_id} executed visibly", adv_status in allowed))
        record = client.get(f"/api/workbench/jobs/{adv_job['job_id']}").json()["job"]
        result = record.get("result") or {}
        checks.append((f"{tool_id} records coverage", len(result.get("coverage", [])) > 0))

    artifact_names = {a["name"] for a in
                      client.get("/api/workbench/artifacts").json()["artifacts"]}
    checks.append(("SBOM artifact exposed", "sca_advanced_sbom.json" in artifact_names))
    checks.append(("DAST plan artifact exposed", "dast_advanced_plan.json" in artifact_names))
    sbom = client.get("/api/workbench/artifacts/sca_advanced_sbom.json")
    checks.append(("SBOM download", sbom.status_code == 200 and b"bomFormat" in sbom.content))

    checks.append(("findings endpoint", client.get("/api/workbench/findings").status_code == 200))
    steps = client.get("/api/workbench/steps").json()["steps"]
    checks.append(("tested steps persisted", len(steps) > 0))

    report = client.post("/api/workbench/report/build").json()
    checks.append(("PDF built", report.get("pages", 0) >= 1))
    checks.append(("authorization in PDF", report.get("auth_hits", 0) >= 1))
    checks.append(("redaction verified", report.get("residual_secret_hits") == 0))
    checks.append(("report includes tested steps", report.get("tested_steps", 0) > 0))
    pdf_text = reporting._pdf_text(Path(report["path"]).read_bytes())
    for marker in ("Advanced DAST and SCA engines", "Tool executions and outcomes",
                   "Tested steps and coverage rows", "Gap register", "Detailed findings",
                   "Redaction verification", "Research basis",
                   "References are shown per finding"):
        checks.append((f"PDF section: {marker}", marker in pdf_text))
    checks.append(("PDF renders every step", "Showing first" not in pdf_text))
    download = client.get("/api/workbench/report/download")
    checks.append(("PDF download", download.status_code == 200))

    checks.append(("authorization notice", AUTHORIZATION in client.get(
        "/api/workbench/authorization").json()["notice"]))

    for name, ok in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}")
    failed = [n for n, ok in checks if not ok]
    print(f"RESULT {len(checks) - len(failed)}/{len(checks)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
