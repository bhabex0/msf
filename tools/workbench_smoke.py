"""Smoke-test the unified 11-domain workbench end to end.

For authorized security testing only.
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


def main() -> int:
    client = TestClient(app)
    checks: list[tuple[str, bool]] = []

    domain_count = len(registry.DOMAINS)
    checks.append(("11 domains", domain_count == 11))
    checks.append(("registry size >= 20", len(registry.TOOLS) >= 20))
    checks.append(("both execution models",
                   registry.summary()["native"] > 0 and registry.summary()["wrapped"] > 0))

    for path in ("/api/workbench/domains", "/api/workbench/tools", "/api/workbench/coverage",
                 "/api/workbench/gaps", "/api/workbench/stats", "/workbench"):
        checks.append((f"GET {path}", client.get(path).status_code == 200))

    job = client.post("/api/workbench/tools/native_network/run", json={"target": ""}).json()
    for _ in range(50):
        status = client.get(f"/api/workbench/jobs/{job['job_id']}").json()["job"]["status"]
        if status in {"completed", "failed", "skipped", "unavailable"}:
            break
        time.sleep(0.1)
    checks.append(("async tool run", status in {"completed", "skipped"}))
    checks.append(("findings endpoint", client.get("/api/workbench/findings").status_code == 200))

    report = client.post("/api/workbench/report/build").json()
    checks.append(("PDF built", report.get("pages", 0) >= 1))
    checks.append(("authorization in PDF", report.get("auth_hits", 0) >= 1))
    checks.append(("redaction verified", report.get("residual_secret_hits") == 0))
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
