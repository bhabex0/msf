"""Unified PDF report builder for the workbench.

For authorized security testing only.

The report is deliberately verbose: every tool execution, every tested step, all findings with
research references, the gap register and the redaction verification result are rendered. Gaps are
never converted into passes.
"""
from __future__ import annotations

import base64
import re
import zlib
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .coverage import findings_summary, gap_register, matrix
from .redaction import redact, redaction_hits
from .registry import DOMAINS, TOOLS, summary as registry_summary
from .schema import AUTHORIZATION
from .store import all_coverage, all_findings, get_result, list_results

OUT = Path(__file__).resolve().parents[2] / "storage" / "reports" / "unified_workbench_report.pdf"
RESEARCH = (
    "Research basis: OWASP MASVS v2.1, OWASP MASTG v2.0, OWASP MASWE, OWASP ASVS, "
    "OWASP API Security Top 10 (2023), OWASP Mobile Top 10 and the platform's offline advisory "
    "catalogue. References are shown per finding where a module supplied them."
)


def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(40, 18, AUTHORIZATION)
    canvas.drawRightString(A4[0] - 40, 18, f"Page {doc.page}")
    canvas.restoreState()


def build_pdf(path: Path | None = None) -> dict:
    out = path or OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=16, spaceAfter=8,
                        textColor=colors.HexColor("#0f172a"))
    h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=12, spaceBefore=12,
                        spaceAfter=6, textColor=colors.HexColor("#1e3a8a"))
    body = ParagraphStyle("Body", parent=styles["BodyText"], fontSize=8.6, leading=11.5,
                          alignment=TA_LEFT, spaceAfter=4)
    auth = ParagraphStyle("Auth", parent=body, fontSize=8, textColor=colors.HexColor("#475569"))
    head = ParagraphStyle("Head", parent=body, fontSize=7.6, leading=9.5,
                          textColor=colors.white, fontName="Helvetica-Bold", spaceAfter=0)

    def p(text: Any, style=body) -> Paragraph:
        clean = redact(str(text)).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return Paragraph(clean, style)

    cov = matrix()
    fs = findings_summary()
    reg = registry_summary()
    # No row caps: every persisted execution, step and finding is rendered.
    results = list_results(limit=1_000_000)
    steps = all_coverage(limit=1_000_000)
    findings = all_findings()
    gaps = gap_register()

    def table(rows: list[list[Paragraph]], widths: list[float], color: str) -> Table:
        t = Table(rows, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(color)),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#94a3b8")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
            ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        return t

    def story_for(redaction_note: str) -> list[Any]:
        story: list[Any] = [
            p("Unified Mobile Security Workbench - Report", h1),
            p(AUTHORIZATION, auth),
            p(f"Domains: {reg['domains']} | Tools: {reg['tools']} "
              f"(native {reg['native']}, wrapped {reg['wrapped']}) | Findings: {fs['total']} | "
              f"Tool results: {len(results)} | Tested steps: {len(steps)}", body),
            p("This report states coverage and explicit gaps. It does not claim that every possible "
              "vulnerability was found or that untested areas passed.", body),
        ]

        story.append(p("1. Domain coverage", h2))
        rows = [[p("Domain", head), p("Name", head), p("Tools", head),
                 p("Result rows (tested/gap/skip/unavailable)", head)]]
        for d in cov["domains"]:
            c = d["status_counts"]
            rows.append([p(d["id"]), p(d["name"]), p(str(d["tools"])),
                         p(f"{c.get('tested',0)}/{c.get('gap',0)}/{c.get('skipped',0)}/"
                           f"{c.get('unavailable',0)}")])
        story.append(table(rows, [26 * mm, 62 * mm, 16 * mm, 64 * mm], "#1e3a8a"))

        story.append(p("2. Advanced DAST and SCA engines", h2))
        adv_rows = [[p("Domain", head), p("Tool", head), p("Execution", head),
                     p("Capabilities", head)]]
        for tool in TOOLS:
            if tool.domain in {"dast", "sca"} and "advanced" in tool.tags:
                adv_rows.append([p(tool.domain), p(tool.id), p(tool.execution),
                                 p(", ".join(tool.tags))])
        if len(adv_rows) == 1:
            adv_rows.append([p("-"), p("none registered"), p("-"), p("gap")])
        story.append(table(adv_rows, [22 * mm, 46 * mm, 24 * mm, 84 * mm], "#7c3aed"))
        story.append(p("Advanced DAST is emulator-only and non-destructive by default; live replay "
                       "and forced gate overrides require explicit opt-in. Advanced SCA emits a "
                       "CycloneDX-like SBOM, records version confidence and names licensing gaps.", auth))

        story.append(p("3. Tool executions and outcomes", h2))
        rows = [[p("Domain", head), p("Tool", head), p("Exec", head), p("Status", head),
                 p("Started", head), p("Findings", head), p("Error / skipped reason", head)]]
        for row in results:
            full = get_result(int(row["id"])) if row.get("id") is not None else None
            rows.append([
                p(row["domain"]), p(row["tool_id"]), p(row["execution"]), p(row["status"]),
                p(row["started"] or ""), p(len(full.findings) if full else 0),
                p((full.error if full else "") or "none"),
            ])
        story.append(table(rows, [22 * mm, 42 * mm, 17 * mm, 22 * mm, 30 * mm, 17 * mm, 42 * mm],
                           "#334155"))

        story.append(p("4. Tested steps and coverage rows", h2))
        rows = [[p("Domain", head), p("Tool", head), p("Step", head), p("Status", head),
                 p("Note", head)]]
        for s in steps:
            rows.append([p(s["domain"]), p(s["tool_id"]), p(s["name"]),
                         p(s["status"]), p(s["note"] or "-")])
        story.append(table(rows, [22 * mm, 36 * mm, 48 * mm, 24 * mm, 46 * mm], "#0f766e"))

        story.append(p("5. Findings by severity", h2))
        sev = fs["by_severity"] or {}
        story.append(p(" | ".join(f"{k}: {v}" for k, v in sorted(sev.items())) or "none recorded", body))
        story.append(p(RESEARCH, auth))

        story.append(p("6. Gap register (never hidden)", h2))
        rows = [[p("Domain", head), p("Item", head), p("Status", head), p("Reason", head)]]
        for g in gaps:
            rows.append([p(g["domain"]), p(g["tool"]), p(g["status"]), p(g["note"])])
        story.append(table(rows, [24 * mm, 44 * mm, 24 * mm, 76 * mm], "#7c3aed"))

        story.append(p("7. Detailed findings", h2))
        if not findings:
            story.append(p("No findings recorded yet. Run tools from the workbench dashboard.", body))
        for f in findings:
            story.append(p(f"{f['finding_id']} [{f['severity']}] {f['title']}", body))
            story.append(p(f"Evidence: {f['evidence']}", body))
            story.append(p(f"Recommendation: {f['recommendation']}", auth))
            refs = f.get("references") or []
            if refs:
                story.append(p("References: " + ", ".join(str(r) for r in refs), auth))
            story.append(Spacer(1, 3))

        story.append(p("8. Redaction verification", h2))
        story.append(p("All free text is passed through redact() before persistence and before PDF "
                       "rendering; structural credential headers are replaced with [REDACTED]. "
                       + redaction_note + ".", body))
        return story

    def write(document_story: list[Any]) -> None:
        doc = SimpleDocTemplate(str(out), pagesize=A4, leftMargin=40, rightMargin=40,
                                topMargin=40, bottomMargin=40,
                                title="Unified Mobile Security Workbench Report",
                                author="Authorized security testing")
        doc.build(document_story, onFirstPage=footer, onLaterPages=footer)

    # Two passes: measure the generated PDF, then embed the measured result in the PDF itself.
    write(story_for("Redaction check pending"))
    measured = redaction_hits(_pdf_text(out.read_bytes()))
    write(story_for(f"Residual secret patterns in generated PDF: {measured}"))

    raw = out.read_bytes()
    text = _pdf_text(raw)
    return {
        "path": str(out), "bytes": len(raw),
        "pages": len(re.findall(rb"/Type\s*/Page\b", raw)),
        "auth_hits": text.count(AUTHORIZATION),
        "residual_secret_hits": redaction_hits(text),
        "findings": len(findings), "gaps": len(gaps),
        "tool_results": len(results), "tested_steps": len(steps),
        "authorization": AUTHORIZATION,
    }


def _pdf_text(raw: bytes) -> str:
    """Extract visible text from PDF content streams (mirrors the existing verifier)."""
    parts: list[str] = []
    for match in re.finditer(rb"stream\r?\n(.*?)endstream", raw, re.S):
        payload = match.group(1).strip()
        try:
            decoded = zlib.decompress(base64.a85decode(payload, adobe=True))
        except Exception:
            try:
                decoded = zlib.decompress(payload)
            except Exception:
                continue
        stream = decoded.decode("latin-1", "replace")
        operands = [
            re.sub(r"\\([()\\])", r"\1", operand.group(0)[1:-1])
            for operand in re.finditer(r"\((?:\\.|[^\\()])*\)", stream, re.S)
        ]
        if operands:
            parts.append(" ".join(operands))
    return "\n".join(parts)
