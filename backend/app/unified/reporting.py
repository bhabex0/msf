"""Unified PDF report builder for the workbench.

For authorized security testing only.
"""
from __future__ import annotations

import base64
import re
import zlib
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .coverage import findings_summary, gap_register, matrix
from .redaction import redact, redaction_hits
from .registry import DOMAINS, summary as registry_summary
from .schema import AUTHORIZATION
from .store import all_findings

OUT = Path(__file__).resolve().parents[2] / "storage" / "reports" / "unified_workbench_report.pdf"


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

    def p(text: str, style=body):
        return Paragraph(redact(str(text)).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"), style)

    cov = matrix()
    fs = findings_summary()
    reg = registry_summary()
    story = [
        p("Unified Mobile Security Workbench - Report", h1),
        p(AUTHORIZATION, auth),
        p(f"Domains: {reg['domains']} | Tools: {reg['tools']} "
          f"(native {reg['native']}, wrapped {reg['wrapped']}) | Findings: {fs['total']}", body),
        p("This report states coverage and explicit gaps. It does not claim that every possible "
          "vulnerability was found or that untested areas passed.", body),
        p("1. Domain coverage", h2),
    ]

    data = [[p("Domain", ParagraphStyle("th", parent=body, textColor=colors.white,
                                       fontName="Helvetica-Bold")),
             p("Name", ParagraphStyle("th2", parent=body, textColor=colors.white,
                                      fontName="Helvetica-Bold")),
             p("Tools", ParagraphStyle("th3", parent=body, textColor=colors.white,
                                       fontName="Helvetica-Bold")),
             p("Result rows (tested/gap/skip/unavailable)", ParagraphStyle("th4", parent=body,
               textColor=colors.white, fontName="Helvetica-Bold"))]]
    for d in cov["domains"]:
        c = d["status_counts"]
        summary_text = (f"{c.get('tested',0)}/{c.get('gap',0)}/{c.get('skipped',0)}/"
                        f"{c.get('unavailable',0)}")
        data.append([p(d["id"]), p(d["name"]), p(str(d["tools"])), p(summary_text)])
    tbl = Table(data, colWidths=[26 * mm, 62 * mm, 16 * mm, 64 * mm], repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#94a3b8")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    story.append(tbl)

    story.append(p("2. Findings by severity", h2))
    sev = fs["by_severity"] or {}
    story.append(p(" | ".join(f"{k}: {v}" for k, v in sorted(sev.items())) or "none recorded", body))

    story.append(p("3. Gap register (never hidden)", h2))
    gaps = gap_register()
    gap_data = [[p("Domain"), p("Item"), p("Status"), p("Reason")]]
    for g in gaps[:40]:
        gap_data.append([p(g["domain"]), p(g["tool"]), p(g["status"]), p(g["note"])])
    gtbl = Table(gap_data, colWidths=[24 * mm, 44 * mm, 24 * mm, 76 * mm], repeatRows=1)
    gtbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7c3aed")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#94a3b8")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(gtbl)

    story.append(p("4. Detailed findings", h2))
    findings = all_findings()
    if not findings:
        story.append(p("No findings recorded yet. Run tools from the workbench dashboard.", body))
    for f in findings[:60]:
        story.append(p(f"{f['finding_id']} [{f['severity']}] {f['title']}", body))
        story.append(p(f"Evidence: {f['evidence']}", body))
        story.append(p(f"Recommendation: {f['recommendation']}", auth))
        story.append(Spacer(1, 3))

    doc = SimpleDocTemplate(str(out), pagesize=A4, leftMargin=40, rightMargin=40,
                            topMargin=40, bottomMargin=40,
                            title="Unified Mobile Security Workbench Report",
                            author="Authorized security testing")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)

    raw = out.read_bytes()
    text = _pdf_text(raw)
    result = {
        "path": str(out), "bytes": len(raw),
        "pages": len(re.findall(rb"/Type\s*/Page\b", raw)),
        "auth_hits": text.count(AUTHORIZATION),
        "residual_secret_hits": redaction_hits(text),
        "findings": len(findings), "gaps": len(gaps),
        "authorization": AUTHORIZATION,
    }
    return result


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
