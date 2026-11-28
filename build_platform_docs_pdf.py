"""Build one consolidated PDF from every platform documentation file.

For authorized security testing only.

The renderer is intentionally dependency-light (markdown + reportlab only) and preserves the
authorization notice in the document body and in every page footer.
"""
from __future__ import annotations

import base64
import html
import re
import textwrap
import zlib
from datetime import date
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    HRFlowable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
    XPreformatted,
)

ROOT = Path(__file__).resolve().parent
DOCS = [
    "README.md",
    "TOOLS_README.md",
    "UNIFIED_PLATFORM_ARCHITECTURE.md",
    "UNIFIED_PLATFORM_USER_GUIDE.md",
]
OUT = ROOT / "PLATFORM_DOCUMENTATION.pdf"
AUTH = "For authorized security testing only."
AVAILABLE = A4[0] - 80  # 40pt margins on each side


def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(40, 18, AUTH)
    canvas.drawRightString(A4[0] - 40, 18, f"Page {doc.page}")
    canvas.restoreState()


def styles():
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("DocTitle", parent=base["Title"], fontSize=19, leading=23,
                                spaceAfter=12, textColor=colors.HexColor("#0f172a")),
        "h1": ParagraphStyle("DocH1", parent=base["Heading1"], fontSize=14, leading=17,
                             spaceBefore=10, spaceAfter=6,
                             textColor=colors.HexColor("#1e3a8a")),
        "h2": ParagraphStyle("DocH2", parent=base["Heading2"], fontSize=11.5, leading=14,
                             spaceBefore=9, spaceAfter=4,
                             textColor=colors.HexColor("#1e3a8a")),
        "h3": ParagraphStyle("DocH3", parent=base["Heading3"], fontSize=9.6, leading=12,
                             spaceBefore=7, spaceAfter=3,
                             textColor=colors.HexColor("#334155")),
        "body": ParagraphStyle("DocBody", parent=base["BodyText"], fontSize=8.4, leading=11,
                               alignment=TA_LEFT, spaceAfter=4),
        "bullet": ParagraphStyle("DocBullet", parent=base["BodyText"], fontSize=8.4, leading=11,
                                 leftIndent=13, bulletIndent=3, spaceAfter=2),
        "cell": ParagraphStyle("DocCell", parent=base["BodyText"], fontSize=7, leading=8.8,
                               spaceAfter=0),
        "head": ParagraphStyle("DocHead", parent=base["BodyText"], fontSize=7, leading=8.8,
                               fontName="Helvetica-Bold", textColor=colors.white, spaceAfter=0),
        "code": ParagraphStyle("DocCode", parent=base["Code"], fontName="Courier", fontSize=7.1,
                               leading=9, backColor=colors.HexColor("#f1f5f9"),
                               borderPadding=5, leftIndent=2, spaceAfter=5),
        "auth": ParagraphStyle("DocAuth", parent=base["BodyText"], fontSize=8.5, leading=11,
                               textColor=colors.HexColor("#b45309"), spaceAfter=8),
    }


def inline(text: str) -> str:
    text = html.escape(str(text), quote=False)
    text = re.sub(r"`([^`]+)`",
                  r'<font face="Courier" size="7.3" color="#b91c1c">\1</font>', text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1 (\2)", text)
    return text


def _is_separator(line: str) -> bool:
    return bool(re.match(r"^\s*\|[\s:|\-]+\|\s*$", line))


def _table(lines: list[str], i: int, st: dict) -> tuple[object, int]:
    header = [c.strip() for c in lines[i].strip().strip("|").split("|")]
    i += 2
    rows: list[list[str]] = []
    while i < len(lines) and lines[i].strip().startswith("|"):
        rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")])
        i += 1
    n = max(1, len(header))
    widths = [AVAILABLE / n] * n
    data = [[Paragraph(inline(c), st["head"]) for c in header]]
    for row in rows:
        cells = row + [""] * (n - len(row))
        data.append([Paragraph(inline(c), st["cell"]) for c in cells[:n]])
    table = Table(data, colWidths=widths, repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#94a3b8")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return table, i


def render_markdown(path: Path, st: dict) -> list[object]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    story: list[object] = []
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        stripped = line.strip()
        if not stripped:
            i += 1
            continue
        if stripped.startswith("```"):
            i += 1
            block: list[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                block.extend(textwrap.wrap(lines[i], width=104,
                                           subsequent_indent="    ") or [""])
                i += 1
            i += 1
            story.append(XPreformatted("\n".join(html.escape(b, quote=False) for b in block),
                                       st["code"]))
            continue
        if stripped.startswith("|") and i + 1 < len(lines) and _is_separator(lines[i + 1]):
            table, i = _table(lines, i, st)
            story.append(table)
            story.append(Spacer(1, 5))
            continue
        if stripped.startswith("### "):
            story.append(Paragraph(inline(stripped[4:]), st["h3"])); i += 1; continue
        if stripped.startswith("## "):
            story.append(Paragraph(inline(stripped[3:]), st["h2"])); i += 1; continue
        if stripped.startswith("# "):
            story.append(Paragraph(inline(stripped[2:]), st["h1"])); i += 1; continue
        if re.match(r"^[-*]\s+", stripped) or re.match(r"^\d+\.\s+", stripped):
            numbered = re.match(r"^(\d+)\.\s+(.*)$", stripped)
            buf = numbered.group(2) if numbered else re.sub(r"^[-*]\s+", "", stripped)
            bullet = f"{numbered.group(1)}." if numbered else "\u2022"
            i += 1
            while i < len(lines) and lines[i].startswith(("  ", "\t")) and lines[i].strip():
                if re.match(r"^\s*[-*]\s+", lines[i]):
                    break
                buf += " " + lines[i].strip()
                i += 1
            story.append(Paragraph(inline(buf), st["bullet"], bulletText=bullet))
            continue
        if re.match(r"^(-{3,}|\*{3,}|={3,})$", stripped):
            story.append(HRFlowable(width="100%", thickness=0.4,
                                    color=colors.HexColor("#94a3b8")))
            story.append(Spacer(1, 3))
            i += 1
            continue
        buf = stripped
        i += 1
        while i < len(lines):
            nxt = lines[i].strip()
            if not nxt or nxt.startswith(("#", "|", "```")) or re.match(r"^[-*]\s+", nxt) \
                    or re.match(r"^\d+\.\s+", nxt) or re.match(r"^(-{3,}|\*{3,}|={3,})$", nxt):
                break
            buf += " " + nxt
            i += 1
        story.append(Paragraph(inline(buf), st["body"]))
    return story


def pdf_text(raw: bytes) -> str:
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
            re.sub(r"\\([()\\])", r"\1", op.group(0)[1:-1])
            for op in re.finditer(r"\((?:\\.|[^\\()])*\)", stream, re.S)
        ]
        if operands:
            parts.append(" ".join(operands))
    return "\n".join(parts)


def main() -> int:
    st = styles()
    story: list[object] = [
        Spacer(1, 28 * mm),
        Paragraph("Unified Mobile Security Workbench", st["title"]),
        Paragraph("Consolidated Platform Documentation", st["h1"]),
        Paragraph(AUTH, st["auth"]),
        Paragraph(f"Generated {date.today().isoformat()} from the current working tree.", st["body"]),
        Spacer(1, 6 * mm),
        Paragraph("Included documents", st["h2"]),
    ]
    for name in DOCS:
        path = ROOT / name
        story.append(Paragraph(inline(f"{name} ({path.stat().st_size:,} bytes)"), st["bullet"],
                               bulletText="\u2022"))
    story.append(Spacer(1, 5 * mm))
    story.append(Paragraph(
        "Coverage is reported with explicit gaps. Exhaustive proof of every possible vulnerability "
        "is not claimed. For authorized security testing only.", st["body"]))
    for name in DOCS:
        story.append(PageBreak())
        story.extend(render_markdown(ROOT / name, st))

    doc = SimpleDocTemplate(str(OUT), pagesize=A4, leftMargin=40, rightMargin=40,
                            topMargin=38, bottomMargin=38,
                            title="Unified Mobile Security Workbench - Consolidated Documentation",
                            author="Authorized security testing")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)

    raw = OUT.read_bytes()
    text = pdf_text(raw)
    metrics = {
        "bytes": len(raw),
        "pages": len(re.findall(rb"/Type\s*/Page\b", raw)),
        "authorization_hits": text.count(AUTH),
        # Ignore documented variable names/placeholders (APKPT_MOBSF_API_KEY=, $DTRACK_API_KEY).
        "secret_tokens": len(re.findall(
            r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._-]{16,}"
            r"|(?:api[_-]?key|csrf-token)\s*[:=]\s*['\"]?[A-Za-z0-9]{24,}", text)),
        "html_artifacts": text.count("&lt;br/&gt;"),
        "documents": len(DOCS),
    }
    print("PDF", OUT)
    print("METRICS", metrics)
    return 0 if metrics["pages"] >= 5 and metrics["authorization_hits"] >= 5 \
        and metrics["secret_tokens"] == 0 and metrics["html_artifacts"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
