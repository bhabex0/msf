"""Build the unified platform user guide PDF.

For authorized security testing only.
"""
import re
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

ROOT = Path(__file__).parent
SRC = ROOT / "UNIFIED_PLATFORM_USER_GUIDE.md"
OUT = ROOT / "UNIFIED_PLATFORM_USER_GUIDE.pdf"
AUTH = "For authorized security testing only"


def footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(40, 18, AUTH)
    canvas.drawRightString(A4[0] - 40, 18, f"Page {doc.page}")
    canvas.restoreState()


def inline(text):
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"`([^`]+)`", r'<font face="Courier" size="7.4" color="#b91c1c">\1</font>', text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    return text


def main():
    s = getSampleStyleSheet()
    h1 = ParagraphStyle("H1", parent=s["Heading1"], fontSize=16, spaceAfter=8,
                        textColor=colors.HexColor("#0f172a"))
    h2 = ParagraphStyle("H2", parent=s["Heading2"], fontSize=12, spaceBefore=11,
                        spaceAfter=5, textColor=colors.HexColor("#1e3a8a"))
    body = ParagraphStyle("Body", parent=s["BodyText"], fontSize=8.6, leading=11.5,
                          alignment=TA_LEFT, spaceAfter=4)
    bullet = ParagraphStyle("Bullet", parent=body, leftIndent=12, bulletIndent=2, spaceAfter=3)
    cell = ParagraphStyle("Cell", parent=body, fontSize=7.2, leading=9, spaceAfter=0)
    head = ParagraphStyle("Head", parent=cell, textColor=colors.white, fontName="Helvetica-Bold")
    code = ParagraphStyle("Code", parent=body, fontName="Courier", fontSize=7.4, leading=10,
                          backColor=colors.HexColor("#f1f5f9"), borderPadding=4)

    story = []
    lines = SRC.read_text(encoding="utf-8").splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].rstrip()
        if not line.strip():
            i += 1
            continue
        if line.startswith("# "):
            story.append(Paragraph(inline(line[2:].strip()), h1)); i += 1; continue
        if line.startswith("## "):
            story.append(Paragraph(inline(line[3:].strip()), h2)); i += 1; continue
        if line.startswith("```"):
            i += 1
            block = []
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i]); i += 1
            i += 1
            story.append(Paragraph(inline("<br/>".join(block)), code)); continue
        if line.strip().startswith("|") and i + 1 < len(lines) and re.match(r"^\s*\|[\s:\-|]+\|\s*$", lines[i + 1]):
            header = [c.strip() for c in line.strip().strip("|").split("|")]
            i += 2
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append([c.strip() for c in lines[i].strip().strip("|").split("|")]); i += 1
            data = [[Paragraph(inline(c), head) for c in header]]
            for r in rows:
                data.append([Paragraph(inline(c), cell) for c in r])
            widths = ([95 * mm, 75 * mm] if len(header) == 2
                      else [58 * mm, 54 * mm, 58 * mm])
            t = Table(data, colWidths=widths, repeatRows=1)
            t.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e3a8a")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#94a3b8")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
                ("LEFTPADDING", (0, 0), (-1, -1), 4), ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))
            story.append(t); story.append(Spacer(1, 5)); continue
        if line.lstrip().startswith("- "):
            buf = line.lstrip()[2:].strip(); i += 1
            while i < len(lines) and lines[i].startswith("  ") and lines[i].strip() and not lines[i].lstrip().startswith("- "):
                buf += " " + lines[i].strip(); i += 1
            story.append(Paragraph(inline(buf), bullet, bulletText="\u2022")); continue
        buf = line.strip(); i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].startswith(("#", "|", "- ", "```")):
            buf += " " + lines[i].strip(); i += 1
        story.append(Paragraph(inline(buf), body))

    doc = SimpleDocTemplate(str(OUT), pagesize=A4, leftMargin=40, rightMargin=40,
                            topMargin=40, bottomMargin=40,
                            title="Unified Mobile Security Workbench - User Guide",
                            author="Authorized security testing")
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    print("PDF_BYTES", OUT.stat().st_size)


if __name__ == "__main__":
    main()
