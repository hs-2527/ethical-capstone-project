
import os
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether
)


def generate_report(record):
    base_dir = os.path.dirname(os.path.abspath(__file__))
    reports_dir = os.path.join(base_dir, "reports")
    os.makedirs(reports_dir, exist_ok=True)

    path = os.path.join(
        reports_dir,
        f"security_assessment_{record['id']}.pdf"
    )

    data = record["result"]
    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="Cover",
            parent=styles["Title"],
            alignment=TA_CENTER,
            textColor=colors.HexColor("#17324D"),
            leading=25
        )
    )

    styles.add(
        ParagraphStyle(
            name="Tiny",
            parent=styles["BodyText"],
            fontSize=8,
            leading=10
        )
    )

    story = [
        Spacer(1, 25 * mm),
        Paragraph(
            "AUTOMATED WEBSITE VULNERABILITY<br/>"
            "ASSESSMENT &amp; SECURITY SCANNER",
            styles["Cover"]
        ),
        Paragraph(
            "Academic Security Assessment Report",
            styles["Heading2"]
        ),
        Spacer(1, 12 * mm),
        Paragraph(
            "<b>Target:</b> " + escape(str(data.get("target_url", ""))),
            styles["BodyText"]
        ),
        Paragraph(
            "<b>Assessment date:</b> " + escape(str(record["scan_date"])),
            styles["BodyText"]
        ),
        Paragraph(
            "<b>Prepared by:</b> Harshit | B.Sc Cyber Security",
            styles["BodyText"]
        ),
        Spacer(1, 25 * mm),
        Paragraph(
            "Scope: limited, non-destructive checks of the supplied "
            "website response. This report is not a guarantee that "
            "a website is secure or vulnerable.",
            styles["Italic"]
        ),
        Spacer(1, 12 * mm),
        Paragraph("1. Executive Summary", styles["Heading1"]),
        Paragraph(
            f"HTTP status: {data.get('http_status')} | "
            f"Response time: {data.get('response_time')} seconds | "
            f"Total findings: {len(record['findings'])}",
            styles["BodyText"]
        ),
        Paragraph("2. Website Information", styles["Heading1"])
    ]

    rows = [["Field", "Observed value"]] + [
        [key, str(value)]
        for key, value in [
            ("Target URL", data.get("target_url")),
            ("Final URL", data.get("final_url")),
            ("Page title", data.get("website_title")),
            ("Protocol", data.get("protocol")),
            ("Server", data.get("server")),
            ("Content type", data.get("content_type"))
        ]
    ]

    table = Table(
        [
            [Paragraph(escape(str(cell)), styles["Tiny"]) for cell in row]
            for row in rows
        ],
        colWidths=[42 * mm, 125 * mm],
        repeatRows=1
    )

    table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17324D")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
            (
                "ROWBACKGROUNDS",
                (0, 1),
                (-1, -1),
                [colors.white, colors.HexColor("#F1F5F9")]
            ),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("PADDING", (0, 0), (-1, -1), 6)
        ])
    )

    story += [
        table,
        Paragraph("3. Findings and Recommendations", styles["Heading1"])
    ]

    for index, item in enumerate(record["findings"], 1):
        block = [
            Paragraph(
                f"{index}. {escape(item.get('title', 'Finding'))} — "
                f"{escape(item.get('risk', 'Informational'))}",
                styles["Heading3"]
            ),
            Paragraph(
                "<b>Module:</b> " + escape(item.get("module", "")),
                styles["BodyText"]
            ),
            Paragraph(
                escape(item.get("description", "")),
                styles["BodyText"]
            ),
            Paragraph(
                "<b>Evidence:</b> " + escape(item.get("evidence", "")),
                styles["Tiny"]
            ),
            Paragraph(
                "<b>Recommendation:</b> "
                + escape(item.get("recommendation", "")),
                styles["BodyText"]
            ),
            Spacer(1, 4 * mm)
        ]

        story.append(KeepTogether(block))

    story.append(Paragraph("4. Limitations", styles["Heading1"]))

    for note in data.get("limitations", []):
        story.append(
            Paragraph("• " + escape(note), styles["BodyText"])
        )

    story += [
        Paragraph("5. Conclusion", styles["Heading1"]),
        Paragraph(
            "This report summarizes a limited educational assessment. "
            "Manually validate findings and obtain authorization "
            "before any further security testing.",
            styles["BodyText"]
        )
    ]

    document = SimpleDocTemplate(
        path,
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    document.build(story)
    return path
