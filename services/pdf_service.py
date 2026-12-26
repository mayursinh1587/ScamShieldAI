"""Downloadable PDF investigation report generator powered by ReportLab."""

from __future__ import annotations

import io
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from xml.sax.saxutils import escape


def _safe(text: Any) -> str:
    return escape(str(text or "")).replace("\n", "<br/>")


def generate_investigation_pdf(report: dict[str, Any]) -> bytes:
    """Render an investigation report dictionary into clean PDF bytes."""
    buf = io.BytesIO()
    safe_title_id = "".join(ch for ch in str(report.get("id", "")) if ch.isalnum() or ch in "-_")[:64]
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=1.8 * cm,
        bottomMargin=1.8 * cm,
        title=f"ScamShield AI Report - {safe_title_id}",
        author="ScamShield AI (Team SwagBoys)",
    )

    styles = getSampleStyleSheet()
    emerald = colors.HexColor("#10B981")
    dark = colors.HexColor("#18181B")
    muted = colors.HexColor("#52525B")
    border = colors.HexColor("#D4D4D8")

    title_style = ParagraphStyle("SSTitle", parent=styles["Heading1"], fontSize=18, textColor=dark, spaceAfter=4)
    sub_style = ParagraphStyle("SSSub", parent=styles["Normal"], fontSize=9, textColor=muted, spaceAfter=12)
    h2_style = ParagraphStyle("SSH2", parent=styles["Heading2"], fontSize=12, textColor=dark, spaceBefore=12, spaceAfter=6)
    body_style = ParagraphStyle("SSBody", parent=styles["Normal"], fontSize=9.5, leading=13, textColor=colors.HexColor("#27272A"), spaceAfter=4)
    mono_style = ParagraphStyle("SSMono", parent=styles["Normal"], fontName="Courier", fontSize=8.5, leading=11, textColor=dark)

    story: list[Any] = []
    story.append(Paragraph("ScamShield AI — Investigation Report", title_style))
    story.append(
        Paragraph(
            f"Investigate Before You Trust. &middot; Report ID: {_safe(report.get('id'))} "
            f"&middot; Generated: {_safe(report.get('timestamp'))} &middot; Team SwagBoys (Hack the Flame 2.0)",
            sub_style,
        )
    )

    risk = report.get("risk") or {}
    score = risk.get("score")
    score_str = f"{score}/100" if score is not None else "Inconclusive"
    meta_rows = [
        ["Category", _safe(report.get("category")), "Status", _safe(str(report.get("status", "")).upper())],
        ["Risk Level", _safe(risk.get("level", "UNKNOWN")), "Risk Score", score_str],
    ]
    meta_table = Table(meta_rows, colWidths=[3.0 * cm, 5.7 * cm, 3.0 * cm, 5.7 * cm])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F4F4F5")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#F4F4F5")),
                ("TEXTCOLOR", (0, 0), (-1, -1), dark),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, border),
                ("PADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_table)
    story.append(Spacer(1, 10))

    story.append(Paragraph("Summary &amp; Risk Assessment", h2_style))
    story.append(Paragraph(_safe(report.get("summary") or "No summary available."), body_style))
    story.append(
        Paragraph(
            "<i>Disclaimer: This risk score is an investigative assessment based on available signals and is not a calibrated probability of fraud.</i>",
            sub_style,
        )
    )

    breakdown = risk.get("breakdown") or []
    if breakdown:
        rows = [["Factor", "Points", "Detail"]]
        for b in breakdown:
            rows.append([_safe(b.get("factor")), _safe(f"{b.get('points', 0)}/{b.get('max_points', '')}"), _safe(b.get("detail"))])
        t = Table(rows, colWidths=[5.4 * cm, 2.4 * cm, 9.6 * cm])
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), emerald),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, border),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(t)

    warnings = report.get("warning_signs") or []
    if warnings:
        story.append(Paragraph("Detected Warning Signs", h2_style))
        for w in warnings:
            if isinstance(w, dict):
                story.append(Paragraph(f"&bull; <b>[{_safe(w.get('severity'))}] {_safe(w.get('title'))}</b>: {_safe(w.get('explanation') or w.get('observation'))}", body_style))
            else:
                story.append(Paragraph(f"&bull; {_safe(w)}", body_style))

    claims = report.get("claims") or []
    if claims:
        story.append(Paragraph("Extracted Claims", h2_style))
        for c in claims:
            if isinstance(c, dict):
                line = f"&bull; <b>{_safe(c.get('organization') or 'Claim')}</b> ({_safe(c.get('verification_status') or 'unverified')}): {_safe(c.get('offer_or_request') or '')}"
                if c.get("payment_demand"):
                    line += f" | Payment demand: {_safe(c.get('payment_demand'))}"
                story.append(Paragraph(line, body_style))

    identity = report.get("identity_verification") or {}
    if identity and any(identity.values()):
        story.append(Paragraph("Identity &amp; Company Verification", h2_style))
        story.append(Paragraph(f"<b>Claimed identity:</b> {_safe(identity.get('claimed_identity') or 'None')}", body_style))
        if identity.get("official_info"):
            story.append(Paragraph(f"<b>Official info found:</b> {_safe(identity.get('official_info'))}", body_style))
        if identity.get("conflicting_information"):
            story.append(Paragraph(f"<b>Conflicts:</b> {_safe('; '.join(identity['conflicting_information']))}", body_style))

    url_findings = report.get("url_findings") or []
    if url_findings:
        story.append(Paragraph("URL Intelligence (Non-clickable Plain Text)", h2_style))
        for u in url_findings:
            flags = ", ".join(u.get("structural_flags") or []) or "None"
            story.append(Paragraph(_safe(u.get("url")), mono_style))
            story.append(Paragraph(f"Host: {_safe(u.get('host'))} | HTTPS: {_safe(u.get('is_https'))} | Flags: {_safe(flags)}", body_style))

    evidence = report.get("evidence") or []
    if evidence:
        story.append(Paragraph("Live Evidence Citations", h2_style))
        for ev in evidence:
            story.append(
                Paragraph(
                    f"&bull; <b>[{_safe(ev.get('id'))}] {_safe(ev.get('title'))}</b> "
                    f"({_safe(ev.get('provider'))}, {_safe(ev.get('status'))}) — {_safe(ev.get('url'))}",
                    body_style,
                )
            )
            if ev.get("snippet"):
                story.append(Paragraph(_safe(ev.get("snippet")[:300]), sub_style))

    recs = report.get("recommendations") or []
    if recs:
        story.append(Paragraph("Recommended Safety Actions", h2_style))
        for r in recs:
            story.append(Paragraph(f"&bull; {_safe(r)}", body_style))

    limits = report.get("limitations") or []
    if limits:
        story.append(Paragraph("Limitations &amp; Uncertainties", h2_style))
        for lim in limits:
            story.append(Paragraph(f"&bull; {_safe(lim)}", body_style))

    doc.build(story)
    return buf.getvalue()
