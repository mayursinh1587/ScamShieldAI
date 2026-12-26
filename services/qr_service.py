"""QR Code Investigation Service (safe decoding via OpenCV + Pillow).

Security guarantees:
- Never opens decoded URLs, initiates payments, or executes decoded content.
- Explicitly notes that a QR code alone does not prove fraud.
"""

from __future__ import annotations

import io
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

from services.url_intelligence import UrlIntelligenceService


@dataclass(frozen=True)
class QrInspectionResult:
    """Structured result for a decoded QR code."""

    found: bool
    content_type: str = "none"  # url | payment_uri | contact | plain_text | none
    raw_content: str = ""
    parsed_details: dict[str, Any] = field(default_factory=dict)
    url_findings: list[dict[str, Any]] = field(default_factory=list)
    risk_notes: list[str] = field(default_factory=list)
    disclaimer: str = (
        "A QR code alone does not prove fraud. Always verify the destination or payee "
        "independently before opening links or approving payments."
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "found": self.found,
            "content_type": self.content_type,
            "raw_content": self.raw_content,
            "parsed_details": dict(self.parsed_details),
            "url_findings": list(self.url_findings),
            "risk_notes": list(self.risk_notes),
            "disclaimer": self.disclaimer,
        }


def classify_qr_content(payload: str) -> tuple[str, dict[str, Any], list[dict[str, Any]], list[str]]:
    """Safely classify decoded QR content without executing or fetching anything."""
    text = (payload or "").strip()
    lower = text.lower()
    url_svc = UrlIntelligenceService()
    notes: list[str] = []

    if lower.startswith("upi://"):
        parsed = urlparse(text)
        qs = parse_qs(parsed.query)
        details = {
            "scheme": "upi",
            "payee_address": (qs.get("pa") or [""])[0],
            "payee_name": (qs.get("pn") or [""])[0],
            "amount": (qs.get("am") or [""])[0] or None,
            "currency": (qs.get("cu") or ["INR"])[0],
            "note": (qs.get("tn") or [""])[0] or None,
        }
        notes.append("QR encodes a UPI payment request. Remember: scanning a QR code sends money; it never receives a refund.")
        if details.get("amount"):
            notes.append(f"Pre-filled payment amount detected: {details['currency']} {details['amount']}.")
        return "payment_uri", details, [], notes

    if lower.startswith(("bitcoin:", "ethereum:", "solana:")):
        scheme = lower.split(":", 1)[0]
        notes.append(f"QR encodes a {scheme.upper()} cryptocurrency payment URI (irreversible transfer).")
        return "payment_uri", {"scheme": scheme, "uri_preview": text[:160]}, [], notes

    if lower.startswith(("http://", "https://")):
        finding = url_svc.inspect_url(text)
        if finding.structural_flags:
            notes.extend(finding.risk_notes)
        else:
            notes.append("No syntactic URL flags detected. Verify domain ownership before visiting.")
        return "url", {"host": finding.host, "scheme": finding.scheme}, [finding.to_dict()], notes

    if lower.startswith(("begin:vcard", "mecard:", "mailto:", "tel:")):
        return "contact", {"format": text.split(":", 1)[0].upper(), "preview": text[:300]}, [], [
            "QR contains contact or dialer information. Verify identity independently before contacting."
        ]

    # Plain text (may still contain embedded URLs)
    embedded_urls = url_svc.extract_urls(text)
    findings = [f.to_dict() for f in url_svc.inspect_many(embedded_urls)]
    if findings:
        notes.append(f"Plain text contains {len(findings)} embedded URL(s). Inspect carefully before opening.")
    return "plain_text", {"length": len(text)}, findings, notes


def decode_qr_image(image_bytes: bytes) -> QrInspectionResult:
    """Decode a QR code from validated image bytes using OpenCV."""
    import cv2
    import numpy as np
    from PIL import Image

    try:
        Image.MAX_IMAGE_PIXELS = 36_000_000
        with Image.open(io.BytesIO(image_bytes)) as pil_img:
            rgb = pil_img.convert("RGB")
            if max(rgb.size) > 1600:
                rgb.thumbnail((1600, 1600))
            arr = np.array(rgb)
    except Exception:
        return QrInspectionResult(found=False, risk_notes=["Could not read image data for QR decoding."])

    bgr = cv2.cvtColor(arr, cv2.COLOR_RGB2BGR)
    detector = cv2.QRCodeDetector()
    decoded_text, _points, _straight = detector.detectAndDecode(bgr)
    if not decoded_text:
        # Retry with grayscale & adaptive scaling for small/low-contrast screenshots
        gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
        decoded_text, _points, _straight = detector.detectAndDecode(gray)

    if not decoded_text or not decoded_text.strip():
        return QrInspectionResult(found=False, risk_notes=["No readable QR code was detected in this image."])

    cleaned_text = "".join(ch for ch in decoded_text.strip() if ch >= " " or ch in "\n\t")[:2000]
    ctype, details, url_findings, notes = classify_qr_content(cleaned_text)
    return QrInspectionResult(
        found=True,
        content_type=ctype,
        raw_content=cleaned_text,
        parsed_details=details,
        url_findings=url_findings,
        risk_notes=notes,
    )
