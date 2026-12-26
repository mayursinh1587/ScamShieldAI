"""Privacy Protection Engine — detects and redacts sensitive secrets before external AI calls."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    (
        "password_secret",
        re.compile(r"(?i)\b(password|passwd|pwd|pin|mpin|cvv|cvc)\s*[:=\-]\s*([^\s,;]{3,})"),
        r"\1: [REDACTED-SECRET]",
    ),
    (
        "otp_code",
        re.compile(r"(?i)\b(\d{4,8})(?=\s*(?:is your|is the)?\s*(?:otp|one[- ]time|verification code|security code|passcode))"),
        "[REDACTED-OTP]",
    ),
    (
        "otp_labeled",
        re.compile(r"(?i)\b(otp|passcode|verification code)\s*(?:is|:|=|-)\s*(\d{4,8})\b"),
        r"\1: [REDACTED-OTP]",
    ),
    (
        "pan_number",
        re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        "[REDACTED-GOV-ID]",
    ),
    (
        "aadhaar_like",
        re.compile(r"\b\d{4}[\s\-]\d{4}[\s\-]\d{4}\b"),
        "[REDACTED-GOV-ID]",
    ),
    (
        "card_number",
        re.compile(r"\b\d(?:[ -]?\d){12,15}\b"),
        "[REDACTED-CARD]",
    ),
    (
        "bank_ifsc",
        re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"),
        "[REDACTED-IFSC]",
    ),
    (
        "bank_account",
        re.compile(r"(?i)\b(a/c|acct|account(?:\s+no\.?|\s+number)?)\s*[:=\-#]?\s*(\d{9,18})\b"),
        r"\1 [REDACTED-ACCOUNT]",
    ),
    (
        "email_address",
        re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED-EMAIL]",
    ),
    (
        "upi_id",
        re.compile(r"\b[a-zA-Z0-9.\-_]{3,64}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl|fbl|jupiteraxis)\b", re.IGNORECASE),
        "[REDACTED-UPI]",
    ),
    (
        "phone_number",
        re.compile(r"(?<!\d)(?:\+91[\s\-]?|0)?[6-9]\d{4}[\s\-]?\d{5}(?!\d)|\+\d{1,3}[\s\-]\d{6,14}"),
        "[REDACTED-PHONE]",
    ),
]

SENSITIVE_QUERY_KEYS = {
    "token",
    "access_token",
    "auth",
    "authorization",
    "key",
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "pwd",
    "otp",
    "session",
    "sessionid",
    "sid",
    "code",
    "signature",
    "sig",
}


@dataclass(frozen=True)
class RedactionResult:
    """Result of privacy redaction applied before external provider transmission."""

    redacted_text: str
    sanitized_url: str | None
    counts: dict[str, int] = field(default_factory=dict)
    total_redactions: int = 0
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "redacted_text": self.redacted_text,
            "sanitized_url": self.sanitized_url,
            "counts": dict(self.counts),
            "total_redactions": self.total_redactions,
            "warnings": list(self.warnings),
        }


def sanitize_url_secrets(url: str | None) -> tuple[str | None, int]:
    """Strip embedded userinfo passwords and sensitive query parameters from a URL."""
    if not url or not url.strip():
        return None, 0
    raw = url.strip()
    try:
        parsed = urlparse(raw)
    except Exception:
        return raw, 0

    redacted = 0
    netloc = parsed.netloc
    if parsed.username or parsed.password:
        host = parsed.hostname or ""
        if parsed.port:
            host = f"{host}:{parsed.port}"
        netloc = f"[REDACTED-CREDS]@{host}"
        redacted += 1

    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        new_pairs = []
        for k, v in pairs:
            if k.lower() in SENSITIVE_QUERY_KEYS and v:
                new_pairs.append((k, "[REDACTED]"))
                redacted += 1
            else:
                new_pairs.append((k, v))
        query = urlencode(new_pairs)

    return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, query, parsed.fragment)), redacted


def redact_sensitive_content(
    text: str,
    *,
    url: str | None = None,
    has_image: bool = False,
) -> RedactionResult:
    """Detect and redact sensitive personal/auth data prior to external AI/search requests."""
    cleaned = text or ""
    counts: dict[str, int] = {}

    for label, pattern, replacement in PATTERNS:
        cleaned, n = pattern.subn(replacement, cleaned)
        if n > 0:
            counts[label] = counts.get(label, 0) + n

    sanitized_url, url_redacted = sanitize_url_secrets(url)
    if url_redacted > 0:
        counts["url_secret"] = url_redacted

    # Redact secrets inside inline URLs inside the text as well
    def _clean_inline_url(match: re.Match[str]) -> str:
        s, n = sanitize_url_secrets(match.group(0))
        if n > 0:
            counts["url_secret"] = counts.get("url_secret", 0) + n
        return s or match.group(0)

    cleaned = re.sub(r"https?://[^\s<>'\"()\[\]{}]+", _clean_inline_url, cleaned, flags=re.IGNORECASE)

    warnings: list[str] = []
    total = sum(counts.values())
    if total > 0:
        warnings.append(
            f"Redacted {total} sensitive item(s) before external AI/search processing."
        )
    if has_image:
        warnings.append(
            "Uploaded screenshots may contain visible personal information. Blur OTPs, numbers, or IDs before uploading."
        )

    return RedactionResult(
        redacted_text=cleaned,
        sanitized_url=sanitized_url,
        counts=counts,
        total_redactions=total,
        warnings=warnings,
    )
