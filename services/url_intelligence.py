"""Deterministic static URL extraction and phishing structure intelligence.

Security guarantee: This module performs ZERO outbound HTTP requests to
submitted or extracted suspicious URLs. It evaluates syntactic properties only.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

URL_PATTERN = re.compile(r"https?://[^\s<>'\"()\[\]{}]+", re.IGNORECASE)

SHORTENER_HOSTS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
}

HIGH_ABUSE_TLDS = {
    ".xyz",
    ".top",
    ".click",
    ".zip",
    ".mov",
    ".gq",
    ".tk",
    ".ml",
    ".cf",
    ".ga",
    ".work",
    ".support",
    ".buzz",
    ".rest",
    ".quest",
}

SENSITIVE_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "verification",
    "kyc",
    "update",
    "secure",
    "account",
    "password",
    "otp",
    "upi",
    "refund",
    "wallet",
    "claim",
    "bonus",
    "reward",
    "job",
    "pay",
)

FLAG_DESCRIPTIONS = {
    "non_https_scheme": "Uses unencrypted HTTP instead of HTTPS.",
    "embedded_userinfo": "Contains '@' userinfo syntax that can disguise the real destination host.",
    "punycode_hostname": "Uses punycode (xn--) internationalized labels that can impersonate lookalike brands.",
    "ip_literal_host": "Uses a raw IP address instead of a registered organization domain.",
    "unusually_long_url": "URL exceeds 120 characters, sometimes used to obscure the real host or payload.",
    "url_shortener": "Uses a URL shortening service that hides the final destination.",
    "excessive_subdomains": "Contains 4 or more hostname labels (deep subdomain chaining).",
    "hyphen_heavy_host": "Contains 3 or more hyphens in the hostname, common in lookalike domains.",
    "high_abuse_tld": "Uses a top-level domain frequently abused in disposable campaigns (context only).",
    "sensitive_path_keywords": "Host or path contains authentication/payment urgency keywords.",
    "non_standard_port": "Specifies a non-standard network port.",
    "brand_lookalike_mismatch": "Host includes a claimed brand name without matching an exact root domain pattern.",
}


@dataclass(frozen=True)
class UrlFinding:
    """Deterministic structural observations for a single URL."""

    url: str
    scheme: str
    host: str
    is_https: bool
    structural_flags: list[str] = field(default_factory=list)
    path: str = ""
    subdomain_depth: int = 0
    risk_notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "scheme": self.scheme,
            "host": self.host,
            "path": self.path,
            "is_https": self.is_https,
            "subdomain_depth": self.subdomain_depth,
            "structural_flags": list(self.structural_flags),
            "risk_notes": list(self.risk_notes),
        }


class UrlIntelligenceService:
    """Extracts and inspects URLs safely without making outbound network calls."""

    def extract_urls(self, text: str) -> list[str]:
        """Extract unique HTTP/HTTPS URLs from free-form text in order."""
        seen: set[str] = set()
        results: list[str] = []
        for match in URL_PATTERN.findall(text or ""):
            cleaned = match.rstrip(".,;:!?\"'")
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                results.append(cleaned)
        return results

    def inspect_url(self, url: str, *, claimed_brand: str | None = None) -> UrlFinding:
        """Inspect a URL's syntactic structure without connecting to it."""
        raw = (url or "").strip()[:2048]
        flags: list[str] = []
        try:
            parsed = urlparse(raw)
            scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").lower()
            path = parsed.path or ""
            port = parsed.port
            username = parsed.username
            password = parsed.password
        except ValueError:
            return UrlFinding(
                url=raw[:300],
                scheme="invalid",
                host="",
                is_https=False,
                structural_flags=["non_https_scheme", "malformed_url"],
                path="",
                subdomain_depth=0,
                risk_notes=["URL is syntactically malformed and could not be safely parsed."],
            )

        if scheme != "https":
            flags.append("non_https_scheme")
        if username or password:
            flags.append("embedded_userinfo")
        if host.startswith("xn--") or ".xn--" in host:
            flags.append("punycode_hostname")

        is_ip = False
        if host:
            try:
                ipaddress.ip_address(host)
                flags.append("ip_literal_host")
                is_ip = True
            except ValueError:
                pass

        if len(raw) > 120:
            flags.append("unusually_long_url")

        if host in SHORTENER_HOSTS:
            flags.append("url_shortener")

        labels = [p for p in host.split(".") if p]
        subdomain_depth = max(0, len(labels) - 2) if not is_ip else 0
        if not is_ip and len(labels) >= 4:
            flags.append("excessive_subdomains")

        if not is_ip and host.count("-") >= 3:
            flags.append("hyphen_heavy_host")

        if not is_ip and any(host.endswith(tld) for tld in HIGH_ABUSE_TLDS):
            flags.append("high_abuse_tld")

        if port is not None and port not in (80, 443):
            flags.append("non_standard_port")

        lower_host_path = f"{host}{path}".lower()
        if any(f"/{kw}" in lower_host_path or f"-{kw}" in host or f"{kw}." in host for kw in SENSITIVE_KEYWORDS):
            flags.append("sensitive_path_keywords")

        if claimed_brand and not is_ip and host:
            brand_token = re.sub(r"[^a-z0-9]", "", claimed_brand.lower())
            if len(brand_token) >= 4 and brand_token in host:
                registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host
                if not registrable.startswith(brand_token + "."):
                    flags.append("brand_lookalike_mismatch")

        notes = [FLAG_DESCRIPTIONS[f] for f in flags if f in FLAG_DESCRIPTIONS]

        return UrlFinding(
            url=raw,
            scheme=scheme,
            host=host,
            is_https=scheme == "https",
            structural_flags=flags,
            path=path[:180],
            subdomain_depth=subdomain_depth,
            risk_notes=notes,
        )

    def inspect_many(self, urls: list[str], *, claimed_brand: str | None = None) -> list[UrlFinding]:
        """Inspect multiple URLs deterministically."""
        return [self.inspect_url(url, claimed_brand=claimed_brand) for url in urls]
