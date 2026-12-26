"""Explainable scam risk assessment & separate evidence quality evaluation engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RiskLevel(str, Enum):
    """Canonical risk classifications."""

    UNKNOWN = "UNKNOWN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


URL_FLAG_WEIGHTS: dict[str, int] = {
    "embedded_userinfo": 25,
    "ip_literal_host": 24,
    "punycode_hostname": 24,
    "brand_lookalike_mismatch": 22,
    "non_https_scheme": 14,
    "url_shortener": 12,
    "high_abuse_tld": 12,
    "sensitive_path_keywords": 10,
    "excessive_subdomains": 10,
    "hyphen_heavy_host": 8,
    "unusually_long_url": 6,
    "non_standard_port": 10,
}

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 24,
    "HIGH": 18,
    "MEDIUM": 10,
    "LOW": 4,
}


@dataclass(frozen=True)
class RiskAssessment:
    """Separates scam risk assessment from evidence sufficiency and source quality.

    ``score`` is an investigative assessment index (0-100), NOT a calibrated
    probability of fraud. Missing search results are never treated as proof of fraud,
    and HTTPS alone is never treated as proof of safety.
    """

    score: int | None
    level: RiskLevel
    verdict: str
    reasons: list[str] = field(default_factory=list)
    breakdown: list[dict[str, Any]] = field(default_factory=list)
    evidence_sufficiency: str = "INSUFFICIENT"  # INSUFFICIENT | LIMITED | MODERATE | STRONG
    source_quality: str = "NONE"  # NONE | LOW | MEDIUM | HIGH
    unverified_claims_count: int = 0
    conflicting_evidence_count: int = 0
    supporting_evidence_count: int = 0
    contributing_evidence_ids: list[str] = field(default_factory=list)


def _evaluate_evidence_quality(evidence_signals: list[dict[str, Any]]) -> tuple[str, str, int, int, list[str]]:
    if not evidence_signals:
        return "INSUFFICIENT", "NONE", 0, 0, []

    domains = {str(e.get("domain") or "").lower() for e in evidence_signals if e.get("domain")}
    providers = {str(e.get("provider") or "").lower() for e in evidence_signals if e.get("provider")}
    reliable_cats = {"official", "news", "scam_report"}
    reliable_count = sum(1 for e in evidence_signals if str(e.get("category") or "").lower() in reliable_cats)
    conflicting = sum(1 for e in evidence_signals if str(e.get("status") or "").lower() == "conflicting")
    supporting = sum(1 for e in evidence_signals if str(e.get("status") or "").lower() == "supporting")
    contributing = [
        str(e.get("id"))
        for e in evidence_signals
        if e.get("id") and str(e.get("status") or "").lower() in ("conflicting", "supporting")
    ]

    # Sufficiency based on independent domains & provider diversity
    if len(domains) >= 5 and len(providers) >= 2:
        sufficiency = "STRONG"
    elif len(domains) >= 3:
        sufficiency = "MODERATE"
    elif len(domains) >= 1:
        sufficiency = "LIMITED"
    else:
        sufficiency = "INSUFFICIENT"

    # Source quality based on reliability tiers
    if reliable_count >= 3:
        quality = "HIGH"
    elif reliable_count >= 1:
        quality = "MEDIUM"
    else:
        quality = "LOW"

    return sufficiency, quality, conflicting, supporting, contributing


class RiskEngine:
    """Combines URL structure, AI signals, evidence quality, and identity checks."""

    def evaluate(
        self,
        *,
        gemini_signals: dict[str, Any] | None = None,
        evidence_signals: list[dict[str, Any]] | None = None,
        url_findings: list[dict[str, Any]] | None = None,
        identity_signals: dict[str, Any] | None = None,
        claims: list[dict[str, Any]] | None = None,
    ) -> RiskAssessment:
        has_any_input = any(
            [bool(gemini_signals), bool(evidence_signals), bool(url_findings), bool(identity_signals)]
        )
        if not has_any_input:
            return RiskAssessment(
                score=None,
                level=RiskLevel.UNKNOWN,
                verdict="insufficient_evidence",
                reasons=["Insufficient evidence: no verified AI, URL, or web signals were available."],
                breakdown=[],
                evidence_sufficiency="INSUFFICIENT",
                source_quality="NONE",
            )

        ev_list = evidence_signals or []
        sufficiency, quality, conflicting, supporting, contributing = _evaluate_evidence_quality(ev_list)
        unverified_claims = sum(
            1
            for c in (claims or [])
            if isinstance(c, dict) and str(c.get("verification_status") or "unverified").lower() == "unverified"
        )

        breakdown: list[dict[str, Any]] = []
        reasons: list[str] = []

        # 1. URL structural signals (capped at 40)
        url_points = 0
        seen_flags: set[str] = set()
        for finding in url_findings or []:
            for flag in finding.get("structural_flags") or []:
                if flag in seen_flags:
                    continue
                seen_flags.add(flag)
                w = URL_FLAG_WEIGHTS.get(flag, 5)
                url_points += w
                reasons.append(f"URL structure flag: {flag.replace('_', ' ')} (+{w}).")
        url_points = min(url_points, 40)
        if url_findings:
            breakdown.append(
                {
                    "factor": "URL & Phishing Structure",
                    "points": url_points,
                    "max_points": 40,
                    "detail": f"{len(seen_flags)} flag(s) across {len(url_findings)} URL(s). Note: HTTPS alone does not prove safety.",
                }
            )

        # 2. AI behavioral signals (capped at 45)
        ai_points = 0
        if gemini_signals:
            warnings = gemini_signals.get("warning_signs") or []
            signals = gemini_signals.get("risk_signals") or []
            if warnings:
                for w in warnings[:6]:
                    ai_points += SEVERITY_WEIGHTS.get(str(w.get("severity") or "MEDIUM").upper(), 8)
                ai_points = min(ai_points, 45)
                reasons.append(f"Content analysis detected {len(warnings)} warning sign(s) (+{ai_points}).")
            elif signals:
                for s in signals[:6]:
                    ai_points += SEVERITY_WEIGHTS.get(str(s.get("severity") or "MEDIUM").upper(), 8)
                ai_points = min(ai_points, 45)
                reasons.append(f"Content analysis reported {len(signals)} qualitative signal(s) (+{ai_points}).")
            else:
                reasons.append("Content analysis reported no major warning signs (+0).")
            breakdown.append(
                {
                    "factor": "Content & Behavioral Signals (Gemini)",
                    "points": ai_points,
                    "max_points": 45,
                    "detail": f"Category: {gemini_signals.get('category', 'General / Suspicious')}.",
                }
            )

        # 3. Evidence balance (missing results add 0 points — never treated as proof of fraud!)
        ev_points = 0
        if ev_list:
            if conflicting > 0:
                add_pts = min(conflicting * 7, 20)
                ev_points += add_pts
                reasons.append(f"{conflicting} source(s) report scam/phishing warnings (+{add_pts}).")
            if supporting > 0:
                red_pts = min(supporting * 6, 12)
                ev_points -= red_pts
                reasons.append(f"{supporting} source(s) matched an official or expected domain (-{red_pts}).")
            breakdown.append(
                {
                    "factor": "Live Web Evidence Balance",
                    "points": ev_points,
                    "max_points": 20,
                    "detail": f"Sufficiency: {sufficiency} | Quality: {quality} | {conflicting} conflicting, {supporting} supporting.",
                }
            )
        else:
            reasons.append("No external web evidence returned (not treated as proof of fraud).")

        # 4. Identity mismatch cues (capped at 15)
        id_points = 0
        if identity_signals:
            conflicts = identity_signals.get("conflicting_information") or []
            if isinstance(conflicts, list) and len(conflicts) > 0:
                id_points = min(len(conflicts) * 8, 15)
                reasons.append(f"Impersonation check flagged {len(conflicts)} conflict(s) (+{id_points}).")
            breakdown.append(
                {
                    "factor": "Impersonation & Identity Check",
                    "points": id_points,
                    "max_points": 15,
                    "detail": f"Claimed entity: {identity_signals.get('claimed_identity') or 'None specified'}.",
                }
            )

        score = max(0, min(100, url_points + ai_points + ev_points + id_points))
        if score >= 75:
            level, verdict = RiskLevel.CRITICAL, "critical_risk"
        elif score >= 50:
            level, verdict = RiskLevel.HIGH, "high_risk"
        elif score >= 25:
            level, verdict = RiskLevel.MEDIUM, "suspicious_caution"
        else:
            level, verdict = RiskLevel.LOW, "low_observed_risk"

        return RiskAssessment(
            score=score,
            level=level,
            verdict=verdict,
            reasons=reasons or ["Calculated from available structural, AI, and web evidence signals."],
            breakdown=breakdown,
            evidence_sufficiency=sufficiency,
            source_quality=quality,
            unverified_claims_count=unverified_claims,
            conflicting_evidence_count=conflicting,
            supporting_evidence_count=supporting,
            contributing_evidence_ids=contributing,
        )
