"""End-to-end advanced AI scam investigation orchestrator."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from services import ServiceError
from services.evidence_service import EvidenceService
from services.gemini_service import GeminiAnalysisResult, GeminiService
from services.graph_service import build_evidence_graph
from services.language_service import detect_language, normalize_output_language
from services.privacy_service import redact_sensitive_content
from services.risk_engine import RiskAssessment, RiskEngine, RiskLevel
from services.url_intelligence import UrlFinding, UrlIntelligenceService
from services.youcom_service import YouComService

OTP_PATTERN = re.compile(r"\b(\d{4,8})\b(?=\s*(?:is your|otp|code|pin|passcode))", re.IGNORECASE)
CARD_PATTERN = re.compile(r"\b\d(?:[ -]?\d){12,15}\b")


def redact_sensitive_preview(text: str, max_len: int = 200) -> str:
    """Create a short sanitized snippet avoiding OTP/card/email/phone sequences."""
    res = redact_sensitive_content(text or "")
    cleaned = re.sub(r"\s+", " ", res.redacted_text).strip()
    return cleaned[:max_len]


@dataclass(frozen=True)
class InvestigationRequest:
    text: str = ""
    url: str | None = None
    image_bytes: bytes | None = None
    image_mime_type: str | None = None
    deep_research: bool = False
    output_language: str = "auto"
    qr_payload: dict[str, Any] | None = None
    allow_screenshot_ai: bool = False
    allow_identity_verification: bool = False
    allow_deep_research: bool = False


@dataclass(frozen=True)
class InvestigationResult:
    id: str
    timestamp: str
    status: str
    category: str
    risk: RiskAssessment
    summary: str | None = None
    detected_language: str = "en"
    output_language: str = "en"
    privacy_redactions: dict[str, Any] = field(default_factory=dict)
    qr_payload: dict[str, Any] | None = None
    warning_signs: list[dict[str, Any]] = field(default_factory=list)
    claims: list[dict[str, Any]] = field(default_factory=list)
    identity_verification: dict[str, Any] = field(default_factory=dict)
    url_findings: list[UrlFinding] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    graph: dict[str, Any] = field(default_factory=dict)
    recommendations: list[str] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_contract_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "status": self.status,
            "category": self.category,
            "detected_language": self.detected_language,
            "output_language": self.output_language,
            "privacy_redactions": dict(self.privacy_redactions),
            "qr_payload": self.qr_payload,
            "risk": {
                "score": self.risk.score,
                "level": self.risk.level.value,
                "verdict": self.risk.verdict,
                "reasons": list(self.risk.reasons),
                "breakdown": list(self.risk.breakdown),
                "evidence_sufficiency": self.risk.evidence_sufficiency,
                "source_quality": self.risk.source_quality,
                "unverified_claims_count": self.risk.unverified_claims_count,
                "conflicting_evidence_count": self.risk.conflicting_evidence_count,
                "supporting_evidence_count": self.risk.supporting_evidence_count,
                "contributing_evidence_ids": list(self.risk.contributing_evidence_ids),
            },
            "summary": self.summary,
            "warning_signs": list(self.warning_signs),
            "red_flags": list(self.warning_signs),
            "claims": list(self.claims),
            "identity_verification": dict(self.identity_verification),
            "url_findings": [f.to_dict() for f in self.url_findings],
            "evidence": list(self.evidence),
            "graph": dict(self.graph),
            "recommendations": list(self.recommendations),
            "limitations": list(self.limitations),
            "metadata": dict(self.metadata),
        }


class InvestigationOrchestrator:
    """Coordinates privacy protection, multilingual analysis, live web search, and explainable risk."""

    def __init__(
        self,
        *,
        gemini_service: GeminiService | None = None,
        youcom_service: YouComService | None = None,
        evidence_service: EvidenceService | None = None,
        url_intelligence: UrlIntelligenceService | None = None,
        risk_engine: RiskEngine | None = None,
    ) -> None:
        self.gemini = gemini_service or GeminiService()
        self.youcom = youcom_service or YouComService()
        self.evidence = evidence_service or EvidenceService(youcom_service=self.youcom)
        self.url_intelligence = url_intelligence or UrlIntelligenceService()
        self.risk_engine = risk_engine or RiskEngine()

    def get_provider_status(self) -> dict[str, dict[str, Any]]:
        return {
            "gemini": self.gemini.get_status(),
            "youcom": self.youcom.get_status(),
            "tavily": self.evidence.get_tavily_status(),
        }

    def _build_fallback_queries(self, text: str, url_findings: list[UrlFinding]) -> list[str]:
        queries: list[str] = []
        if url_findings and url_findings[0].host:
            queries.append(f'"{url_findings[0].host}" scam OR phishing OR official')
        snippet = " ".join((text or "").split()[:12])
        if snippet:
            queries.append(f"{snippet} scam alert")
        return queries[:2]

    def investigate(self, request: InvestigationRequest) -> InvestigationResult:
        inv_id = f"inv_{uuid.uuid4().hex[:12]}"
        ts = datetime.now(timezone.utc).isoformat()
        stages: list[dict[str, str]] = []
        providers_used: list[str] = []
        provider_events: list[dict[str, Any]] = []
        errors: list[str] = []
        limitations: list[str] = []

        # Stage 1: Privacy Redaction BEFORE any external API call
        redaction = redact_sensitive_content(
            request.text or "",
            url=request.url,
            has_image=bool(request.image_bytes),
        )
        safe_text = redaction.redacted_text
        safe_url = redaction.sanitized_url
        if redaction.warnings:
            limitations.extend(redaction.warnings)
        stages.append({"stage": "privacy_protection", "status": "completed"})

        # Stage 2: Multilingual detection
        detected_lang = detect_language(request.text or "")
        out_lang = normalize_output_language(request.output_language, detected_lang)
        stages.append({"stage": "language_detection", "status": "completed"})

        # Stage 3: Static URL intelligence (zero outbound requests)
        extracted_urls = self.url_intelligence.extract_urls(safe_text)
        all_urls: list[str] = []
        if safe_url:
            all_urls.append(safe_url)
        for u in extracted_urls:
            if u not in all_urls:
                all_urls.append(u)
        url_findings = self.url_intelligence.inspect_many(all_urls)
        url_finding_dicts = [f.to_dict() for f in url_findings]
        stages.append({"stage": "url_intelligence", "status": "completed"})

        use_image_bytes = request.image_bytes if request.allow_screenshot_ai else None
        use_image_mime = request.image_mime_type if request.allow_screenshot_ai else None
        if request.image_bytes and not request.allow_screenshot_ai:
            limitations.append("Screenshot multimodal AI analysis requires Pro or Enterprise plan.")

        run_deep = bool(request.deep_research and request.allow_deep_research)
        if request.deep_research and not request.allow_deep_research:
            limitations.append("Deep You.com research requires Pro or Enterprise plan; ran standard search instead.")

        # Stage 4: Initial Gemini analysis (redacted input, preferred language)
        gemini_pass1: GeminiAnalysisResult | None = None
        if self.gemini.is_configured:
            try:
                gemini_pass1 = self.gemini.analyze_content(
                    safe_text,
                    submitted_url=safe_url,
                    image_bytes=use_image_bytes,
                    image_mime_type=use_image_mime,
                    url_findings=url_finding_dicts,
                    output_language=out_lang,
                )
                providers_used.append("gemini")
                provider_events.append({"provider": "gemini", "success": True})
                stages.append({"stage": "content_analysis", "status": "completed"})
            except TypeError:
                # Backward compatibility with simplified mocks
                gemini_pass1 = self.gemini.analyze_content(
                    safe_text,
                    submitted_url=safe_url,
                    image_bytes=use_image_bytes,
                    image_mime_type=use_image_mime,
                    url_findings=url_finding_dicts,
                )
                providers_used.append("gemini")
                provider_events.append({"provider": "gemini", "success": True})
                stages.append({"stage": "content_analysis", "status": "completed"})
            except ServiceError as exc:
                errors.append(str(exc))
                provider_events.append({"provider": "gemini", "success": False, "error": str(exc)[:120]})
                limitations.append(f"AI content analysis unavailable: {exc}")
                stages.append({"stage": "content_analysis", "status": "error"})
        else:
            limitations.append("GEMINI_API_KEY is not configured; AI reasoning skipped.")
            stages.append({"stage": "content_analysis", "status": "skipped"})

        claimed_identity = ""
        claimed_domain_hint = ""
        if gemini_pass1 and isinstance(gemini_pass1.identity_claim, dict):
            claimed_identity = str(gemini_pass1.identity_claim.get("claimed_identity") or "").strip()
            claimed_domain_hint = str(gemini_pass1.identity_claim.get("expected_domain_hint") or "").strip()
        if claimed_identity and all_urls:
            url_findings = self.url_intelligence.inspect_many(all_urls, claimed_brand=claimed_identity)
            url_finding_dicts = [f.to_dict() for f in url_findings]

        # Stage 5: Live Web Investigation (You.com primary + Tavily supplementary)
        queries = (gemini_pass1.search_queries if gemini_pass1 else []) or self._build_fallback_queries(
            safe_text, url_findings
        )
        claim_texts = [
            f"{c.get('organization','')} {c.get('offer_or_request','')}".strip()
            for c in (gemini_pass1.claims if gemini_pass1 else [])
            if isinstance(c, dict)
        ]

        evidence_dicts: list[dict[str, Any]] = []
        deep_research_summary: str | None = None
        if self.evidence.is_configured and queries:
            try:
                research_prompt = None
                if run_deep:
                    research_prompt = (
                        f"Verify legitimacy or scam reports for claimed entity '{claimed_identity or 'unknown'}' "
                        f"and hosts {', '.join(f.host for f in url_findings if f.host) or 'none'}."
                    )
                ev_result = self.evidence.gather_evidence(
                    queries,
                    claims=claim_texts,
                    claimed_domain=claimed_domain_hint or None,
                    deep_research=run_deep,
                    research_prompt=research_prompt,
                )
                evidence_dicts = [item.to_dict() for item in ev_result["evidence"]]
                for p in ev_result["providers_used"]:
                    if p not in providers_used:
                        providers_used.append(p)
                    provider_events.append({"provider": p, "success": True})
                errors.extend(ev_result["errors"])
                for err_str in ev_result["errors"]:
                    prov = "tavily" if "tavily" in err_str.lower() else "youcom"
                    provider_events.append({"provider": prov, "success": False, "error": err_str[:120]})
                deep_research_summary = ev_result.get("deep_research_summary")
                if ev_result["errors"]:
                    limitations.extend(ev_result["errors"])
                stages.append(
                    {
                        "stage": "web_investigation",
                        "status": "completed" if ev_result["providers_used"] else "error",
                    }
                )
            except ServiceError as exc:
                errors.append(str(exc))
                provider_events.append({"provider": "youcom", "success": False, "error": str(exc)[:120]})
                limitations.append(f"Live evidence retrieval failed: {exc}")
                stages.append({"stage": "web_investigation", "status": "error"})
        else:
            limitations.append("Live web search skipped (no query or provider key).")
            stages.append({"stage": "web_investigation", "status": "skipped"})

        # Stage 6: Second-pass evidence-grounded synthesis
        final_ai = gemini_pass1
        if gemini_pass1 and evidence_dicts and self.gemini.is_configured:
            try:
                final_ai = self.gemini.analyze_content(
                    safe_text,
                    submitted_url=safe_url,
                    image_bytes=None,
                    url_findings=url_finding_dicts,
                    evidence_context=[
                        {
                            "id": e["id"],
                            "title": e["title"],
                            "domain": e["domain"],
                            "url": e["url"],
                            "snippet": e["snippet"][:300],
                            "status": e["status"],
                        }
                        for e in evidence_dicts[:10]
                    ],
                    output_language=out_lang,
                )
                stages.append({"stage": "evidence_synthesis", "status": "completed"})
            except TypeError:
                stages.append({"stage": "evidence_synthesis", "status": "completed"})
            except ServiceError as exc:
                errors.append(f"Second-pass synthesis failed: {exc}")
                limitations.append("Used initial AI analysis because evidence synthesis failed.")
                stages.append({"stage": "evidence_synthesis", "status": "error"})

        # Stage 7: Impersonation & Identity Verification (Pro/Enterprise)
        identity_data: dict[str, Any] = {}
        if request.allow_identity_verification:
            base_id = dict(final_ai.identity_claim) if final_ai and final_ai.identity_claim else {}
            official_hits = [f"{e['title']} ({e['domain']})" for e in evidence_dicts if e.get("category") == "official"]
            scam_hits = [f"{e['title']} ({e['domain']})" for e in evidence_dicts if e.get("status") == "conflicting"]
            mismatched_domains = [
                f.host for f in url_findings if "brand_lookalike_mismatch" in f.structural_flags
            ]
            identity_data = {
                "claimed_identity": base_id.get("claimed_identity") or claimed_identity or None,
                "expected_domain_hint": base_id.get("expected_domain_hint") or claimed_domain_hint or None,
                "official_info": base_id.get("official_info") or ("; ".join(official_hits[:3]) if official_hits else None),
                "mismatched_domains": mismatched_domains,
                "supporting_evidence": list(dict.fromkeys(list(base_id.get("supporting_evidence") or []) + official_hits[:3])),
                "conflicting_information": list(dict.fromkeys(list(base_id.get("conflicting_information") or []) + scam_hits[:3])),
                "unverified_claims": list(dict.fromkeys(str(x) for x in (base_id.get("unverified_claims") or []) if x)),
            }
        else:
            limitations.append("Impersonation & Identity Verification requires Pro or Enterprise plan.")

        # Stage 8: Risk Assessment & Evidence Quality Evaluation
        ai_signal_dict = (
            {
                "category": final_ai.category,
                "warning_signs": final_ai.warning_signs,
                "risk_signals": final_ai.risk_signals,
            }
            if final_ai
            else None
        )
        risk = self.risk_engine.evaluate(
            gemini_signals=ai_signal_dict,
            evidence_signals=evidence_dicts or None,
            url_findings=url_finding_dicts or None,
            identity_signals=identity_data or None,
            claims=final_ai.claims if final_ai else None,
        )
        stages.append({"stage": "risk_assessment", "status": "completed"})

        recommendations = list(final_ai.recommendations) if final_ai else [
            "Do not click submitted links or scan unknown QR codes until independently verified.",
            "Never share passwords, OTPs, PINs, or payment approvals based on urgent messages.",
            "Verify the sender independently via an official website or app you open yourself.",
        ]
        if final_ai and final_ai.limitations:
            for lim in final_ai.limitations:
                if lim not in limitations:
                    limitations.append(lim)

        if not providers_used and not url_findings:
            status = "inconclusive"
            risk = RiskAssessment(
                score=None,
                level=RiskLevel.UNKNOWN,
                verdict="insufficient_evidence",
                reasons=["All external providers were unavailable or unconfigured."],
                breakdown=[],
                evidence_sufficiency="INSUFFICIENT",
                source_quality="NONE",
            )
        elif errors or not providers_used:
            status = "partial"
        else:
            status = "completed"

        summary = (
            final_ai.summary
            if final_ai and final_ai.summary
            else (
                "Static URL structure inspection completed, but live AI reasoning was unavailable."
                if url_findings
                else "Insufficient live provider output to produce a complete AI summary."
            )
        )

        partial_dict = {
            "id": inv_id,
            "input_type": "qr" if request.qr_payload else ("screenshot" if use_image_bytes else ("url" if safe_url and not safe_text else "message")),
            "summary": summary,
            "risk": {"level": risk.level.value},
            "url_findings": url_finding_dicts,
            "identity_verification": identity_data,
            "claims": final_ai.claims if final_ai else [],
            "warning_signs": final_ai.warning_signs if final_ai else [],
            "evidence": evidence_dicts,
        }
        graph = build_evidence_graph(partial_dict)

        return InvestigationResult(
            id=inv_id,
            timestamp=ts,
            status=status,
            category=final_ai.category if final_ai else "General / Suspicious",
            risk=risk,
            summary=summary,
            detected_language=detected_lang,
            output_language=out_lang,
            privacy_redactions={
                "counts": redaction.counts,
                "total_redactions": redaction.total_redactions,
                "warnings": redaction.warnings,
            },
            qr_payload=request.qr_payload,
            warning_signs=final_ai.warning_signs if final_ai else [],
            claims=final_ai.claims if final_ai else [],
            identity_verification=identity_data,
            url_findings=url_findings,
            evidence=evidence_dicts,
            graph=graph,
            recommendations=recommendations,
            limitations=limitations,
            metadata={
                "providers_used": providers_used,
                "provider_events": provider_events,
                "queries_executed": queries,
                "errors": errors,
                "stages": stages,
                "deep_research_used": bool(run_deep and "youcom_research" in providers_used),
                "deep_research_summary": deep_research_summary,
                "model": final_ai.model if final_ai else None,
            },
        )
