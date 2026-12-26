"""Evidence intelligence service aggregating You.com (primary) + Tavily (supplementary)."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from services import ServiceError, ServiceNotConfiguredError
from services.youcom_service import YouComService

SCAM_REPORT_TERMS = ("scam", "fraud", "phishing", "alert", "warning", "complaint", "fake", "impersonat", "cybercrime", "hoax")
OFFICIAL_TERMS = ("official", "help", "support", "security", "careers", "gov", ".gov", ".nic.in", ".edu", "trust")
NEWS_DOMAINS = ("reuters.com", "bbc.com", "apnews.com", "thehindu.com", "economictimes.indiatimes.com", "techcrunch.com", "bleepingcomputer.com", "krebsonsecurity.com")
COMMUNITY_DOMAINS = ("reddit.com", "quora.com", "trustpilot.com", "mouthshut.com", "glassdoor.com", "linkedin.com")


@dataclass(frozen=True)
class EvidenceItem:
    """Normalized external evidence item collected for an investigation."""

    id: str
    title: str
    url: str
    domain: str
    snippet: str
    provider: str
    category: str = "general"
    stance: str = "unverified"  # supporting | conflicting | unverified
    associated_claim: str | None = None
    relevance_note: str | None = None
    retrieved_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "url": self.url,
            "domain": self.domain,
            "snippet": self.snippet,
            "provider": self.provider,
            "category": self.category,
            "status": self.stance,
            "associated_claim": self.associated_claim,
            "relevance_note": self.relevance_note,
            "retrieved_at": self.retrieved_at,
        }


def _clean_snippet(raw: str, max_len: int = 600) -> str:
    """Strip HTML comments/tags and collapse whitespace from untrusted web snippets."""
    bounded = (raw or "")[:4000]
    text = re.sub(r"<!--.*?-->", " ", bounded, flags=re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", text)
    text = "".join(ch for ch in text if ch >= " " or ch in "\n\t")
    text = re.sub(r"\s+", " ", text).strip()
    return text[:max_len]


def _normalize_url(url: str) -> str:
    try:
        parsed = urlparse((url or "").strip()[:2048])
        host = (parsed.hostname or "").lower()
        if not host:
            return ""
        return f"{parsed.scheme.lower()}://{host}{parsed.path.rstrip('/')}"
    except ValueError:
        return ""


def _classify_category(domain: str, title: str, snippet: str, claimed_domain: str | None = None) -> str:
    combined = f"{domain} {title} {snippet}".lower()
    if claimed_domain and domain.endswith(claimed_domain.lower()):
        return "official"
    if any(domain.endswith(d) for d in (".gov", ".gov.in", ".nic.in", ".edu")):
        return "official"
    if any(d in domain for d in NEWS_DOMAINS):
        return "news"
    if any(d in domain for d in COMMUNITY_DOMAINS):
        return "community"
    if any(t in combined for t in SCAM_REPORT_TERMS):
        return "scam_report"
    if any(t in combined for t in OFFICIAL_TERMS):
        return "official"
    return "general"


def _classify_stance(domain: str, title: str, snippet: str, claimed_domain: str | None = None) -> str:
    combined = f"{title} {snippet}".lower()
    if any(term in combined for term in SCAM_REPORT_TERMS):
        return "conflicting"
    if claimed_domain and domain.endswith(claimed_domain.lower()):
        return "supporting"
    return "unverified"


def _match_claim(text: str, claims: list[str]) -> str | None:
    if not claims:
        return None
    hay = text.lower()
    best_claim = None
    best_overlap = 0
    for claim in claims:
        tokens = [t for t in re.findall(r"[a-z0-9]{4,}", claim.lower()) if t not in {"with", "from", "that", "this", "your", "have", "about"}]
        overlap = sum(1 for t in set(tokens) if t in hay)
        if overlap > best_overlap:
            best_overlap = overlap
            best_claim = claim
    return best_claim if best_overlap >= 2 else None


class EvidenceService:
    """Coordinates live evidence collection from You.com (primary) and Tavily (supplementary)."""

    def __init__(
        self,
        *,
        youcom_service: YouComService | None = None,
        tavily_api_key: str | None = None,
    ) -> None:
        self._youcom = youcom_service or YouComService()
        self._tavily_api_key = (
            tavily_api_key if tavily_api_key is not None else os.getenv("TAVILY_API_KEY", "").strip()
        )

    @property
    def tavily_configured(self) -> bool:
        return bool(self._tavily_api_key)

    @property
    def is_configured(self) -> bool:
        return self._youcom.is_configured or self.tavily_configured

    def get_tavily_status(self) -> dict[str, Any]:
        return {"configured": self.tavily_configured}

    def _search_tavily(self, query: str, *, max_results: int = 4, deep: bool = False) -> list[dict[str, Any]]:
        if not self.tavily_configured:
            raise ServiceNotConfiguredError("TAVILY_API_KEY is not configured.")
        from tavily import TavilyClient

        try:
            client = TavilyClient(api_key=self._tavily_api_key)
            resp = client.search(
                query=query[:350],
                search_depth="advanced" if deep else "basic",
                max_results=max(1, min(max_results, 6)),
                timeout=18,
            )
            return list(resp.get("results") or [])
        except Exception as exc:
            raise ServiceError(f"Tavily search failed: {type(exc).__name__}") from exc

    def gather_evidence(
        self,
        queries: list[str],
        *,
        claims: list[str] | None = None,
        claimed_domain: str | None = None,
        deep_research: bool = False,
        research_prompt: str | None = None,
        max_per_query: int = 4,
    ) -> dict[str, Any]:
        """Gather real deduplicated evidence from You.com and Tavily.

        Returns dict with keys: ``evidence`` (list[EvidenceItem]), ``providers_used``,
        ``errors`` (list[str]), and ``deep_research_summary`` (str | None).
        """
        if not self.is_configured:
            raise ServiceNotConfiguredError(
                "No evidence provider is configured (set YDC_API_KEY and/or TAVILY_API_KEY)."
            )

        clean_queries = [q.strip() for q in queries if q and q.strip()][:3]
        raw_entries: list[dict[str, Any]] = []
        providers_used: list[str] = []
        errors: list[str] = []
        deep_summary: str | None = None
        now_iso = datetime.now(timezone.utc).isoformat()

        # 1. Primary: You.com unified web search
        if self._youcom.is_configured and clean_queries:
            you_ok = False
            for query in clean_queries:
                try:
                    results = self._youcom.search_web(query, max_results=max_per_query)
                    for item in results:
                        raw_entries.append(
                            {
                                "title": item.title,
                                "url": item.url,
                                "domain": item.domain,
                                "snippet": item.snippet,
                                "provider": item.source,
                                "retrieved_at": item.retrieved_at or now_iso,
                                "relevance_note": f"Matched query: {query[:90]}",
                            }
                        )
                    you_ok = True
                except ServiceError as exc:
                    errors.append(str(exc))
            if you_ok:
                providers_used.append("youcom")

        # Optional Pro/Enterprise Deep Research via You.com
        if deep_research and self._youcom.is_configured and research_prompt:
            try:
                dr = self._youcom.deep_research(research_prompt)
                deep_summary = dr.get("summary")
                for item in dr.get("sources") or []:
                    raw_entries.append(
                        {
                            "title": item.title,
                            "url": item.url,
                            "domain": item.domain,
                            "snippet": item.snippet,
                            "provider": "youcom_research",
                            "retrieved_at": item.retrieved_at or now_iso,
                            "relevance_note": "Retrieved during You.com deep research.",
                        }
                    )
                if "youcom_research" not in providers_used:
                    providers_used.append("youcom_research")
            except ServiceError as exc:
                errors.append(f"Deep research unavailable: {exc}")

        # 2. Supplementary: Tavily Search
        if self.tavily_configured and clean_queries:
            tavily_query = clean_queries[0]
            try:
                tavily_results = self._search_tavily(
                    tavily_query,
                    max_results=5 if deep_research else 3,
                    deep=deep_research,
                )
                for item in tavily_results:
                    url = str(item.get("url") or "")
                    if not url.startswith(("http://", "https://")):
                        continue
                    domain = (urlparse(url).hostname or "").lower()
                    raw_entries.append(
                        {
                            "title": str(item.get("title") or domain or "Web Source").strip(),
                            "url": url,
                            "domain": domain,
                            "snippet": str(item.get("content") or "").strip()[:600],
                            "provider": "tavily",
                            "retrieved_at": now_iso,
                            "relevance_note": f"Supplementary search query: {tavily_query[:90]}",
                        }
                    )
                providers_used.append("tavily")
            except ServiceError as exc:
                errors.append(str(exc))

        # Deduplicate by normalized URL and build EvidenceItem list with genuine sequential IDs
        seen: set[str] = set()
        evidence: list[EvidenceItem] = []
        claim_list = claims or []
        for entry in raw_entries:
            norm = _normalize_url(entry["url"])
            if not norm or norm in seen:
                continue
            seen.add(norm)
            idx = len(evidence) + 1
            domain = entry["domain"] or (urlparse(entry["url"]).hostname or "").lower()
            cat = _classify_category(domain, entry["title"], entry["snippet"], claimed_domain=claimed_domain)
            stance = _classify_stance(domain, entry["title"], entry["snippet"], claimed_domain=claimed_domain)
            matched = _match_claim(f"{entry['title']} {entry['snippet']}", claim_list)
            evidence.append(
                EvidenceItem(
                    id=f"EV-{idx:03d}",
                    title=entry["title"],
                    url=entry["url"],
                    domain=domain,
                    snippet=_clean_snippet(entry["snippet"]),
                    provider=entry["provider"],
                    category=cat,
                    stance=stance,
                    associated_claim=matched,
                    relevance_note=entry["relevance_note"],
                    retrieved_at=entry["retrieved_at"],
                )
            )
            if len(evidence) >= 16:
                break

        return {
            "evidence": evidence,
            "providers_used": providers_used,
            "errors": errors,
            "deep_research_summary": deep_summary,
        }
