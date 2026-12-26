"""You.com real-time web investigation service (youdotcom SDK 3.x)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from services import ServiceError, ServiceNotConfiguredError


@dataclass(frozen=True)
class YouComSearchResult:
    """Normalized live web result item returned by You.com."""

    title: str
    url: str
    snippet: str
    domain: str = ""
    source: str = "youcom"
    published_at: str | None = None
    retrieved_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


def _domain_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


class YouComService:
    """Primary live web research provider powered by You.com APIs."""

    def __init__(self, api_key: str | None = None, *, timeout_ms: int = 18000) -> None:
        self._api_key = api_key if api_key is not None else os.getenv("YDC_API_KEY", "").strip()
        self._timeout_ms = timeout_ms

    @property
    def is_configured(self) -> bool:
        """Return True if YDC_API_KEY is configured."""
        return bool(self._api_key)

    def get_status(self) -> dict[str, Any]:
        """Return non-sensitive readiness metadata for health reporting."""
        return {"configured": self.is_configured}

    def search_web(self, query: str, *, max_results: int = 6) -> list[YouComSearchResult]:
        """Execute a live You.com unified web search."""
        if not self.is_configured:
            raise ServiceNotConfiguredError("YDC_API_KEY is not configured.")
        cleaned_query = (query or "").strip()
        if not cleaned_query:
            return []

        from youdotcom import You

        retrieved_iso = datetime.now(timezone.utc).isoformat()
        try:
            with You(api_key_auth=self._api_key, timeout_ms=self._timeout_ms) as client:
                response = client.search.unified(
                    query=cleaned_query[:350],
                    count=max(1, min(max_results, 10)),
                    safesearch="moderate",
                )
        except Exception as exc:
            raise ServiceError(f"You.com search failed: {type(exc).__name__}") from exc

        results: list[YouComSearchResult] = []
        web_items = getattr(getattr(response, "results", None), "web", None) or []
        for item in web_items:
            url = getattr(item, "url", None) or ""
            if not url.startswith(("http://", "https://")):
                continue
            snippets = getattr(item, "snippets", None) or []
            snippet = " ".join(str(s).strip() for s in snippets if s).strip()
            if not snippet:
                snippet = str(getattr(item, "description", "") or "").strip()
            results.append(
                YouComSearchResult(
                    title=str(getattr(item, "title", None) or _domain_of(url) or "Web Source").strip(),
                    url=url,
                    snippet=snippet[:600],
                    domain=_domain_of(url),
                    source="youcom",
                    published_at=getattr(item, "page_age", None),
                    retrieved_at=retrieved_iso,
                    metadata={"kind": "web"},
                )
            )

        news_items = getattr(getattr(response, "results", None), "news", None) or []
        for item in news_items[:3]:
            url = getattr(item, "url", None) or ""
            if not url.startswith(("http://", "https://")):
                continue
            snippet = str(getattr(item, "description", "") or "").strip()
            results.append(
                YouComSearchResult(
                    title=str(getattr(item, "title", None) or _domain_of(url) or "News Source").strip(),
                    url=url,
                    snippet=snippet[:600],
                    domain=_domain_of(url),
                    source="youcom",
                    published_at=getattr(item, "page_age", None),
                    retrieved_at=retrieved_iso,
                    metadata={"kind": "news"},
                )
            )

        return results[:max_results]

    def deep_research(self, prompt: str) -> dict[str, Any]:
        """Run You.com multi-step deep research (Pro/Enterprise feature)."""
        if not self.is_configured:
            raise ServiceNotConfiguredError("YDC_API_KEY is not configured.")
        cleaned = (prompt or "").strip()
        if not cleaned:
            return {"summary": None, "sources": []}

        from youdotcom import You
        from youdotcom.models import ResearchEffort

        retrieved_iso = datetime.now(timezone.utc).isoformat()
        try:
            with You(api_key_auth=self._api_key, timeout_ms=30000) as client:
                response = client.research(
                    input=cleaned[:1200],
                    research_effort=ResearchEffort.STANDARD,
                    background=False,
                )
        except Exception as exc:
            raise ServiceError(f"You.com deep research failed: {type(exc).__name__}") from exc

        output = getattr(response, "output", None)
        content = getattr(output, "content", None) if output else None
        raw_sources = getattr(output, "sources", None) if output else None
        sources: list[YouComSearchResult] = []
        if isinstance(raw_sources, list):
            for src in raw_sources[:8]:
                url = getattr(src, "url", None) or (src.get("url") if isinstance(src, dict) else "")
                if not url or not str(url).startswith(("http://", "https://")):
                    continue
                title = getattr(src, "title", None) or (src.get("title") if isinstance(src, dict) else "")
                snippets = getattr(src, "snippets", None) or (src.get("snippets") if isinstance(src, dict) else [])
                snippet_text = " ".join(str(s) for s in snippets) if isinstance(snippets, list) else str(snippets or "")
                sources.append(
                    YouComSearchResult(
                        title=str(title or _domain_of(str(url)) or "Deep Research Source").strip(),
                        url=str(url),
                        snippet=snippet_text[:600],
                        domain=_domain_of(str(url)),
                        source="youcom_research",
                        retrieved_at=retrieved_iso,
                        metadata={"kind": "deep_research"},
                    )
                )
        return {
            "summary": str(content).strip()[:2000] if content else None,
            "sources": sources,
        }
