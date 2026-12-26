"""Evidence Connection Map generator producing Cytoscape.js graph JSON from real data only."""

from __future__ import annotations

from typing import Any


def build_evidence_graph(report: dict[str, Any]) -> dict[str, Any]:
    """Build deterministic graph nodes & edges from actual investigation outputs.

    Never fabricates relationships or placeholder nodes.
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()
    seen_edges: set[str] = set()

    def add_node(node_id: str, label: str, ntype: str, severity: str = "neutral", meta: dict[str, Any] | None = None) -> None:
        if node_id in seen_nodes:
            return
        seen_nodes.add(node_id)
        nodes.append(
            {
                "data": {
                    "id": node_id,
                    "label": str(label)[:46],
                    "full_label": str(label),
                    "type": ntype,
                    "severity": severity,
                    **(meta or {}),
                }
            }
        )

    def add_edge(source: str, target: str, label: str, relation: str) -> None:
        eid = f"{source}->{target}:{relation}"
        if eid in seen_edges or source not in seen_nodes or target not in seen_nodes:
            return
        seen_edges.add(eid)
        edges.append({"data": {"id": eid, "source": source, "target": target, "label": label, "relation": relation}})

    inv_id = str(report.get("id") or "inv_root")
    risk_level = str((report.get("risk") or {}).get("level") or "UNKNOWN").lower()
    add_node(
        "msg_root",
        f"Submission ({report.get('input_type', 'message')})",
        "message",
        severity=risk_level,
        meta={"detail": report.get("summary") or "Investigated submission"},
    )

    # URL / Domain nodes
    for idx, uf in enumerate(report.get("url_findings") or []):
        host = uf.get("host") or f"url-{idx}"
        nid = f"dom_{host}"
        flags = uf.get("structural_flags") or []
        sev = "high" if any(f in flags for f in ("ip_literal_host", "embedded_userinfo", "punycode_hostname", "brand_lookalike_mismatch")) else ("medium" if flags else "low")
        add_node(
            nid,
            host,
            "domain",
            severity=sev,
            meta={"detail": f"Scheme: {uf.get('scheme')} | Flags: {', '.join(flags) or 'None'}"},
        )
        add_edge("msg_root", nid, "uses domain", "uses_domain")

    # Claimed Organization node
    idv = report.get("identity_verification") or {}
    claimed_org = (idv.get("claimed_identity") or "").strip() if isinstance(idv, dict) else ""
    if claimed_org:
        org_id = "org_claimed"
        has_conflict = bool(idv.get("conflicting_information"))
        add_node(
            org_id,
            claimed_org,
            "organization",
            severity="high" if has_conflict else "neutral",
            meta={"detail": idv.get("official_info") or "Claimed organization extracted from submission"},
        )
        add_edge("msg_root", org_id, "claims affiliation", "claims_affiliation")

    # Claim nodes
    claim_node_map: dict[str, str] = {}
    for idx, claim in enumerate(report.get("claims") or []):
        if not isinstance(claim, dict):
            continue
        text = str(claim.get("offer_or_request") or claim.get("organization") or f"Claim {idx+1}")
        cid = f"claim_{idx}"
        status = str(claim.get("verification_status") or "unverified").lower()
        sev = "high" if "conflict" in status else ("low" if "support" in status else "medium")
        add_node(cid, text, "claim", severity=sev, meta={"detail": f"Status: {status} | Payment: {claim.get('payment_demand') or 'None'}"})
        add_edge("msg_root", cid, "asserts", "asserts")
        claim_node_map[text.lower()] = cid
        if claimed_org and claimed_org.lower() in str(claim.get("organization") or "").lower():
            add_edge(cid, "org_claimed", "references org", "references_organization")

    # Warning Sign nodes
    for idx, warn in enumerate((report.get("warning_signs") or [])[:8]):
        if not isinstance(warn, dict):
            continue
        wid = f"warn_{idx}"
        sev = str(warn.get("severity") or "medium").lower()
        add_node(wid, warn.get("title") or "Warning sign", "warning", severity=sev, meta={"detail": warn.get("explanation") or warn.get("observation") or ""})
        add_edge("msg_root", wid, "warning sign", "signals_warning")

    # Evidence Source nodes
    for ev in (report.get("evidence") or [])[:12]:
        ev_id = str(ev.get("id") or "EV")
        nid = f"ev_{ev_id}"
        stance = str(ev.get("status") or "unverified").lower()
        sev = "high" if stance == "conflicting" else ("low" if stance == "supporting" else "neutral")
        add_node(
            nid,
            f"[{ev_id}] {ev.get('domain') or ev.get('title')}",
            "source",
            severity=sev,
            meta={
                "detail": ev.get("snippet") or ev.get("title") or "",
                "url": ev.get("url") if str(ev.get("url") or "").startswith(("http://", "https://")) else None,
                "provider": ev.get("provider"),
                "stance": stance,
            },
        )
        assoc = str(ev.get("associated_claim") or "").strip().lower()
        target_cid = None
        if assoc:
            for ctext, cid in claim_node_map.items():
                if assoc[:20] in ctext or ctext[:20] in assoc:
                    target_cid = cid
                    break
        if target_cid:
            edge_lbl = "contradicts" if stance == "conflicting" else ("supports" if stance == "supporting" else "references")
            rel = "contradicts_claim" if stance == "conflicting" else ("supports_claim" if stance == "supporting" else "references_claim")
            add_edge(nid, target_cid, edge_lbl, rel)
        elif claimed_org and claimed_org.lower() in f"{ev.get('title','')} {ev.get('snippet','')}".lower():
            add_edge(nid, "org_claimed", "references org", "references_organization")
        else:
            add_edge(nid, "msg_root", "contextual evidence", "evidence_for")

    return {"investigation_id": inv_id, "nodes": nodes, "edges": edges}
