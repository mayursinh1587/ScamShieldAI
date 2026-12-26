"""Protected user workspace, live investigation API, billing, PDF reports, and Enterprise team."""

from __future__ import annotations

import json
import re
import secrets
from datetime import datetime, timezone
from typing import Any

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from werkzeug.security import generate_password_hash

from extensions import csrf, db
from models import (
    CopilotMessage,
    Evidence,
    Feedback,
    Investigation,
    Organization,
    Payment,
    ProviderMetric,
    TeamMembership,
    User,
)
from services.auth_service import (
    escape_like,
    is_identifier_rate_limited,
    is_rate_limited,
    is_valid_email,
    login_required,
    validate_uploaded_image,
)
from services.copilot_service import InvestigationCopilotService
from services.graph_service import build_evidence_graph
from services.investigation import InvestigationRequest, redact_sensitive_preview
from services.language_service import SUPPORTED_LANGUAGES
from services.payment_service import PaymentError
from services.pdf_service import generate_investigation_pdf
from services.plan_service import (
    PLANS,
    consume_copilot_quota,
    consume_investigation_quota,
    downgrade_to_free,
    effective_plan_config,
    get_entitlements_dict,
    get_monthly_usage,
    increment_qr_usage,
    increment_research_usage,
    refund_investigation_quota,
)
from services.privacy_service import redact_sensitive_content
from services.qr_service import decode_qr_image
from services.safety_service import OFFICIAL_RESOURCES, SITUATION_GUIDANCE, generate_response_plan
from datetime import timedelta

app_routes_bp = Blueprint("app_routes", __name__)


def _persist_investigation(
    user: User,
    result_dict: dict[str, Any],
    *,
    input_type: str,
    text: str,
    submitted_url: str | None,
    deep_research: bool,
    org_id: int | None = None,
) -> Investigation:
    inv = Investigation(
        public_id=result_dict["id"],
        user_id=user.id,
        org_id=org_id,
        is_shared_with_org=bool(org_id),
        input_type=input_type,
        input_preview=redact_sensitive_preview(text or submitted_url or ""),
        submitted_url=(submitted_url or "")[:1024] or None,
        deep_research=deep_research,
        status=result_dict.get("status", "completed"),
        category=result_dict.get("category", "General / Suspicious"),
        risk_score=(result_dict.get("risk") or {}).get("score"),
        risk_level=(result_dict.get("risk") or {}).get("level", "UNKNOWN"),
        verdict=(result_dict.get("risk") or {}).get("verdict", "inconclusive"),
        summary=result_dict.get("summary"),
        risk_reasons_json=json.dumps((result_dict.get("risk") or {}).get("reasons", [])),
        risk_breakdown_json=json.dumps((result_dict.get("risk") or {}).get("breakdown", [])),
        warning_signs_json=json.dumps(result_dict.get("warning_signs", [])),
        claims_json=json.dumps(result_dict.get("claims", [])),
        identity_json=json.dumps(result_dict.get("identity_verification", {})),
        url_findings_json=json.dumps(result_dict.get("url_findings", [])),
        recommendations_json=json.dumps(result_dict.get("recommendations", [])),
        limitations_json=json.dumps(result_dict.get("limitations", [])),
        metadata_json=json.dumps(result_dict.get("metadata", {})),
        detected_language=str(result_dict.get("detected_language") or "en")[:20],
        output_language=str(result_dict.get("output_language") or "en")[:20],
        evidence_sufficiency=str((result_dict.get("risk") or {}).get("evidence_sufficiency") or "INSUFFICIENT")[:20],
        source_quality=str((result_dict.get("risk") or {}).get("source_quality") or "NONE")[:20],
        privacy_redactions_json=json.dumps(result_dict.get("privacy_redactions") or {}),
        qr_payload_json=json.dumps(result_dict.get("qr_payload")) if result_dict.get("qr_payload") else None,
        graph_json=json.dumps(result_dict.get("graph") or {}),
    )
    db.session.add(inv)
    db.session.flush()

    for pe in (result_dict.get("metadata") or {}).get("provider_events") or []:
        if isinstance(pe, dict) and pe.get("provider"):
            db.session.add(
                ProviderMetric(
                    provider=str(pe["provider"])[:40],
                    success=bool(pe.get("success")),
                    error_type=str(pe.get("error") or "")[:120] or None,
                )
            )

    for item in result_dict.get("evidence") or []:
        retrieved = None
        if item.get("retrieved_at"):
            try:
                retrieved = datetime.fromisoformat(str(item["retrieved_at"]).replace("Z", "+00:00"))
            except ValueError:
                retrieved = None
        ev = Evidence(
            investigation_id=inv.id,
            external_id=str(item.get("id") or "EV-000"),
            title=str(item.get("title") or "Source")[:512],
            url=str(item.get("url") or "")[:1024],
            domain=str(item.get("domain") or "")[:255],
            snippet=str(item.get("snippet") or ""),
            provider=str(item.get("provider") or "youcom")[:40],
            category=str(item.get("category") or "general")[:60],
            stance=str(item.get("status") or "unverified")[:20],
            associated_claim=str(item.get("associated_claim") or "")[:255] or None,
            relevance_note=str(item.get("relevance_note") or "")[:255] or None,
            retrieved_at=retrieved or datetime.now(timezone.utc),
        )
        db.session.add(ev)

    db.session.commit()
    return inv


def _user_can_access_investigation(user: User, inv: Investigation) -> bool:
    if inv.user_id == user.id:
        return True
    if inv.is_shared_with_org and inv.org_id:
        mem = TeamMembership.query.filter_by(org_id=inv.org_id, user_id=user.id, status="active").first()
        if mem is not None:
            return True
    return False


def _get_user_active_org(user: User, *, require_write: bool = False) -> Organization | None:
    owned = Organization.query.filter_by(owner_id=user.id).first()
    if owned:
        return owned
    mem = TeamMembership.query.filter_by(user_id=user.id, status="active").first()
    if mem:
        if require_write and mem.role == "viewer":
            return None
        return db.session.get(Organization, mem.org_id)
    return None


@app_routes_bp.get("/dashboard")
@login_required
def dashboard():
    user: User = g.current_user
    plan = effective_plan_config(user)
    used = get_monthly_usage(user)
    remaining = max(0, plan["monthly_limit"] - used)

    total_inv = Investigation.query.filter_by(user_id=user.id).count()
    high_risk = Investigation.query.filter(
        Investigation.user_id == user.id,
        Investigation.risk_level.in_(["HIGH", "CRITICAL"]),
    ).count()
    recent = (
        Investigation.query.filter_by(user_id=user.id)
        .order_by(Investigation.created_at.desc())
        .limit(6)
        .all()
    )

    dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for lvl, cnt in (
        db.session.query(Investigation.risk_level, db.func.count(Investigation.id))
        .filter_by(user_id=user.id)
        .group_by(Investigation.risk_level)
        .all()
    ):
        dist[lvl if lvl in dist else "UNKNOWN"] += cnt

    orchestrator = current_app.extensions["orchestrator"]
    return render_template(
        "user/dashboard.html",
        plan=plan,
        used=used,
        remaining=remaining,
        total_inv=total_inv,
        high_risk=high_risk,
        recent=recent,
        dist=dist,
        providers=orchestrator.get_provider_status(),
    )


@app_routes_bp.get("/investigate")
@login_required
def investigate_page():
    user: User = g.current_user
    plan = effective_plan_config(user)
    used = get_monthly_usage(user)
    remaining = max(0, plan["monthly_limit"] - used)
    mode = request.args.get("mode", "message")
    if mode not in {"message", "url", "screenshot"}:
        mode = "message"
    return render_template(
        "user/investigate.html",
        plan=plan,
        used=used,
        remaining=remaining,
        initial_mode=mode,
        languages=SUPPORTED_LANGUAGES,
    )


@app_routes_bp.get("/history")
@login_required
def history():
    user: User = g.current_user
    plan = effective_plan_config(user)
    can_filter = bool(plan.get("advanced_filters"))

    q = (request.args.get("q") or "").strip() if can_filter else ""
    risk = (request.args.get("risk") or "").strip().upper() if can_filter else ""
    cat = (request.args.get("category") or "").strip() if can_filter else ""
    date_from = (request.args.get("from") or "").strip() if can_filter else ""
    date_to = (request.args.get("to") or "").strip() if can_filter else ""
    sort = (request.args.get("sort") or "date_desc").strip() if can_filter else "date_desc"

    query = Investigation.query.filter_by(user_id=user.id)
    if risk in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}:
        query = query.filter_by(risk_level=risk)
    if cat:
        query = query.filter_by(category=cat)
    if date_from:
        try:
            dt_from = datetime.strptime(date_from, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            query = query.filter(Investigation.created_at >= dt_from)
        except ValueError:
            date_from = ""
    if date_to:
        try:
            dt_to = datetime.strptime(date_to, "%Y-%m-%d").replace(
                hour=23, minute=59, second=59, tzinfo=timezone.utc
            )
            query = query.filter(Investigation.created_at <= dt_to)
        except ValueError:
            date_to = ""
    if q:
        q = q[:120]
        like = f"%{escape_like(q)}%"
        query = query.filter(
            db.or_(
                Investigation.input_preview.ilike(like, escape="\\"),
                Investigation.summary.ilike(like, escape="\\"),
                Investigation.category.ilike(like, escape="\\"),
                Investigation.public_id.ilike(like, escape="\\"),
            )
        )

    sort_map = {
        "date_asc": Investigation.created_at.asc(),
        "date_desc": Investigation.created_at.desc(),
        "risk_desc": db.func.coalesce(Investigation.risk_score, -1).desc(),
        "risk_asc": db.func.coalesce(Investigation.risk_score, 999).asc(),
    }
    items = query.order_by(sort_map.get(sort, Investigation.created_at.desc())).limit(150).all()
    categories = [
        c[0]
        for c in db.session.query(Investigation.category)
        .filter_by(user_id=user.id)
        .distinct()
        .all()
        if c[0]
    ]
    return render_template(
        "user/history.html",
        plan=plan,
        items=items,
        categories=categories,
        filter_q=q,
        filter_risk=risk,
        filter_cat=cat,
        filter_from=date_from,
        filter_to=date_to,
        filter_sort=sort,
    )


@app_routes_bp.get("/reports")
@login_required
def reports_list():
    user: User = g.current_user
    plan = effective_plan_config(user)
    items = (
        Investigation.query.filter_by(user_id=user.id)
        .order_by(Investigation.created_at.desc())
        .limit(100)
        .all()
    )
    return render_template("user/reports.html", plan=plan, items=items)


@app_routes_bp.get("/reports/<public_id>")
@login_required
def view_report(public_id: str):
    user: User = g.current_user
    inv = Investigation.query.filter_by(public_id=public_id).first_or_404()
    if not _user_can_access_investigation(user, inv):
        abort(403)
    plan = effective_plan_config(user)
    return render_template(
        "user/report.html",
        plan=plan,
        inv=inv,
        report=inv.to_contract_dict(),
    )


@app_routes_bp.post("/reports/<public_id>/delete")
@login_required
def delete_report(public_id: str):
    user: User = g.current_user
    inv = Investigation.query.filter_by(public_id=public_id, user_id=user.id).first_or_404()
    db.session.delete(inv)
    db.session.commit()
    flash("Investigation report deleted.", "success")
    return redirect(url_for("app_routes.history"))


@app_routes_bp.get("/reports/<public_id>/pdf")
@login_required
def download_report_pdf(public_id: str):
    user: User = g.current_user
    plan = effective_plan_config(user)
    if not plan["pdf_reports"]:
        flash("Downloadable PDF reports are a Pro and Enterprise feature.", "error")
        return redirect(url_for("app_routes.billing"))

    inv = Investigation.query.filter_by(public_id=public_id).first_or_404()
    if not _user_can_access_investigation(user, inv):
        abort(403)

    pdf_bytes = generate_investigation_pdf(inv.to_contract_dict())
    safe_id = re.sub(r"[^A-Za-z0-9_-]", "", inv.public_id or "")[:64] or "report"
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="ScamShield-{safe_id}.pdf"'},
    )


@app_routes_bp.post("/api/investigate")
@login_required
def api_investigate():
    """Real end-to-end 8-module investigation endpoint enforcing plans & atomic quota."""
    user: User = g.current_user
    if is_identifier_rate_limited("api_investigate_u", str(user.id), max_requests=20, window_seconds=60) or is_rate_limited(
        "api_investigate_ip", max_requests=40, window_seconds=60
    ):
        return (
            jsonify(
                {
                    "error": {
                        "code": "rate_limited",
                        "message": "Too many investigation requests. Please wait a minute and retry.",
                    }
                }
            ),
            429,
        )
    plan = effective_plan_config(user)

    image_bytes = None
    image_mime = None
    if request.content_type and "multipart/form-data" in request.content_type:
        text = (request.form.get("text") or "").strip()
        url = (request.form.get("url") or "").strip() or None
        output_language = (request.form.get("output_language") or "auto").strip().lower()
        deep_research = str(request.form.get("deep_research", "false")).lower() in ("true", "1", "yes", "on")
        share_with_org = str(request.form.get("share_with_org", "false")).lower() in ("true", "1", "yes", "on")
        file_obj = request.files.get("image")
        if file_obj and file_obj.filename:
            if not plan["screenshot_analysis"]:
                return (
                    jsonify(
                        {
                            "error": {
                                "code": "plan_upgrade_required",
                                "message": "Screenshot multimodal analysis requires a Pro or Enterprise plan.",
                            }
                        }
                    ),
                    403,
                )
            image_bytes, image_mime, img_err = validate_uploaded_image(file_obj)
            if img_err:
                return jsonify({"error": {"code": "invalid_request", "message": img_err}}), 400
    else:
        payload = request.get_json(silent=True) or {}
        if not isinstance(payload, dict):
            return jsonify({"error": {"code": "invalid_request", "message": "Expected a JSON object."}}), 400
        text = str(payload.get("text") or "").strip()
        url = str(payload.get("url") or "").strip() or None
        output_language = str(payload.get("output_language") or "auto").strip().lower()
        deep_research = bool(payload.get("deep_research", False))
        share_with_org = bool(payload.get("share_with_org", False))

    if not text and not url and not image_bytes:
        return (
            jsonify(
                {
                    "error": {
                        "code": "invalid_request",
                        "message": "Provide a suspicious message, URL, or screenshot to investigate.",
                    }
                }
            ),
            400,
        )
    if len(text) > 10000:
        return jsonify({"error": {"code": "invalid_request", "message": "Message exceeds 10,000 characters."}}), 400
    if deep_research and not plan["deep_research"]:
        return (
            jsonify(
                {
                    "error": {
                        "code": "plan_upgrade_required",
                        "message": "Deep You.com research requires a Pro or Enterprise plan.",
                    }
                }
            ),
            403,
        )
    if output_language != "auto" and output_language not in SUPPORTED_LANGUAGES:
        output_language = "auto"

    if url:
        if len(url) > 2048 or any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
            return (
                jsonify(
                    {
                        "error": {
                            "code": "invalid_request",
                            "message": "Submitted URL is too long or contains invalid control characters.",
                        }
                    }
                ),
                400,
            )
        if not url.lower().startswith(("http://", "https://")):
            return (
                jsonify(
                    {
                        "error": {
                            "code": "invalid_request",
                            "message": "Submitted URL must start with http:// or https://.",
                        }
                    }
                ),
                400,
            )
        try:
            from urllib.parse import urlparse

            parsed_url = urlparse(url)
            if not parsed_url.hostname:
                raise ValueError("missing host")
        except ValueError:
            return (
                jsonify(
                    {
                        "error": {
                            "code": "invalid_request",
                            "message": "Submitted URL is malformed.",
                        }
                    }
                ),
                400,
            )

    allowed, used_after, limit = consume_investigation_quota(user)
    if not allowed:
        return (
            jsonify(
                {
                    "error": {
                        "code": "quota_exceeded",
                        "message": f"Monthly investigation limit reached ({used_after}/{limit}). Upgrade your plan for higher limits.",
                    }
                }
            ),
            429,
        )

    input_type = "screenshot" if image_bytes else ("url" if (url and not text) else ("mixed" if (url and text) else "message"))
    org = _get_user_active_org(user, require_write=True) if (share_with_org and plan["team_workspace"]) else None

    orchestrator = current_app.extensions["orchestrator"]
    try:
        result = orchestrator.investigate(
            InvestigationRequest(
                text=text,
                url=url,
                image_bytes=image_bytes,
                image_mime_type=image_mime,
                deep_research=deep_research,
                output_language=output_language,
                allow_screenshot_ai=plan["screenshot_analysis"],
                allow_identity_verification=plan["identity_verification"],
                allow_deep_research=plan["deep_research"],
            )
        )
    except Exception:
        refund_investigation_quota(user)
        return (
            jsonify(
                {
                    "error": {
                        "code": "internal_error",
                        "message": "Investigation failed unexpectedly. Your quota was refunded.",
                    }
                }
            ),
            500,
        )

    result_dict = result.to_contract_dict()
    result_dict["input_type"] = input_type
    result_dict["usage"] = {"used": used_after, "limit": limit, "remaining": max(0, limit - used_after)}
    result_dict["can_download_pdf"] = bool(plan["pdf_reports"])

    inv = _persist_investigation(
        user,
        result_dict,
        input_type=input_type,
        text=text,
        submitted_url=url,
        deep_research=deep_research,
        org_id=org.id if org else None,
    )
    result_dict["report_url"] = url_for("app_routes.view_report", public_id=inv.public_id)
    result_dict["pdf_url"] = url_for("app_routes.download_report_pdf", public_id=inv.public_id) if plan["pdf_reports"] else None

    if deep_research and plan["deep_research"]:
        increment_research_usage(user)

    return jsonify(result_dict), 200


# ======================================
# Privacy Preview, Copilot, QR Scanner, Graph, Safety & Sharing
# ======================================

@app_routes_bp.post("/api/privacy/preview")
@login_required
def api_privacy_preview():
    if is_identifier_rate_limited("api_privacy_preview", str(g.current_user.id), max_requests=40, window_seconds=60):
        return jsonify({"error": {"code": "rate_limited", "message": "Too many preview requests."}}), 429
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"error": {"code": "invalid_request", "message": "Expected a JSON object."}}), 400
    res = redact_sensitive_content(
        str(data.get("text") or "")[:10000],
        url=str(data.get("url") or "").strip()[:2048] or None,
        has_image=bool(data.get("has_image", False)),
    )
    return jsonify(res.to_dict()), 200


@app_routes_bp.get("/copilot")
@login_required
def copilot_hub():
    user: User = g.current_user
    plan = effective_plan_config(user)
    items = (
        Investigation.query.filter_by(user_id=user.id)
        .order_by(Investigation.created_at.desc())
        .limit(50)
        .all()
    )
    return render_template("user/copilot.html", plan=plan, items=items)


@app_routes_bp.get("/api/reports/<public_id>/copilot")
@login_required
def api_copilot_history(public_id: str):
    inv = Investigation.query.filter_by(public_id=public_id).first_or_404()
    if not _user_can_access_investigation(g.current_user, inv):
        abort(403)
    msgs = (
        CopilotMessage.query.filter_by(investigation_id=inv.id, user_id=g.current_user.id)
        .order_by(CopilotMessage.created_at.asc())
        .all()
    )
    return jsonify({"messages": [m.to_dict() for m in msgs]}), 200


@app_routes_bp.post("/api/reports/<public_id>/copilot")
@login_required
def api_copilot_ask(public_id: str):
    user: User = g.current_user
    if is_identifier_rate_limited("api_copilot", str(user.id), max_requests=20, window_seconds=60):
        return jsonify({"error": {"code": "rate_limited", "message": "Too many Copilot requests. Please slow down."}}), 429
    plan = effective_plan_config(user)
    if not plan.get("copilot"):
        return (
            jsonify(
                {
                    "error": {
                        "code": "plan_upgrade_required",
                        "message": "AI Investigation Copilot requires a Pro or Enterprise plan.",
                    }
                }
            ),
            403,
        )
    inv = Investigation.query.filter_by(public_id=public_id).first_or_404()
    if not _user_can_access_investigation(user, inv):
        abort(403)

    data = request.get_json(silent=True) or {}
    question = str(data.get("question") or "").strip()
    if not question or len(question) > 800:
        return jsonify({"error": {"code": "invalid_request", "message": "Enter a question (1–800 characters)."}}), 400

    allowed, used_c, lim_c = consume_copilot_quota(user)
    if not allowed:
        return (
            jsonify(
                {
                    "error": {
                        "code": "quota_exceeded",
                        "message": f"Monthly Copilot limit reached ({used_c}/{lim_c}).",
                    }
                }
            ),
            429,
        )

    prior = (
        CopilotMessage.query.filter_by(investigation_id=inv.id, user_id=user.id)
        .order_by(CopilotMessage.created_at.asc())
        .all()
    )
    history = [{"role": m.role, "content": m.content[:400]} for m in prior[-6:]]

    user_msg = CopilotMessage(investigation_id=inv.id, user_id=user.id, role="user", content=question)
    db.session.add(user_msg)
    db.session.commit()

    orchestrator = current_app.extensions["orchestrator"]
    copilot = current_app.extensions.get("copilot_service") or InvestigationCopilotService(youcom_service=orchestrator.youcom)
    req_lang = str(data.get("language") or "").strip().lower()
    preferred_lang = req_lang if req_lang in SUPPORTED_LANGUAGES else (inv.output_language if inv.output_language in SUPPORTED_LANGUAGES else "en")
    try:
        ans = copilot.answer_question(
            question,
            inv.to_contract_dict(),
            history=history,
            allow_live_search=bool(plan.get("deep_research")),
            preferred_language=preferred_lang,
        )
    except Exception as exc:
        current_app.logger.warning("copilot_error req_id=%s type=%s", getattr(g, "request_id", "-"), type(exc).__name__)
        return (
            jsonify(
                {
                    "error": {
                        "code": "copilot_error",
                        "message": "AI Copilot is temporarily unavailable. Please try again shortly.",
                    }
                }
            ),
            502,
        )

    asst_msg = CopilotMessage(
        investigation_id=inv.id,
        user_id=user.id,
        role="assistant",
        content=ans["answer"],
        citations_json=json.dumps(ans.get("citations") or []),
        used_live_search=bool(ans.get("used_live_search")),
    )
    db.session.add(asst_msg)
    db.session.commit()
    return jsonify({"message": asst_msg.to_dict(), "usage": {"used": used_c, "limit": lim_c}}), 200


@app_routes_bp.get("/qr-scanner")
@login_required
def qr_scanner_page():
    plan = effective_plan_config(g.current_user)
    return render_template("user/qr_scanner.html", plan=plan)


@app_routes_bp.post("/api/qr/analyze")
@login_required
def api_qr_analyze():
    user: User = g.current_user
    if is_identifier_rate_limited("api_qr", str(user.id), max_requests=15, window_seconds=60):
        return jsonify({"error": {"code": "rate_limited", "message": "Too many QR scan requests. Please slow down."}}), 429
    plan = effective_plan_config(user)
    if not plan.get("qr_investigation"):
        return (
            jsonify(
                {
                    "error": {
                        "code": "plan_upgrade_required",
                        "message": "QR Code Investigation requires a Pro or Enterprise plan.",
                    }
                }
            ),
            403,
        )

    file_obj = request.files.get("image")
    if file_obj is None or not file_obj.filename:
        return jsonify({"error": {"code": "invalid_request", "message": "Upload a QR code image (PNG, JPEG, or WebP)."}}), 400
    raw_bytes, _mime, err = validate_uploaded_image(file_obj)
    if err:
        return jsonify({"error": {"code": "invalid_request", "message": err}}), 400

    qr_result = decode_qr_image(raw_bytes)
    increment_qr_usage(user)
    payload = qr_result.to_dict()

    if qr_result.found and str(request.form.get("run_full_investigation", "false")).lower() in ("true", "1", "yes"):
        allowed, _u, _l = consume_investigation_quota(user)
        if allowed:
            orchestrator = current_app.extensions["orchestrator"]
            target_url = qr_result.raw_content if qr_result.content_type == "url" else None
            try:
                inv_res = orchestrator.investigate(
                    InvestigationRequest(
                        text=f"Decoded QR ({qr_result.content_type}): {qr_result.raw_content[:2000]}",
                        url=target_url,
                        qr_payload=payload,
                        allow_identity_verification=plan["identity_verification"],
                        allow_deep_research=False,
                    )
                )
            except Exception:
                refund_investigation_quota(user)
                return (
                    jsonify(
                        {
                            "error": {
                                "code": "internal_error",
                                "message": "QR full investigation failed unexpectedly. Your quota was refunded.",
                            }
                        }
                    ),
                    500,
                )
            rdict = inv_res.to_contract_dict()
            inv = _persist_investigation(
                user,
                rdict,
                input_type="qr",
                text=f"QR {qr_result.content_type}",
                submitted_url=target_url,
                deep_research=False,
            )
            payload["investigation"] = {
                "id": inv.public_id,
                "risk_level": inv.risk_level,
                "risk_score": inv.risk_score,
                "report_url": url_for("app_routes.view_report", public_id=inv.public_id),
            }

    return jsonify(payload), 200


@app_routes_bp.get("/safety-center")
@login_required
def safety_center():
    return render_template(
        "user/safety_center.html",
        situations=SITUATION_GUIDANCE,
        resources=OFFICIAL_RESOURCES,
    )


@app_routes_bp.post("/api/safety/respond")
@login_required
def api_safety_respond():
    if is_identifier_rate_limited("api_safety", str(g.current_user.id), max_requests=30, window_seconds=60):
        return jsonify({"error": {"code": "rate_limited", "message": "Too many requests."}}), 429
    data = request.get_json(silent=True) or {}
    selected = data.get("situations") if isinstance(data.get("situations"), list) else []
    return jsonify(generate_response_plan([str(s) for s in selected[:12]])), 200


@app_routes_bp.get("/reports/<public_id>/graph")
@login_required
def api_report_graph(public_id: str):
    plan = effective_plan_config(g.current_user)
    if not plan.get("evidence_graph"):
        return jsonify({"error": {"code": "plan_upgrade_required", "message": "Evidence Connection Graph requires Pro or Enterprise."}}), 403
    inv = Investigation.query.filter_by(public_id=public_id).first_or_404()
    if not _user_can_access_investigation(g.current_user, inv):
        abort(403)
    report = inv.to_contract_dict()
    graph = report.get("graph") or build_evidence_graph(report)
    if not graph.get("nodes"):
        graph = build_evidence_graph(report)
    return jsonify(graph), 200


@app_routes_bp.post("/reports/<public_id>/share")
@login_required
def share_report(public_id: str):
    user: User = g.current_user
    plan = effective_plan_config(user)
    if not plan.get("shareable_reports"):
        flash("Shareable report links require a Pro or Enterprise plan.", "error")
        return redirect(url_for("app_routes.billing"))
    inv = Investigation.query.filter_by(public_id=public_id, user_id=user.id).first_or_404()
    consent = request.form.get("consent") == "on"
    if not consent:
        flash("Please confirm your consent before generating a shareable link.", "error")
        return redirect(url_for("app_routes.view_report", public_id=public_id))

    days = request.form.get("expires_days", type=int) or 7
    days = max(1, min(days, 30))
    inv.is_public_shared = True
    inv.share_redacted = True
    inv.share_token = inv.share_token or secrets.token_urlsafe(24)
    inv.share_expires_at = datetime.now(timezone.utc) + timedelta(days=days)
    db.session.commit()
    flash(f"Shareable redacted link enabled for {days} day(s).", "success")
    return redirect(url_for("app_routes.view_report", public_id=public_id))


@app_routes_bp.post("/reports/<public_id>/revoke-share")
@login_required
def revoke_share(public_id: str):
    inv = Investigation.query.filter_by(public_id=public_id, user_id=g.current_user.id).first_or_404()
    inv.is_public_shared = False
    inv.share_token = None
    inv.share_expires_at = None
    db.session.commit()
    flash("Shareable link revoked. Report is private again.", "success")
    return redirect(url_for("app_routes.view_report", public_id=public_id))


@app_routes_bp.get("/shared/<token>")
def view_shared_report(token: str):
    """Public redacted report view requiring a valid, unexpired, unrevoked share token."""
    inv = Investigation.query.filter_by(share_token=token, is_public_shared=True).first_or_404()
    if inv.share_expires_at is not None:
        exp = inv.share_expires_at if inv.share_expires_at.tzinfo else inv.share_expires_at.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) >= exp:
            abort(404)
    return render_template("public/shared_report.html", inv=inv, report=inv.to_contract_dict())


# ======================================
# Billing, Razorpay Test Mode & Receipts
# ======================================

@app_routes_bp.get("/billing")
@login_required
def billing():
    user: User = g.current_user
    plan = effective_plan_config(user)
    used = get_monthly_usage(user)
    payment_service = current_app.extensions["payment_service"]
    payments = (
        Payment.query.filter_by(user_id=user.id)
        .order_by(Payment.created_at.desc())
        .all()
    )
    return render_template(
        "user/billing.html",
        plan=plan,
        plans=PLANS,
        used=used,
        payments=payments,
        payment_status=payment_service.get_status(),
    )


@app_routes_bp.post("/api/payments/create-order")
@login_required
def create_payment_order():
    user: User = g.current_user
    if is_identifier_rate_limited("pay_create_order", str(user.id), max_requests=10, window_seconds=300):
        return jsonify({"error": {"code": "rate_limited", "message": "Too many payment order attempts. Please wait."}}), 429
    payment_service = current_app.extensions["payment_service"]
    try:
        order = payment_service.create_pro_order(user)
        order["user_name"] = user.full_name
        order["user_email"] = user.email
        return jsonify(order), 200
    except PaymentError as exc:
        return jsonify({"error": {"code": "payment_error", "message": str(exc)}}), 400


@app_routes_bp.get("/api/entitlements")
@login_required
def api_entitlements():
    """Return fresh DB-backed subscription & feature entitlements for the current user."""
    return jsonify(get_entitlements_dict(g.current_user)), 200


@app_routes_bp.post("/api/payments/verify")
@login_required
def verify_payment():
    user: User = g.current_user
    if is_identifier_rate_limited("pay_verify", str(user.id), max_requests=15, window_seconds=300):
        return jsonify({"error": {"code": "rate_limited", "message": "Too many verification attempts. Please wait."}}), 429
    payment_service = current_app.extensions["payment_service"]
    data = request.get_json(silent=True) or {}
    try:
        rec, already_verified = payment_service.verify_and_activate(
            user,
            razorpay_order_id=str(data.get("razorpay_order_id") or ""),
            razorpay_payment_id=str(data.get("razorpay_payment_id") or ""),
            razorpay_signature=str(data.get("razorpay_signature") or ""),
        )
        return (
            jsonify(
                {
                    "status": "already_verified" if already_verified else "verified",
                    "already_verified": already_verified,
                    "plan": "pro",
                    "mode": "test",
                    "receipt_number": rec.receipt_number,
                    "receipt_url": url_for("app_routes.payment_receipt", payment_id=rec.id),
                    "success_url": url_for("app_routes.payment_success", payment_id=rec.id),
                    "entitlements": get_entitlements_dict(user),
                }
            ),
            200,
        )
    except PaymentError as exc:
        return jsonify({"error": {"code": "verification_failed", "message": str(exc)}}), 400


@app_routes_bp.post("/api/payments/reconcile")
@login_required
def reconcile_payments():
    """Safely reconcile the current user's pending test orders directly with Razorpay."""
    user: User = g.current_user
    if is_identifier_rate_limited("pay_reconcile", str(user.id), max_requests=10, window_seconds=300):
        return jsonify({"error": {"code": "rate_limited", "message": "Too many reconciliation checks. Please wait."}}), 429
    payment_service = current_app.extensions["payment_service"]
    try:
        recovered = payment_service.reconcile_pending_orders(user)
        return (
            jsonify(
                {
                    "recovered_count": len(recovered),
                    "recovered_orders": [p.razorpay_order_id for p in recovered],
                    "entitlements": get_entitlements_dict(user),
                }
            ),
            200,
        )
    except PaymentError as exc:
        return jsonify({"error": {"code": "reconcile_failed", "message": str(exc)}}), 400


@app_routes_bp.post("/api/payments/webhook")
@csrf.exempt
def razorpay_webhook():
    """Signed Razorpay Test Mode webhook handler (active when RAZORPAY_WEBHOOK_SECRET is set)."""
    if is_rate_limited("razorpay_webhook", max_requests=120, window_seconds=60):
        return jsonify({"error": {"code": "rate_limited", "message": "Too many webhook requests."}}), 429
    payment_service = current_app.extensions["payment_service"]
    if not payment_service.webhook_configured:
        return (
            jsonify(
                {
                    "error": {
                        "code": "webhook_not_configured",
                        "message": "RAZORPAY_WEBHOOK_SECRET is not configured in .env.",
                    }
                }
            ),
            503,
        )
    sig = request.headers.get("X-Razorpay-Signature", "")
    try:
        outcome = payment_service.verify_webhook_and_process(request.get_data(cache=True), sig)
        return jsonify(outcome), 200
    except PaymentError as exc:
        return jsonify({"error": {"code": "invalid_webhook", "message": str(exc)}}), 400


@app_routes_bp.get("/billing/success/<int:payment_id>")
@login_required
def payment_success(payment_id: int):
    rec = db.session.get(Payment, payment_id)
    if rec is None:
        abort(404)
    if rec.user_id != g.current_user.id and not g.current_user.is_admin:
        abort(403)
    if rec.status != "verified":
        flash("This transaction is not verified as captured.", "error")
        return redirect(url_for("app_routes.billing"))
    entitlements = get_entitlements_dict(g.current_user)
    return render_template("user/payment_success.html", payment=rec, entitlements=entitlements)


@app_routes_bp.post("/api/payments/failure")
@login_required
def payment_failure():
    user: User = g.current_user
    if is_identifier_rate_limited("pay_failure", str(user.id), max_requests=20, window_seconds=300):
        return jsonify({"error": {"code": "rate_limited", "message": "Too many requests."}}), 429
    payment_service = current_app.extensions["payment_service"]
    data = request.get_json(silent=True) or {}
    payment_service.record_failure(
        user,
        razorpay_order_id=str(data.get("razorpay_order_id") or ""),
        reason=str(data.get("reason") or "Checkout dismissed or failed."),
    )
    return jsonify({"status": "recorded"}), 200


@app_routes_bp.post("/billing/downgrade")
@login_required
def billing_downgrade():
    downgrade_to_free(g.current_user)
    flash("Your subscription has been downgraded to the Free plan.", "success")
    return redirect(url_for("app_routes.billing"))


@app_routes_bp.post("/billing/enterprise-request")
@login_required
def enterprise_request():
    user: User = g.current_user
    if is_identifier_rate_limited("enterprise_req", str(user.id), max_requests=5, window_seconds=600):
        flash("Too many enterprise requests. Please wait before submitting again.", "error")
        return redirect(url_for("app_routes.billing"))
    company = "".join(ch for ch in (request.form.get("company") or "").strip() if ch >= " ")[:140]
    notes = (request.form.get("notes") or "").strip()[:1500]
    if len(company) < 2:
        flash("Please provide your organization name.", "error")
    else:
        fb = Feedback(
            user_id=user.id,
            email=user.email,
            category="enterprise_request",
            message=f"Enterprise Upgrade Request — Org: {company}. Notes: {notes}",
            status="open",
        )
        db.session.add(fb)
        db.session.commit()
        flash("Enterprise upgrade request submitted. Our team will review it in the admin queue.", "success")
    return redirect(url_for("app_routes.billing"))


@app_routes_bp.get("/billing/receipt/<int:payment_id>")
@login_required
def payment_receipt(payment_id: int):
    rec = db.session.get(Payment, payment_id)
    if rec is None:
        abort(404)
    if rec.user_id != g.current_user.id and not g.current_user.is_admin:
        abort(403)
    return render_template("user/receipt.html", payment=rec)


# ======================================
# Enterprise Team Workspace
# ======================================

@app_routes_bp.route("/team", methods=["GET", "POST"])
@login_required
def team():
    user: User = g.current_user
    plan = effective_plan_config(user)
    org = _get_user_active_org(user)

    newly_generated_api_key: str | None = None
    if request.method == "POST":
        if is_identifier_rate_limited("team_action", str(user.id), max_requests=20, window_seconds=300):
            flash("Too many team actions. Please wait a few minutes.", "error")
            return redirect(url_for("app_routes.team"))
        if not plan["team_workspace"]:
            flash("Team workspace features require an Enterprise plan.", "error")
            return redirect(url_for("app_routes.billing"))

        action = request.form.get("action") or ""
        if action == "create_org" and org is None:
            name = (request.form.get("org_name") or "").strip()
            if len(name) < 2:
                flash("Organization name must be at least 2 characters.", "error")
            else:
                slug_base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-") or "org"
                slug = f"{slug_base}-{secrets.token_hex(3)}"
                org = Organization(name=name[:140], slug=slug, owner_id=user.id, monthly_limit=plan["monthly_limit"])
                db.session.add(org)
                db.session.flush()
                mem = TeamMembership(
                    org_id=org.id,
                    user_id=user.id,
                    invited_email=user.email,
                    role="owner",
                    status="active",
                )
                db.session.add(mem)
                db.session.commit()
                flash(f"Organization '{org.name}' created.", "success")
        elif action == "invite_member" and org and org.owner_id == user.id:
            email = (request.form.get("email") or "").strip().lower()
            role = (request.form.get("role") or "analyst").strip()
            if role not in {"admin", "analyst", "viewer"}:
                role = "analyst"
            if not is_valid_email(email):
                flash("Please enter a valid teammate email address.", "error")
            elif TeamMembership.query.filter_by(org_id=org.id, invited_email=email).first():
                flash("That email is already invited or a member of this organization.", "error")
            else:
                existing_user = User.query.filter_by(email=email).first()
                mem = TeamMembership(
                    org_id=org.id,
                    user_id=existing_user.id if existing_user else None,
                    invited_email=email,
                    role=role,
                    status="active" if existing_user else "invited",
                )
                db.session.add(mem)
                db.session.commit()
                flash(f"Added {email} as {role}.", "success")
        elif action == "remove_member" and org and org.owner_id == user.id:
            mem_id = request.form.get("member_id", type=int)
            mem = TeamMembership.query.filter_by(id=mem_id, org_id=org.id).first()
            if mem and mem.role != "owner":
                db.session.delete(mem)
                db.session.commit()
                flash("Team member removed.", "success")
        elif action == "generate_api_key" and org and org.owner_id == user.id:
            owner_mem = TeamMembership.query.filter_by(org_id=org.id, user_id=user.id).first()
            if owner_mem:
                raw_key = f"ss_ent_{secrets.token_urlsafe(24)}"
                owner_mem.api_key_prefix = raw_key[:14]
                owner_mem.api_key_hash = generate_password_hash(raw_key)
                db.session.commit()
                # Render once in response body (never store raw secret in signed session cookie)
                newly_generated_api_key = raw_key
                members = TeamMembership.query.filter_by(org_id=org.id).all()
                shared_reports = (
                    Investigation.query.filter_by(org_id=org.id, is_shared_with_org=True)
                    .order_by(Investigation.created_at.desc())
                    .limit(25)
                    .all()
                )
                return render_template(
                    "user/team.html",
                    plan=plan,
                    org=org,
                    members=members,
                    shared_reports=shared_reports,
                    api_key_prefix=owner_mem.api_key_prefix,
                    newly_generated_api_key=newly_generated_api_key,
                )
        return redirect(url_for("app_routes.team"))

    members = TeamMembership.query.filter_by(org_id=org.id).all() if org else []
    shared_reports = (
        Investigation.query.filter_by(org_id=org.id, is_shared_with_org=True)
        .order_by(Investigation.created_at.desc())
        .limit(25)
        .all()
        if org
        else []
    )
    owner_mem = TeamMembership.query.filter_by(org_id=org.id, user_id=user.id).first() if org else None
    return render_template(
        "user/team.html",
        plan=plan,
        org=org,
        members=members,
        shared_reports=shared_reports,
        api_key_prefix=owner_mem.api_key_prefix if owner_mem else None,
        newly_generated_api_key=newly_generated_api_key,
    )
