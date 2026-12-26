"""Protected administrator console routes (strictly RBAC-enforced, audited)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, flash, g, redirect, render_template, request, url_for

from extensions import db
from models import (
    AdminAuditLog,
    Feedback,
    Investigation,
    Payment,
    Subscription,
    User,
)
from services.auth_service import admin_required, escape_like, is_identifier_rate_limited, log_admin_action
from services.plan_service import PLANS, current_period_ym

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")


@admin_bp.get("")
@admin_bp.get("/")
@admin_required
def overview():
    total_users = User.query.count()
    active_users = User.query.filter_by(is_active=True, is_suspended=False).count()
    total_inv = Investigation.query.count()
    total_test_rev_paise = (
        db.session.query(db.func.coalesce(db.func.sum(Payment.amount_paise), 0))
        .filter_by(status="verified", mode="test")
        .scalar()
        or 0
    )

    plan_dist = {"free": 0, "pro": 0, "enterprise": 0}
    for plan_key, cnt in (
        db.session.query(Subscription.plan, db.func.count(Subscription.id))
        .group_by(Subscription.plan)
        .all()
    ):
        plan_dist[plan_key if plan_key in plan_dist else "free"] += cnt

    active_subs = Subscription.query.filter_by(status="active").count()
    expired_subs = Subscription.query.filter_by(status="expired").count()
    verified_tx = Payment.query.filter_by(status="verified", mode="test").count()
    failed_tx = Payment.query.filter_by(status="failed", mode="test").count()

    risk_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for lvl, cnt in (
        db.session.query(Investigation.risk_level, db.func.count(Investigation.id))
        .group_by(Investigation.risk_level)
        .all()
    ):
        risk_dist[lvl if lvl in risk_dist else "UNKNOWN"] += cnt

    open_feedback = Feedback.query.filter_by(status="open").count()
    orchestrator = current_app.extensions["orchestrator"]
    payment_service = current_app.extensions["payment_service"]

    return render_template(
        "admin/overview.html",
        total_users=total_users,
        active_users=active_users,
        total_inv=total_inv,
        test_revenue_inr=round(total_test_rev_paise / 100, 2),
        plan_dist=plan_dist,
        active_subs=active_subs,
        expired_subs=expired_subs,
        verified_tx=verified_tx,
        failed_tx=failed_tx,
        risk_dist=risk_dist,
        open_feedback=open_feedback,
        providers=orchestrator.get_provider_status(),
        payment_status=payment_service.get_status(),
    )


@admin_bp.route("/users", methods=["GET", "POST"])
@admin_required
def users():
    if request.method == "POST":
        if is_identifier_rate_limited("admin_post", str(g.current_user.id), max_requests=60, window_seconds=60):
            flash("Too many admin actions. Please slow down.", "error")
            return redirect(url_for("admin.users"))
        user_id = request.form.get("user_id", type=int)
        action = request.form.get("action") or ""
        target = db.session.get(User, user_id) if user_id else None
        if target is None:
            flash("User not found.", "error")
        elif target.id == g.current_user.id and action == "suspend":
            flash("You cannot suspend your own administrator account.", "error")
        elif action == "suspend":
            reason = (request.form.get("reason") or "Policy review").strip()[:200]
            target.is_suspended = True
            target.suspended_reason = reason
            db.session.commit()
            log_admin_action(g.current_user, "user_suspended", "user", target.id, reason)
            flash(f"Suspended {target.email}.", "success")
        elif action == "reactivate":
            target.is_suspended = False
            target.suspended_reason = None
            db.session.commit()
            log_admin_action(g.current_user, "user_reactivated", "user", target.id, "Account reactivated")
            flash(f"Reactivated {target.email}.", "success")
        return redirect(url_for("admin.users"))

    q = (request.args.get("q") or "").strip()[:120]
    query = User.query
    if q:
        like = f"%{escape_like(q)}%"
        query = query.filter(db.or_(User.email.ilike(like, escape="\\"), User.full_name.ilike(like, escape="\\")))
    all_users = query.order_by(User.created_at.desc()).limit(200).all()
    return render_template("admin/users.html", users=all_users, filter_q=q)


@admin_bp.get("/investigations")
@admin_required
def investigations():
    """Aggregate analytics only — never exposes private user investigation contents."""
    from models import ProviderMetric, UsageRecord

    total = Investigation.query.count()
    by_status = dict(
        db.session.query(Investigation.status, db.func.count(Investigation.id))
        .group_by(Investigation.status)
        .all()
    )
    by_category = (
        db.session.query(Investigation.category, db.func.count(Investigation.id))
        .group_by(Investigation.category)
        .order_by(db.func.count(Investigation.id).desc())
        .all()
    )
    by_risk = dict(
        db.session.query(Investigation.risk_level, db.func.count(Investigation.id))
        .group_by(Investigation.risk_level)
        .all()
    )
    by_language = dict(
        db.session.query(Investigation.detected_language, db.func.count(Investigation.id))
        .group_by(Investigation.detected_language)
        .all()
    )
    copilot_total = db.session.query(db.func.coalesce(db.func.sum(UsageRecord.copilot_count), 0)).scalar() or 0
    qr_total = db.session.query(db.func.coalesce(db.func.sum(UsageRecord.qr_count), 0)).scalar() or 0
    provider_stats = (
        db.session.query(
            ProviderMetric.provider,
            db.func.sum(db.case((ProviderMetric.success.is_(True), 1), else_=0)),
            db.func.sum(db.case((ProviderMetric.success.is_(False), 1), else_=0)),
        )
        .group_by(ProviderMetric.provider)
        .all()
    )
    return render_template(
        "admin/investigations.html",
        total=total,
        by_status=by_status,
        by_category=by_category,
        by_risk=by_risk,
        by_language=by_language,
        copilot_total=copilot_total,
        qr_total=qr_total,
        provider_stats=provider_stats,
    )


@admin_bp.route("/subscriptions", methods=["GET", "POST"])
@admin_required
def subscriptions():
    if request.method == "POST":
        if is_identifier_rate_limited("admin_post", str(g.current_user.id), max_requests=60, window_seconds=60):
            flash("Too many admin actions. Please slow down.", "error")
            return redirect(url_for("admin.subscriptions"))
        sub_id = request.form.get("subscription_id", type=int)
        new_plan = (request.form.get("plan") or "free").strip()
        new_limit = request.form.get("monthly_limit", type=int)
        sub = db.session.get(Subscription, sub_id) if sub_id else None
        if sub and new_plan in PLANS:
            sub.plan = new_plan
            sub.status = "active"
            sub.monthly_limit = max(1, min(new_limit or PLANS[new_plan]["monthly_limit"], 100000))
            sub.expires_at = None if new_plan == "free" else datetime.now(timezone.utc) + timedelta(days=30)
            db.session.commit()
            log_admin_action(
                g.current_user,
                "subscription_updated",
                "subscription",
                sub.id,
                f"plan={new_plan}, limit={sub.monthly_limit}",
            )
            flash("Subscription updated.", "success")
        return redirect(url_for("admin.subscriptions"))

    from models import UsageRecord

    ym = current_period_ym()
    subs = Subscription.query.order_by(Subscription.updated_at.desc()).limit(200).all()
    usage_map = {
        rec.user_id: rec.count
        for rec in UsageRecord.query.filter_by(period_ym=ym).all()
    }
    sub_logs = (
        AdminAuditLog.query.filter(AdminAuditLog.target_type.in_(["subscription", "payment"]))
        .order_by(AdminAuditLog.created_at.desc())
        .limit(40)
        .all()
    )
    return render_template(
        "admin/subscriptions.html",
        subs=subs,
        plans=PLANS,
        usage_map=usage_map,
        period_ym=ym,
        sub_logs=sub_logs,
    )


@admin_bp.get("/payments")
@admin_required
def payments():
    items = Payment.query.order_by(Payment.created_at.desc()).limit(200).all()
    verified_sum = sum(p.amount_paise for p in items if p.status == "verified" and p.mode == "test")
    verified_count = sum(1 for p in items if p.status == "verified" and p.mode == "test")
    failed_count = sum(1 for p in items if p.status == "failed")
    pending_count = sum(1 for p in items if p.status == "created")
    return render_template(
        "admin/payments.html",
        payments=items,
        test_revenue_inr=round(verified_sum / 100, 2),
        verified_count=verified_count,
        failed_count=failed_count,
        pending_count=pending_count,
    )


@admin_bp.get("/monitoring")
@admin_required
def monitoring():
    orchestrator = current_app.extensions["orchestrator"]
    payment_service = current_app.extensions["payment_service"]
    partial_or_err = (
        Investigation.query.filter(Investigation.status.in_(["partial", "failed", "inconclusive"]))
        .order_by(Investigation.created_at.desc())
        .limit(50)
        .all()
    )
    return render_template(
        "admin/monitoring.html",
        providers=orchestrator.get_provider_status(),
        payment_status=payment_service.get_status(),
        error_events=[
            {
                "id": inv.public_id,
                "status": inv.status,
                "timestamp": inv.created_at,
                "errors": (inv.to_contract_dict().get("metadata") or {}).get("errors", []),
            }
            for inv in partial_or_err
        ],
    )


@admin_bp.route("/feedback", methods=["GET", "POST"])
@admin_required
def feedback():
    if request.method == "POST":
        if is_identifier_rate_limited("admin_post", str(g.current_user.id), max_requests=60, window_seconds=60):
            flash("Too many admin actions. Please slow down.", "error")
            return redirect(url_for("admin.feedback"))
        fb_id = request.form.get("feedback_id", type=int)
        status = (request.form.get("status") or "reviewed").strip()
        fb = db.session.get(Feedback, fb_id) if fb_id else None
        if fb and status in {"open", "reviewed", "closed"}:
            fb.status = status
            db.session.commit()
            log_admin_action(g.current_user, "feedback_status", "feedback", fb.id, f"status={status}")
            flash("Feedback status updated.", "success")
        return redirect(url_for("admin.feedback"))

    items = Feedback.query.order_by(Feedback.created_at.desc()).limit(200).all()
    return render_template("admin/feedback.html", items=items)


@admin_bp.get("/audit-logs")
@admin_required
def audit_logs():
    logs = AdminAuditLog.query.order_by(AdminAuditLog.created_at.desc()).limit(200).all()
    return render_template("admin/audit_logs.html", logs=logs)
