"""Subscription plans, permission gating, expiry checks, and atomic usage tracking."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import update
from sqlalchemy.exc import IntegrityError

from extensions import db
from models import AdminAuditLog, Subscription, UsageRecord, User

PLANS: dict[str, dict[str, Any]] = {
    "free": {
        "key": "free",
        "name": "Free",
        "price_inr": 0,
        "amount_paise": 0,
        "billing_label": "Rs. 0 / month",
        "monthly_limit": 5,
        "copilot_monthly_limit": 0,
        "research_monthly_limit": 0,
        "deep_research": False,
        "screenshot_analysis": False,
        "identity_verification": False,
        "history_access": False,
        "detailed_risk_breakdown": False,
        "pdf_reports": False,
        "advanced_filters": False,
        "copilot": False,
        "qr_investigation": False,
        "evidence_graph": False,
        "shareable_reports": False,
        "team_workspace": False,
        "api_access": False,
        "features": [
            "5 investigations per month",
            "Message and URL analysis",
            "Basic risk assessment",
            "Source citations (You.com + Tavily)",
            "Safety recommendations",
        ],
    },
    "pro": {
        "key": "pro",
        "name": "Pro",
        "price_inr": 199,
        "amount_paise": 19900,
        "billing_label": "Rs. 199 / month",
        "monthly_limit": 100,
        "copilot_monthly_limit": 150,
        "research_monthly_limit": 50,
        "deep_research": True,
        "screenshot_analysis": True,
        "identity_verification": True,
        "history_access": True,
        "detailed_risk_breakdown": True,
        "pdf_reports": True,
        "advanced_filters": True,
        "copilot": True,
        "qr_investigation": True,
        "evidence_graph": True,
        "shareable_reports": True,
        "team_workspace": False,
        "api_access": False,
        "features": [
            "100 investigations per month",
            "All Free plan features",
            "Gemini screenshot analysis",
            "Deep You.com research",
            "Identity & company verification",
            "Detailed risk intelligence",
            "Persistent investigation history",
            "Downloadable PDF reports",
            "Advanced search and filters",
        ],
    },
    "enterprise": {
        "key": "enterprise",
        "name": "Enterprise",
        "price_inr": None,
        "amount_paise": 0,
        "billing_label": "Custom pricing",
        "monthly_limit": 500,
        "copilot_monthly_limit": 1000,
        "research_monthly_limit": 250,
        "deep_research": True,
        "screenshot_analysis": True,
        "identity_verification": True,
        "history_access": True,
        "detailed_risk_breakdown": True,
        "pdf_reports": True,
        "advanced_filters": True,
        "copilot": True,
        "qr_investigation": True,
        "evidence_graph": True,
        "shareable_reports": True,
        "team_workspace": True,
        "api_access": True,
        "features": [
            "All Pro features included",
            "Configurable monthly investigation limits",
            "Organization workspace & team invitations",
            "Shared investigation reports & RBAC roles",
            "Developer API key management",
        ],
    },
}


def current_period_ym() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def _record_sub_audit(user: User, action: str, details: str, actor_id: int | None = None) -> None:
    db.session.add(
        AdminAuditLog(
            admin_id=actor_id,
            action=action,
            target_type="subscription",
            target_id=str(user.id),
            details=f"user={user.email} | {details}"[:600],
        )
    )


def get_or_create_subscription(user: User) -> Subscription:
    """Ensure user has a Subscription row and auto-expire paid plans past due."""
    sub = (
        Subscription.query.filter_by(user_id=user.id)
        .populate_existing()
        .first()
    )
    if sub is None:
        sub = Subscription(
            user_id=user.id,
            plan="free",
            status="active",
            monthly_limit=PLANS["free"]["monthly_limit"],
            started_at=datetime.now(timezone.utc),
        )
        db.session.add(sub)
        db.session.commit()
    elif sub.is_expired and sub.status == "active":
        prev_plan = sub.plan
        sub.status = "expired"
        sub.plan = "free"
        sub.monthly_limit = PLANS["free"]["monthly_limit"]
        _record_sub_audit(user, "subscription_expired", f"Reverted from {prev_plan} to free after expiration.")
        db.session.commit()
    return sub


def effective_plan_config(user: User) -> dict[str, Any]:
    """Return active plan config dictionary with subscription's configured monthly limit."""
    sub = get_or_create_subscription(user)
    base = dict(PLANS.get(sub.plan, PLANS["free"]))
    base["monthly_limit"] = sub.monthly_limit or base["monthly_limit"]
    base["copilot_monthly_limit"] = (
        sub.copilot_monthly_limit
        if sub.copilot_monthly_limit
        else base.get("copilot_monthly_limit", 0)
    )
    base["research_monthly_limit"] = (
        sub.research_monthly_limit
        if sub.research_monthly_limit
        else base.get("research_monthly_limit", 0)
    )
    base["status"] = sub.status
    base["started_at"] = sub.started_at
    base["expires_at"] = sub.expires_at
    base["is_active_paid"] = sub.plan in ("pro", "enterprise") and sub.status == "active" and not sub.is_expired
    return base


def get_monthly_usage(user: User) -> int:
    ym = current_period_ym()
    rec = UsageRecord.query.filter_by(user_id=user.id, period_ym=ym).first()
    return rec.count if rec else 0


def get_entitlements_dict(user: User) -> dict[str, Any]:
    """Serializable entitlement snapshot read directly from the database."""
    cfg = effective_plan_config(user)
    used = get_monthly_usage(user)
    limit = int(cfg["monthly_limit"])
    return {
        "plan": cfg["key"],
        "plan_name": cfg["name"],
        "status": cfg["status"],
        "period_ym": current_period_ym(),
        "used": used,
        "limit": limit,
        "remaining": max(0, limit - used),
        "started_at": cfg["started_at"].isoformat() if cfg["started_at"] else None,
        "expires_at": cfg["expires_at"].isoformat() if cfg["expires_at"] else None,
        "features": {
            "deep_research": bool(cfg["deep_research"]),
            "screenshot_analysis": bool(cfg["screenshot_analysis"]),
            "identity_verification": bool(cfg["identity_verification"]),
            "detailed_risk_breakdown": bool(cfg["detailed_risk_breakdown"]),
            "pdf_reports": bool(cfg["pdf_reports"]),
            "advanced_filters": bool(cfg["advanced_filters"]),
            "copilot": bool(cfg.get("copilot")),
            "qr_investigation": bool(cfg.get("qr_investigation")),
            "evidence_graph": bool(cfg.get("evidence_graph")),
            "shareable_reports": bool(cfg.get("shareable_reports")),
            "team_workspace": bool(cfg["team_workspace"]),
            "api_access": bool(cfg["api_access"]),
        },
    }


def consume_investigation_quota(user: User) -> tuple[bool, int, int]:
    """Atomically check and increment the user's monthly investigation quota.

    Note: Usage records are keyed strictly by ``(user_id, period_ym)`` and are
    NEVER reset on plan upgrades, renewals, or downgrades.
    """
    cfg = effective_plan_config(user)
    limit = int(cfg["monthly_limit"])
    ym = current_period_ym()

    rec = UsageRecord.query.filter_by(user_id=user.id, period_ym=ym).first()
    if rec is None:
        rec = UsageRecord(user_id=user.id, period_ym=ym, count=0)
        db.session.add(rec)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()

    stmt = (
        update(UsageRecord)
        .where(
            UsageRecord.user_id == user.id,
            UsageRecord.period_ym == ym,
            UsageRecord.count < limit,
        )
        .values(count=UsageRecord.count + 1, updated_at=datetime.now(timezone.utc))
    )
    result = db.session.execute(stmt)
    db.session.commit()

    updated = UsageRecord.query.filter_by(user_id=user.id, period_ym=ym).first()
    used = updated.count if updated else 0
    return (result.rowcount == 1), used, limit


def refund_investigation_quota(user: User) -> None:
    """Decrement quota if an investigation failed completely due to server/provider error."""
    ym = current_period_ym()
    stmt = (
        update(UsageRecord)
        .where(
            UsageRecord.user_id == user.id,
            UsageRecord.period_ym == ym,
            UsageRecord.count > 0,
        )
        .values(count=UsageRecord.count - 1, updated_at=datetime.now(timezone.utc))
    )
    db.session.execute(stmt)
    db.session.commit()


def activate_pro_subscription(
    user: User,
    days: int = 30,
    *,
    reason: str = "Verified Razorpay Test payment",
) -> Subscription:
    """Activate or extend a user's Pro subscription by ``days`` without resetting usage."""
    sub = get_or_create_subscription(user)
    now = datetime.now(timezone.utc)
    is_renewal = False
    base_expiry = now
    if sub.plan == "pro" and sub.expires_at is not None:
        exp = sub.expires_at if sub.expires_at.tzinfo else sub.expires_at.replace(tzinfo=timezone.utc)
        if exp > now:
            base_expiry = exp
            is_renewal = True

    sub.plan = "pro"
    sub.status = "active"
    sub.monthly_limit = PLANS["pro"]["monthly_limit"]
    sub.copilot_monthly_limit = PLANS["pro"]["copilot_monthly_limit"]
    sub.research_monthly_limit = PLANS["pro"]["research_monthly_limit"]
    if not is_renewal:
        sub.started_at = now
    sub.expires_at = base_expiry + timedelta(days=days)
    _record_sub_audit(
        user,
        "subscription_renewed" if is_renewal else "subscription_activated",
        f"plan=pro, expires_at={sub.expires_at.isoformat()}, reason={reason}",
    )
    db.session.commit()
    return sub


def downgrade_to_free(user: User, *, reason: str = "User requested downgrade") -> Subscription:
    sub = get_or_create_subscription(user)
    sub.plan = "free"
    sub.status = "downgraded"
    sub.monthly_limit = PLANS["free"]["monthly_limit"]
    sub.copilot_monthly_limit = 0
    sub.research_monthly_limit = 0
    sub.expires_at = None
    _record_sub_audit(user, "subscription_downgraded", f"plan=free, reason={reason}")
    db.session.commit()
    return sub


def _ensure_usage_record(user: User) -> UsageRecord:
    ym = current_period_ym()
    rec = UsageRecord.query.filter_by(user_id=user.id, period_ym=ym).first()
    if rec is None:
        rec = UsageRecord(user_id=user.id, period_ym=ym, count=0, copilot_count=0, research_count=0, qr_count=0)
        db.session.add(rec)
        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            rec = UsageRecord.query.filter_by(user_id=user.id, period_ym=ym).first()
    return rec


def consume_copilot_quota(user: User) -> tuple[bool, int, int]:
    """Atomically increment per-user Copilot message usage against plan allowance."""
    cfg = effective_plan_config(user)
    limit = int(cfg.get("copilot_monthly_limit", 0))
    if not cfg.get("copilot") or limit <= 0:
        return False, 0, limit
    rec = _ensure_usage_record(user)
    stmt = (
        update(UsageRecord)
        .where(
            UsageRecord.id == rec.id,
            UsageRecord.copilot_count < limit,
        )
        .values(copilot_count=UsageRecord.copilot_count + 1, updated_at=datetime.now(timezone.utc))
    )
    res = db.session.execute(stmt)
    db.session.commit()
    updated = db.session.get(UsageRecord, rec.id)
    return (res.rowcount == 1), (updated.copilot_count if updated else 0), limit


def increment_qr_usage(user: User) -> None:
    rec = _ensure_usage_record(user)
    db.session.execute(
        update(UsageRecord)
        .where(UsageRecord.id == rec.id)
        .values(qr_count=UsageRecord.qr_count + 1, updated_at=datetime.now(timezone.utc))
    )
    db.session.commit()


def increment_research_usage(user: User) -> None:
    rec = _ensure_usage_record(user)
    db.session.execute(
        update(UsageRecord)
        .where(UsageRecord.id == rec.id)
        .values(research_count=UsageRecord.research_count + 1, updated_at=datetime.now(timezone.utc))
    )
    db.session.commit()
