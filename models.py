"""SQLAlchemy database models for ScamShield-AI."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from extensions import db


def utcnow() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def _loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return default


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="user")  # user | admin
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    is_suspended = db.Column(db.Boolean, nullable=False, default=False)
    suspended_reason = db.Column(db.String(255), nullable=True)
    email_verified = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)

    subscription = db.relationship("Subscription", backref="user", uselist=False, cascade="all, delete-orphan")
    investigations = db.relationship("Investigation", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    payments = db.relationship("Payment", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    usage_records = db.relationship("UsageRecord", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    memberships = db.relationship("TeamMembership", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    feedback_items = db.relationship("Feedback", backref="user", lazy="dynamic")

    @property
    def is_admin(self) -> bool:
        return self.role == "admin" and not self.is_suspended and self.is_active

    def can_login(self) -> bool:
        return self.is_active and not self.is_suspended


class Subscription(db.Model):
    __tablename__ = "subscriptions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), unique=True, nullable=False, index=True)
    plan = db.Column(db.String(30), nullable=False, default="free")  # free | pro | enterprise
    status = db.Column(db.String(30), nullable=False, default="active")  # active | expired | downgraded | cancelled
    monthly_limit = db.Column(db.Integer, nullable=False, default=5)
    copilot_monthly_limit = db.Column(db.Integer, nullable=False, default=0)
    research_monthly_limit = db.Column(db.Integer, nullable=False, default=0)
    started_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    @property
    def is_expired(self) -> bool:
        if self.plan == "free" or self.expires_at is None:
            return False
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return utcnow() >= exp


class UsageRecord(db.Model):
    __tablename__ = "usage_records"
    __table_args__ = (db.UniqueConstraint("user_id", "period_ym", name="uq_usage_user_period"),)

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    period_ym = db.Column(db.String(7), nullable=False, index=True)  # YYYY-MM
    count = db.Column(db.Integer, nullable=False, default=0)
    copilot_count = db.Column(db.Integer, nullable=False, default=0)
    research_count = db.Column(db.Integer, nullable=False, default=0)
    qr_count = db.Column(db.Integer, nullable=False, default=0)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class Organization(db.Model):
    __tablename__ = "organizations"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(140), nullable=False)
    slug = db.Column(db.String(140), unique=True, nullable=False, index=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    monthly_limit = db.Column(db.Integer, nullable=False, default=500)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    owner = db.relationship("User", foreign_keys=[owner_id])
    members = db.relationship("TeamMembership", backref="organization", cascade="all, delete-orphan")


class TeamMembership(db.Model):
    __tablename__ = "team_memberships"

    id = db.Column(db.Integer, primary_key=True)
    org_id = db.Column(db.Integer, db.ForeignKey("organizations.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    invited_email = db.Column(db.String(255), nullable=False, index=True)
    role = db.Column(db.String(20), nullable=False, default="analyst")  # owner | admin | analyst | viewer
    status = db.Column(db.String(20), nullable=False, default="invited")  # active | invited
    api_key_prefix = db.Column(db.String(16), nullable=True)
    api_key_hash = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)


class Investigation(db.Model):
    __tablename__ = "investigations"

    id = db.Column(db.Integer, primary_key=True)
    public_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    org_id = db.Column(db.Integer, db.ForeignKey("organizations.id"), nullable=True, index=True)
    is_shared_with_org = db.Column(db.Boolean, nullable=False, default=False)

    input_type = db.Column(db.String(20), nullable=False, default="message")
    input_preview = db.Column(db.String(240), nullable=True)
    submitted_url = db.Column(db.String(1024), nullable=True)
    deep_research = db.Column(db.Boolean, nullable=False, default=False)

    status = db.Column(db.String(20), nullable=False, default="completed")  # completed | partial | failed
    category = db.Column(db.String(80), nullable=False, default="General / Suspicious")
    risk_score = db.Column(db.Integer, nullable=True)
    risk_level = db.Column(db.String(20), nullable=False, default="UNKNOWN", index=True)
    verdict = db.Column(db.String(40), nullable=False, default="not_evaluated")
    summary = db.Column(db.Text, nullable=True)

    risk_reasons_json = db.Column(db.Text, nullable=True)
    risk_breakdown_json = db.Column(db.Text, nullable=True)
    warning_signs_json = db.Column(db.Text, nullable=True)
    claims_json = db.Column(db.Text, nullable=True)
    identity_json = db.Column(db.Text, nullable=True)
    url_findings_json = db.Column(db.Text, nullable=True)
    recommendations_json = db.Column(db.Text, nullable=True)
    limitations_json = db.Column(db.Text, nullable=True)
    metadata_json = db.Column(db.Text, nullable=True)

    detected_language = db.Column(db.String(20), nullable=False, default="en")
    output_language = db.Column(db.String(20), nullable=False, default="en")
    evidence_sufficiency = db.Column(db.String(20), nullable=False, default="INSUFFICIENT")
    source_quality = db.Column(db.String(20), nullable=False, default="NONE")
    privacy_redactions_json = db.Column(db.Text, nullable=True)
    qr_payload_json = db.Column(db.Text, nullable=True)
    graph_json = db.Column(db.Text, nullable=True)

    is_public_shared = db.Column(db.Boolean, nullable=False, default=False)
    share_token = db.Column(db.String(64), unique=True, nullable=True, index=True)
    share_expires_at = db.Column(db.DateTime(timezone=True), nullable=True)
    share_redacted = db.Column(db.Boolean, nullable=False, default=True)

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    evidence_items = db.relationship("Evidence", backref="investigation", cascade="all, delete-orphan")
    copilot_messages = db.relationship("CopilotMessage", backref="investigation", cascade="all, delete-orphan")

    def to_contract_dict(self) -> dict[str, Any]:
        """Serialize investigation matching docs/api_contract.md."""
        return {
            "id": self.public_id,
            "db_id": self.id,
            "timestamp": self.created_at.isoformat() if self.created_at else None,
            "status": self.status,
            "input_type": self.input_type,
            "category": self.category,
            "deep_research": self.deep_research,
            "detected_language": self.detected_language,
            "output_language": self.output_language,
            "privacy_redactions": _loads(self.privacy_redactions_json, {}),
            "qr_payload": _loads(self.qr_payload_json, None),
            "risk": {
                "score": self.risk_score,
                "level": self.risk_level,
                "verdict": self.verdict,
                "reasons": _loads(self.risk_reasons_json, []),
                "breakdown": _loads(self.risk_breakdown_json, []),
                "evidence_sufficiency": self.evidence_sufficiency,
                "source_quality": self.source_quality,
            },
            "summary": self.summary,
            "warning_signs": _loads(self.warning_signs_json, []),
            "red_flags": _loads(self.warning_signs_json, []),
            "claims": _loads(self.claims_json, []),
            "identity_verification": _loads(self.identity_json, {}),
            "url_findings": _loads(self.url_findings_json, []),
            "evidence": [item.to_dict() for item in self.evidence_items],
            "graph": _loads(self.graph_json, {}),
            "recommendations": _loads(self.recommendations_json, []),
            "limitations": _loads(self.limitations_json, []),
            "metadata": _loads(self.metadata_json, {}),
            "is_shared_with_org": self.is_shared_with_org,
            "is_public_shared": self.is_public_shared,
            "share_token": self.share_token,
            "share_expires_at": self.share_expires_at.isoformat() if self.share_expires_at else None,
            "share_redacted": self.share_redacted,
        }


class Evidence(db.Model):
    __tablename__ = "evidence"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(db.Integer, db.ForeignKey("investigations.id"), nullable=False, index=True)
    external_id = db.Column(db.String(32), nullable=False)
    title = db.Column(db.String(512), nullable=False)
    url = db.Column(db.String(1024), nullable=False)
    domain = db.Column(db.String(255), nullable=False, default="")
    snippet = db.Column(db.Text, nullable=True)
    provider = db.Column(db.String(40), nullable=False)
    category = db.Column(db.String(60), nullable=False, default="general")
    stance = db.Column(db.String(20), nullable=False, default="unverified")  # supporting | conflicting | unverified
    associated_claim = db.Column(db.String(255), nullable=True)
    relevance_note = db.Column(db.String(255), nullable=True)
    retrieved_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.external_id,
            "title": self.title,
            "url": self.url,
            "domain": self.domain,
            "snippet": self.snippet or "",
            "provider": self.provider,
            "category": self.category,
            "status": self.stance,
            "associated_claim": self.associated_claim,
            "relevance_note": self.relevance_note,
            "retrieved_at": self.retrieved_at.isoformat() if self.retrieved_at else None,
        }


class Payment(db.Model):
    __tablename__ = "payments"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    razorpay_order_id = db.Column(db.String(100), unique=True, nullable=False, index=True)
    razorpay_payment_id = db.Column(db.String(100), unique=True, nullable=True, index=True)
    plan = db.Column(db.String(30), nullable=False, default="pro")
    amount_paise = db.Column(db.Integer, nullable=False)
    currency = db.Column(db.String(10), nullable=False, default="INR")
    status = db.Column(db.String(20), nullable=False, default="created")  # created | verified | failed | duplicate
    mode = db.Column(db.String(10), nullable=False, default="test")
    receipt_number = db.Column(db.String(64), unique=True, nullable=False)
    failure_reason = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    verified_at = db.Column(db.DateTime(timezone=True), nullable=True)


class Feedback(db.Model):
    __tablename__ = "feedback"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    email = db.Column(db.String(255), nullable=True)
    category = db.Column(db.String(50), nullable=False, default="general")  # general | bug | feature | enterprise_request
    message = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), nullable=False, default="open")  # open | reviewed | closed
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)


class CopilotMessage(db.Model):
    __tablename__ = "copilot_messages"

    id = db.Column(db.Integer, primary_key=True)
    investigation_id = db.Column(db.Integer, db.ForeignKey("investigations.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    role = db.Column(db.String(20), nullable=False)  # user | assistant
    content = db.Column(db.Text, nullable=False)
    citations_json = db.Column(db.Text, nullable=True)
    used_live_search = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "role": self.role,
            "content": self.content,
            "citations": _loads(self.citations_json, []),
            "used_live_search": self.used_live_search,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ProviderMetric(db.Model):
    __tablename__ = "provider_metrics"

    id = db.Column(db.Integer, primary_key=True)
    provider = db.Column(db.String(40), nullable=False, index=True)
    success = db.Column(db.Boolean, nullable=False, default=True)
    error_type = db.Column(db.String(120), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class AdminAuditLog(db.Model):
    __tablename__ = "admin_audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    admin_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True, index=True)
    action = db.Column(db.String(80), nullable=False, index=True)
    target_type = db.Column(db.String(40), nullable=False)
    target_id = db.Column(db.String(64), nullable=True)
    details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    admin = db.relationship("User", foreign_keys=[admin_id])
