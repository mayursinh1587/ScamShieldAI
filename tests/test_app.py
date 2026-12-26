"""Comprehensive automated tests for ScamShield AI full-stack platform."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
from unittest.mock import MagicMock

import pytest
from PIL import Image

from app import create_app
from extensions import db
from models import AdminAuditLog, Investigation, Payment, Subscription, User
from services import ServiceError, ServiceNotConfiguredError
from services.auth_service import hash_password
from services.evidence_service import EvidenceItem, EvidenceService
from services.gemini_service import GeminiAnalysisResult, GeminiService
from services.investigation import InvestigationOrchestrator, InvestigationRequest
from services.payment_service import PaymentError, RazorpayTestService
from services.plan_service import PLANS, activate_pro_subscription
from services.risk_engine import RiskEngine, RiskLevel
from services.url_intelligence import UrlIntelligenceService
from services.youcom_service import YouComService


@pytest.fixture()
def app():
    test_app = create_app(
        {
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            "WTF_CSRF_ENABLED": False,
            "SECRET_KEY": "test-secret-key",
        }
    )
    with test_app.app_context():
        db.create_all()
        yield test_app
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


def _create_user(email: str, password: str = "StrongPass1!", role: str = "user", plan: str = "free") -> User:
    user = User(
        email=email,
        full_name="Test User",
        password_hash=hash_password(password),
        role=role,
        is_active=True,
        is_suspended=False,
    )
    db.session.add(user)
    db.session.flush()
    db.session.add(
        Subscription(
            user_id=user.id,
            plan=plan,
            status="active",
            monthly_limit=PLANS[plan]["monthly_limit"],
        )
    )
    db.session.commit()
    return user


def _login(client, email: str, password: str = "StrongPass1!"):
    return client.post("/login", data={"email": email, "password": password}, follow_redirects=False)


def test_public_pages_and_health(client):
    for route in ["/", "/pricing", "/about", "/support", "/privacy", "/login", "/signup", "/password-reset"]:
        r = client.get(route)
        assert r.status_code == 200, f"Route {route} failed"
    assert b"ScamShield AI" in client.get("/").data
    assert b"Investigate Before You Trust." in client.get("/").data
    assert b"logo-dark-official.png" in client.get("/").data
    assert b"logo-light-official.png" in client.get("/").data
    assert b"favicon.png" in client.get("/").data
    assert client.get("/static/images/logo-dark-official.png").status_code == 200
    assert client.get("/static/images/logo-light-official.png").status_code == 200
    assert client.get("/static/images/logo-mark.png").status_code == 200
    assert client.get("/static/images/favicon.png").status_code == 200
    assert client.get("/static/fonts/PlusJakartaSans-Variable.woff2").status_code == 200

    health = client.get("/health").get_json()
    assert health["status"] == "ok"
    assert set(health["providers"].keys()) == {"gemini", "youcom", "tavily"}
    assert "payment" in health


def test_signup_login_logout_profile_and_delete(app, client):
    # Signup assigns role='user' even if attacker tries passing role='admin'
    r = client.post(
        "/signup",
        data={
            "full_name": "Alice Tester",
            "email": "alice@example.com",
            "password": "StrongPass1!",
            "confirm_password": "StrongPass1!",
            "role": "admin",
        },
        follow_redirects=False,
    )
    assert r.status_code == 302
    with app.app_context():
        u = User.query.filter_by(email="alice@example.com").first()
        assert u is not None and u.role == "user"

    # Dashboard accessible
    assert client.get("/dashboard").status_code == 200

    # Profile update & password change
    assert client.post("/profile", data={"action": "update_profile", "full_name": "Alice Updated"}).status_code == 302
    assert (
        client.post(
            "/profile",
            data={
                "action": "change_password",
                "current_password": "StrongPass1!",
                "new_password": "NewStrongPass2!",
                "confirm_password": "NewStrongPass2!",
            },
        ).status_code
        == 302
    )

    # Logout & login with new password
    client.post("/logout")
    assert client.get("/dashboard").status_code == 302
    assert _login(client, "alice@example.com", "StrongPass1!").status_code == 401
    assert _login(client, "alice@example.com", "NewStrongPass2!").status_code == 302

    # Account deletion
    client.post("/profile", data={"action": "delete_account", "confirm_email": "alice@example.com"})
    with app.app_context():
        assert User.query.filter_by(email="alice@example.com").first() is None


def test_url_intelligence_and_risk_engine():
    svc = UrlIntelligenceService()
    urls = svc.extract_urls("Verify at http://admin:pw@192.0.2.10/login or https://bit.ly/abc.")
    assert len(urls) == 2
    f0 = svc.inspect_url(urls[0])
    assert "non_https_scheme" in f0.structural_flags
    assert "embedded_userinfo" in f0.structural_flags
    assert "ip_literal_host" in f0.structural_flags
    assert "sensitive_path_keywords" in f0.structural_flags
    f1 = svc.inspect_url(urls[1])
    assert "url_shortener" in f1.structural_flags

    lookalike = svc.inspect_url("https://paypal-security-verify.xyz/account", claimed_brand="PayPal")
    assert "brand_lookalike_mismatch" in lookalike.structural_flags
    assert "high_abuse_tld" in lookalike.structural_flags

    engine = RiskEngine()
    unknown = engine.evaluate()
    assert unknown.score is None and unknown.level == RiskLevel.UNKNOWN

    high = engine.evaluate(
        url_findings=[f0.to_dict()],
        gemini_signals={"category": "Phishing", "warning_signs": [{"severity": "HIGH"}, {"severity": "HIGH"}]},
        evidence_signals=[{"status": "conflicting"}],
    )
    assert high.score is not None and high.score >= 50
    assert high.level in (RiskLevel.HIGH, RiskLevel.CRITICAL)
    assert len(high.breakdown) >= 2


def test_unconfigured_services_raise_honest_errors():
    with pytest.raises(ServiceNotConfiguredError):
        GeminiService(api_key="").analyze_content("test")
    with pytest.raises(ServiceNotConfiguredError):
        YouComService(api_key="").search_web("test")
    with pytest.raises(ServiceNotConfiguredError):
        EvidenceService(youcom_service=YouComService(api_key=""), tavily_api_key="").gather_evidence(["test"])


def test_api_investigate_auth_quota_pdf_and_isolation(app, client):
    # Unauthenticated returns 401 JSON
    r = client.post("/api/investigate", json={"text": "suspicious link"})
    assert r.status_code == 401

    # Mock orchestrator to verify persistence, partial failure handling, quota, PDF, and isolation
    mock_orch = MagicMock(spec=InvestigationOrchestrator)
    mock_orch.get_provider_status.return_value = {
        "gemini": {"configured": True},
        "youcom": {"configured": True},
        "tavily": {"configured": False},
    }
    real_orch = InvestigationOrchestrator(
        gemini_service=MagicMock(is_configured=True),
        youcom_service=MagicMock(is_configured=True),
        evidence_service=MagicMock(is_configured=True),
    )
    real_orch.gemini.analyze_content.return_value = GeminiAnalysisResult(
        category="Phishing",
        summary="Urgent bank suspension message pointing to raw IP login.",
        warning_signs=[{"title": "Urgency", "severity": "HIGH", "observation": "Account suspended", "explanation": "Pressure tactic"}],
        claims=[{"organization": "ExampleBank", "offer_or_request": "Verify account", "payment_demand": None, "urls": [], "verification_status": "unverified"}],
        identity_claim={"claimed_identity": "ExampleBank", "expected_domain_hint": "examplebank.example"},
        search_queries=["ExampleBank phishing alert"],
        recommendations=["Contact bank via official app."],
        limitations=["Provider timeout on supplementary source."],
        model="gemini-2.5-flash",
    )
    real_orch.evidence.gather_evidence.return_value = {
        "evidence": [
            EvidenceItem(
                id="EV-001",
                title="Scam Warning",
                url="https://example.org/warning",
                domain="example.org",
                snippet="Phishing alert regarding fake bank login.",
                provider="youcom",
                category="scam_report",
                stance="conflicting",
            )
        ],
        "providers_used": ["youcom"],
        "errors": ["Tavily timeout"],
        "deep_research_summary": None,
    }
    app.extensions["orchestrator"] = real_orch

    with app.app_context():
        _create_user("free@example.com", plan="free")
        _create_user("other@example.com", plan="pro")

    _login(client, "free@example.com")

    # Free user blocked from screenshot upload (403)
    buf = io.BytesIO()
    Image.new("RGB", (40, 40), color="red").save(buf, format="PNG")
    buf.seek(0)
    shot_resp = client.post(
        "/api/investigate",
        data={"text": "look at this", "image": (buf, "shot.png")},
        content_type="multipart/form-data",
    )
    assert shot_resp.status_code == 403

    # Run 5 Free investigations -> OK; 6th -> 429 quota_exceeded
    report_id = None
    for i in range(5):
        resp = client.post(
            "/api/investigate",
            json={"text": f"URGENT: Verify bank http://192.0.2.10/login #{i}"},
        )
        assert resp.status_code == 200
        body = resp.get_json()
        assert body["status"] == "partial"
        assert body["risk"]["score"] is not None
        assert body["evidence"][0]["id"] == "EV-001"
        report_id = body["id"]

    blocked = client.post("/api/investigate", json={"text": "6th attempt"})
    assert blocked.status_code == 429
    assert blocked.get_json()["error"]["code"] == "quota_exceeded"

    # Free user blocked from PDF download
    pdf_resp = client.get(f"/reports/{report_id}/pdf")
    assert pdf_resp.status_code == 302  # redirected to billing

    # Cross-user isolation: another user cannot view report_id
    client.post("/logout")
    _login(client, "other@example.com")
    assert client.get(f"/reports/{report_id}").status_code == 403
    assert client.get(f"/reports/{report_id}/pdf").status_code == 403

    # Pro user runs investigation and downloads genuine PDF
    pro_resp = client.post("/api/investigate", json={"text": "Fake job offer demanding Rs 5000 deposit"})
    assert pro_resp.status_code == 200
    pro_id = pro_resp.get_json()["id"]
    pro_pdf = client.get(f"/reports/{pro_id}/pdf")
    assert pro_pdf.status_code == 200
    assert pro_pdf.mimetype == "application/pdf"
    assert pro_pdf.data.startswith(b"%PDF-")


def test_razorpay_test_mode_security_and_verification(app):
    # Live keys MUST be rejected
    live_svc = RazorpayTestService(key_id="rzp_live_12345", key_secret="secret", payment_mode="test")
    assert live_svc.is_configured is False
    assert live_svc.is_live_key is True

    non_test = RazorpayTestService(key_id="rzp_test_12345", key_secret="secret", payment_mode="live")
    assert non_test.is_configured is False

    with app.app_context():
        user = _create_user("buyer@example.com", plan="free")
        with pytest.raises(PaymentError):
            live_svc.create_pro_order(user)

        svc = RazorpayTestService(key_id="rzp_test_abc", key_secret="test_secret_xyz", payment_mode="test")
        order_id = "order_test_001"
        payment_id = "pay_test_001"
        db.session.add(
            Payment(
                user_id=user.id,
                razorpay_order_id=order_id,
                plan="pro",
                amount_paise=19900,
                currency="INR",
                status="created",
                mode="test",
                receipt_number="SS-TEST-UNIT-1",
            )
        )
        db.session.commit()

        # Invalid signature fails and marks payment failed
        with pytest.raises(PaymentError):
            svc.verify_and_activate(
                user,
                razorpay_order_id=order_id,
                razorpay_payment_id=payment_id,
                razorpay_signature="bad_sig",
            )
        assert Payment.query.filter_by(razorpay_order_id=order_id).first().status == "failed"

        # Valid HMAC signature + captured payment verification activates Pro
        from unittest.mock import patch

        mock_rzp = MagicMock()
        mock_rzp.utility.verify_payment_signature.return_value = True
        mock_rzp.payment.fetch.return_value = {
            "id": payment_id,
            "order_id": order_id,
            "status": "captured",
            "amount": 19900,
            "currency": "INR",
        }
        mock_rzp.order.fetch.return_value = {
            "id": order_id,
            "amount": 19900,
            "currency": "INR",
            "status": "paid",
            "notes": {"user_id": str(user.id), "plan": "pro"},
        }
        with patch.object(svc, "_client", return_value=mock_rzp):
            rec, already = svc.verify_and_activate(
                user,
                razorpay_order_id=order_id,
                razorpay_payment_id=payment_id,
                razorpay_signature="valid_sig",
            )
            assert rec.status == "verified" and already is False
            assert user.subscription.plan == "pro"

            # Duplicate callback with same order & payment is idempotent (no double extension)
            rec2, already2 = svc.verify_and_activate(
                user,
                razorpay_order_id=order_id,
                razorpay_payment_id=payment_id,
                razorpay_signature="valid_sig",
            )
            assert rec2.id == rec.id and already2 is True


def test_admin_permissions_and_audit_logs(app, client):
    with app.app_context():
        _create_user("regular@example.com", role="user")
        _create_user("admin@example.com", role="admin", plan="enterprise")

    _login(client, "regular@example.com")
    assert client.get("/admin").status_code == 403
    assert client.get("/admin/users").status_code == 403

    client.post("/logout")
    _login(client, "admin@example.com")
    for route in ["/admin", "/admin/users", "/admin/investigations", "/admin/subscriptions", "/admin/payments", "/admin/monitoring", "/admin/feedback", "/admin/audit-logs"]:
        assert client.get(route).status_code == 200, f"Admin route {route} failed"

    with app.app_context():
        reg = User.query.filter_by(email="regular@example.com").first()
        reg_id = reg.id

    client.post("/admin/users", data={"user_id": reg_id, "action": "suspend", "reason": "Test suspension"})
    with app.app_context():
        assert db.session.get(User, reg_id).is_suspended is True
        assert AdminAuditLog.query.filter_by(action="user_suspended").count() == 1


def test_admin_login_separation(app, client):
    with app.app_context():
        _create_user("regular2@example.com", role="user")
        _create_user("admin2@example.com", role="admin", plan="enterprise")

    # Login page shows switcher; admin login page shows admin portal differentiation
    login_html = client.get("/login").data
    assert b"User Login" in login_html and b"Admin Login" in login_html
    assert b"Member Workspace" in login_html

    admin_login_html = client.get("/admin/login").data
    assert b"Admin Console Sign In" in admin_login_html
    assert b"Restricted Access" in admin_login_html

    # Unauthenticated /admin redirects to /admin/login; /dashboard redirects to /login
    assert "/admin/login" in client.get("/admin").headers["Location"]
    assert "/login?next=" in client.get("/dashboard").headers["Location"]

    # Regular user cannot sign in via /admin/login
    r_denied = client.post(
        "/admin/login",
        data={"email": "regular2@example.com", "password": "StrongPass1!"},
        follow_redirects=False,
    )
    assert r_denied.status_code == 403
    assert b"administrator privileges" in r_denied.data
    assert client.get("/dashboard").status_code == 302  # still logged out

    # Admin signs in via /admin/login -> redirects to /admin and logs audit entry
    r_ok = client.post(
        "/admin/login",
        data={"email": "admin2@example.com", "password": "StrongPass1!"},
        follow_redirects=False,
    )
    assert r_ok.status_code == 302
    assert r_ok.headers["Location"].rstrip("/").endswith("/admin")
    with app.app_context():
        assert AdminAuditLog.query.filter_by(action="admin_login").count() == 1


def test_backend_hardening_headers_health_and_rate_limiter(client):
    # Security, tracing & cache headers
    r = client.get("/health")
    assert r.status_code == 200
    assert r.headers.get("X-Request-ID")
    assert r.headers.get("X-Response-Time-Ms") is not None
    assert r.headers.get("Permissions-Policy") == "camera=(self), microphone=(), geolocation=()"
    assert r.headers.get("Cross-Origin-Opener-Policy") == "same-origin-allow-popups"
    health = r.get_json()
    assert health["database"]["ok"] is True

    # Private/API routes disallow caching and indexing
    ent = client.get("/api/entitlements")
    assert ent.status_code == 401
    assert "no-store" in ent.headers.get("Cache-Control", "")
    assert "noindex" in ent.headers.get("X-Robots-Tag", "")

    # /api/* returns JSON on 405 Method Not Allowed
    mna = client.delete("/api/entitlements")
    assert mna.status_code == 405
    assert mna.get_json()["error"]["code"] == "method_not_allowed"

    # Memory-bounded RateLimiter prunes stale keys cleanly
    from services.auth_service import RateLimiter

    rl = RateLimiter(max_keys=5, prune_interval=0.0)
    for i in range(20):
        assert rl.is_allowed(f"ip-{i}", max_requests=2, window_seconds=60) is True
    assert len(rl._hits) <= 6  # bounded after prune + insert
