"""End-to-end automated tests for Razorpay Test Mode capture verification,
idempotency, webhooks, reconciliation, entitlements, expiration, and admin stats.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from PIL import Image

from app import create_app
from extensions import db
from models import AdminAuditLog, Investigation, Payment, Subscription, User
from services.auth_service import hash_password
from services.evidence_service import EvidenceItem
from services.gemini_service import GeminiAnalysisResult
from services.investigation import InvestigationOrchestrator
from services.payment_service import PaymentError, RazorpayTestService
from services.plan_service import PLANS, effective_plan_config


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


def _make_mock_orch():
    orch = InvestigationOrchestrator(
        gemini_service=MagicMock(is_configured=True),
        youcom_service=MagicMock(is_configured=True),
        evidence_service=MagicMock(is_configured=True),
    )
    orch.gemini.analyze_content.return_value = GeminiAnalysisResult(
        category="Phishing",
        summary="Fake payment alert.",
        warning_signs=[{"title": "Urgency", "severity": "HIGH", "observation": "Act now", "explanation": "Pressure"}],
        claims=[{"organization": "BankX", "offer_or_request": "Verify", "payment_demand": None, "urls": [], "verification_status": "unverified"}],
        identity_claim={"claimed_identity": "BankX", "expected_domain_hint": "bankx.example"},
        search_queries=["BankX phishing"],
        recommendations=["Ignore link."],
        limitations=[],
        model="gemini-3.5-flash-lite",
    )
    orch.evidence.gather_evidence.return_value = {
        "evidence": [
            EvidenceItem(
                id="EV-001",
                title="Scam Report",
                url="https://example.org/report",
                domain="example.org",
                snippet="Known phishing tactic.",
                provider="youcom_research",
                category="scam_report",
                stance="conflicting",
            )
        ],
        "providers_used": ["youcom", "youcom_research"],
        "errors": [],
        "deep_research_summary": "Verified warning.",
    }
    return orch


def _make_rzp_mock(user_id: int, order_id: str, payment_id: str, *, status: str = "captured", amount: int = 19900, currency: str = "INR", owner_id=None):
    mock_client = MagicMock()
    mock_client.payment.fetch.return_value = {
        "id": payment_id,
        "order_id": order_id,
        "status": status,
        "amount": amount,
        "currency": currency,
    }
    mock_client.order.fetch.return_value = {
        "id": order_id,
        "amount": 19900,
        "currency": "INR",
        "status": "paid" if status == "captured" else "attempted",
        "notes": {"user_id": str(user_id if owner_id is None else owner_id), "plan": "pro"},
    }
    mock_client.order.payments.return_value = {
        "items": [
            {
                "id": payment_id,
                "order_id": order_id,
                "status": status,
                "amount": amount,
                "currency": currency,
            }
        ]
    }
    mock_client.utility.verify_payment_signature.return_value = True
    mock_client.utility.verify_webhook_signature.return_value = True
    return mock_client


def test_full_free_to_pro_razorpay_journey_and_expiration(app, client):
    app.extensions["orchestrator"] = _make_mock_orch()
    rzp_svc = RazorpayTestService(
        key_id="rzp_test_unitkey",
        key_secret="unit_secret",
        webhook_secret="wh_secret",
        payment_mode="test",
    )
    app.extensions["payment_service"] = rzp_svc

    # 1. Register new Free user
    client.post(
        "/signup",
        data={"full_name": "Journey User", "email": "journey@example.com", "password": "StrongPass1!", "confirm_password": "StrongPass1!"},
    )
    with app.app_context():
        user = User.query.filter_by(email="journey@example.com").first()
        uid = user.id

    # 2. Confirm Free entitlements & direct premium route protection
    ent = client.get("/api/entitlements").get_json()
    assert ent["plan"] == "free" and ent["limit"] == 5 and ent["remaining"] == 5
    assert ent["features"]["screenshot_analysis"] is False

    # Free blocked from deep_research via API (403)
    dr_block = client.post("/api/investigate", json={"text": "test scam", "deep_research": True})
    assert dr_block.status_code == 403
    assert dr_block.get_json()["error"]["code"] == "plan_upgrade_required"

    # Run 2 Free investigations (used should stay 2 after upgrade!)
    for _ in range(2):
        r = client.post("/api/investigate", json={"text": "suspicious text"})
        assert r.status_code == 200
    assert client.get("/api/entitlements").get_json()["used"] == 2

    # 3. Create Razorpay Test order (seed local record via mocked order.create)
    with patch.object(rzp_svc, "_client") as mock_get_client:
        c = MagicMock()
        c.order.create.return_value = {"id": "order_journey_1", "amount": 19900, "currency": "INR"}
        mock_get_client.return_value = c
        order_resp = client.post("/api/payments/create-order")
        assert order_resp.status_code == 200
        assert order_resp.get_json()["order_id"] == "order_journey_1"

    # 4. Reject merely 'authorized' (not captured) payment
    with patch.object(rzp_svc, "_client", return_value=_make_rzp_mock(uid, "order_journey_1", "pay_auth_only", status="authorized")):
        r = client.post(
            "/api/payments/verify",
            json={"razorpay_order_id": "order_journey_1", "razorpay_payment_id": "pay_auth_only", "razorpay_signature": "sig"},
        )
        assert r.status_code == 400
        assert "not captured" in r.get_json()["error"]["message"].lower()
    assert client.get("/api/entitlements").get_json()["plan"] == "free"

    # 5. Reject ownership mismatch
    with patch.object(rzp_svc, "_client", return_value=_make_rzp_mock(uid, "order_journey_1", "pay_cap_1", owner_id=99999)):
        r = client.post(
            "/api/payments/verify",
            json={"razorpay_order_id": "order_journey_1", "razorpay_payment_id": "pay_cap_1", "razorpay_signature": "sig"},
        )
        assert r.status_code == 400
        assert "ownership" in r.get_json()["error"]["message"].lower()

    # 6. Reject amount mismatch
    with patch.object(rzp_svc, "_client", return_value=_make_rzp_mock(uid, "order_journey_1", "pay_cap_1", amount=100)):
        r = client.post(
            "/api/payments/verify",
            json={"razorpay_order_id": "order_journey_1", "razorpay_payment_id": "pay_cap_1", "razorpay_signature": "sig"},
        )
        assert r.status_code == 400
        assert "amount" in r.get_json()["error"]["message"].lower()

    # 7. Valid captured payment activates Pro + sets 30d expiry + keeps usage=2
    with patch.object(rzp_svc, "_client", return_value=_make_rzp_mock(uid, "order_journey_1", "pay_cap_1", status="captured")):
        ok = client.post(
            "/api/payments/verify",
            json={"razorpay_order_id": "order_journey_1", "razorpay_payment_id": "pay_cap_1", "razorpay_signature": "sig"},
        )
        assert ok.status_code == 200
        body = ok.get_json()
        assert body["status"] == "verified"
        assert body["plan"] == "pro"
        assert body["entitlements"]["used"] == 2
        assert body["entitlements"]["remaining"] == 98
        assert body["entitlements"]["limit"] == 100
        assert client.get(body["success_url"]).status_code == 200

        # 8. Duplicate callback is idempotent (does NOT extend expiry a second time)
        with app.app_context():
            first_exp = Subscription.query.filter_by(user_id=uid).first().expires_at
        dup = client.post(
            "/api/payments/verify",
            json={"razorpay_order_id": "order_journey_1", "razorpay_payment_id": "pay_cap_1", "razorpay_signature": "sig"},
        )
        assert dup.status_code == 200
        assert dup.get_json()["already_verified"] is True
        with app.app_context():
            second_exp = Subscription.query.filter_by(user_id=uid).first().expires_at
            assert first_exp == second_exp

    # 9. Logout & login again -> Pro persists!
    client.post("/logout")
    client.post("/login", data={"email": "journey@example.com", "password": "StrongPass1!"})
    assert client.get("/api/entitlements").get_json()["plan"] == "pro"

    # 10. Pro features now work: screenshot upload + deep research + PDF download
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), color="green").save(buf, format="PNG")
    buf.seek(0)
    pro_inv = client.post(
        "/api/investigate",
        data={"text": "Screenshot scam test", "deep_research": "true", "image": (buf, "shot.png")},
        content_type="multipart/form-data",
    )
    assert pro_inv.status_code == 200
    pdf_url = pro_inv.get_json()["pdf_url"]
    assert pdf_url is not None
    pdf_res = client.get(pdf_url)
    assert pdf_res.status_code == 200 and pdf_res.data.startswith(b"%PDF-")

    # 11. Subscription expiration reverts to Free while preserving existing records
    from sqlalchemy import update as sa_update

    with app.app_context():
        past_dt = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.session.execute(
            sa_update(Subscription).where(Subscription.user_id == uid).values(expires_at=past_dt)
        )
        db.session.commit()
        db.session.expire_all()
    after_exp = client.get("/api/entitlements").get_json()
    assert after_exp["plan"] == "free" and after_exp["status"] == "expired"
    with app.app_context():
        assert Investigation.query.filter_by(user_id=uid).count() == 3  # preserved!


def test_webhook_and_reconciliation(app, client):
    rzp_svc = RazorpayTestService(
        key_id="rzp_test_unitkey",
        key_secret="unit_secret",
        webhook_secret="wh_secret",
        payment_mode="test",
    )
    app.extensions["payment_service"] = rzp_svc

    with app.app_context():
        u = User(email="recon@example.com", full_name="Recon User", password_hash=hash_password("StrongPass1!"), role="user")
        db.session.add(u)
        db.session.flush()
        uid = u.id
        db.session.add(Subscription(user_id=uid, plan="free", status="active", monthly_limit=5))
        db.session.add(
            Payment(
                user_id=uid,
                razorpay_order_id="order_recon_1",
                plan="pro",
                amount_paise=19900,
                currency="INR",
                status="created",
                mode="test",
                receipt_number="SS-TEST-RECON-1",
            )
        )
        db.session.commit()

    # Pending-order reconciliation activates Pro automatically
    client.post("/login", data={"email": "recon@example.com", "password": "StrongPass1!"})
    with patch.object(rzp_svc, "_client", return_value=_make_rzp_mock(uid, "order_recon_1", "pay_recon_1", status="captured")):
        r = client.post("/api/payments/reconcile")
        assert r.status_code == 200
        assert r.get_json()["recovered_count"] == 1
        assert r.get_json()["entitlements"]["plan"] == "pro"

    # Webhook replay is idempotent
    wh_payload = json.dumps(
        {
            "event": "payment.captured",
            "payload": {"payment": {"entity": {"id": "pay_recon_1", "order_id": "order_recon_1"}}},
        }
    )
    with patch.object(rzp_svc, "_client", return_value=_make_rzp_mock(uid, "order_recon_1", "pay_recon_1", status="captured")):
        wh_r = client.post(
            "/api/payments/webhook",
            data=wh_payload,
            content_type="application/json",
            headers={"X-Razorpay-Signature": "valid_sig"},
        )
        assert wh_r.status_code == 200
        assert wh_r.get_json()["status"] == "already_verified"
