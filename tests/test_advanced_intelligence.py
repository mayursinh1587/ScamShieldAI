"""Automated tests for Privacy Engine, Multilingual Detection, QR Investigation,
Evidence Quality, Connection Graph, Safety Response, AI Copilot, Share Links,
and Razorpay Net Banking Test Mode checkout config.
"""

from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
import qrcode

from app import create_app
from extensions import db
from models import Investigation, Subscription, User
from services.auth_service import hash_password
from services.graph_service import build_evidence_graph
from services.language_service import detect_language, normalize_output_language
from services.payment_service import RazorpayTestService
from services.plan_service import PLANS
from services.privacy_service import redact_sensitive_content
from services.qr_service import decode_qr_image
from services.risk_engine import RiskEngine
from services.safety_service import generate_response_plan


@pytest.fixture()
def app():
    test_app = create_app(
        {
            "TESTING": True,
            "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
            "WTF_CSRF_ENABLED": False,
            "SECRET_KEY": "test-secret",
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


def _mk_qr_bytes(payload: str) -> bytes:
    img = qrcode.make(payload)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _mk_user(email: str, plan: str = "free") -> User:
    u = User(email=email, full_name="Adv Tester", password_hash=hash_password("StrongPass1!"), role="user")
    db.session.add(u)
    db.session.flush()
    db.session.add(
        Subscription(
            user_id=u.id,
            plan=plan,
            status="active",
            monthly_limit=PLANS[plan]["monthly_limit"],
            copilot_monthly_limit=PLANS[plan]["copilot_monthly_limit"],
            research_monthly_limit=PLANS[plan]["research_monthly_limit"],
        )
    )
    db.session.commit()
    return u


def test_privacy_redaction_engine():
    sample = (
        "My OTP 482910 is your code. Password: MySecretPassword! "
        "Email john@example.com phone +91 98765 43210 PAN ABCDE1234F "
        "Aadhaar 1234 5678 9012 IFSC SBIN0001234 card 4111 1111 1111 1111 "
        "UPI scammer@oksbi"
    )
    res = redact_sensitive_content(
        sample,
        url="https://user:pw@example.invalid/login?token=secret123&safe=1",
        has_image=True,
    )
    assert "MySecretPassword" not in res.redacted_text
    assert "john@example.com" not in res.redacted_text
    assert "ABCDE1234F" not in res.redacted_text
    assert "SBIN0001234" not in res.redacted_text
    assert "scammer@oksbi" not in res.redacted_text
    assert "token=secret123" not in (res.sanitized_url or "")
    assert "user:pw@" not in (res.sanitized_url or "")
    assert res.total_redactions >= 7
    assert any("screenshot" in w.lower() for w in res.warnings)


def test_multilingual_detection():
    assert detect_language("Your bank account is suspended. Verify now.") == "en"
    assert detect_language("आपका बैंक खाता तुरंत बंद कर दिया जाएगा") == "hi"
    assert detect_language("તમારું બેંક ખાતું તાત્કાલિક બંધ થઈ જશે") == "gu"
    assert detect_language("Aapka khata turant band ho jayega jaldi KYC karo") == "hinglish"
    assert normalize_output_language("gu", "en") == "gu"
    assert normalize_output_language("auto", "hi") == "hi"


def test_qr_code_decoding_and_classification():
    upi_res = decode_qr_image(_mk_qr_bytes("upi://pay?pa=merchant@oksbi&pn=DemoShop&am=499&cu=INR"))
    assert upi_res.found is True
    assert upi_res.content_type == "payment_uri"
    assert upi_res.parsed_details["payee_address"] == "merchant@oksbi"
    assert upi_res.parsed_details["amount"] == "499"

    url_res = decode_qr_image(_mk_qr_bytes("http://192.0.2.10/login"))
    assert url_res.found is True
    assert url_res.content_type == "url"
    assert url_res.url_findings[0]["is_https"] is False

    vc_res = decode_qr_image(_mk_qr_bytes("BEGIN:VCARD\nFN:Support\nEND:VCARD"))
    assert vc_res.found is True and vc_res.content_type == "contact"

    txt_res = decode_qr_image(_mk_qr_bytes("Hello plain text QR"))
    assert txt_res.found is True and txt_res.content_type == "plain_text"


def test_evidence_quality_and_graph():
    engine = RiskEngine()
    none_res = engine.evaluate()
    assert none_res.score is None
    assert none_res.evidence_sufficiency == "INSUFFICIENT"
    assert none_res.source_quality == "NONE"

    # HTTPS alone does not prove safety or add false fraud
    https_only = engine.evaluate(url_findings=[{"url": "https://example.com", "host": "example.com", "scheme": "https", "is_https": True, "structural_flags": []}])
    assert https_only.score == 0
    assert https_only.evidence_sufficiency == "INSUFFICIENT"

    rich = engine.evaluate(
        gemini_signals={"category": "Phishing", "warning_signs": [{"severity": "HIGH"}]},
        evidence_signals=[
            {"id": "EV-001", "domain": "a.com", "provider": "youcom", "category": "scam_report", "status": "conflicting"},
            {"id": "EV-002", "domain": "b.com", "provider": "youcom", "category": "news", "status": "conflicting"},
            {"id": "EV-003", "domain": "c.gov.in", "provider": "tavily", "category": "official", "status": "supporting"},
            {"id": "EV-004", "domain": "d.com", "provider": "youcom", "category": "general", "status": "unverified"},
            {"id": "EV-005", "domain": "e.com", "provider": "tavily", "category": "scam_report", "status": "conflicting"},
        ],
        claims=[{"verification_status": "unverified"}],
    )
    assert rich.evidence_sufficiency == "STRONG"
    assert rich.source_quality == "HIGH"
    assert rich.unverified_claims_count == 1
    assert rich.conflicting_evidence_count == 3

    graph = build_evidence_graph(
        {
            "id": "inv_test",
            "input_type": "message",
            "risk": {"level": "HIGH"},
            "url_findings": [{"host": "fake-bank.xyz", "scheme": "https", "structural_flags": ["high_abuse_tld"]}],
            "identity_verification": {"claimed_identity": "DemoBank", "conflicting_information": ["mismatch"]},
            "claims": [{"organization": "DemoBank", "offer_or_request": "Verify KYC", "verification_status": "conflicting"}],
            "warning_signs": [{"title": "Urgency", "severity": "HIGH", "explanation": "Act now"}],
            "evidence": [{"id": "EV-001", "domain": "alert.org", "title": "Alert", "url": "https://alert.org", "status": "conflicting", "associated_claim": "Verify KYC"}],
        }
    )
    node_types = {n["data"]["type"] for n in graph["nodes"]}
    assert {"message", "domain", "organization", "claim", "warning", "source"}.issubset(node_types)
    assert len(graph["edges"]) >= 5


def test_safety_response_assistant():
    plan = generate_response_plan(["transferred_money", "disclosed_bank_or_otp"])
    assert plan["overall_urgency"] == "CRITICAL"
    urls = {r["url"] for r in plan["official_resources"]}
    assert "https://cybercrime.gov.in" in urls
    assert "https://sancharsaathi.gov.in" in urls
    assert "https://sachet.rbi.org.in" in urls


def test_copilot_qr_graph_sharing_entitlements_and_razorpay_netbanking(app, client):
    with app.app_context():
        free_u = _mk_user("free_adv@example.com", "free")
        pro_u = _mk_user("pro_adv@example.com", "pro")
        inv = Investigation(
            public_id="inv_share_01",
            user_id=pro_u.id,
            input_type="message",
            category="Phishing",
            risk_level="HIGH",
            risk_score=75,
            summary="Synthetic phishing test.",
            detected_language="hi",
            output_language="en",
            evidence_sufficiency="LIMITED",
            source_quality="MEDIUM",
        )
        db.session.add(inv)
        db.session.commit()

    # Free user blocked from Copilot, QR Scanner API, Graph, and Sharing
    client.post("/login", data={"email": "free_adv@example.com", "password": "StrongPass1!"})
    assert client.post("/api/reports/inv_share_01/copilot", json={"question": "Why?"}).status_code == 403
    assert client.get("/reports/inv_share_01/graph").status_code == 403
    assert (
        client.post(
            "/api/qr/analyze",
            data={"image": (io.BytesIO(_mk_qr_bytes("https://example.com")), "qr.png")},
            content_type="multipart/form-data",
        ).status_code
        == 403
    )
    assert client.get("/safety-center").status_code == 200  # Free includes Safety Center

    # Razorpay Net Banking preferred test mode config
    rzp_svc = RazorpayTestService(key_id="rzp_test_match123", key_secret="sec", payment_mode="test")
    app.extensions["payment_service"] = rzp_svc
    with patch.object(rzp_svc, "_client") as mc:
        c = MagicMock()
        c.order.create.return_value = {"id": "order_nb_01", "amount": 19900, "currency": "INR"}
        mc.return_value = c
        ord_r = client.post("/api/payments/create-order")
        assert ord_r.status_code == 200
        ord_data = ord_r.get_json()
        assert ord_data["amount"] == 19900
        assert ord_data["currency"] == "INR"
        assert ord_data["key_id"] == "rzp_test_match123"
        assert ord_data["preferred_method"] == "netbanking"
        assert ord_data["checkout_config"]["display"]["preferences"]["show_default_blocks"] is True

    # Pro user accesses QR, Graph, Copilot, and Shareable Reports
    client.post("/logout")
    client.post("/login", data={"email": "pro_adv@example.com", "password": "StrongPass1!"})
    qr_r = client.post(
        "/api/qr/analyze",
        data={"image": (io.BytesIO(_mk_qr_bytes("upi://pay?pa=test@oksbi&am=10")), "qr.png")},
        content_type="multipart/form-data",
    )
    assert qr_r.status_code == 200 and qr_r.get_json()["content_type"] == "payment_uri"

    graph_r = client.get("/reports/inv_share_01/graph")
    assert graph_r.status_code == 200 and len(graph_r.get_json()["nodes"]) >= 1

    mock_copilot = MagicMock()
    mock_copilot.answer_question.return_value = {"answer": "FACTS: High urgency phishing pattern.", "citations": [], "used_live_search": False}
    app.extensions["copilot_service"] = mock_copilot
    cop_r = client.post("/api/reports/inv_share_01/copilot", json={"question": "Why is this suspicious?"})
    assert cop_r.status_code == 200
    assert cop_r.get_json()["usage"]["used"] == 1

    # Share link consent + view + revoke
    client.post("/reports/inv_share_01/share", data={"consent": "on", "expires_days": "7"})
    with app.app_context():
        token = Investigation.query.filter_by(public_id="inv_share_01").first().share_token
    assert token is not None
    assert client.get(f"/shared/{token}").status_code == 200
    client.post("/reports/inv_share_01/revoke-share")
    assert client.get(f"/shared/{token}").status_code == 404
