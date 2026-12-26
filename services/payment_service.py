"""Razorpay Test Mode payment service with full server-side verification & reconciliation.

Security guarantees:
- Strictly rejects non-test PAYMENT_MODE and live keys (must start with ``rzp_test_``).
- Never charges real money. Never stores card details or CVVs.
- Verifies HMAC signature via official Razorpay SDK.
- Fetches payment & order directly from Razorpay API to confirm:
  * payment status is ``captured`` (rejects merely ``authorized``/``failed``/``created``)
  * payment.order_id matches order
  * amount and currency match server record (Rs. 199 / 19900 paise / INR)
  * order notes user_id matches authenticated user (account ownership)
- Idempotent: duplicate callbacks return the already-verified record without double-extending.
- Supports signed webhooks (when RAZORPAY_WEBHOOK_SECRET is configured) and safe
  pending-order reconciliation against Razorpay without trusting arbitrary payment IDs.
"""

from __future__ import annotations

import json
import os
import re
import secrets
from datetime import datetime, timezone
from typing import Any

import razorpay

from extensions import db
from models import AdminAuditLog, Payment, User
from services.plan_service import PLANS, activate_pro_subscription


class PaymentError(Exception):
    """Raised for configuration, signature, ownership, capture, or API failures."""


_RZP_ID_RE = re.compile(r"^[A-Za-z0-9_]{4,80}$")


class RazorpayTestService:
    """Official Razorpay SDK wrapper locked strictly to Test Mode."""

    def __init__(
        self,
        *,
        key_id: str | None = None,
        key_secret: str | None = None,
        webhook_secret: str | None = None,
        payment_mode: str | None = None,
    ) -> None:
        self._key_id = (key_id if key_id is not None else os.getenv("RAZORPAY_KEY_ID", "")).strip()
        self._key_secret = (
            key_secret if key_secret is not None else os.getenv("RAZORPAY_KEY_SECRET", "")
        ).strip()
        self._webhook_secret = (
            webhook_secret
            if webhook_secret is not None
            else os.getenv("RAZORPAY_WEBHOOK_SECRET", "")
        ).strip()
        self._payment_mode = (
            payment_mode if payment_mode is not None else os.getenv("PAYMENT_MODE", "test")
        ).strip().lower()

    @property
    def is_live_key(self) -> bool:
        return bool(self._key_id) and not self._key_id.startswith("rzp_test_")

    @property
    def is_configured(self) -> bool:
        return (
            self._payment_mode == "test"
            and bool(self._key_id)
            and bool(self._key_secret)
            and self._key_id.startswith("rzp_test_")
        )

    @property
    def webhook_configured(self) -> bool:
        return bool(self._webhook_secret)

    def get_status(self) -> dict[str, Any]:
        return {
            "configured": self.is_configured,
            "mode": "test" if self._payment_mode == "test" else "rejected_non_test",
            "live_key_rejected": self.is_live_key,
            "webhook_configured": self.webhook_configured,
        }

    def _assert_test_mode(self) -> None:
        if self._payment_mode != "test":
            raise PaymentError("Only PAYMENT_MODE=test is allowed. Live payments are disabled.")
        if not self._key_id or not self._key_secret:
            raise PaymentError("Razorpay Test Mode credentials are not configured in .env.")
        if not self._key_id.startswith("rzp_test_"):
            raise PaymentError("Live Razorpay key rejected. Provide an rzp_test_ key only.")

    def _client(self) -> razorpay.Client:
        self._assert_test_mode()
        return razorpay.Client(auth=(self._key_id, self._key_secret))

    def _log_payment_event(self, user: User, action: str, record: Payment, detail: str) -> None:
        db.session.add(
            AdminAuditLog(
                admin_id=None,
                action=action,
                target_type="payment",
                target_id=str(record.id),
                details=f"user={user.email} order={record.razorpay_order_id} | {detail}"[:600],
            )
        )

    def create_pro_order(self, user: User) -> dict[str, Any]:
        """Create a Razorpay Test Mode order for Pro (Rs. 199 / 19900 paise) in INR."""
        client = self._client()
        amount_paise = PLANS["pro"]["amount_paise"]
        receipt_num = f"SS-TEST-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{secrets.token_hex(4).upper()}"

        try:
            order = client.order.create(
                {
                    "amount": amount_paise,
                    "currency": "INR",
                    "receipt": receipt_num,
                    "payment_capture": 1,
                    "notes": {
                        "plan": "pro",
                        "user_id": str(user.id),
                        "mode": "test",
                        "app": "ScamShield AI",
                    },
                }
            )
        except Exception as exc:
            raise PaymentError(f"Could not create Razorpay test order: {type(exc).__name__}") from exc

        order_id = str(order.get("id") or "")
        if not order_id:
            raise PaymentError("Razorpay returned an invalid order response.")

        payment = Payment(
            user_id=user.id,
            razorpay_order_id=order_id,
            plan="pro",
            amount_paise=amount_paise,
            currency="INR",
            status="created",
            mode="test",
            receipt_number=receipt_num,
        )
        db.session.add(payment)
        db.session.commit()

        return {
            "order_id": order_id,
            "amount": amount_paise,
            "currency": "INR",
            "key_id": self._key_id,
            "receipt": receipt_num,
            "mode": "test",
            "plan": "pro",
            "preferred_method": "netbanking",
            "checkout_config": {
                "display": {
                    "blocks": {
                        "recommended_test": {
                            "name": "Recommended for Testing (Net Banking)",
                            "instruments": [{"method": "netbanking"}],
                        }
                    },
                    "sequence": ["block.recommended_test"],
                    "preferences": {"show_default_blocks": True},
                }
            },
        }

    def _validate_fetched_payment(
        self,
        client: razorpay.Client,
        record: Payment,
        user: User,
        payment_id: str,
    ) -> dict[str, Any]:
        """Fetch live payment & order from Razorpay API and verify capture + ownership."""
        try:
            rzp_payment = client.payment.fetch(payment_id)
            rzp_order = client.order.fetch(record.razorpay_order_id)
        except Exception as exc:
            raise PaymentError(f"Could not verify payment status with Razorpay: {type(exc).__name__}") from exc

        if not isinstance(rzp_payment, dict) or not isinstance(rzp_order, dict):
            raise PaymentError("Razorpay returned an unexpected verification payload.")

        if str(rzp_payment.get("order_id") or "") != record.razorpay_order_id:
            raise PaymentError("Payment does not belong to the specified order.")

        p_status = str(rzp_payment.get("status") or "").lower()
        if p_status != "captured":
            raise PaymentError(
                f"Payment is not captured (current status: '{p_status}'). "
                "Only captured test payments activate Pro."
            )

        if int(rzp_payment.get("amount") or 0) != int(record.amount_paise):
            raise PaymentError("Captured payment amount does not match the Pro plan price.")

        if str(rzp_payment.get("currency") or "").upper() != record.currency.upper():
            raise PaymentError("Captured payment currency does not match INR.")

        order_notes = rzp_order.get("notes") or {}
        if not isinstance(order_notes, dict):
            raise PaymentError("Order ownership metadata missing. Upgrade rejected.")
        note_uid = order_notes.get("user_id")
        if note_uid is None or str(note_uid) != str(user.id):
            raise PaymentError("Order ownership mismatch detected. Upgrade rejected.")

        if int(rzp_order.get("amount") or 0) != int(record.amount_paise):
            raise PaymentError("Order amount mismatch detected.")

        return rzp_payment

    def _finalize_verified_payment(self, record: Payment, user: User, payment_id: str, source: str) -> tuple[Payment, bool]:
        """Idempotently mark payment verified and activate Pro for 30 days.

        Returns ``(payment_record, already_verified)``.
        """
        if record.status == "verified":
            return record, True

        existing_pid = Payment.query.filter_by(razorpay_payment_id=payment_id).first()
        if existing_pid is not None and existing_pid.id != record.id and existing_pid.status == "verified":
            raise PaymentError("This payment ID has already been applied to another order.")

        record.razorpay_payment_id = payment_id
        record.status = "verified"
        record.failure_reason = None
        record.verified_at = datetime.now(timezone.utc)
        self._log_payment_event(user, "payment_verified", record, f"payment_id={payment_id}, source={source}")
        db.session.commit()

        activate_pro_subscription(user, days=30, reason=f"Verified test payment ({source}, {payment_id})")
        return record, False

    def verify_and_activate(
        self,
        user: User,
        *,
        razorpay_order_id: str,
        razorpay_payment_id: str,
        razorpay_signature: str,
    ) -> tuple[Payment, bool]:
        """Verify signature + fetch captured status from Razorpay API + activate Pro idempotently."""
        self._assert_test_mode()
        order_id = (razorpay_order_id or "").strip()
        payment_id = (razorpay_payment_id or "").strip()
        signature = (razorpay_signature or "").strip()
        if not order_id or not payment_id or not signature:
            raise PaymentError("Missing Razorpay payment verification fields.")
        if not _RZP_ID_RE.match(order_id) or not _RZP_ID_RE.match(payment_id) or len(signature) > 256:
            raise PaymentError("Invalid Razorpay payment identifier format.")

        record = Payment.query.filter_by(razorpay_order_id=order_id, user_id=user.id).first()
        if record is None:
            raise PaymentError("Order record not found for this account.")

        # Idempotent shortcut if this exact order & payment were already verified
        if record.status == "verified":
            if record.razorpay_payment_id == payment_id:
                return record, True
            raise PaymentError("This order has already been settled with a different payment ID.")

        # Reject payment ID already bound to another verified order
        existing_pid = Payment.query.filter_by(razorpay_payment_id=payment_id).first()
        if existing_pid is not None and existing_pid.status == "verified":
            raise PaymentError("This payment ID has already been verified and applied.")

        client = self._client()
        try:
            client.utility.verify_payment_signature(
                {
                    "razorpay_order_id": order_id,
                    "razorpay_payment_id": payment_id,
                    "razorpay_signature": signature,
                }
            )
        except Exception as exc:
            record.status = "failed"
            record.failure_reason = "Invalid payment signature"
            self._log_payment_event(user, "payment_failed", record, "Invalid HMAC signature")
            db.session.commit()
            raise PaymentError("Payment signature verification failed. Transaction rejected.") from exc

        # Fetch payment & order status from Razorpay API to guarantee capture & ownership
        self._validate_fetched_payment(client, record, user, payment_id)

        return self._finalize_verified_payment(record, user, payment_id, source="checkout_callback")

    def reconcile_pending_orders(self, user: User) -> list[Payment]:
        """Safely check pending local orders against Razorpay's order.payments() API.

        Never accepts arbitrary payment IDs from the client.
        """
        if not self.is_configured:
            return []
        client = self._client()
        pending = (
            Payment.query.filter_by(user_id=user.id, mode="test")
            .filter(Payment.status.in_(["created", "failed"]))
            .order_by(Payment.created_at.desc())
            .limit(10)
            .all()
        )
        recovered: list[Payment] = []
        for record in pending:
            try:
                res = client.order.payments(record.razorpay_order_id)
                items = res.get("items") if isinstance(res, dict) else []
            except Exception:
                continue
            for item in items or []:
                if not isinstance(item, dict):
                    continue
                if str(item.get("status") or "").lower() != "captured":
                    continue
                pid = str(item.get("id") or "")
                if not pid:
                    continue
                try:
                    self._validate_fetched_payment(client, record, user, pid)
                    updated, already = self._finalize_verified_payment(
                        record, user, pid, source="order_reconciliation"
                    )
                    if not already:
                        recovered.append(updated)
                    break
                except PaymentError:
                    continue
        return recovered

    def verify_webhook_and_process(self, raw_body: bytes, signature: str) -> dict[str, Any]:
        """Verify signed Razorpay webhook and idempotently process ``payment.captured`` events."""
        self._assert_test_mode()
        if not self._webhook_secret:
            raise PaymentError("RAZORPAY_WEBHOOK_SECRET is not configured.")
        if not signature:
            raise PaymentError("Missing X-Razorpay-Signature header.")

        client = self._client()
        body_text = raw_body.decode("utf-8")
        try:
            client.utility.verify_webhook_signature(body_text, signature, self._webhook_secret)
        except Exception as exc:
            raise PaymentError("Invalid webhook signature.") from exc

        try:
            payload = json.loads(body_text)
        except ValueError as exc:
            raise PaymentError("Malformed webhook JSON body.") from exc

        event_name = str(payload.get("event") or "")
        entity = ((payload.get("payload") or {}).get("payment") or {}).get("entity") or {}
        order_id = str(entity.get("order_id") or "")
        payment_id = str(entity.get("id") or "")

        if event_name not in ("payment.captured", "payment.failed"):
            return {"handled": False, "event": event_name}

        record = Payment.query.filter_by(razorpay_order_id=order_id).first()
        if record is None:
            return {"handled": False, "reason": "order_not_found"}

        user = db.session.get(User, record.user_id)
        if user is None:
            return {"handled": False, "reason": "user_not_found"}

        if event_name == "payment.failed":
            if record.status != "verified":
                record.status = "failed"
                record.failure_reason = str(entity.get("error_description") or "Webhook payment failed")[:255]
                self._log_payment_event(user, "payment_failed", record, "webhook event=payment.failed")
                db.session.commit()
            return {"handled": True, "status": "failed"}

        # payment.captured
        self._validate_fetched_payment(client, record, user, payment_id)
        _, already = self._finalize_verified_payment(record, user, payment_id, source="webhook")
        return {"handled": True, "status": "already_verified" if already else "verified"}

    def record_failure(self, user: User, *, razorpay_order_id: str, reason: str = "") -> Payment | None:
        record = Payment.query.filter_by(
            razorpay_order_id=(razorpay_order_id or "").strip(), user_id=user.id
        ).first()
        if record and record.status != "verified":
            record.status = "failed"
            record.failure_reason = (reason or "Payment cancelled or failed in test checkout.")[:255]
            self._log_payment_event(user, "payment_failed", record, record.failure_reason)
            db.session.commit()
        return record
