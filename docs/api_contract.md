# ScamShield AI API Contract

Version: `1.0.0`

## Public & Health Endpoints

- `GET /` — Public landing page with live provider readiness flags
- `GET /pricing`, `/about`, `/support`, `/privacy` — Public informational & feedback pages
- `GET /health` — Non-sensitive JSON status for server, AI/search providers, and Razorpay Test Mode

```json
{
  "status": "ok",
  "service": "ScamShield-AI",
  "version": "1.0.0",
  "timestamp": "2026-12-26T00:00:00+00:00",
  "providers": {
    "gemini": {"configured": true, "model": "gemini-3.5-flash-lite"},
    "youcom": {"configured": true},
    "tavily": {"configured": true}
  },
  "payment": {"configured": true, "mode": "test", "live_key_rejected": false}
}
```

## Investigation Endpoint

### `POST /api/investigate` *(Auth + CSRF required)*

Accepts `application/json` or `multipart/form-data` (for optional `image` upload on Pro/Enterprise plans):

```json
{
  "text": "Suspicious message content",
  "url": "https://example.invalid/optional",
  "deep_research": false,
  "share_with_org": false
}
```

Returns `200 OK` with structured assessment, explainable risk breakdown, warning signs, extracted claims, identity verification, non-clickable URL findings, deduplicated You.com/Tavily evidence citations, recommendations, limitations, report URL, and PDF URL (Pro/Enterprise).

Error codes: `400 invalid_request`, `401 authentication_required`, `403 plan_upgrade_required`, `429 quota_exceeded`, `500 internal_error`.

## Entitlements & Razorpay Test Mode Endpoints

- `GET /api/entitlements` *(Auth required)* — Returns live DB-backed plan, status, monthly usage, remaining quota, expiration, and feature flags.
- `POST /api/payments/create-order` *(Auth + CSRF required)* — Creates a Razorpay Test Mode order (`Rs. 199` / `19900 paise`, `payment_capture=1`). Rejects live keys.
- `POST /api/payments/verify` *(Auth + CSRF required)* — Verifies HMAC signature via official Razorpay SDK, fetches payment & order from Razorpay API to confirm `captured` status, amount, currency, and ownership, idempotently activates Pro for 30 days without resetting usage, and returns `success_url` (`/billing/success/<id>`).
- `POST /api/payments/reconcile` *(Auth + CSRF required)* — Checks the user's pending test orders directly against Razorpay's `order.payments()` API without accepting arbitrary payment IDs.
- `POST /api/payments/webhook` *(CSRF-exempt, signed via `X-Razorpay-Signature`)* — Processes `payment.captured` and `payment.failed` events idempotently when `RAZORPAY_WEBHOOK_SECRET` is configured (returns `503` otherwise).
## Advanced Intelligence Endpoints

- `POST /api/privacy/preview` *(Auth + CSRF required)* — Previews sensitive redactions (OTP, password, phone, email, card, PAN, Aadhaar, IFSC, UPI, URL secrets) prior to external AI calls.
- `GET /api/reports/<public_id>/copilot` & `POST /api/reports/<public_id>/copilot` *(Pro/Enterprise)* — Contextual AI Copilot scoped to the user's investigation with optional live You.com research and per-user usage tracking.
- `POST /api/qr/analyze` *(Pro/Enterprise)* — Decodes QR images safely via OpenCV (URLs, UPI/crypto URIs, vCard contacts, plain text) without opening links or triggering payments.
- `GET /reports/<public_id>/graph` *(Pro/Enterprise)* — Returns Cytoscape.js graph JSON built strictly from actual investigation & evidence nodes.
- `POST /api/safety/respond` *(Free/Pro/Enterprise)* — Generates situation-specific recovery plans with verified official Indian reporting portals (`cybercrime.gov.in`, `1930`, `sancharsaathi.gov.in`, `sachet.rbi.org.in`, `cert-in.org.in`).
- `POST /reports/<public_id>/share`, `POST /reports/<public_id>/revoke-share`, `GET /shared/<token>` *(Pro/Enterprise)* — Optional revocable, expiring redacted report sharing requiring explicit user consent.
