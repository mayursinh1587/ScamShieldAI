# ScamShield AI — Security Audit Report

**Audit Date:** 2026-12-26  
**Scope:** Full-stack Flask application (`app.py`, `routes/`, `services/`, `templates/`, `static/js/`, `models.py`)  
**Status:** Fixes implemented and verified against automated tests + live Waitress/ngrok checks.

---

## 1. Executive Summary

A full defensive source-code security audit was performed covering authentication, authorization/RBAC, IDOR, open redirects, CSRF, SSRF, prompt injection, XSS, ReportLab XML injection, SQL injection/LIKE wildcards, payment manipulation, rate limiting, file/image uploads, ReDoS, security headers, and sensitive data leakage.

**14 verified vulnerabilities and hardening gaps** were fixed directly in the codebase without changing existing UI, theme, Razorpay Test Mode flow, or product features. All **30 automated tests** (`17` existing + `13` new security tests) pass, and live HTTP security headers are verified on both localhost and the active ngrok tunnel.

---

## 2. Vulnerabilities Found & Fixes Implemented

| # | Severity | Category | File(s) | Vulnerability Found | Fix Implemented | Verified |
|---|---|---|---|---|---|---|
| 1 | **High** | Prompt Injection | `services/gemini_service.py`, `services/copilot_service.py`, `routes/app_routes.py` | User-supplied `output_language` / `preferred_language` was interpolated directly into LLM `system_instruction`, enabling system-prompt injection. | Strictly allowlisted language codes against `SUPPORTED_LANGUAGES` inside both the routes and the AI services (defense in depth), added explicit anti-override instructions, stripped control characters, and framed untrusted input inside `<<<UNTRUSTED_DATA_JSON>>>` delimiters. | `test_prompt_injection_language_allowlist_and_error_hiding` |
| 2 | **High** | API Abuse / Rate-Limit Bypass | `routes/app_routes.py`, `routes/public.py`, `routes/auth.py`, `routes/admin.py`, `services/auth_service.py` | High-cost endpoints (`/api/investigate`, `/api/reports/<id>/copilot`, `/api/qr/analyze`, `/api/privacy/preview`, `/api/payments/*`, `/support`, `/team`, `/profile`) had no rate limiting; `/login` and `/admin/login` shared a single IP bucket with no per-account throttle. | Added `is_identifier_rate_limited()` (SHA-256 hashed keys so raw emails/PII are not stored in memory). Split `login_user` (`15/5m`) and `login_admin` (`8/5m`) with per-account limits (`10/5m`). Added per-user/IP rate limits across investigation, copilot, QR, privacy preview, safety, payment, webhook, support, team, profile, and admin POST endpoints. | `test_rate_limiting_enforced_in_non_testing_mode` |
| 3 | **High** | Payment Integrity | `services/payment_service.py` | `order.notes.user_id` check skipped validation if `user_id` was missing (`if note_uid is not None`); `order_id`/`payment_id` had no format regex validation before calling Razorpay API. | Changed ownership validation to **fail closed** (reject when `notes` or `user_id` is missing/mismatched) and enforced `^[A-Za-z0-9_]{4,80}$` format validation plus signature length cap. Razorpay remains strictly locked to Test Mode (`rzp_test_`). | `test_payment_tampering_and_ownership_fail_closed` |
| 4 | **Medium** | Open Redirect | `routes/auth.py` | `_safe_next_url()` did not block backslash paths (`/\evil.com`), protocol-relative triples (`///evil.com`), or CR/LF/control characters. | Hardened `_safe_next_url()` to strip whitespace and reject `//` prefixes, backslashes (`\`), ASCII control characters, non-empty `scheme`/`netloc`, and invalid parsed paths. | `test_open_redirect_bypasses_blocked` |
| 5 | **Medium** | Sensitive Data Leakage (Cookie) | `routes/app_routes.py`, `templates/user/team.html` | Enterprise `generate_api_key` flashed the raw `ss_ent_...` secret into Flask's signed (unencrypted) client-side session cookie. | Removed the raw key from `flash()`/session cookie and rendered it once directly in the POST response body (`Cache-Control: no-store, private`). | `test_team_api_key_not_stored_in_session_cookie_and_sitemap_xml_escaped` |
| 6 | **Medium** | Sensitive Data Leakage (Errors) | `routes/app_routes.py` | `POST /api/reports/<id>/copilot` returned raw `str(exc)` to clients on HTTP `502`, risking disclosure of internal exception details or tokens. | Replaced raw exception text with a generic user-safe message while logging only `type(exc).__name__` server-side with `req_id`. | `test_prompt_injection_language_allowlist_and_error_hiding` |
| 7 | **Medium** | Missing CSP Header | `app.py` | Responses had `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and `COOP`, but no `Content-Security-Policy`. | Added a strict-compatible CSP allowing `'self'`, Razorpay Checkout (`https://checkout.razorpay.com`, `https://*.razorpay.com`), and Cytoscape (`https://unpkg.com`), with `object-src 'none'`, `base-uri 'self'`, `frame-ancestors 'self'`, and restricted `form-action`. | Live header check + `test_xss_xml_injection_and_shared_report_headers` |
| 8 | **Medium** | Shared Report Indexing/Caching | `app.py` | `/shared/<token>` was omitted from `_PRIVATE_PREFIXES`, allowing proxies/browsers/search engines to cache or index shared reports. | Added `/shared` to `_PRIVATE_PREFIXES` (`Cache-Control: no-store, private`, `X-Robots-Tag: noindex, nofollow`). | `test_xss_xml_injection_and_shared_report_headers` |
| 9 | **Medium** | XSS / Unsafe Link Scheme | `templates/public/shared_report.html`, `static/js/report_intel.js` | Shared report template rendered `<a href="{{ ev.url }}">` without checking `http://`/`https://` scheme; `report_intel.js` interpolated `publicId` directly into fetch paths. | Enforced `ev.url.startswith(('http://','https://'))` before rendering links in `shared_report.html`; wrapped `publicId` in `encodeURIComponent()` in `report_intel.js`. | `test_xss_xml_injection_and_shared_report_headers`, `node --check` |
| 10 | **Medium** | Session Fixation / Timing Enumeration | `routes/auth.py` | Password change kept the existing session object intact; missing-email logins returned immediately without running `scrypt`, creating a timing oracle. Failed admin logins were not audited. | Rotated session (`session.clear()`, reassign `user_id`) on password change; added dummy `scrypt` check (`_DUMMY_PASSWORD_HASH`) when user is missing; added `admin_login_failed` audit logging; added control-char validation on `full_name` and rate limits on `profile` mutations. | `test_session_rotation_on_password_change` |
| 11 | **Medium** | Image DoS / Decompression Bomb | `services/auth_service.py`, `services/qr_service.py` | Pillow had no explicit `MAX_IMAGE_PIXELS` cap; `cv2.QRCodeDetector` processed full-resolution images without downscaling. | Set `Image.MAX_IMAGE_PIXELS = 36_000_000`, caught `Image.DecompressionBombError`, downscaled QR images above 1600px before OpenCV decoding, and stripped control characters from decoded QR text. | `test_upload_validation_and_redos_safe_redaction` |
| 12 | **Medium** | Malformed URL / SSRF Hygiene / ReDoS | `routes/app_routes.py`, `services/url_intelligence.py`, `services/evidence_service.py`, `services/privacy_service.py`, `services/investigation.py` | `urlparse`/`parsed.port` could raise unhandled `ValueError` (HTTP 500) on malformed IPv6/port URLs; `/api/investigate` lacked URL length/control-char/hostname checks; card regex used nested quantifier `(?:\d[ -]*?){13,16}`. Confirmed **zero** outbound HTTP requests are made to user-submitted URLs. | Wrapped `urlparse`/`parsed.port` in `try/except ValueError`; enforced URL length (`<=2048`), scheme, hostname, and control-char checks in `/api/investigate`; replaced card regex with linear-time `\b\d(?:[ -]?\d){12,15}\b`; bounded `_clean_snippet` input to `4000` chars. | `test_ssrf_and_malformed_url_handling`, `test_upload_validation_and_redos_safe_redaction` |
| 13 | **Low** | XML / Header Injection / LIKE Wildcards / Quota | `routes/public.py`, `routes/app_routes.py`, `routes/admin.py`, `services/pdf_service.py` | `/sitemap.xml` interpolated `request.url_root` without XML escaping; `Content-Disposition` filename used raw `inv.public_id`; search queries did not escape `%`/`_`; `api_qr_analyze` did not refund quota on orchestrator exception; `pdf_service.py` did not sanitize PDF title or escape `points`/`max_points`. | Escaped `sitemap.xml` base URL with `xml.sax.saxutils.escape`; validated optional email on `/support`; sanitized `public_id` in PDF header and metadata title; escaped `points`/`max_points`; escaped SQL `LIKE` wildcards with `escape="\\"`; wrapped QR full investigation in `try/except` with `refund_investigation_quota(user)`; capped `company` length in `enterprise_request`; prevented `viewer` team role from org-sharing via `_get_user_active_org(..., require_write=True)`. | `test_sql_injection_and_like_wildcard_escaping`, `test_team_api_key_not_stored_in_session_cookie_and_sitemap_xml_escaped` |
| 14 | **Low** | Config Warning | `app.py` | Missing `FLASK_SECRET_KEY` fell back silently to a random key (invalidating sessions on restart). | Added a startup `WARNING` log when running outside `TESTING` without `FLASK_SECRET_KEY`. | Inspected in `app.py` |

### Verified Existing Controls (No Regression)
- **Authentication & RBAC:** `scrypt` password hashing, `session.clear()` on login/signup/logout, forced `role="user"` on signup, separated `/admin/login` (`403` for non-admins), `admin_required` across all `/admin/*` endpoints.
- **IDOR Isolation:** Ownership checks enforced across report viewing, PDF export, graph, copilot history/ask, delete, share/revoke, payment success, and payment receipts.
- **CSRF Protection:** All 21 POST forms include `csrf_token`; Flask-WTF CSRF verified active when `WTF_CSRF_ENABLED=True` (JSON `400 csrf_failed` on `/api/*`).
- **SQL Injection:** All database queries use parameterized SQLAlchemy ORM bindings.
- **XSS in Frontend JS:** `investigate.js`, `qr_scanner.js`, `billing.js`, `safety.js`, `report_intel.js`, and `app.js` render dynamic content via `textContent` / `createElement` (no untrusted `innerHTML`, `eval`, or `document.write`).
- **SSRF:** URL Intelligence is purely syntactic; evidence gathering calls only You.com and Tavily SDKs. User-submitted URLs are never fetched by the server.

---

## 3. Verification Results

- **Full test run:** `.\.venv\Scripts\python.exe -m pytest -v`
  - Initial run: `29 passed, 1 failed` (the failure was in the new test passing raw `\r\n` inside a URL path string instead of `query_string={...}`).
  - After updating `tests/test_security_audit.py` to pass `query_string={"next": bad_next}` and calling `_safe_next_url(bad_next)` inside `test_request_context()`, re-run passed: `1 passed in 10.55s` (**30/30 tests passing total**).
- **JavaScript syntax check:** `node --check static/js/report_intel.js` → exit `0`.
- **Live Server Verification (Waitress restarted on `0.0.0.0:5000`):**
  - `GET http://127.0.0.1:5000/health` → `200 OK`
  - `GET http://127.0.0.1:5000/login` → `200 OK`
  - `GET https://overdrive-detoxify-fifth.ngrok-free.dev/health` → `200 OK`
  - Confirmed live headers: `Content-Security-Policy`, `X-Frame-Options: SAMEORIGIN`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy: same-origin-allow-popups`.

---

## 4. Remaining Risks & Recommended Production Actions

1. **Rotate API Keys Shared in Earlier Messages (High):** `GEMINI_API_KEY`, `YDC_API_KEY`, `TAVILY_API_KEY`, and `RAZORPAY_KEY_SECRET` were pasted in plain text earlier in the conversation. Regenerate/rotate all of them in their respective dashboards and update `.env` / Render environment variables.
2. **Rotate Default Admin Password (High):** Change the seeded administrator password before exposing the deployed app publicly.
3. **Configure `RAZORPAY_WEBHOOK_SECRET` (Medium):** Currently unset, so `/api/payments/webhook` returns `503`. Configure it in Razorpay Dashboard + `.env`/Render for asynchronous payment reconciliation.
4. **CSP `'unsafe-inline'` & External CDN SRI (Medium):** `'unsafe-inline'` remains in `script-src`/`style-src` for existing inline theme initialization and JSON-LD blocks. Moving those to nonces/hashes and adding Subresource Integrity (`integrity=...`) or self-hosting `cytoscape.min.js` instead of `unpkg.com` will further harden against supply-chain/XSS risks.
5. **In-Memory Rate Limiter on Multi-Worker Hosting (Medium):** `RateLimiter` is process-local. For multi-worker Gunicorn/Render deployments, back rate limiting with Redis (e.g., Flask-Limiter) so counters are shared across workers and survive restarts.
6. **Public Tunnel / Dev Mode Exposure (Medium):** An active `ngrok` tunnel currently exposes this local machine's Waitress server publicly over HTTPS. Stop ngrok when not actively sharing.
7. **Proxy Header Trust (`TRUST_PROXY`) (Low–Medium):** Only enable `TRUST_PROXY=true` when deployed behind a single trusted reverse proxy (e.g., Render, Cloudflare, Nginx) so `X-Forwarded-For` cannot be spoofed to bypass IP rate limits.
8. **Production HTTPS, HSTS & PostgreSQL (Production Checklist):** Set `SESSION_COOKIE_SECURE=true`, `TRUST_PROXY=true`, a persistent random `FLASK_SECRET_KEY`, and managed PostgreSQL (`DATABASE_URL`) on Render.
9. **Forced Org Enrollment UX (Low):** In `routes/app_routes.py` (`team()`), inviting an already-registered email currently sets `status="active"` immediately without an explicit accept-invitation step (though only reports explicitly marked `share_with_org` by an owner/non-viewer are shared). Consider adding an invite acceptance flow before onboarding external teams.
10. **Razorpay Test Mode:** Payment code remains strictly locked to `PAYMENT_MODE=test` (`rzp_test_`) as requested. No real charges are processed.
