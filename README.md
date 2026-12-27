# ScamShield AI

**Investigate Before You Trust.**  
Built by **Team SwagBoys** for **Hack the Flame 2.0 — You.com Track**.

- **Live Website:** https://scamshieldai-1-o8nr.onrender.com/
- **Full Demo Video Player (with Audio & CC):** https://scamshieldai-1-o8nr.onrender.com/demo
- **Repository Video File:** [static/videos/scamshield-demo.mp4](static/videos/scamshield-demo.mp4) · [Raw MP4](https://github.com/mayursinh1587/ScamShieldAI/raw/main/static/videos/scamshield-demo.mp4) · [English Captions (.vtt)](static/videos/scamshield-demo.vtt)

[![ScamShield AI Demo Preview — Click to Watch with Full Voiceover](static/videos/scamshield-demo-preview.gif)](https://scamshieldai-1-o8nr.onrender.com/demo)

A full-stack digital fraud and scam investigation platform combining **Python Flask**, **SQLite / SQLAlchemy**, **Gemini AI**, **You.com Live Web Search & Research**, **Tavily Search**, **Razorpay Test Mode**, and **ReportLab PDF Reports**.

---

## Features Implemented

1. **Eight Core AI Investigation Modules**
   - Multi-input intake (suspicious messages, phishing links, fake job offers, UPI/payment scams, emails, screenshots)
   - Gemini AI orchestration & structured untrusted-data reasoning (`services/gemini_service.py`)
   - You.com primary live web investigation & Pro/Enterprise Deep Research (`services/youcom_service.py`)
   - Tavily supplementary evidence retrieval & deduplicated citations (`services/evidence_service.py`)
   - Static URL & phishing structure intelligence with zero outbound requests (`services/url_intelligence.py`)
   - Identity & company claim cross-checking (`services/investigation.py`)
   - Explainable deterministic risk scoring (0–100 index + factor breakdown, `services/risk_engine.py`)
   - Persistent dashboard, investigation history, and downloadable PDF reports (`services/pdf_service.py`)

2. **Authentication & Security**
   - Signup, login, logout, profile editing, password change, and account deletion
   - Scrypt password hashing, password strength meter, show/hide toggles
   - CSRF protection (`Flask-WTF`), HTTP-only SameSite cookies, auth rate limiting, security headers
   - Safe image validation (`Pillow`), strict per-user DB isolation, atomic monthly quota updates

3. **Subscription Plans & Razorpay Test Mode**
   - **Free (Rs. 0):** 5 investigations/month, message & URL analysis, basic risk assessment, web evidence
   - **Pro (Rs. 199/month — Test Mode):** 100 investigations/month, Deep You.com research, screenshot multimodal analysis, identity verification, detailed risk breakdown, PDF reports
   - **Enterprise (Custom):** Organization workspace, member invitations, shared reports, API key generation
   - Strictly locked to `PAYMENT_MODE=test` and `rzp_test_` keys (live credentials are rejected)

4. **Protected Admin Console**
   - Overview metrics, user management (suspend/reactivate), aggregate investigation analytics, subscription management, test payment tracking, provider monitoring, feedback queue, and immutable audit logs.
   - Zero private message content, passwords, or API secrets displayed in admin pages.

---

## Project Structure

```text
ScamShield-AI/
├── app.py
├── extensions.py
├── models.py
├── migrations/
├── routes/
│   ├── __init__.py
│   ├── public.py
│   ├── auth.py
│   ├── app_routes.py
│   └── admin.py
├── services/
│   ├── __init__.py
│   ├── investigation.py
│   ├── gemini_service.py
│   ├── youcom_service.py
│   ├── evidence_service.py
│   ├── url_intelligence.py
│   ├── risk_engine.py
│   ├── plan_service.py
│   ├── auth_service.py
│   ├── payment_service.py
│   └── pdf_service.py
├── templates/
│   ├── base.html
│   ├── app_base.html
│   ├── public/
│   ├── auth/
│   ├── user/
│   ├── admin/
│   └── errors/
├── static/
│   ├── css/platform.css
│   ├── js/ (platform.js, investigate.js, billing.js)
│   └── images/ (logo.png, logo-mark.png, favicon.png)
├── tests/test_app.py
├── docs/api_contract.md
├── .env.example
├── .gitignore
├── requirements.txt
└── README.md
```

---

## Setup & Launch

```powershell
cd "C:\Users\Tarak Gandhi\Downloads\ScamShield-Ai\ScamShield-Ai"
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Configure `.env` (never commit `.env`):
```env
FLASK_SECRET_KEY=replace-with-a-random-secret
GEMINI_API_KEY=...
YDC_API_KEY=...
TAVILY_API_KEY=...
PAYMENT_MODE=test
RAZORPAY_KEY_ID=rzp_test_...
RAZORPAY_KEY_SECRET=...
```

Apply database migrations:
```powershell
$env:FLASK_APP="app.py"
flask db upgrade
```

Create the first administrator securely via local CLI:
```powershell
$env:FLASK_APP="app.py"
flask create-admin --email admin@example.com --name "Site Admin"
```

Run tests:
```powershell
pytest -v
```

Start the application:
```powershell
python app.py
```

Open `http://127.0.0.1:5000`.
