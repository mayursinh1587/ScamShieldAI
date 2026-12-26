"""Interactive Scam Response Assistant — verified safety guidance & official Indian reporting links."""

from __future__ import annotations

from typing import Any

OFFICIAL_RESOURCES: list[dict[str, str]] = [
    {
        "title": "National Cyber Crime Reporting Portal (India)",
        "url": "https://cybercrime.gov.in",
        "detail": "Official Government of India portal to report cyber fraud and financial scams. Cybercrime Helpline: 1930.",
    },
    {
        "title": "Sanchar Saathi / Chakshu (DoT India)",
        "url": "https://sancharsaathi.gov.in",
        "detail": "Report suspected fraud SMS, calls, WhatsApp messages, and check mobile connections issued in your name.",
    },
    {
        "title": "RBI Sachet Portal",
        "url": "https://sachet.rbi.org.in",
        "detail": "Official Reserve Bank of India portal for complaints about unauthorized financial schemes and entities.",
    },
    {
        "title": "CERT-In (Indian Computer Emergency Response Team)",
        "url": "https://www.cert-in.org.in",
        "detail": "Official security advisories and vulnerability/incident reporting information for India.",
    },
]

SITUATION_GUIDANCE: dict[str, dict[str, Any]] = {
    "received_message": {
        "priority": "LOW",
        "title": "You received a suspicious message",
        "steps": [
            "Do not reply, call back listed numbers, or click any embedded links or QR codes.",
            "Take a screenshot (blurring sensitive info) and block/report the sender inside the app.",
            "Verify the request separately through an official website bookmark or app you installed yourself.",
        ],
    },
    "clicked_link": {
        "priority": "MEDIUM",
        "title": "You clicked a suspicious link",
        "steps": [
            "Close the browser tab immediately and do not enter any details or download prompts.",
            "Clear recent browser cache/site data and run a reputable security scan on your device.",
            "If you entered any password, change it immediately from a clean device and enable 2FA.",
        ],
    },
    "shared_personal_info": {
        "priority": "MEDIUM",
        "title": "You shared personal information",
        "steps": [
            "Document exactly what information was shared and with whom (timestamps, screenshots, URLs).",
            "Monitor associated email, mobile, and financial accounts for unfamiliar alerts or logins.",
            "Be vigilant against follow-up impersonation scams referencing the leaked details.",
        ],
    },
    "disclosed_bank_or_otp": {
        "priority": "CRITICAL",
        "title": "You disclosed banking credentials or an OTP",
        "steps": [
            "Contact your bank immediately using the official number printed on the back of your card or official app to freeze/block the account and cards.",
            "Change your net banking, UPI PIN, and email passwords immediately from a trusted device.",
            "Report unauthorized access promptly on cybercrime.gov.in or helpline 1930 (India).",
        ],
    },
    "downloaded_file": {
        "priority": "HIGH",
        "title": "You downloaded or opened a suspicious file / APK",
        "steps": [
            "Disconnect the device from Wi-Fi and mobile data immediately if you installed an unknown APK or executable.",
            "Uninstall unknown apps and revoke Accessibility/SMS permissions if granted.",
            "Run a full offline malware scan and change sensitive passwords from a separate clean device.",
        ],
    },
    "transferred_money": {
        "priority": "CRITICAL",
        "title": "You transferred money to a suspected scammer",
        "steps": [
            "Immediately call your bank/UPI app support (via the official app) to raise a fraud dispute and request a hold on the beneficiary transaction.",
            "In India, immediately report financial cyber fraud via helpline 1930 or https://cybercrime.gov.in (keep UTR/transaction ID, date, amount, and screenshots ready).",
            "Never pay 'recovery fees' or trust anyone contacting you claiming they can reverse your transfer for a fee.",
        ],
    },
}


def generate_response_plan(selected: list[str]) -> dict[str, Any]:
    """Generate situation-specific guidance without ever requesting credentials."""
    priority_rank = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
    chosen = [k for k in selected if k in SITUATION_GUIDANCE]
    if not chosen:
        chosen = ["received_message"]

    sections = [SITUATION_GUIDANCE[k] for k in chosen]
    sections.sort(key=lambda s: priority_rank.get(s["priority"], 0), reverse=True)
    overall = sections[0]["priority"]

    return {
        "overall_urgency": overall,
        "sections": sections,
        "official_resources": OFFICIAL_RESOURCES,
        "safety_note": (
            "ScamShield AI never contacts authorities or banks on your behalf, and never asks "
            "for passwords, OTPs, PINs, or card details."
        ),
    }
