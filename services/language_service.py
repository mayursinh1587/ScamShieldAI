"""Multilingual scam detection helpers (English, Hindi, Gujarati, Hinglish)."""

from __future__ import annotations

import re

SUPPORTED_LANGUAGES: dict[str, str] = {
    "en": "English",
    "hi": "Hindi",
    "gu": "Gujarati",
    "hinglish": "Hinglish",
}

HINGLISH_MARKERS = {
    "aapka",
    "aapke",
    "aapki",
    "khata",
    "khaata",
    "turant",
    "jaldi",
    "paisa",
    "paise",
    "bhejo",
    "bhejiye",
    "karo",
    "karein",
    "kijiye",
    "band",
    "block",
    "nahi",
    "nahin",
    "naukri",
    "kamao",
    "kamai",
    "inaam",
    "jeeto",
    "mera",
    "humara",
    "hai",
    "hain",
    "gaya",
    "gayi",
    "milega",
    "milenge",
    "bhro",
    "bharo",
    "jama",
    "abhi",
    "warna",
}


def detect_language(text: str) -> str:
    """Detect whether input text is English, Hindi, Gujarati, or Hinglish."""
    sample = (text or "").strip()
    if not sample:
        return "en"

    devanagari = len(re.findall(r"[\u0900-\u097F]", sample))
    gujarati = len(re.findall(r"[\u0A80-\u0AFF]", sample))
    if gujarati >= 3 and gujarati >= devanagari:
        return "gu"
    if devanagari >= 3:
        return "hi"

    tokens = set(re.findall(r"[a-zA-Z]{2,}", sample.lower()))
    hinglish_hits = len(tokens & HINGLISH_MARKERS)
    if hinglish_hits >= 2:
        return "hinglish"

    return "en"


def normalize_output_language(requested: str | None, detected: str) -> str:
    """Resolve the user's preferred report language safely."""
    req = (requested or "auto").strip().lower()
    if req in SUPPORTED_LANGUAGES:
        return req
    if detected in SUPPORTED_LANGUAGES:
        return detected
    return "en"


def language_label(code: str | None) -> str:
    return SUPPORTED_LANGUAGES.get((code or "en").lower(), "English")
