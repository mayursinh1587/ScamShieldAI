"""Authentication helpers, password hashing, rate limiting, upload validation, and RBAC."""

from __future__ import annotations

import hashlib
import io
import re
import threading
import time
from collections import defaultdict, deque
from functools import wraps
from typing import Any

from flask import abort, current_app, g, jsonify, redirect, request, session, url_for
from PIL import Image, UnidentifiedImageError
from werkzeug.security import check_password_hash, generate_password_hash

from extensions import db
from models import AdminAuditLog, User

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MAX_IMAGE_BYTES = 8 * 1024 * 1024
ALLOWED_IMAGE_FORMATS = {"PNG": "image/png", "JPEG": "image/jpeg", "WEBP": "image/webp"}
MAX_IMAGE_DIMENSION = 6000
MAX_IMAGE_PIXELS = MAX_IMAGE_DIMENSION * MAX_IMAGE_DIMENSION

# Global Pillow decompression-bomb guard (applies across all image opens)
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


class RateLimiter:
    """Thread-safe, memory-bounded sliding window rate limiter."""

    def __init__(self, *, max_keys: int = 10_000, prune_interval: float = 60.0) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._max_keys = max_keys
        self._prune_interval = prune_interval
        self._last_prune = time.monotonic()

    def _prune_stale_unlocked(self, now: float, cutoff: float) -> None:
        stale_keys = [
            key
            for key, bucket in self._hits.items()
            if not bucket or bucket[-1] < cutoff
        ]
        for key in stale_keys:
            del self._hits[key]
        if len(self._hits) > self._max_keys:
            # Drop oldest-active buckets if still above cap under abusive traffic
            overflow = len(self._hits) - self._max_keys
            oldest = sorted(self._hits.items(), key=lambda kv: kv[1][-1] if kv[1] else 0.0)
            for key, _ in oldest[:overflow]:
                del self._hits[key]
        self._last_prune = now

    def is_allowed(self, key: str, max_requests: int, window_seconds: int) -> bool:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            if (now - self._last_prune) >= self._prune_interval or len(self._hits) > self._max_keys:
                self._prune_stale_unlocked(now, cutoff)
            bucket = self._hits[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= max_requests:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
            self._last_prune = time.monotonic()


auth_rate_limiter = RateLimiter()


def hash_password(password: str) -> str:
    return generate_password_hash(password, method="scrypt")


def verify_password(password_hash: str, password: str) -> bool:
    return check_password_hash(password_hash, password)


def evaluate_password_strength(password: str) -> tuple[bool, int, list[str]]:
    """Return ``(meets_minimum, score_0_to_4, feedback_issues)``."""
    issues: list[str] = []
    score = 0
    if len(password) >= 8:
        score += 1
    else:
        issues.append("At least 8 characters")
    if re.search(r"[A-Z]", password) and re.search(r"[a-z]", password):
        score += 1
    else:
        issues.append("Both uppercase and lowercase letters")
    if re.search(r"\d", password):
        score += 1
    else:
        issues.append("At least one number")
    if re.search(r"[^A-Za-z0-9]", password):
        score += 1
    else:
        issues.append("At least one symbol")
    return (len(password) >= 8 and score >= 2), score, issues


def is_valid_email(email: str) -> bool:
    return bool(email and len(email) <= 255 and EMAIL_REGEX.match(email.strip()))


def validate_uploaded_image(file_storage) -> tuple[bytes | None, str | None, str | None]:
    """Safely validate uploaded image bytes using Pillow.

    Returns ``(image_bytes, mime_type, error_message)``.
    """
    if file_storage is None or not getattr(file_storage, "filename", ""):
        return None, None, None

    raw = file_storage.read(MAX_IMAGE_BYTES + 1)
    if not raw:
        return None, None, "Uploaded image file is empty."
    if len(raw) > MAX_IMAGE_BYTES:
        return None, None, "Uploaded image exceeds the 8 MB size limit."

    try:
        with Image.open(io.BytesIO(raw)) as img:
            fmt = (img.format or "").upper()
            if fmt not in ALLOWED_IMAGE_FORMATS:
                return None, None, "Unsupported image format. Upload PNG, JPEG, or WebP."
            w, h = img.size
            if w <= 0 or h <= 0 or w > MAX_IMAGE_DIMENSION or h > MAX_IMAGE_DIMENSION:
                return None, None, "Image dimensions are invalid or exceed 6000px."
            if (w * h) > MAX_IMAGE_PIXELS:
                return None, None, "Image pixel count exceeds the safe processing limit."
            img.verify()
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError):
        return None, None, "Uploaded file is not a valid or safe image."

    return raw, ALLOWED_IMAGE_FORMATS[fmt], None


def load_current_user() -> User | None:
    uid = session.get("user_id")
    if not uid:
        return None
    user = db.session.get(User, uid)
    if not user or not user.can_login():
        session.pop("user_id", None)
        return None
    return user


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = getattr(g, "current_user", None)
        if user is None:
            if request.path.startswith("/api/"):
                return (
                    jsonify(
                        {
                            "error": {
                                "code": "authentication_required",
                                "message": "Please sign in to access this endpoint.",
                            }
                        }
                    ),
                    401,
                )
            return redirect(url_for("auth.login", next=request.path))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user = getattr(g, "current_user", None)
        if user is None:
            if request.path.startswith("/api/"):
                return (
                    jsonify(
                        {
                            "error": {
                                "code": "authentication_required",
                                "message": "Administrator sign-in required.",
                            }
                        }
                    ),
                    401,
                )
            return redirect(url_for("auth.admin_login", next=request.path))
        if not user.is_admin:
            if request.path.startswith("/api/"):
                return (
                    jsonify(
                        {
                            "error": {
                                "code": "forbidden",
                                "message": "Administrator privileges required.",
                            }
                        }
                    ),
                    403,
                )
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def log_admin_action(
    admin: User | None,
    action: str,
    target_type: str,
    target_id: Any = None,
    details: str = "",
) -> None:
    """Persist an immutable audit log entry for admin mutations."""
    entry = AdminAuditLog(
        admin_id=admin.id if admin else None,
        action=action[:80],
        target_type=target_type[:40],
        target_id=str(target_id)[:64] if target_id is not None else None,
        details=details[:600],
        ip_address=request.remote_addr if request else None,
    )
    db.session.add(entry)
    db.session.commit()


def escape_like(term: str) -> str:
    """Escape SQL LIKE wildcards so user search terms match literally."""
    return (term or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def is_rate_limited(bucket_name: str, *, max_requests: int = 12, window_seconds: int = 300) -> bool:
    if current_app.config.get("TESTING"):
        return False
    ip = request.remote_addr or "unknown"
    return not auth_rate_limiter.is_allowed(f"{bucket_name}:{ip}", max_requests, window_seconds)


def is_identifier_rate_limited(
    bucket_name: str,
    identifier: str,
    *,
    max_requests: int = 12,
    window_seconds: int = 300,
) -> bool:
    """Rate limit by hashed identifier (e.g. user ID or email) without storing PII keys."""
    if current_app.config.get("TESTING"):
        return False
    digest = hashlib.sha256((identifier or "unknown").encode("utf-8")).hexdigest()[:24]
    return not auth_rate_limiter.is_allowed(f"{bucket_name}:id:{digest}", max_requests, window_seconds)
