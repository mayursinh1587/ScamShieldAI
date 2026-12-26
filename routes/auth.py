"""User authentication, profile, password management, and account deletion routes."""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlparse

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for

from extensions import db
from models import Subscription, TeamMembership, User
from services.auth_service import (
    evaluate_password_strength,
    hash_password,
    is_identifier_rate_limited,
    is_rate_limited,
    is_valid_email,
    log_admin_action,
    login_required,
    verify_password,
)
from services.plan_service import PLANS

auth_bp = Blueprint("auth", __name__)

# Dummy hash used on missing-account login attempts to equalize password check timing
_DUMMY_PASSWORD_HASH = hash_password("ScamShield-Timing-Guard-9!xQ")


def _safe_next_url(target: str | None) -> str:
    if not target:
        return url_for("app_routes.dashboard")
    cleaned = target.strip()
    if not cleaned or not cleaned.startswith("/") or cleaned.startswith("//"):
        return url_for("app_routes.dashboard")
    if "\\" in cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        return url_for("app_routes.dashboard")
    parsed = urlparse(cleaned)
    if parsed.scheme or parsed.netloc or not parsed.path.startswith("/") or parsed.path.startswith("//"):
        return url_for("app_routes.dashboard")
    return cleaned


@auth_bp.route("/signup", methods=["GET", "POST"])
def signup():
    if g.current_user is not None:
        return redirect(url_for("app_routes.dashboard"))

    if request.method == "POST":
        if is_rate_limited("signup", max_requests=10, window_seconds=300):
            flash("Too many signup attempts. Please wait a few minutes and try again.", "error")
            return render_template("auth/signup.html"), 429

        full_name = (request.form.get("full_name") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""
        confirm = request.form.get("confirm_password") or ""

        if len(full_name) < 2 or len(full_name) > 120 or any(ord(ch) < 32 or ord(ch) == 127 for ch in full_name):
            flash("Please enter your full name (2–120 characters).", "error")
            return render_template("auth/signup.html"), 400
        if not is_valid_email(email):
            flash("Please enter a valid email address.", "error")
            return render_template("auth/signup.html"), 400
        if password != confirm:
            flash("Passwords do not match.", "error")
            return render_template("auth/signup.html"), 400

        ok, _score, issues = evaluate_password_strength(password)
        if not ok:
            flash(f"Password does not meet requirements: {', '.join(issues)}.", "error")
            return render_template("auth/signup.html"), 400

        if User.query.filter_by(email=email).first() is not None:
            flash("An account with that email already exists. Please sign in.", "error")
            return render_template("auth/signup.html"), 409

        # Always assign role='user'; never allow self-escalation via web signup
        user = User(
            email=email,
            full_name=full_name,
            password_hash=hash_password(password),
            role="user",
            is_active=True,
            is_suspended=False,
        )
        db.session.add(user)
        db.session.flush()

        sub = Subscription(
            user_id=user.id,
            plan="free",
            status="active",
            monthly_limit=PLANS["free"]["monthly_limit"],
        )
        db.session.add(sub)

        # Link any pending team invitations matching this email
        pending = TeamMembership.query.filter_by(invited_email=email, status="invited").all()
        for mem in pending:
            mem.user_id = user.id
            mem.status = "active"

        db.session.commit()

        session.clear()
        session["user_id"] = user.id
        session.permanent = True
        flash("Account created on the Free plan. Welcome to ScamShield AI.", "success")
        return redirect(url_for("app_routes.dashboard"))

    return render_template("auth/signup.html")


def _render_login(mode: str = "user", status: int = 200, prefill_email: str = ""):
    normalized_mode = "admin" if mode == "admin" else "user"
    return (
        render_template(
            "auth/login.html",
            login_mode=normalized_mode,
            next_url=request.args.get("next") or "",
            prefill_email=prefill_email,
        ),
        status,
    )


def _handle_login(forced_mode: str | None = None):
    raw_mode = forced_mode or request.form.get("login_type") or request.args.get("mode") or "user"
    mode = "admin" if raw_mode == "admin" else "user"

    if g.current_user is not None:
        if mode == "admin":
            if g.current_user.is_admin:
                return redirect(url_for("admin.overview"))
            flash("You are signed in as a standard user. Administrator privileges are required for the Admin Console.", "error")
            return redirect(url_for("app_routes.dashboard"))
        return redirect(url_for("app_routes.dashboard"))

    if request.method == "POST":
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        ip_bucket = "login_admin" if mode == "admin" else "login_user"
        ip_max = 8 if mode == "admin" else 15
        if is_rate_limited(ip_bucket, max_requests=ip_max, window_seconds=300) or (
            email and is_identifier_rate_limited(f"{ip_bucket}_acct", email, max_requests=10, window_seconds=300)
        ):
            flash("Too many login attempts. Please wait a few minutes and try again.", "error")
            return _render_login(mode=mode, status=429, prefill_email=email)

        user = User.query.filter_by(email=email).first()
        pw_ok = verify_password(user.password_hash if user is not None else _DUMMY_PASSWORD_HASH, password)

        if user is None or not pw_ok:
            if mode == "admin":
                log_admin_action(None, "admin_login_failed", "auth", None, f"Failed admin sign-in attempt")
            flash("Invalid email or password.", "error")
            return _render_login(mode=mode, status=401, prefill_email=email)

        if user.is_suspended:
            reason = f" Reason: {user.suspended_reason}" if user.suspended_reason else ""
            flash(f"This account is currently suspended.{reason}", "error")
            return _render_login(mode=mode, status=403, prefill_email=email)

        if not user.is_active:
            flash("This account is inactive.", "error")
            return _render_login(mode=mode, status=403, prefill_email=email)

        if mode == "admin" and not user.is_admin:
            flash("This account does not have administrator privileges. Please use User Login.", "error")
            return _render_login(mode="admin", status=403, prefill_email=email)

        user.last_login_at = datetime.now(timezone.utc)
        db.session.commit()

        session.clear()
        session["user_id"] = user.id
        session.permanent = True

        if mode == "admin":
            log_admin_action(user, "admin_login", "user", user.id, "Signed in via Admin Login portal")
            flash(f"Welcome to the Admin Console, {user.full_name}.", "success")
            next_target = request.args.get("next")
            if next_target:
                return redirect(_safe_next_url(next_target))
            return redirect(url_for("admin.overview"))

        flash(f"Welcome back, {user.full_name}.", "success")
        return redirect(_safe_next_url(request.args.get("next")))

    return _render_login(mode=mode)


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    return _handle_login(forced_mode=None)


@auth_bp.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    return _handle_login(forced_mode="admin")


@auth_bp.post("/logout")
def logout():
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("public.landing"))


@auth_bp.get("/password-reset")
def password_reset():
    """Honest notice because no SMTP/email delivery service is configured."""
    return render_template("auth/password_reset.html")


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    user: User = g.current_user
    if request.method == "POST":
        action = request.form.get("action") or ""
        if action == "update_profile":
            full_name = (request.form.get("full_name") or "").strip()
            if len(full_name) < 2 or len(full_name) > 120 or any(ord(ch) < 32 or ord(ch) == 127 for ch in full_name):
                flash("Full name must be between 2 and 120 characters.", "error")
            else:
                user.full_name = full_name
                db.session.commit()
                flash("Profile updated.", "success")
        elif action == "change_password":
            if is_identifier_rate_limited("change_password", str(user.id), max_requests=8, window_seconds=300):
                flash("Too many password change attempts. Please wait a few minutes.", "error")
                return redirect(url_for("auth.profile"))
            current_pw = request.form.get("current_password") or ""
            new_pw = request.form.get("new_password") or ""
            confirm_pw = request.form.get("confirm_password") or ""
            if not verify_password(user.password_hash, current_pw):
                flash("Current password is incorrect.", "error")
            elif new_pw != confirm_pw:
                flash("New passwords do not match.", "error")
            else:
                ok, _score, issues = evaluate_password_strength(new_pw)
                if not ok:
                    flash(f"New password does not meet requirements: {', '.join(issues)}.", "error")
                else:
                    user.password_hash = hash_password(new_pw)
                    db.session.commit()
                    # Rotate session after credential change
                    session.clear()
                    session["user_id"] = user.id
                    session.permanent = True
                    flash("Password changed successfully.", "success")
        elif action == "delete_account":
            if is_identifier_rate_limited("delete_account", str(user.id), max_requests=5, window_seconds=300):
                flash("Too many requests. Please wait a few minutes.", "error")
                return redirect(url_for("auth.profile"))
            confirm_email = (request.form.get("confirm_email") or "").strip().lower()
            if confirm_email != user.email:
                flash("Type your exact account email to confirm deletion.", "error")
            elif user.is_admin:
                flash("Administrator accounts cannot be deleted from self-service profile.", "error")
            else:
                db.session.delete(user)
                db.session.commit()
                session.clear()
                flash("Your account and associated records have been deleted.", "success")
                return redirect(url_for("public.landing"))

        return redirect(url_for("auth.profile"))

    return render_template("auth/profile.html", user=user)
