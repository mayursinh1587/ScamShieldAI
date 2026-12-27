"""ScamShield AI — Full-stack Flask application entry point."""

from __future__ import annotations

import logging
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import click
from dotenv import load_dotenv
from flask import Flask, g, jsonify, render_template, request
from flask_wtf.csrf import CSRFError
from sqlalchemy import event, inspect, text
from sqlalchemy.engine import Engine
from werkzeug.middleware.proxy_fix import ProxyFix

from extensions import csrf, db, migrate
from models import Subscription, User
from routes.admin import admin_bp
from routes.app_routes import app_routes_bp
from routes.auth import auth_bp
from routes.public import public_bp
from services.auth_service import evaluate_password_strength, hash_password, is_valid_email, load_current_user
from services.investigation import InvestigationOrchestrator
from services.payment_service import RazorpayTestService
from services.plan_service import PLANS

APP_NAME = "ScamShield AI"
APP_VERSION = "1.0.0"

_SAFE_REQ_ID = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_PRIVATE_PREFIXES = (
    "/admin",
    "/api/",
    "/dashboard",
    "/investigate",
    "/history",
    "/billing",
    "/reports",
    "/profile",
    "/copilot",
    "/qr-scanner",
    "/safety-center",
    "/team",
    "/shared",
)

_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://checkout.razorpay.com https://*.razorpay.com https://unpkg.com; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob: https://*.razorpay.com https://razorpay.com; "
    "media-src 'self' blob:; "
    "font-src 'self' data:; "
    "connect-src 'self' https://api.razorpay.com https://lumberjack.razorpay.com https://*.razorpay.com; "
    "frame-src 'self' https://api.razorpay.com https://checkout.razorpay.com https://*.razorpay.com; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'self'; "
    "form-action 'self' https://api.razorpay.com"
)


# Registered ONCE at module level (prevents stacking duplicate listeners on create_app calls)
@event.listens_for(Engine, "connect")
def _configure_sqlite_pragmas(dbapi_conn, _connection_record) -> None:
    if isinstance(dbapi_conn, sqlite3.Connection):
        cursor = dbapi_conn.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.execute("PRAGMA temp_store=MEMORY")
            db_list = cursor.execute("PRAGMA database_list").fetchall()
            is_file_db = any(row[2] for row in db_list if row[1] == "main")
            if is_file_db:
                cursor.execute("PRAGMA journal_mode=WAL")
                cursor.execute("PRAGMA synchronous=NORMAL")
        finally:
            cursor.close()


def _configure_logging(app: Flask) -> None:
    level_name = os.getenv("LOG_LEVEL", "INFO").upper()
    level = getattr(logging, level_name, logging.INFO)
    if not app.logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("[%(asctime)s] %(levelname)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
        )
        app.logger.addHandler(handler)
    app.logger.setLevel(level)
    app.logger.propagate = False


def create_app(config_override: dict[str, Any] | None = None) -> Flask:
    """Create and configure the ScamShield AI Flask application."""
    load_dotenv()

    app = Flask(__name__)
    _configure_logging(app)

    secret_key = os.getenv("FLASK_SECRET_KEY", "").strip()
    if not secret_key:
        secret_key = secrets.token_hex(32)
        if not (config_override and config_override.get("TESTING")):
            app.logger.warning(
                "FLASK_SECRET_KEY is not set; using ephemeral key (sessions will reset on restart)."
            )

    default_db = os.getenv("DATABASE_URL", "sqlite:///scamshield.db").strip()
    if default_db.startswith("postgres://"):
        default_db = "postgresql://" + default_db[len("postgres://"):]

    cookie_secure = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
    trust_proxy = os.getenv("TRUST_PROXY", "true" if cookie_secure else "false").lower() == "true"

    app.config.update(
        SECRET_KEY=secret_key,
        SQLALCHEMY_DATABASE_URI=default_db,
        SQLALCHEMY_TRACK_MODIFICATIONS=False,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=cookie_secure,
        PERMANENT_SESSION_LIFETIME=timedelta(days=7),
        MAX_CONTENT_LENGTH=10 * 1024 * 1024,  # 10 MB upload cap
        WTF_CSRF_TIME_LIMIT=3600,
    )
    if config_override:
        app.config.update(config_override)

    # Reverse-proxy awareness (Render / Railway / Nginx / Cloudflare)
    if trust_proxy and not app.config.get("TESTING"):
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)  # type: ignore[assignment]

    # Production-grade engine options matching the active DB dialect
    effective_uri = str(app.config.get("SQLALCHEMY_DATABASE_URI") or "")
    if effective_uri.startswith("sqlite"):
        app.config.setdefault(
            "SQLALCHEMY_ENGINE_OPTIONS",
            {"connect_args": {"timeout": 30}},
        )
    else:
        app.config.setdefault(
            "SQLALCHEMY_ENGINE_OPTIONS",
            {
                "pool_pre_ping": True,
                "pool_recycle": 280,
                "pool_size": 5,
                "max_overflow": 10,
            },
        )

    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)

    orchestrator = InvestigationOrchestrator()
    payment_service = RazorpayTestService()
    app.extensions["orchestrator"] = orchestrator
    app.extensions["payment_service"] = payment_service

    # Register blueprints
    app.register_blueprint(public_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(app_routes_bp)
    app.register_blueprint(admin_bp)

    @app.before_request
    def prepare_request() -> None:
        g.req_start = time.perf_counter()
        incoming_id = (request.headers.get("X-Request-ID") or "").strip()
        g.request_id = incoming_id if _SAFE_REQ_ID.match(incoming_id) else secrets.token_hex(8)
        g.current_user = load_current_user()

    @app.context_processor
    def inject_globals() -> dict[str, Any]:
        user = getattr(g, "current_user", None)
        nav_entitlements = None
        if user is not None:
            try:
                from services.plan_service import get_entitlements_dict

                nav_entitlements = get_entitlements_dict(user)
            except Exception:
                nav_entitlements = None
        return {
            "app_name": APP_NAME,
            "app_version": APP_VERSION,
            "current_user": user,
            "nav_entitlements": nav_entitlements,
        }

    # Security, caching, SEO indexing & observability headers
    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin-allow-popups")
        response.headers.setdefault("Content-Security-Policy", _CSP_POLICY)

        if app.config.get("SESSION_COOKIE_SECURE"):
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

        if request.path.startswith(_PRIVATE_PREFIXES):
            response.headers.setdefault("X-Robots-Tag", "noindex, nofollow")
            response.headers.setdefault("Cache-Control", "no-store, private")
        elif request.path.startswith(("/static/fonts/", "/static/images/")):
            response.headers.setdefault("Cache-Control", "public, max-age=86400")

        req_id = getattr(g, "request_id", None)
        if req_id:
            response.headers["X-Request-ID"] = req_id

        start = getattr(g, "req_start", None)
        duration_ms = round((time.perf_counter() - start) * 1000, 1) if start is not None else 0.0
        response.headers["X-Response-Time-Ms"] = str(duration_ms)

        if not app.config.get("TESTING") and not request.path.startswith("/static/"):
            status = response.status_code
            log_fn = app.logger.error if status >= 500 else (app.logger.warning if status >= 400 else app.logger.info)
            log_fn(
                "req_id=%s method=%s path=%s status=%d duration_ms=%.1f",
                req_id or "-",
                request.method,
                request.path,
                status,
                duration_ms,
            )
        return response

    # Error handlers (consistent JSON for /api/*, styled HTML otherwise)
    @app.errorhandler(CSRFError)
    def handle_csrf_error(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "csrf_failed", "message": "Invalid or missing CSRF token."}}), 400
        return render_template("errors/403.html", message="Security token expired or invalid. Please refresh and retry."), 400

    @app.errorhandler(403)
    def handle_forbidden(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "forbidden", "message": "Access forbidden."}}), 403
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def handle_not_found(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "not_found", "message": f"Endpoint '{request.path}' was not found."}}), 404
        return render_template("errors/404.html"), 404

    @app.errorhandler(405)
    def handle_method_not_allowed(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "method_not_allowed", "message": f"Method {request.method} is not allowed for '{request.path}'."}}), 405
        return render_template("errors/403.html", message="HTTP method not allowed for this route."), 405

    @app.errorhandler(413)
    def handle_too_large(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "payload_too_large", "message": "Upload exceeds 10 MB limit."}}), 413
        return render_template("errors/403.html", message="Uploaded file is too large (maximum 10 MB)."), 413

    @app.errorhandler(429)
    def handle_rate_limited(_exc):
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "rate_limited", "message": "Too many requests. Please wait and retry."}}), 429
        return render_template("errors/403.html", message="Too many requests. Please slow down and try again shortly."), 429

    @app.errorhandler(500)
    def handle_internal(exc):
        db.session.rollback()
        app.logger.exception("req_id=%s unhandled_exception=%s", getattr(g, "request_id", "-"), type(exc).__name__)
        if request.path.startswith("/api/"):
            return jsonify({"error": {"code": "internal_error", "message": "An unexpected server error occurred."}}), 500
        return render_template("errors/500.html"), 500

    # Secure local CLI command to create the first administrator
    @app.cli.command("create-admin")
    @click.option("--email", prompt=True, help="Administrator email address.")
    @click.option("--name", prompt="Full name", help="Administrator display name.")
    @click.option(
        "--password",
        prompt=True,
        hide_input=True,
        confirmation_prompt=True,
        help="Administrator password.",
    )
    def create_admin(email: str, name: str, password: str) -> None:
        """Create an administrator account securely from the local CLI."""
        cleaned_email = email.strip().lower()
        if not is_valid_email(cleaned_email):
            raise click.ClickException("Invalid email address.")
        ok, _score, issues = evaluate_password_strength(password)
        if not ok:
            raise click.ClickException(f"Weak password: {', '.join(issues)}")

        existing = User.query.filter_by(email=cleaned_email).first()
        if existing:
            existing.role = "admin"
            existing.is_active = True
            existing.is_suspended = False
            existing.password_hash = hash_password(password)
            db.session.commit()
            click.echo(f"Updated existing user {cleaned_email} to administrator.")
            return

        admin = User(
            email=cleaned_email,
            full_name=name.strip()[:120],
            password_hash=hash_password(password),
            role="admin",
            is_active=True,
            is_suspended=False,
            email_verified=True,
        )
        db.session.add(admin)
        db.session.flush()
        sub = Subscription(
            user_id=admin.id,
            plan="enterprise",
            status="active",
            monthly_limit=PLANS["enterprise"]["monthly_limit"],
        )
        db.session.add(sub)
        db.session.commit()
        click.echo(f"Created administrator account: {cleaned_email}")

    @app.cli.command("db-status")
    def db_status() -> None:
        """Inspect active database dialect, integrity, PRAGMAs, and table counts."""
        dialect = db.engine.dialect.name
        click.echo(f"Database dialect: {dialect}")
        with db.engine.connect() as conn:
            if dialect == "sqlite":
                jm = conn.execute(text("PRAGMA journal_mode")).scalar()
                fk = conn.execute(text("PRAGMA foreign_keys")).scalar()
                bt = conn.execute(text("PRAGMA busy_timeout")).scalar()
                ic = conn.execute(text("PRAGMA integrity_check")).scalar()
                click.echo(f"SQLite journal_mode={jm} foreign_keys={fk} busy_timeout={bt}ms integrity={ic}")
            inspector = inspect(conn)
            for table in sorted(inspector.get_table_names()):
                cnt = conn.execute(text(f'SELECT COUNT(*) FROM "{table}"')).scalar()
                click.echo(f"  - {table}: {cnt} row(s)")

    @app.cli.command("backup-db")
    def backup_db() -> None:
        """Create a safe online timestamped backup of the SQLite database."""
        if db.engine.dialect.name != "sqlite":
            raise click.ClickException("backup-db supports SQLite only. Use pg_dump for PostgreSQL.")
        db_file = db.engine.url.database
        if not db_file or db_file == ":memory:":
            raise click.ClickException("No file-backed SQLite database to back up.")
        if not os.path.isabs(db_file):
            db_file = os.path.join(app.instance_path, db_file)
        if not os.path.exists(db_file):
            raise click.ClickException(f"Database file not found: {db_file}")

        backup_dir = os.path.join(app.instance_path, "backups")
        os.makedirs(backup_dir, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        dest_path = os.path.join(backup_dir, f"scamshield_{stamp}.db")

        src = sqlite3.connect(db_file)
        dst = sqlite3.connect(dest_path)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        size_kb = os.path.getsize(dest_path) / 1024
        click.echo(f"Backup created: {dest_path} ({size_kb:.1f} KB)")

    return app


app = create_app()


if __name__ == "__main__":
    host = os.getenv("FLASK_HOST", "127.0.0.1")
    port = int(os.getenv("FLASK_PORT", "5000"))
    debug = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    app.run(host=host, port=port, debug=debug)
