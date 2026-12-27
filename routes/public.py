"""Public marketing, informational, support, and health endpoints."""

from __future__ import annotations

from datetime import datetime, timezone
from xml.sax.saxutils import escape as xml_escape

from flask import Blueprint, Response, current_app, flash, g, jsonify, redirect, render_template, request, url_for

from extensions import db
from models import Feedback
from services.auth_service import is_rate_limited, is_valid_email
from services.plan_service import PLANS

public_bp = Blueprint("public", __name__)


@public_bp.get("/")
def landing():
    """Public landing page (logged-in users can jump directly to Dashboard)."""
    orchestrator = current_app.extensions["orchestrator"]
    return render_template(
        "public/landing.html",
        providers=orchestrator.get_provider_status(),
        plans=PLANS,
    )


@public_bp.get("/demo")
def demo():
    """Public interactive product demo video page."""
    return render_template("public/demo.html")


@public_bp.get("/pricing")
def pricing():
    payment_service = current_app.extensions["payment_service"]
    return render_template(
        "public/pricing.html",
        plans=PLANS,
        payment_status=payment_service.get_status(),
    )


@public_bp.get("/about")
def about():
    return render_template("public/about.html")


@public_bp.route("/support", methods=["GET", "POST"])
def support():
    if request.method == "POST":
        if is_rate_limited("support_feedback", max_requests=8, window_seconds=300):
            flash("Too many feedback submissions. Please wait a few minutes and try again.", "error")
            return render_template("public/support.html"), 429
        email = (request.form.get("email") or "").strip()[:255]
        category = (request.form.get("category") or "general").strip()
        message = (request.form.get("message") or "").strip()
        if category not in {"general", "bug", "feature", "enterprise_request"}:
            category = "general"
        if email and not is_valid_email(email):
            flash("Please enter a valid email address or leave it blank.", "error")
            return render_template("public/support.html"), 400
        if len(message) < 10:
            flash("Please enter at least 10 characters describing your feedback or question.", "error")
        else:
            item = Feedback(
                user_id=g.current_user.id if g.current_user else None,
                email=email or (g.current_user.email if g.current_user else None),
                category=category,
                message=message[:2500],
                status="open",
            )
            db.session.add(item)
            db.session.commit()
            flash("Thank you. Your feedback has been recorded for our team.", "success")
            return redirect(url_for("public.support"))
    return render_template("public/support.html")


@public_bp.get("/privacy")
def privacy():
    return render_template("public/privacy.html")


@public_bp.get("/robots.txt")
def robots_txt():
    base = request.url_root.rstrip("/")
    body = "\n".join(
        [
            "User-agent: *",
            "Allow: /",
            "Allow: /demo",
            "Allow: /pricing",
            "Allow: /about",
            "Allow: /support",
            "Allow: /privacy",
            "Disallow: /admin",
            "Disallow: /api/",
            "Disallow: /dashboard",
            "Disallow: /investigate",
            "Disallow: /history",
            "Disallow: /billing",
            "Disallow: /reports",
            "Disallow: /profile",
            f"Sitemap: {base}/sitemap.xml",
            "",
        ]
    )
    return Response(body, mimetype="text/plain")


@public_bp.get("/sitemap.xml")
def sitemap_xml():
    base = xml_escape(request.url_root.rstrip("/"))
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    urls = [
        ("/", "1.0", "weekly"),
        ("/demo", "0.95", "weekly"),
        ("/pricing", "0.9", "weekly"),
        ("/about", "0.8", "monthly"),
        ("/support", "0.8", "monthly"),
        ("/privacy", "0.6", "monthly"),
    ]
    items = "".join(
        f"<url><loc>{base}{path}</loc><lastmod>{today}</lastmod><changefreq>{freq}</changefreq><priority>{prio}</priority></url>"
        for path, prio, freq in urls
    )
    xml = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{items}</urlset>'
    return Response(xml, mimetype="application/xml")


@public_bp.get("/health")
def health():
    """Non-sensitive service health check with live DB connectivity ping."""
    from sqlalchemy import text

    orchestrator = current_app.extensions["orchestrator"]
    payment_service = current_app.extensions["payment_service"]
    db_ok = True
    try:
        db.session.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
        db.session.rollback()

    payload = {
        "status": "ok" if db_ok else "degraded",
        "service": "ScamShield-AI",
        "version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "database": {"ok": db_ok, "dialect": db.engine.dialect.name},
        "providers": orchestrator.get_provider_status(),
        "payment": payment_service.get_status(),
    }
    return jsonify(payload), (200 if db_ok else 503)
