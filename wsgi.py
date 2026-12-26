"""Production WSGI entry point for ScamShield AI (Gunicorn / Waitress)."""

from app import app

__all__ = ["app"]
