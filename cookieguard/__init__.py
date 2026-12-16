"""
CookieGuard Application Factory
Initializes Flask, SQLite schema, CSRF protection, session validation middleware,
security response headers, and feature Blueprints.
"""

from flask import Flask, g, jsonify, render_template, request
from config import Config
from cookieguard.database import close_db, init_db
from cookieguard.routes.api import api_bp
from cookieguard.routes.auth import auth_bp
from cookieguard.routes.pages import pages_bp
from cookieguard.security.auth_security import (
    generate_csrf_token,
    load_current_session,
    validate_csrf_request,
)


def create_app(config_object=Config, seed_sample: bool = True) -> Flask:
    """Create and configure the CookieGuard Flask application."""
    app = Flask(
        __name__,
        template_folder="templates",
        static_folder="static",
    )
    app.config.from_object(config_object)

    # Register SQLite teardown
    app.teardown_appcontext(close_db)

    # Initialize database schema and seed initial data inside app context
    with app.app_context():
        init_db(seed_sample=seed_sample)

    # Expose CSRF token and current identity to all Jinja templates
    @app.context_processor
    def inject_globals():
        return {
            "csrf_token": generate_csrf_token,
            "current_user": getattr(g, "current_user", None),
            "current_session": getattr(g, "current_app_session", None),
            "app_name": app.config.get("APP_NAME", "CookieGuard"),
            "app_author": app.config.get("APP_AUTHOR", "Abhimannyu V A"),
            "app_version": app.config.get("APP_VERSION", "1.0.0"),
        }

    # Global request security hooks
    @app.before_request
    def security_before_request():
        validate_csrf_request()
        load_current_session()

    # Harden HTTP response headers
    @app.after_request
    def security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if not request.path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # Friendly error handlers for API vs HTML views
    @app.errorhandler(403)
    def forbidden(err):
        if request.path.startswith("/api/"):
            return jsonify({"error": str(err.description), "code": "FORBIDDEN"}), 403
        return render_template("auth/login.html"), 403

    # Register Blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp)

    return app
