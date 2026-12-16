"""
Pages Blueprint
Renders the main enterprise cybersecurity views for each sidebar navigation item.
"""

from flask import Blueprint, render_template
from cookieguard.models.event_model import get_dashboard_metrics
from cookieguard.security.auth_security import login_required

pages_bp = Blueprint("pages", __name__)


@pages_bp.route("/")
@login_required
def overview():
    """Overview Dashboard."""
    metrics = get_dashboard_metrics()
    return render_template("dashboard.html", active_page="overview", metrics=metrics)


@pages_bp.route("/red-team")
@login_required
def red_team():
    """Red Team – Attack Simulation Lab."""
    return render_template("red_team.html", active_page="red_team")


@pages_bp.route("/blue-team")
@login_required
def blue_team():
    """Blue Team – Detection Engine."""
    return render_template("blue_team.html", active_page="blue_team")


@pages_bp.route("/purple-team")
@login_required
def purple_team():
    """Purple Team – Security Validation."""
    return render_template("purple_team.html", active_page="purple_team")


@pages_bp.route("/cookie-analyser")
@login_required
def cookie_analyser():
    """Cookie Security Analyser."""
    return render_template("cookie_analyser.html", active_page="cookie_analyser")


@pages_bp.route("/sessions")
@login_required
def sessions():
    """Active Sessions Management."""
    return render_template("sessions.html", active_page="sessions")


@pages_bp.route("/alerts")
@login_required
def alerts():
    """Security Alerts Triage."""
    return render_template("alerts.html", active_page="alerts")


@pages_bp.route("/logs")
@login_required
def logs():
    """SIEM-style Security Event Logs."""
    return render_template("logs.html", active_page="logs")


@pages_bp.route("/reports")
@login_required
def reports():
    """Incident Report Generator."""
    return render_template("reports.html", active_page="reports")


@pages_bp.route("/settings")
@login_required
def settings():
    """Platform & Detection Threshold Settings."""
    return render_template("settings.html", active_page="settings")
