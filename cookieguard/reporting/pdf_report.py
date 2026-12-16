"""
Enterprise PDF Incident Report Generator
Uses fpdf2 to compile executive summary, simulation results, security findings,
risk classification, detection coverage, remediation steps, and OWASP categories.
"""

from fpdf import FPDF
from cookieguard.database import utc_now_iso
from cookieguard.models.event_model import get_dashboard_metrics, list_security_alerts
from cookieguard.models.rule_model import list_simulation_runs
from cookieguard.security.cookie_analyser import inspect_own_application_cookies
from cookieguard.simulation.purple_team import run_purple_team_validation


def _latin1_safe(text: str) -> str:
    """Sanitize Unicode punctuation to Latin-1 safe characters for built-in PDF fonts."""
    replacements = {
        "\u2014": "-",
        "\u2013": "-",
        "\u2022": "*",
        "\u2192": "->",
        "\u2265": ">=",
        "\u2264": "<=",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
    }
    s = str(text or "")
    for k, v in replacements.items():
        s = s.replace(k, v)
    return s.encode("latin-1", "replace").decode("latin-1")


class CookieGuardReportPDF(FPDF):
    """Custom PDF document layout with enterprise header & footer."""

    def header(self):
        self.set_fill_color(11, 17, 32)
        self.rect(0, 0, 210, 20, "F")
        self.set_font("Helvetica", "B", 13)
        self.set_text_color(6, 182, 212)
        self.set_xy(12, 5)
        self.cell(120, 10, "CookieGuard - Security Incident & Posture Report")
        self.set_font("Helvetica", "", 8)
        self.set_text_color(180, 195, 215)
        self.set_xy(140, 6)
        self.cell(58, 8, f"Generated: {utc_now_iso()}", align="R")
        self.ln(18)

    def footer(self):
        self.set_y(-14)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(120, 130, 145)
        self.cell(
            0,
            8,
            f"CookieGuard Isolated Local Training Platform | Author: Abhimannyu V A | Page {self.page_no()}",
            align="C",
        )

    def section_title(self, title: str):
        self.set_x(self.l_margin)
        self.ln(3)
        self.set_font("Helvetica", "B", 11)
        self.set_text_color(15, 23, 42)
        self.set_fill_color(226, 232, 240)
        self.cell(self.epw, 8, f"  {_latin1_safe(title)}", fill=True, new_x="LMARGIN", new_y="NEXT")
        self.ln(2)
        self.set_text_color(30, 41, 59)


def _write_block(pdf: FPDF, line_h: float, text: str) -> None:
    """Write a full-width wrapped text block anchored at left margin."""
    pdf.set_x(pdf.l_margin)
    pdf.multi_cell(pdf.epw, line_h, _latin1_safe(text), new_x="LMARGIN", new_y="NEXT")


def build_incident_report_pdf(generated_by: str = "analyst") -> bytes:
    """Gather live telemetry and return an in-memory PDF byte payload."""
    metrics = get_dashboard_metrics()
    purple = run_purple_team_validation()
    cookie_audit = inspect_own_application_cookies()
    alerts = list_security_alerts()[:12]
    runs = list_simulation_runs(limit=12)

    pdf = CookieGuardReportPDF()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    # 1. Executive Summary
    pdf.section_title("1. Executive Summary")
    pdf.set_font("Helvetica", "", 9.5)
    summary_text = (
        f"Report compiled for analyst '{generated_by}' in the CookieGuard isolated local training lab. "
        f"Current overall security posture score is {metrics['overall_security_score']}/100. "
        f"Across {purple['total_scenarios']} synthetic Red Team scenarios, Blue Team detection achieved "
        f"{purple['detection_coverage_pct']}% coverage with a {purple['false_positive_rate_pct']}% false positive rate "
        f"(avg latency: {purple['avg_response_time_ms']} ms). "
        f"CookieGuard's own session cookie currently holds Grade {cookie_audit['grade']} ({cookie_audit['score']}/100)."
    )
    _write_block(pdf, 5.2, summary_text)

    # 2. Key Metrics & Risk Classification
    pdf.section_title("2. Risk Classification & Telemetry Summary")
    pdf.set_font("Helvetica", "", 9)
    rows = [
        ("Active Application Sessions", str(metrics["active_sessions"]), "Open Security Alerts", str(metrics["security_alerts"])),
        ("Simulated Attacks Run", str(metrics["simulated_attacks"]), "Blocked Sessions / Events", str(metrics["blocked_sessions"])),
        ("Detection Coverage", f"{purple['detection_coverage_pct']}%", "False Positive Rate", f"{purple['false_positive_rate_pct']}%"),
        ("Low / Medium Events", f"{metrics['severity_counts']['Low']} / {metrics['severity_counts']['Medium']}",
         "High / Critical Events", f"{metrics['severity_counts']['High']} / {metrics['severity_counts']['Critical']}"),
    ]
    for l1, v1, l2, v2 in rows:
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(48, 6.5, _latin1_safe(l1), border=1)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.cell(45, 6.5, _latin1_safe(v1), border=1)
        pdf.set_font("Helvetica", "B", 8.5)
        pdf.cell(52, 6.5, _latin1_safe(l2), border=1)
        pdf.set_font("Helvetica", "", 8.5)
        pdf.cell(45, 6.5, _latin1_safe(v2), border=1, new_x="LMARGIN", new_y="NEXT")

    # 3. Purple Team Detection Coverage Breakdown
    pdf.section_title("3. Simulation Results & Detection Coverage")
    pdf.set_font("Helvetica", "B", 8)
    pdf.cell(62, 6.5, "Attack Scenario", border=1)
    pdf.cell(24, 6.5, "Detected", border=1)
    pdf.cell(26, 6.5, "Severity", border=1)
    pdf.cell(22, 6.5, "Risk Score", border=1)
    pdf.cell(56, 6.5, "Action Taken", border=1, new_x="LMARGIN", new_y="NEXT")

    pdf.set_font("Helvetica", "", 8)
    for sc in purple["scenario_results"]:
        pdf.cell(62, 6, _latin1_safe(sc["name"][:34]), border=1)
        pdf.cell(24, 6, "YES" if sc["detected"] else "MISSED", border=1)
        pdf.cell(26, 6, _latin1_safe(sc["actual_severity"]), border=1)
        pdf.cell(22, 6, f"{sc['risk_score']}/100", border=1)
        pdf.cell(56, 6, _latin1_safe(sc["action_taken"][:30]), border=1, new_x="LMARGIN", new_y="NEXT")

    # 4. Security Findings (Recent Alerts & Cookie Audit)
    pdf.section_title("4. Security Findings & Cookie Posture")
    pdf.set_font("Helvetica", "", 8.5)
    _write_block(
        pdf,
        5,
        f"Cookie Audit ({cookie_audit['cookie_name']}): Grade {cookie_audit['grade']} ({cookie_audit['score']}/100). "
        + " | ".join(f"{c['attribute']}: {c['value']} [{c['status'].upper()}]" for c in cookie_audit["checks"]),
    )
    pdf.ln(1)
    if alerts:
        for al in alerts[:6]:
            _write_block(
                pdf,
                4.8,
                f"* [{al['event_source']}] {al['alert_uid']} | {al['severity']} ({al['risk_score']}) | "
                f"{al['title']} - {al['reason'][:110]}",
            )
    else:
        pdf.set_x(pdf.l_margin)
        pdf.cell(pdf.epw, 5, "No active security alerts recorded.", new_x="LMARGIN", new_y="NEXT")

    if runs:
        pdf.ln(1)
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "I", 8)
        pdf.cell(pdf.epw, 5, f"Latest simulation run logged: {runs[0]['run_uid']} ({runs[0]['scenario_name']})", new_x="LMARGIN", new_y="NEXT")

    # 5. Remediation Recommendations
    pdf.section_title("5. Remediation Recommendations")
    pdf.set_font("Helvetica", "", 8.5)
    recs = [
        "Enable SESSION_COOKIE_SECURE=1 when deploying CookieGuard behind HTTPS/TLS.",
        "Keep HttpOnly=True and SameSite=Lax/Strict paired with per-session CSRF tokens.",
        "Maintain all 7 Blue Team detection rules enabled for 100% synthetic scenario coverage.",
        "Enforce cryptographic session rotation on login and periodic interval triggers.",
        "Limit concurrent sessions per user and keep authentication rate limiting active.",
    ]
    for r in recs:
        _write_block(pdf, 5, f"- {r}")

    # 6. Relevant OWASP Security Categories
    pdf.section_title("6. Relevant OWASP Top 10 (2021) Categories")
    pdf.set_font("Helvetica", "", 8.5)
    owasp_items = [
        "A02:2021 Cryptographic Failures - Unsigned/tampered session cookies & plaintext cookie transmission.",
        "A04:2021 Insecure Design - Missing session velocity throttling & unbounded concurrency.",
        "A05:2021 Security Misconfiguration - Weak HttpOnly, Secure, SameSite, or Domain/Path cookie flags.",
        "A07:2021 Identification and Authentication Failures - Session hijacking, fixation, replay, and brute force.",
    ]
    for item in owasp_items:
        _write_block(pdf, 5, f"- {item}")

    return bytes(pdf.output())
