/**
 * Security Alerts Triage Frontend
 */

document.addEventListener("DOMContentLoaded", () => {
    const { apiFetch, escapeHtml, severityBadge, sourceBadge, showToast } = window.CookieGuard;

    const loadAlerts = async () => {
        const status = document.getElementById("alertFilterStatus").value;
        const severity = document.getElementById("alertFilterSeverity").value;
        const source = document.getElementById("alertFilterSource").value;

        try {
            const params = new URLSearchParams({ status, severity, event_source: source });
            const data = await apiFetch(`/api/alerts?${params.toString()}`);
            const alerts = data.alerts || [];
            const tbody = document.getElementById("alertsTableBody");

            if (!alerts.length) {
                tbody.innerHTML = `<tr><td colspan="8" class="text-center text-secondary py-4">No matching alerts found.</td></tr>`;
                return;
            }

            tbody.innerHTML = alerts.map((a) => `
                <tr>
                    <td class="mono text-info">${escapeHtml(a.alert_uid)}</td>
                    <td>${sourceBadge(a.event_source)}</td>
                    <td>
                        <div class="fw-semibold text-white">${escapeHtml(a.title)}</div>
                        <div class="small text-secondary">${escapeHtml(a.reason)}</div>
                        <div class="small text-muted mono">${escapeHtml(a.timestamp)} &bull; ${escapeHtml(a.action_taken)}</div>
                    </td>
                    <td>
                        <div class="fw-semibold text-light">${escapeHtml(a.username)}</div>
                        <div class="mono small text-info">${escapeHtml(a.masked_session_ref)}</div>
                    </td>
                    <td>${severityBadge(a.severity)}</td>
                    <td class="mono">${a.risk_score}</td>
                    <td><span class="badge bg-dark border border-secondary text-uppercase">${escapeHtml(a.status)}</span></td>
                    <td>
                        <select class="form-select form-select-sm alert-status-select" data-uid="${escapeHtml(a.alert_uid)}" style="width:135px;">
                            <option value="open" ${a.status === "open" ? "selected" : ""}>Open</option>
                            <option value="investigating" ${a.status === "investigating" ? "selected" : ""}>Investigating</option>
                            <option value="resolved" ${a.status === "resolved" ? "selected" : ""}>Resolved</option>
                            <option value="dismissed" ${a.status === "dismissed" ? "selected" : ""}>Dismissed</option>
                        </select>
                    </td>
                </tr>
            `).join("");

            document.querySelectorAll(".alert-status-select").forEach((sel) => {
                sel.addEventListener("change", async () => {
                    const uid = sel.dataset.uid;
                    try {
                        await apiFetch(`/api/alerts/${uid}`, {
                            method: "PUT",
                            body: JSON.stringify({ status: sel.value }),
                        });
                        showToast(`Alert ${uid} marked ${sel.value}.`, "success");
                    } catch (err) {
                        showToast(err.message, "danger");
                    }
                });
            });
        } catch (err) {
            showToast(err.message, "danger");
        }
    };

    ["alertFilterStatus", "alertFilterSeverity", "alertFilterSource"].forEach((id) => {
        document.getElementById(id)?.addEventListener("change", loadAlerts);
    });
    document.getElementById("refreshAlertsBtn")?.addEventListener("click", loadAlerts);
    loadAlerts();
});
