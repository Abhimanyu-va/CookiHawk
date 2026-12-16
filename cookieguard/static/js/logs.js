/**
 * SIEM Security Event Logs Frontend
 */

document.addEventListener("DOMContentLoaded", () => {
    const { apiFetch, escapeHtml, severityBadge, sourceBadge, showToast } = window.CookieGuard;

    const getParams = () => new URLSearchParams({
        search: document.getElementById("logSearchInput").value.trim(),
        event_source: document.getElementById("logSourceFilter").value,
        severity: document.getElementById("logSeverityFilter").value,
    });

    const syncExportLinks = () => {
        const q = getParams().toString();
        document.getElementById("exportCsvBtn").href = `/api/logs/export?format=csv&${q}`;
        document.getElementById("exportJsonBtn").href = `/api/logs/export?format=json&${q}`;
    };

    const loadLogs = async () => {
        syncExportLinks();
        try {
            const data = await apiFetch(`/api/logs?${getParams().toString()}`);
            const events = data.events || [];
            const tbody = document.getElementById("siemLogsBody");

            if (!events.length) {
                tbody.innerHTML = `<tr><td colspan="11" class="text-center text-secondary py-4">No security events match your query.</td></tr>`;
                return;
            }

            tbody.innerHTML = events.map((ev) => `
                <tr>
                    <td class="mono small text-secondary" style="white-space:nowrap;">${escapeHtml(ev.timestamp)}</td>
                    <td class="mono text-info" style="white-space:nowrap;">${escapeHtml(ev.event_uid)}</td>
                    <td>${sourceBadge(ev.event_source)}</td>
                    <td class="fw-semibold text-white">${escapeHtml(ev.username)}</td>
                    <td class="mono small text-info">${escapeHtml(ev.masked_session_ref)}</td>
                    <td class="mono small">${escapeHtml(ev.source_ip)}</td>
                    <td class="mono small text-light">${escapeHtml(ev.event_type)}</td>
                    <td>${severityBadge(ev.severity)}</td>
                    <td class="mono fw-semibold">${ev.risk_score}</td>
                    <td class="small text-secondary" style="min-width:240px;">${escapeHtml(ev.detection_reason)}</td>
                    <td class="small text-light" style="white-space:nowrap;">${escapeHtml(ev.action_taken)}</td>
                </tr>
            `).join("");
        } catch (err) {
            showToast(err.message, "danger");
        }
    };

    document.getElementById("applyLogFilterBtn")?.addEventListener("click", loadLogs);
    document.getElementById("logSourceFilter")?.addEventListener("change", loadLogs);
    document.getElementById("logSeverityFilter")?.addEventListener("change", loadLogs);
    document.getElementById("logSearchInput")?.addEventListener("keydown", (e) => {
        if (e.key === "Enter") loadLogs();
    });

    loadLogs();
});
