/**
 * Active Sessions Management Frontend
 */

document.addEventListener("DOMContentLoaded", () => {
    const { apiFetch, escapeHtml, showToast } = window.CookieGuard;

    const statusPill = (status) => {
        const s = String(status).toLowerCase();
        if (s === "active") return `<span class="cg-badge cg-sev-low">ACTIVE</span>`;
        if (s === "expired") return `<span class="cg-badge cg-sev-medium">EXPIRED</span>`;
        return `<span class="cg-badge cg-sev-critical">${escapeHtml(s.toUpperCase())}</span>`;
    };

    const loadSessions = async () => {
        try {
            const data = await apiFetch("/api/sessions");
            const tbody = document.getElementById("sessionsTableBody");
            const rows = data.sessions || [];
            if (!rows.length) {
                tbody.innerHTML = `<tr><td colspan="9" class="text-center text-secondary py-4">No sessions recorded.</td></tr>`;
                return;
            }
            tbody.innerHTML = rows.map((s) => `
                <tr>
                    <td class="mono text-info">
                        ${escapeHtml(s.masked_ref)}
                        ${s.is_current ? '<span class="badge bg-info text-dark ms-1">CURRENT</span>' : ""}
                    </td>
                    <td class="fw-semibold text-white">${escapeHtml(s.username)}</td>
                    <td>
                        <div class="mono small">${escapeHtml(s.ip_address)}</div>
                        <div class="small text-muted">${escapeHtml(s.geo_location)}</div>
                    </td>
                    <td class="small text-secondary" style="max-width:220px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;" title="${escapeHtml(s.user_agent)}">
                        ${escapeHtml(s.user_agent)}
                    </td>
                    <td>${statusPill(s.status)}</td>
                    <td class="mono">${s.risk_score}</td>
                    <td class="mono">${s.rotation_count}</td>
                    <td class="mono small text-secondary">${escapeHtml(s.expires_at)}</td>
                    <td>
                        ${s.status === "active"
                            ? `<button class="btn btn-sm btn-outline-danger revoke-sess-btn" data-id="${s.id}">Revoke</button>`
                            : `<span class="small text-muted">${escapeHtml(s.revoked_reason || "Ended")}</span>`}
                    </td>
                </tr>
            `).join("");

            document.querySelectorAll(".revoke-sess-btn").forEach((btn) => {
                btn.addEventListener("click", async () => {
                    const id = btn.getAttribute("data-id");
                    try {
                        const res = await apiFetch(`/api/sessions/${id}/revoke`, { method: "POST" });
                        if (res.revoked_current) {
                            window.location.href = "/login";
                            return;
                        }
                        showToast("Session revoked successfully.", "success");
                        loadSessions();
                    } catch (err) {
                        showToast(err.message, "danger");
                    }
                });
            });
        } catch (err) {
            showToast(err.message, "danger");
        }
    };

    document.getElementById("rotateCurrentSessionBtn")?.addEventListener("click", async () => {
        try {
            const res = await apiFetch("/api/sessions/rotate", { method: "POST" });
            showToast(`Session rotated (${res.session.masked_ref})`, "success");
            loadSessions();
        } catch (err) {
            showToast(err.message, "danger");
        }
    });

    document.getElementById("logoutAllDevicesBtn")?.addEventListener("click", async () => {
        try {
            await apiFetch("/api/sessions/revoke-all", { method: "POST" });
            window.location.href = "/login";
        } catch (err) {
            showToast(err.message, "danger");
        }
    });

    loadSessions();
});
