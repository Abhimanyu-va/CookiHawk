/**
 * Blue Team – Detection Engine Frontend
 */

document.addEventListener("DOMContentLoaded", () => {
    const { apiFetch, escapeHtml, severityBadge, showToast } = window.CookieGuard;

    const loadRules = async () => {
        try {
            const data = await apiFetch("/api/blue-team/rules");
            const rules = data.rules || [];
            const tbody = document.getElementById("blueRulesBody");
            tbody.innerHTML = rules.map((r) => `
                <tr>
                    <td>
                        <div class="form-check form-switch">
                            <input class="form-check-input rule-toggle" type="checkbox" data-key="${escapeHtml(r.rule_key)}" ${r.enabled ? "checked" : ""}>
                        </div>
                    </td>
                    <td>
                        <div class="fw-semibold text-white">${escapeHtml(r.name)}</div>
                        <div class="small text-secondary">${escapeHtml(r.description)}</div>
                        <div class="small text-info mt-1">${escapeHtml(r.owasp_category)}</div>
                    </td>
                    <td class="small text-secondary">${escapeHtml(r.category)}</td>
                    <td>${severityBadge(r.severity)}</td>
                    <td style="width: 130px;">
                        <div class="input-group input-group-sm">
                            <input type="number" class="form-control mono rule-weight" data-key="${escapeHtml(r.rule_key)}" value="${r.risk_weight}" min="0" max="100">
                            <button class="btn btn-outline-cyan save-weight-btn" data-key="${escapeHtml(r.rule_key)}" title="Save Weight">
                                <i class="bi bi-check2"></i>
                            </button>
                        </div>
                    </td>
                </tr>
            `).join("");

            document.querySelectorAll(".rule-toggle").forEach((chk) => {
                chk.addEventListener("change", async () => {
                    const key = chk.dataset.key;
                    try {
                        await apiFetch(`/api/blue-team/rules/${key}`, {
                            method: "PUT",
                            body: JSON.stringify({ enabled: chk.checked }),
                        });
                        showToast(`Rule '${key}' ${chk.checked ? "enabled" : "disabled"}.`, "info");
                    } catch (err) {
                        showToast(err.message, "danger");
                        chk.checked = !chk.checked;
                    }
                });
            });

            document.querySelectorAll(".save-weight-btn").forEach((btn) => {
                btn.addEventListener("click", async () => {
                    const key = btn.dataset.key;
                    const input = document.querySelector(`.rule-weight[data-key="${key}"]`);
                    try {
                        await apiFetch(`/api/blue-team/rules/${key}`, {
                            method: "PUT",
                            body: JSON.stringify({ risk_weight: parseInt(input.value || "30", 10) }),
                        });
                        showToast(`Updated weight for '${key}'.`, "success");
                    } catch (err) {
                        showToast(err.message, "danger");
                    }
                });
            });
        } catch (err) {
            showToast(err.message, "danger");
        }
    };

    document.getElementById("blueEvalForm")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
            const payload = {
                ip_changed: document.getElementById("evalIpChange").checked,
                baseline_ip: "192.0.2.10",
                source_ip: document.getElementById("evalIpChange").checked ? "198.51.100.88" : "192.0.2.10",
                user_agent_changed: document.getElementById("evalUaChange").checked,
                baseline_user_agent: "Chrome/131.0",
                user_agent: document.getElementById("evalUaChange").checked ? "Synthetic-Script/1.0" : "Chrome/131.0",
                invalid_session_id: document.getElementById("evalInvalidId").checked,
                is_expired: document.getElementById("evalExpired").checked,
                suspicious_auth: document.getElementById("evalSuspiciousAuth").checked,
                concurrent_sessions: parseInt(document.getElementById("evalConcurrent").value || "1", 10),
                requests_per_min: parseInt(document.getElementById("evalRpm").value || "10", 10),
            };
            const res = await apiFetch("/api/blue-team/evaluate", {
                method: "POST",
                body: JSON.stringify(payload),
            });
            const box = document.getElementById("blueEvalOutput");
            box.classList.remove("d-none");

            const sevCls = {
                Low: "cg-sev-low",
                Medium: "cg-sev-medium",
                High: "cg-sev-high",
                Critical: "cg-sev-critical",
            }[res.severity] || "cg-sev-low";

            const badge = document.getElementById("evalScoreBadge");
            badge.className = `cg-badge ${sevCls}`;
            badge.textContent = `${res.severity} (${res.risk_score}/100)`;
            document.getElementById("evalActionText").textContent = res.action_taken;

            const list = document.getElementById("evalReasonsList");
            list.innerHTML = res.reasons.length
                ? res.reasons.map((r) => `<li><strong>${escapeHtml(r.rule_name)} (+${r.weight}):</strong> ${escapeHtml(r.reason)}</li>`).join("")
                : `<li>No anomaly rules triggered — normal baseline traffic.</li>`;
        } catch (err) {
            showToast(err.message, "danger");
        }
    });

    loadRules();
});
