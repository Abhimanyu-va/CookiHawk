/**
 * Purple Team – Security Validation Frontend
 */

document.addEventListener("DOMContentLoaded", () => {
    const { apiFetch, escapeHtml, severityBadge, showToast } = window.CookieGuard;
    let compareChart = null;

    const renderValidation = (data) => {
        document.getElementById("ptTotal").textContent = data.total_scenarios;
        document.getElementById("ptDetected").textContent = data.detected_scenarios;
        document.getElementById("ptMissed").textContent = data.missed_scenarios;
        document.getElementById("ptCoverage").textContent = `${data.detection_coverage_pct}%`;
        document.getElementById("ptFpr").textContent = `${data.false_positive_rate_pct}%`;
        document.getElementById("ptFprSub").textContent = `${data.false_positives_count}/${data.normal_events_evaluated} normal events`;
        document.getElementById("ptLatency").textContent = `${data.avg_response_time_ms} ms`;

        // Rule toggles
        const togglesEl = document.getElementById("ptRuleToggles");
        togglesEl.innerHTML = (data.rules || []).map((r) => `
            <div class="d-flex justify-content-between align-items-center p-2 px-3 rounded bg-dark border border-secondary">
                <div>
                    <div class="fw-semibold text-white small">${escapeHtml(r.name)}</div>
                    <div class="small text-muted">${escapeHtml(r.category)} &bull; Weight: ${r.risk_weight}</div>
                </div>
                <div class="form-check form-switch m-0">
                    <input class="form-check-input pt-rule-switch" type="checkbox" data-key="${escapeHtml(r.rule_key)}" ${r.enabled ? "checked" : ""}>
                </div>
            </div>
        `).join("");

        document.querySelectorAll(".pt-rule-switch").forEach((sw) => {
            sw.addEventListener("change", async () => {
                const key = sw.dataset.key;
                try {
                    await apiFetch(`/api/blue-team/rules/${key}`, {
                        method: "PUT",
                        body: JSON.stringify({ enabled: sw.checked }),
                    });
                    loadValidation();
                } catch (err) {
                    showToast(err.message, "danger");
                }
            });
        });

        // Before/After Chart
        const ba = data.before_after;
        if (compareChart) compareChart.destroy();
        compareChart = new Chart(document.getElementById("purpleBeforeAfterChart"), {
            type: "bar",
            data: {
                labels: ["Before Remediation", "Current Posture", "Target Hardened"],
                datasets: [
                    {
                        label: "Detection Coverage (%)",
                        data: [
                            ba.before_remediation.detection_coverage_pct,
                            ba.current_posture.detection_coverage_pct,
                            ba.after_remediation.detection_coverage_pct,
                        ],
                        backgroundColor: "#06b6d4",
                        borderRadius: 6,
                    },
                    {
                        label: "Cookie Hardening Score",
                        data: [
                            ba.before_remediation.cookie_score,
                            ba.current_posture.cookie_score,
                            ba.after_remediation.cookie_score,
                        ],
                        backgroundColor: "#10b981",
                        borderRadius: 6,
                    },
                ],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { labels: { color: "#94a3b8" } } },
                scales: {
                    y: { min: 0, max: 100, grid: { color: "rgba(30,45,72,0.7)" }, ticks: { color: "#94a3b8" } },
                    x: { grid: { display: false }, ticks: { color: "#94a3b8" } },
                },
            },
        });

        document.getElementById("beforeAfterCards").innerHTML = `
            <div class="col-4">
                <div class="p-2 rounded bg-dark border border-secondary">
                    <div class="text-danger fw-semibold">Before</div>
                    <div class="text-secondary">Coverage: ${ba.before_remediation.detection_coverage_pct}%</div>
                    <div class="text-secondary">Cookie Grade: ${ba.before_remediation.cookie_grade}</div>
                </div>
            </div>
            <div class="col-4">
                <div class="p-2 rounded bg-dark border border-info">
                    <div class="text-info fw-semibold">Current</div>
                    <div class="text-light">Coverage: ${ba.current_posture.detection_coverage_pct}%</div>
                    <div class="text-light">Cookie Grade: ${ba.current_posture.cookie_grade} (${ba.current_posture.enabled_rules} rules)</div>
                </div>
            </div>
            <div class="col-4">
                <div class="p-2 rounded bg-dark border border-success">
                    <div class="text-success fw-semibold">Target</div>
                    <div class="text-secondary">Coverage: ${ba.after_remediation.detection_coverage_pct}%</div>
                    <div class="text-secondary">Cookie Grade: ${ba.after_remediation.cookie_grade}</div>
                </div>
            </div>
        `;

        // Scenario Matrix
        document.getElementById("ptScenarioMatrixBody").innerHTML = (data.scenario_results || []).map((sc) => `
            <tr>
                <td class="fw-semibold text-white">${escapeHtml(sc.name)}</td>
                <td>${sc.detected ? '<span class="cg-badge cg-sev-low">DETECTED</span>' : '<span class="cg-badge cg-sev-critical">MISSED</span>'}</td>
                <td>${severityBadge(sc.expected_severity)}</td>
                <td>${severityBadge(sc.actual_severity)}</td>
                <td class="mono">${sc.risk_score}/100</td>
                <td class="mono small text-info">${sc.triggered_rules.length ? escapeHtml(sc.triggered_rules.join(", ")) : "None"}</td>
                <td class="mono">${sc.response_time_ms} ms</td>
                <td class="small">${escapeHtml(sc.action_taken)}</td>
            </tr>
        `).join("");

        // Normal Baseline Events
        document.getElementById("ptNormalList").innerHTML = (data.normal_results || []).map((n) => `
            <div class="col-md-4">
                <div class="p-2 px-3 rounded bg-dark border border-secondary d-flex justify-content-between align-items-center">
                    <div>
                        <div class="small fw-semibold text-white">${escapeHtml(n.label)}</div>
                        <div class="small text-muted mono">Risk: ${n.risk_score}</div>
                    </div>
                    ${n.false_positive ? '<span class="cg-badge cg-sev-critical">FALSE POSITIVE</span>' : '<span class="cg-badge cg-sev-low">CLEAN</span>'}
                </div>
            </div>
        `).join("");
    };

    const loadValidation = async () => {
        try {
            const data = await apiFetch("/api/purple-team/validate");
            renderValidation(data);
        } catch (err) {
            showToast(err.message, "danger");
        }
    };

    document.getElementById("rerunPurpleBtn")?.addEventListener("click", loadValidation);
    loadValidation();
});
