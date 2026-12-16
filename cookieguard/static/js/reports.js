/**
 * Incident Report Preview Frontend
 */

document.addEventListener("DOMContentLoaded", () => {
    const { apiFetch, escapeHtml, showToast } = window.CookieGuard;

    const loadPreview = async () => {
        try {
            const data = await apiFetch("/api/reports/preview");
            const m = data.metrics;
            const pt = data.purple_team;
            const ck = data.cookie_audit;

            document.getElementById("reportSummaryBox").innerHTML = `
                <div class="vstack gap-2">
                    <div class="p-2 px-3 rounded bg-dark border border-secondary d-flex justify-content-between">
                        <span>Overall Security Score</span>
                        <strong class="text-info mono">${m.overall_security_score} / 100</strong>
                    </div>
                    <div class="p-2 px-3 rounded bg-dark border border-secondary d-flex justify-content-between">
                        <span>Purple Team Detection Coverage</span>
                        <strong class="text-success mono">${pt.detection_coverage_pct}% (${pt.detected_scenarios}/${pt.total_scenarios})</strong>
                    </div>
                    <div class="p-2 px-3 rounded bg-dark border border-secondary d-flex justify-content-between">
                        <span>False Positive Rate (Normal Events)</span>
                        <strong class="text-light mono">${pt.false_positive_rate_pct}%</strong>
                    </div>
                    <div class="p-2 px-3 rounded bg-dark border border-secondary d-flex justify-content-between">
                        <span>Application Cookie Grade</span>
                        <strong class="text-info mono">Grade ${escapeHtml(ck.grade)} (${ck.score}/100)</strong>
                    </div>
                    <div class="p-2 px-3 rounded bg-dark border border-secondary d-flex justify-content-between">
                        <span>Open Security Alerts</span>
                        <strong class="text-warning mono">${m.security_alerts}</strong>
                    </div>
                </div>
            `;

            document.getElementById("reportOwaspList").innerHTML = (data.owasp_categories || [])
                .map((c) => `<li class="mb-2">${escapeHtml(c)}</li>`)
                .join("");
        } catch (err) {
            showToast(err.message, "danger");
        }
    };

    document.getElementById("refreshPreviewBtn")?.addEventListener("click", loadPreview);
    loadPreview();
});
