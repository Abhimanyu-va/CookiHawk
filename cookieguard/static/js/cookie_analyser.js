/**
 * Cookie Security Analyser Frontend
 */

document.addEventListener("DOMContentLoaded", () => {
    const { apiFetch, escapeHtml, showToast } = window.CookieGuard;

    const gradeClass = (grade) => {
        if (grade === "A" || grade === "B") return "cg-sev-low";
        if (grade === "C") return "cg-sev-medium";
        if (grade === "D") return "cg-sev-high";
        return "cg-sev-critical";
    };

    const statusBadge = (status) => {
        if (status === "pass") return `<span class="cg-badge cg-sev-low">PASS</span>`;
        if (status === "warn") return `<span class="cg-badge cg-sev-medium">WARN</span>`;
        return `<span class="cg-badge cg-sev-critical">FAIL</span>`;
    };

    const loadLiveAudit = async () => {
        try {
            const data = await apiFetch("/api/cookies/analyse");
            const badge = document.getElementById("cookieGradeBadge");
            badge.className = `cg-grade-badge ${gradeClass(data.grade)}`;
            badge.textContent = data.grade;

            document.getElementById("cookieNameLabel").textContent = data.cookie_name;
            document.getElementById("cookieScoreLabel").textContent = data.score;

            const tbody = document.getElementById("cookieChecksBody");
            tbody.innerHTML = data.checks.map((c) => `
                <tr>
                    <td class="fw-semibold text-white">${escapeHtml(c.attribute)}</td>
                    <td class="mono text-info">${escapeHtml(c.value)}</td>
                    <td>${statusBadge(c.status)}</td>
                    <td class="mono">${escapeHtml(c.points)}</td>
                    <td>
                        <div class="small text-light">${escapeHtml(c.explanation)}</div>
                        <div class="small text-secondary mt-1"><i class="bi bi-wrench-adjustable me-1 text-info"></i>${escapeHtml(c.remediation)}</div>
                    </td>
                </tr>
            `).join("");

            const obsEl = document.getElementById("observedCookiesList");
            if (data.observed_cookies && data.observed_cookies.length) {
                obsEl.innerHTML = data.observed_cookies.map((ck) => `
                    <div class="px-3 py-2 rounded border border-secondary bg-dark small">
                        <span class="fw-semibold text-info mono">${escapeHtml(ck.name)}</span>
                        <span class="text-muted mx-1">=</span>
                        <span class="mono text-secondary">${escapeHtml(ck.masked_value)}</span>
                    </div>
                `).join("");
            } else {
                obsEl.innerHTML = `<span class="small text-secondary">No cookies attached on this request.</span>`;
            }
        } catch (err) {
            showToast(err.message, "danger");
        }
    };

    document.getElementById("recheckCookieBtn")?.addEventListener("click", loadLiveAudit);

    document.getElementById("cookiePolicySimForm")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
            const payload = {
                httponly: document.getElementById("simHttpOnly").checked,
                secure: document.getElementById("simSecure").checked,
                samesite: document.getElementById("simSameSite").value,
                lifetime_minutes: parseInt(document.getElementById("simLifetime").value || "60", 10),
                domain: document.getElementById("simDomain").value.trim(),
                path: document.getElementById("simPath").value.trim() || "/",
            };
            const res = await apiFetch("/api/cookies/simulate-policy", {
                method: "POST",
                body: JSON.stringify(payload),
            });
            const box = document.getElementById("simPolicyResult");
            box.classList.remove("d-none");
            const out = document.getElementById("simGradeOutput");
            out.className = `cg-badge ${gradeClass(res.grade)}`;
            out.textContent = `Grade ${res.grade} (${res.score}/100)`;

            document.getElementById("simRecommendations").innerHTML = res.recommendations
                .map((r) => `<li>${escapeHtml(r)}</li>`)
                .join("");
        } catch (err) {
            showToast(err.message, "danger");
        }
    });

    loadLiveAudit();
});
