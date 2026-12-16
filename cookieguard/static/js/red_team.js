/**
 * Red Team – Attack Simulation Lab Frontend
 */

document.addEventListener("DOMContentLoaded", () => {
    const { apiFetch, escapeHtml, severityBadge, showToast } = window.CookieGuard;

    let scenarios = [];
    let selectedKey = null;

    const selectScenario = (key) => {
        selectedKey = key;
        const sc = scenarios.find((s) => s.key === key);
        if (!sc) return;

        document.querySelectorAll(".scenario-btn").forEach((el) => {
            el.classList.toggle("border-info", el.dataset.key === key);
            el.classList.toggle("bg-dark", el.dataset.key === key);
        });

        document.getElementById("activeOwaspBadge").textContent = sc.owasp_category;
        document.getElementById("activeScenarioTitle").textContent = sc.name;
        document.getElementById("activeAttackDesc").textContent = sc.attack_description;
        document.getElementById("activeSecurityConcept").textContent = sc.security_concept;
        document.getElementById("runSimulationBtn").disabled = false;

        renderFlowNodes(sc.animation_steps, -1, false);
        document.getElementById("simulationResultPanel").classList.add("d-none");
    };

    const renderFlowNodes = (steps, activeIdx, detected) => {
        const track = document.getElementById("attackFlowTrack");
        track.innerHTML = steps.map((st, idx) => {
            let cls = "cg-flow-node";
            if (idx === activeIdx) cls += " active-step";
            else if (activeIdx >= steps.length - 1 && idx === steps.length - 1) {
                cls += detected ? " alert-step" : " safe-step";
            } else if (idx < activeIdx) {
                cls += " active-step";
            }
            const arrow = idx < steps.length - 1
                ? `<i class="bi bi-arrow-right cg-flow-arrow ${idx < activeIdx ? "lit" : ""}"></i>`
                : "";
            return `
                <div class="${cls}">
                    <div class="small fw-bold text-white mb-1">${escapeHtml(st.stage)}</div>
                    <div class="small text-secondary" style="font-size:0.75rem;">${escapeHtml(st.detail)}</div>
                </div>
                ${arrow}
            `;
        }).join("");
    };

    const animateAndRun = async () => {
        if (!selectedKey) return;
        const sc = scenarios.find((s) => s.key === selectedKey);
        const btn = document.getElementById("runSimulationBtn");
        btn.disabled = true;

        try {
            const steps = sc.animation_steps || [];
            for (let i = 0; i < steps.length - 1; i++) {
                renderFlowNodes(steps, i, false);
                await new Promise((r) => setTimeout(r, 260));
            }

            const res = await apiFetch("/api/red-team/run", {
                method: "POST",
                body: JSON.stringify({ scenario_key: selectedKey }),
            });

            renderFlowNodes(steps, steps.length - 1, res.actual.detected);
            showResult(res);
            loadHistory();
            showToast(`Simulation completed: ${res.actual.severity} (Risk ${res.actual.risk_score})`, "info");
        } catch (err) {
            showToast(err.message, "danger");
        } finally {
            btn.disabled = false;
        }
    };

    const showResult = (res) => {
        const panel = document.getElementById("simulationResultPanel");
        panel.classList.remove("d-none");

        const expText = res.expected.detected ? "DETECT" : "ALLOW";
        const actText = res.actual.detected ? "DETECTED" : "MISSED";
        const matchCls = res.detection_matched ? "text-success" : "text-danger";
        document.getElementById("expectedVsActual").innerHTML =
            `<span class="text-secondary">${expText}</span> vs <span class="${matchCls}">${actText}</span>`;

        document.getElementById("simSeverityScore").innerHTML =
            `${severityBadge(res.actual.severity)} <span class="mono ms-1 text-white">${res.actual.risk_score}/100</span>`;

        document.getElementById("simMockAction").textContent =
            `${res.masked_mock_token} • ${res.actual.action_taken}`;

        const ev = res.generated_event;
        const reasonsHtml = (res.actual.reasons || [])
            .map((r) => `<span class="badge bg-secondary me-1">${escapeHtml(r.rule_name)} (+${r.weight})</span>`)
            .join("");

        document.getElementById("simGeneratedEvent").innerHTML = `
            <div class="mb-1">
                <span class="mono text-info">${escapeHtml(ev.event_uid)}</span>
                <span class="cg-badge cg-source-sim ms-1">SIMULATED</span>
                <span class="ms-2 text-secondary">User: <strong class="text-light">${escapeHtml(ev.username)}</strong> | IP: <code class="text-info">${escapeHtml(ev.source_ip)}</code></span>
            </div>
            <div class="text-secondary mb-2">${escapeHtml(ev.detection_reason)}</div>
            <div>${reasonsHtml || '<span class="text-warning">No Blue Team rules triggered (check Blue Team rule toggles).</span>'}</div>
        `;

        document.getElementById("simMitigations").innerHTML = res.scenario.mitigation_recommendations
            .map((m) => `<li>${escapeHtml(m)}</li>`)
            .join("");
    };

    const loadScenarios = async () => {
        try {
            const data = await apiFetch("/api/red-team/scenarios");
            scenarios = data.scenarios || [];
            const listEl = document.getElementById("scenarioList");
            listEl.innerHTML = scenarios.map((sc) => `
                <button type="button" class="btn text-start p-3 rounded border border-secondary scenario-btn" data-key="${escapeHtml(sc.key)}" style="background:#0b1120;">
                    <div class="d-flex justify-content-between align-items-center mb-1">
                        <span class="fw-semibold text-white small">${escapeHtml(sc.name)}</span>
                        ${severityBadge(sc.expected_severity)}
                    </div>
                    <div class="small text-secondary" style="font-size:0.77rem;">${escapeHtml(sc.attack_description)}</div>
                </button>
            `).join("");

            document.querySelectorAll(".scenario-btn").forEach((btn) => {
                btn.addEventListener("click", () => selectScenario(btn.dataset.key));
            });

            if (scenarios.length) {
                selectScenario(scenarios[0].key);
            }
        } catch (err) {
            showToast(err.message, "danger");
        }
    };

    const loadHistory = async () => {
        try {
            const data = await apiFetch("/api/red-team/history");
            const tbody = document.getElementById("simHistoryBody");
            const runs = data.runs || [];
            if (!runs.length) {
                tbody.innerHTML = `<tr><td colspan="8" class="text-center text-secondary py-3">No simulations executed yet.</td></tr>`;
                return;
            }
            tbody.innerHTML = runs.map((r) => `
                <tr>
                    <td class="mono text-info">${escapeHtml(r.run_uid)}</td>
                    <td class="fw-semibold text-white">${escapeHtml(r.scenario_name)}</td>
                    <td><span class="cg-badge cg-sev-low">${r.expected_detection ? "DETECT" : "ALLOW"}</span></td>
                    <td>${r.actual_detection ? '<span class="cg-badge cg-sev-low">DETECTED</span>' : '<span class="cg-badge cg-sev-critical">MISSED</span>'}</td>
                    <td>${severityBadge(r.severity)}</td>
                    <td class="mono">${r.risk_score}</td>
                    <td class="mono">${r.response_time_ms} ms</td>
                    <td class="mono small text-secondary">${escapeHtml(r.timestamp)}</td>
                </tr>
            `).join("");
        } catch (err) {
            showToast(err.message, "danger");
        }
    };

    document.getElementById("runSimulationBtn")?.addEventListener("click", animateAndRun);
    loadScenarios();
    loadHistory();
});
