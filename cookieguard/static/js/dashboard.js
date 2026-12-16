/**
 * Overview Dashboard Charts & Live Telemetry Refresh
 */

document.addEventListener("DOMContentLoaded", () => {
    const { apiFetch, escapeHtml, severityBadge, sourceBadge } = window.CookieGuard;

    let timelineChart = null;
    let attackDistChart = null;
    let riskChart = null;

    const chartDefaults = {
        color: "#94a3b8",
        gridColor: "rgba(30, 45, 72, 0.7)",
    };

    const renderDashboard = (data) => {
        document.getElementById("kpiActiveSessions").textContent = data.active_sessions;
        document.getElementById("kpiSuspiciousSessions").textContent = data.suspicious_sessions;
        document.getElementById("kpiSecurityAlerts").textContent = data.security_alerts;
        document.getElementById("kpiSimulatedAttacks").textContent = data.simulated_attacks;
        document.getElementById("kpiBlockedSessions").textContent = data.blocked_sessions;
        document.getElementById("kpiSecurityScore").innerHTML =
            `${data.overall_security_score}<span class="fs-6 text-secondary">/100</span>`;

        // 1. Timeline Chart (chronological order)
        const eventsAsc = [...(data.recent_events || [])].reverse();
        const tLabels = eventsAsc.map((e) => e.timestamp.slice(11, 19));
        const tScores = eventsAsc.map((e) => e.risk_score);

        if (timelineChart) timelineChart.destroy();
        timelineChart = new Chart(document.getElementById("timelineChart"), {
            type: "line",
            data: {
                labels: tLabels,
                datasets: [{
                    label: "Event Risk Score",
                    data: tScores,
                    borderColor: "#06b6d4",
                    backgroundColor: "rgba(6, 182, 212, 0.15)",
                    borderWidth: 2,
                    fill: true,
                    tension: 0.35,
                    pointRadius: 4,
                    pointBackgroundColor: eventsAsc.map((e) =>
                        e.risk_score >= 75 ? "#ef4444" : e.risk_score >= 50 ? "#f59e0b" : "#10b981"
                    ),
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { labels: { color: chartDefaults.color } } },
                scales: {
                    y: {
                        min: 0,
                        max: 100,
                        grid: { color: chartDefaults.gridColor },
                        ticks: { color: chartDefaults.color },
                    },
                    x: {
                        grid: { color: chartDefaults.gridColor },
                        ticks: { color: chartDefaults.color },
                    },
                },
            },
        });

        // 2. Attack Distribution Doughnut
        const dist = data.attack_distribution || [];
        const dLabels = dist.length ? dist.map((d) => d.label) : ["No Simulated Attacks"];
        const dCounts = dist.length ? dist.map((d) => d.count) : [1];

        if (attackDistChart) attackDistChart.destroy();
        attackDistChart = new Chart(document.getElementById("attackDistChart"), {
            type: "doughnut",
            data: {
                labels: dLabels,
                datasets: [{
                    data: dCounts,
                    backgroundColor: [
                        "#06b6d4", "#ef4444", "#f59e0b", "#10b981",
                        "#6366f1", "#ec4899", "#3b82f6", "#14b8a6",
                    ],
                    borderColor: "#111827",
                    borderWidth: 2,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: "right",
                        labels: { color: chartDefaults.color, boxWidth: 12, font: { size: 11 } },
                    },
                },
            },
        });

        // 3. Risk Analytics Bar Chart
        const rb = data.risk_buckets || {};
        if (riskChart) riskChart.destroy();
        riskChart = new Chart(document.getElementById("riskAnalyticsChart"), {
            type: "bar",
            data: {
                labels: Object.keys(rb),
                datasets: [{
                    label: "Security Events",
                    data: Object.values(rb),
                    backgroundColor: ["#10b981", "#f59e0b", "#fb923c", "#ef4444"],
                    borderRadius: 6,
                }],
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: { legend: { display: false } },
                scales: {
                    y: { beginAtZero: true, grid: { color: chartDefaults.gridColor }, ticks: { color: chartDefaults.color, precision: 0 } },
                    x: { grid: { display: false }, ticks: { color: chartDefaults.color } },
                },
            },
        });

        // 4. Live Feed
        const feedEl = document.getElementById("liveEventFeed");
        if (feedEl && data.recent_events) {
            feedEl.innerHTML = data.recent_events.map((ev) => `
                <div class="cg-feed-item">
                    <div class="d-flex justify-content-between align-items-center mb-1 flex-wrap gap-2">
                        <div class="d-flex align-items-center gap-2">
                            <span class="mono text-info">${escapeHtml(ev.event_uid)}</span>
                            ${sourceBadge(ev.event_source)}
                            <span class="fw-semibold text-white small">${escapeHtml(ev.event_type)}</span>
                        </div>
                        <div class="d-flex align-items-center gap-2">
                            <span class="mono small text-secondary">Risk ${ev.risk_score}</span>
                            ${severityBadge(ev.severity)}
                        </div>
                    </div>
                    <div class="small text-secondary d-flex justify-content-between">
                        <span>User: <strong class="text-light">${escapeHtml(ev.username)}</strong> &bull; Action: ${escapeHtml(ev.action_taken)}</span>
                        <span class="mono text-muted">${escapeHtml(ev.timestamp)}</span>
                    </div>
                </div>
            `).join("");
        }
    };

    const loadMetrics = async () => {
        try {
            const data = await apiFetch("/api/dashboard/metrics");
            renderDashboard(data);
        } catch (err) {
            console.error("Failed to refresh metrics:", err);
        }
    };

    document.getElementById("refreshDashboardBtn")?.addEventListener("click", loadMetrics);
    loadMetrics();
    setInterval(loadMetrics, 15000);
});
