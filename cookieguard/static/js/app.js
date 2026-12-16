/**
 * CookieGuard Core Frontend Helpers
 * Handles sidebar collapse, CSRF-aware fetch requests, toast notifications, and severity styling.
 */

window.CookieGuard = (() => {
    const getCsrfToken = () => {
        const meta = document.querySelector('meta[name="csrf-token"]');
        return meta ? meta.getAttribute("content") : "";
    };

    const apiFetch = async (url, options = {}) => {
        const headers = new Headers(options.headers || {});
        if (!headers.has("Content-Type") && options.body && !(options.body instanceof FormData)) {
            headers.set("Content-Type", "application/json");
        }
        const method = (options.method || "GET").toUpperCase();
        if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
            headers.set("X-CSRF-Token", getCsrfToken());
        }

        const resp = await fetch(url, {
            ...options,
            headers,
            credentials: "same-origin",
        });

        if (resp.status === 401) {
            window.location.href = "/login";
            throw new Error("Session expired or unauthorized.");
        }

        const contentType = resp.headers.get("content-type") || "";
        const data = contentType.includes("application/json") ? await resp.json() : await resp.text();
        if (!resp.ok) {
            const msg = typeof data === "object" && data.error ? data.error : `Request failed (${resp.status})`;
            throw new Error(msg);
        }
        return data;
    };

    const showToast = (message, type = "info") => {
        const container = document.getElementById("cgToastContainer");
        if (!container) return;

        const colorMap = {
            success: "border-success text-success",
            danger: "border-danger text-danger",
            warning: "border-warning text-warning",
            info: "border-info text-info",
        };
        const toastEl = document.createElement("div");
        toastEl.className = `toast align-items-center bg-dark text-light border ${colorMap[type] || "border-info"} show mb-2`;
        toastEl.setAttribute("role", "alert");
        toastEl.innerHTML = `
            <div class="d-flex">
                <div class="toast-body small">${escapeHtml(message)}</div>
                <button type="button" class="btn-close btn-close-white me-2 m-auto" aria-label="Close"></button>
            </div>
        `;
        toastEl.querySelector(".btn-close").addEventListener("click", () => toastEl.remove());
        container.appendChild(toastEl);
        setTimeout(() => toastEl.remove(), 4500);
    };

    const escapeHtml = (str) => {
        return String(str ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    };

    const severityBadge = (sev) => {
        const key = String(sev || "Low").toLowerCase();
        const cls = {
            low: "cg-sev-low",
            medium: "cg-sev-medium",
            high: "cg-sev-high",
            critical: "cg-sev-critical",
        }[key] || "cg-sev-low";
        return `<span class="cg-badge ${cls}">${escapeHtml(sev)}</span>`;
    };

    const sourceBadge = (src) => {
        const isSim = String(src).toUpperCase() === "SIMULATED";
        return isSim
            ? `<span class="cg-badge cg-source-sim">SIMULATED</span>`
            : `<span class="cg-badge cg-source-app">APPLICATION</span>`;
    };

    const initSidebar = () => {
        const sidebar = document.getElementById("cgSidebar");
        const toggleBtn = document.getElementById("cgSidebarToggle");
        if (!sidebar || !toggleBtn) return;

        if (localStorage.getItem("cg_sidebar_collapsed") === "1" && window.innerWidth >= 992) {
            sidebar.classList.add("collapsed");
        }

        toggleBtn.addEventListener("click", () => {
            if (window.innerWidth < 992) {
                sidebar.classList.toggle("mobile-open");
            } else {
                sidebar.classList.toggle("collapsed");
                localStorage.setItem(
                    "cg_sidebar_collapsed",
                    sidebar.classList.contains("collapsed") ? "1" : "0"
                );
            }
        });
    };

    document.addEventListener("DOMContentLoaded", initSidebar);

    return {
        apiFetch,
        showToast,
        escapeHtml,
        severityBadge,
        sourceBadge,
        getCsrfToken,
    };
})();
