/**
 * Platform Settings Frontend
 */

document.addEventListener("DOMContentLoaded", () => {
    const { apiFetch, showToast } = window.CookieGuard;

    const loadSettings = async () => {
        try {
            const data = await apiFetch("/api/settings");
            const s = data.settings || {};
            document.getElementById("setLowMax").value = s.threshold_low_max ?? "24";
            document.getElementById("setMedMax").value = s.threshold_medium_max ?? "49";
            document.getElementById("setHighMax").value = s.threshold_high_max ?? "74";
            document.getElementById("setAutoBlock").value = s.auto_block_threshold ?? "75";
            document.getElementById("setMaxConcurrent").value = s.max_concurrent_sessions ?? "3";
            document.getElementById("setAbnormalRpm").value = s.abnormal_req_per_min ?? "60";
            document.getElementById("setRateAttempts").value = s.rate_limit_max_attempts ?? "5";
            document.getElementById("setRateWindow").value = s.rate_limit_window_seconds ?? "300";
            document.getElementById("setSessionLife").value = s.session_lifetime_minutes ?? "60";
            document.getElementById("setCookieHttpOnly").value = s.cookie_httponly_mode ?? "1";
            document.getElementById("setCookieSecure").value = s.cookie_secure_mode ?? "0";
            document.getElementById("setCookieSameSite").value = s.cookie_samesite_mode ?? "Lax";
        } catch (err) {
            showToast(err.message, "danger");
        }
    };

    document.getElementById("settingsForm")?.addEventListener("submit", async (e) => {
        e.preventDefault();
        try {
            const payload = {
                threshold_low_max: document.getElementById("setLowMax").value,
                threshold_medium_max: document.getElementById("setMedMax").value,
                threshold_high_max: document.getElementById("setHighMax").value,
                auto_block_threshold: document.getElementById("setAutoBlock").value,
                max_concurrent_sessions: document.getElementById("setMaxConcurrent").value,
                abnormal_req_per_min: document.getElementById("setAbnormalRpm").value,
                rate_limit_max_attempts: document.getElementById("setRateAttempts").value,
                rate_limit_window_seconds: document.getElementById("setRateWindow").value,
                session_lifetime_minutes: document.getElementById("setSessionLife").value,
                cookie_httponly_mode: document.getElementById("setCookieHttpOnly").value,
                cookie_secure_mode: document.getElementById("setCookieSecure").value,
                cookie_samesite_mode: document.getElementById("setCookieSameSite").value,
            };
            await apiFetch("/api/settings", {
                method: "PUT",
                body: JSON.stringify(payload),
            });
            showToast("Configuration updated successfully.", "success");
        } catch (err) {
            showToast(err.message, "danger");
        }
    });

    loadSettings();
});
