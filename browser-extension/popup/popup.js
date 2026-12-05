const DEFAULT_STATS = {
    totalScans: 0,
    threatsBlocked: 0,
    pdfScans: 0,
    allowedScans: 0,
    events: []
};

const elements = {
    total: document.getElementById("totalScans"),
    blocked: document.getElementById("threatsBlocked"),
    pdf: document.getElementById("pdfScans"),
    allowed: document.getElementById("allowedScans"),
    activity: document.getElementById("activityList")
};

function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[char]);
}

function renderDashboard(stats) {
    elements.total.textContent = stats.totalScans || 0;
    elements.blocked.textContent = stats.threatsBlocked || 0;
    elements.pdf.textContent = stats.pdfScans || 0;
    elements.allowed.textContent = stats.allowedScans || 0;

    const events = Array.isArray(stats.events)
        ? stats.events.slice(0, 8)
        : [];

    if (!events.length) {
        elements.activity.innerHTML = `
            <div class="empty-state">
                <span>◈</span>
                <p>No security events recorded yet.</p>
            </div>
        `;
        return;
    }

    elements.activity.innerHTML = events.map(event => {
        const blocked = event.decision === "BLOCK";
        const time = event.timestamp
            ? new Date(event.timestamp).toLocaleTimeString([], {
                hour: "2-digit",
                minute: "2-digit"
            })
            : "--:--";

        return `
            <div class="activity-item">
                <span class="activity-indicator ${blocked ? "blocked" : ""}"></span>
                <div class="activity-details">
                    <strong>${escapeHtml(event.type || "Security inspection")} — ${escapeHtml(event.decision || "UNKNOWN")}</strong>
                    <span>${escapeHtml(event.description || event.riskLevel || "Inspection completed")}</span>
                </div>
                <span class="activity-time">${escapeHtml(time)}</span>
            </div>
        `;
    }).join("");
}

function loadDashboard() {
    chrome.storage.local.get(DEFAULT_STATS, data => {
        if (chrome.runtime.lastError) {
            console.error("[KAVACH] Dashboard storage error:", chrome.runtime.lastError);
            return;
        }

        renderDashboard(data);
    });
}

document.addEventListener("DOMContentLoaded", loadDashboard);

chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "local") return;

    const relevant = [
        "totalScans",
        "threatsBlocked",
        "pdfScans",
        "allowedScans",
        "events"
    ];

    if (relevant.some(key => key in changes)) {
        loadDashboard();
    }
});
