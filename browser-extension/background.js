const KAVACH_API = "http://127.0.0.1:8000/api/v1/browser/inspect";
// ---------------------------------------------------------
// KAVACH DASHBOARD SECURITY EVENT TRACKER
// ---------------------------------------------------------

function recordSecurityEvent(type, decision, description, riskLevel) {
    chrome.storage.local.get(
        {
            totalScans: 0,
            threatsBlocked: 0,
            pdfScans: 0,
            allowedScans: 0,
            events: []
        },
        (stats) => {
            const normalizedDecision = String(decision || "UNKNOWN").toUpperCase();

            stats.totalScans = (stats.totalScans || 0) + 1;

            if (type === "PDF inspection") {
                stats.pdfScans = (stats.pdfScans || 0) + 1;
            }

            if (normalizedDecision === "ALLOW") {
                stats.allowedScans = (stats.allowedScans || 0) + 1;
            }

            if (normalizedDecision === "BLOCK") {
                stats.threatsBlocked = (stats.threatsBlocked || 0) + 1;
            }

            const event = {
                type,
                decision: normalizedDecision,
                description: description || "Inspection completed",
                riskLevel: riskLevel || "UNKNOWN",
                timestamp: Date.now()
            };

            const events = Array.isArray(stats.events) ? stats.events : [];
            events.unshift(event);
            stats.events = events.slice(0, 20);

            chrome.storage.local.set({
                totalScans: stats.totalScans,
                threatsBlocked: stats.threatsBlocked,
                pdfScans: stats.pdfScans,
                allowedScans: stats.allowedScans,
                events: stats.events
            });
        }
    );
}


chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message?.type !== "KAVACH_INSPECT") {
        return false;
    }

    if (typeof message.content !== "string" || !message.content.trim()) {
        sendResponse({
            success: false,
            error: "No content provided for inspection."
        });
        return false;
    }

    if (message.content.length > 20000) {
        sendResponse({
            success: false,
            error: "Content exceeds the 20,000 character inspection limit."
        });
        return false;
    }

    fetch(KAVACH_API, {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify({
            content: message.content,
            page_url: sender.tab?.url
                ? new URL(sender.tab.url).origin
                : null
        })
    })
    .then(async response => {
        const data = await response.json();

        if (!response.ok) {
            throw new Error(`Backend returned HTTP ${response.status}`);
        }

        const decision = String(
            data.decision || data.verdict || data.status || "UNKNOWN"
        ).toUpperCase();

        recordSecurityEvent(
            "Text inspection",
            decision,
            "Browser content inspection",
            data.risk_level || data.riskLevel
        );

        sendResponse({
            success: true,
            result: data
        });
    })
    .catch(error => {
        recordSecurityEvent(
            "Text inspection",
            "ERROR",
            error.message,
            "UNKNOWN"
        );

        sendResponse({
            success: false,
            error: error.message
        });
    });

    return true;
});

console.log("KAVACH background service worker initialized.");

// ---------------------------------------------------------
// KAVACH PDF SECURITY INSPECTION
// ---------------------------------------------------------

const KAVACH_PDF_API = "http://127.0.0.1:8000/api/v1/pdf/inspect";
const KAVACH_MAX_PDF_BYTES = 10 * 1024 * 1024;

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message?.type !== "KAVACH_PDF_INSPECT") {
        return false;
    }

    (async () => {
        try {
            if (
                typeof message.base64 !== "string" ||
                !message.base64 ||
                typeof message.filename !== "string"
            ) {
                throw new Error("Invalid PDF inspection request.");
            }

            const maxBase64Length = Math.ceil(KAVACH_MAX_PDF_BYTES / 3) * 4;

            if (message.base64.length > maxBase64Length) {
                throw new Error("PDF exceeds the 10 MB inspection limit.");
            }

            const binary = atob(message.base64);
            const bytes = new Uint8Array(binary.length);

            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }

            if (bytes.length > KAVACH_MAX_PDF_BYTES) {
                throw new Error("PDF exceeds the 10 MB inspection limit.");
            }

            const pdfBlob = new Blob([bytes], {
                type: "application/pdf"
            });

            const formData = new FormData();
            formData.append("file", pdfBlob, message.filename);

            const response = await fetch(KAVACH_PDF_API, {
                method: "POST",
                body: formData
            });

            const result = await response.json();

            if (!response.ok) {
                throw new Error(
                    result.detail || `Backend returned HTTP ${response.status}`
                );
            }

            const decision = String(
                result.decision || result.verdict || result.status || "UNKNOWN"
            ).toUpperCase();

            recordSecurityEvent(
                "PDF inspection",
                decision,
                message.filename || "PDF inspection completed",
                result.risk_level || result.riskLevel
            );

            sendResponse({
                success: true,
                result
            });

        } catch (error) {
            console.error("[KAVACH] PDF inspection failed:", error);

            recordSecurityEvent(
                "PDF inspection",
                "ERROR",
                error.message,
                "UNKNOWN"
            );

            sendResponse({
                success: false,
                error: error.message
            });
        }
    })();

    return true;
});

console.log("[KAVACH] PDF inspection handler initialized.");

