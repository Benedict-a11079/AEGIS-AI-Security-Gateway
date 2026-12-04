const KAVACH_API = "http://127.0.0.1:8000/api/v1/browser/inspect";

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

        sendResponse({
            success: true,
            result: data
        });
    })
    .catch(error => {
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

            sendResponse({
                success: true,
                result
            });

        } catch (error) {
            console.error("[KAVACH] PDF inspection failed:", error);

            sendResponse({
                success: false,
                error: error.message
            });
        }
    })();

    return true;
});

console.log("[KAVACH] PDF inspection handler initialized.");
