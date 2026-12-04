(() => {
    "use strict";

    if (window.__KAVACH_GUARDRAILS_LOADED__) return;
    window.__KAVACH_GUARDRAILS_LOADED__ = true;

    let inspectionPending = false;
    let replaying = false;

    const selectedPdfFiles = new Set();
    const pdfInspectionCache = new WeakMap();

    const COMPOSER_SELECTORS = [
        "#prompt-textarea",
        "[contenteditable='true']",
        "textarea"
    ];

    function getComposer() {
        for (const selector of COMPOSER_SELECTORS) {
            const elements = [...document.querySelectorAll(selector)];

            const composer = elements.find(element =>
                element.isConnected &&
                element.getClientRects().length > 0 &&
                !element.disabled &&
                !element.readOnly &&
                element.getAttribute("contenteditable") !== "false"
            );

            if (composer) return composer;
        }

        return null;
    }

    function getComposerText(composer) {
        if (!composer) return "";

        return composer.value !== undefined
            ? composer.value
            : composer.innerText || composer.textContent || "";
    }

    function showNotice(message, blocked = false) {
        let notice = document.getElementById("kavach-security-notice");

        if (!notice) {
            notice = document.createElement("div");
            notice.id = "kavach-security-notice";

            Object.assign(notice.style, {
                position: "fixed",
                top: "16px",
                right: "16px",
                zIndex: "2147483647",
                padding: "12px 18px",
                borderRadius: "10px",
                color: "#ffffff",
                fontSize: "13px",
                fontFamily: "Arial, sans-serif",
                maxWidth: "340px",
                boxShadow: "0 4px 16px rgba(0,0,0,.3)"
            });

            document.body.appendChild(notice);
        }

        notice.style.background = blocked ? "#991b1b" : "#166534";
        notice.textContent = message;

        clearTimeout(notice.__kavachTimer);

        notice.__kavachTimer = setTimeout(() => {
            notice.remove();
        }, 5000);
    }

    // -----------------------------------------------------
    // PDF ATTACHMENT DETECTION
    // -----------------------------------------------------

    function isPdf(file) {
        return file &&
            (
                file.type.toLowerCase() === "application/pdf" ||
                file.name.toLowerCase().endsWith(".pdf")
            );
    }

    function capturePdfAttachments() {
        const files = [
            ...document.querySelectorAll('input[type="file"]')
        ].flatMap(input => [...(input.files || [])]);

        const pdfs = files.filter(isPdf);

        selectedPdfFiles.clear();

        for (const pdf of pdfs) {
            selectedPdfFiles.add(pdf);
        }

        if (pdfs.length > 0) {
            showNotice(
                `KAVACH: ${pdfs.length} PDF attachment(s) detected. Inspection required.`,
                false
            );
        }
    }

    document.addEventListener("change", event => {
        if (
            event.target instanceof HTMLInputElement &&
            event.target.type === "file"
        ) {
            capturePdfAttachments();
        }
    }, true);

    // -----------------------------------------------------
    // PDF INSPECTION
    // -----------------------------------------------------

    function readFileAsBase64(file) {
        return new Promise((resolve, reject) => {
            const reader = new FileReader();

            reader.onload = () => {
                const result = reader.result;

                if (typeof result !== "string" || !result.includes(",")) {
                    reject(new Error("Could not read PDF attachment."));
                    return;
                }

                resolve(result.split(",")[1]);
            };

            reader.onerror = () => {
                reject(new Error("Failed to read PDF attachment."));
            };

            reader.readAsDataURL(file);
        });
    }

    function inspectPdfFile(file) {
        if (pdfInspectionCache.has(file)) {
            return pdfInspectionCache.get(file);
        }

        const inspection = (async () => {
            if (file.size === 0) {
                throw new Error("PDF attachment is empty.");
            }

            if (file.size > 10 * 1024 * 1024) {
                throw new Error("PDF exceeds the 10 MB inspection limit.");
            }

            const base64 = await readFileAsBase64(file);

            const response = await chrome.runtime.sendMessage({
                type: "KAVACH_PDF_INSPECT",
                filename: file.name,
                base64
            });

            if (!response || !response.success) {
                throw new Error(
                    response?.error || "PDF inspection backend unavailable."
                );
            }

            const result = response.result;

            if (!result || result.decision !== "ALLOW") {
                throw new Error(
                    `PDF BLOCKED: ${result?.decision || "UNKNOWN"} - ` +
                    `${result?.risk_level || "UNKNOWN"} risk.`
                );
            }

            return result;
        })();

        pdfInspectionCache.set(file, inspection);

        return inspection;
    }

    // -----------------------------------------------------
    // MESSAGE INSPECTION
    // -----------------------------------------------------

    async function inspectMessage(content) {
        if (!content) return;

        const response = await chrome.runtime.sendMessage({
            type: "KAVACH_INSPECT",
            content
        });

        if (!response || !response.success) {
            throw new Error(
                response?.error || "Message inspection backend unavailable."
            );
        }

        const result = response.result;

        if (!result || result.decision !== "ALLOW") {
            throw new Error(
                `MESSAGE BLOCKED: ${result?.risk_level || "UNKNOWN"} risk detected.`
            );
        }
    }

    // -----------------------------------------------------
    // COMBINED SECURITY GATE
    // -----------------------------------------------------

    async function inspectAndSend(composer, sendButton, form = null) {
        if (inspectionPending || replaying) return;

        inspectionPending = true;

        try {
            const content = getComposerText(composer).trim();
            const pdfs = [...selectedPdfFiles];

            if (!content && pdfs.length === 0) {
                return;
            }

            if (pdfs.length > 0) {
                showNotice("KAVACH: Inspecting PDF attachments...", false);

                for (const pdf of pdfs) {
                    await inspectPdfFile(pdf);
                }

                showNotice("KAVACH: PDF security checks passed.", false);
            }

            if (content) {
                showNotice("KAVACH: Inspecting message...", false);
                await inspectMessage(content);
            }

            showNotice("KAVACH: All security checks passed.", false);

            replaying = true;

            if (sendButton && sendButton.isConnected) {
                sendButton.click();
            } else if (form && form.isConnected) {
                form.requestSubmit();
            }

        } catch (error) {
            console.error("[KAVACH] Security inspection failed:", error);

            showNotice(
                `KAVACH BLOCKED: ${error.message}`,
                true
            );

        } finally {
            replaying = false;
            inspectionPending = false;
        }
    }

    // -----------------------------------------------------
    // SEND BUTTON INTERCEPTION
    // -----------------------------------------------------

    document.addEventListener("click", event => {
        if (replaying) return;

        if (inspectionPending) {
            event.preventDefault();
            event.stopPropagation();
            event.stopImmediatePropagation();

            showNotice("KAVACH: Security inspection already in progress.", true);
            return;
        }

        const target = event.target instanceof Element
            ? event.target
            : null;

        if (!target) return;

        const button = target.closest("button");

        if (!button) return;

        const label = [
            button.innerText,
            button.getAttribute("aria-label"),
            button.getAttribute("title"),
            button.getAttribute("data-testid")
        ].filter(Boolean).join(" ").toLowerCase();

        const looksLikeSend =
            button.type === "submit" ||
            /\b(send|submit|send message)\b/.test(label);

        if (!looksLikeSend) return;

        const composer = getComposer();

        if (!composer) return;

        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();

        inspectAndSend(composer, button);

    }, true);

    // -----------------------------------------------------
    // FORM SUBMISSION / ENTER KEY INTERCEPTION
    // -----------------------------------------------------

    document.addEventListener("submit", event => {
        if (replaying) return;

        if (inspectionPending) {
            event.preventDefault();
            event.stopPropagation();
            event.stopImmediatePropagation();
            return;
        }

        const form = event.target;

        if (!(form instanceof HTMLFormElement)) return;

        const composer = getComposer();

        if (!composer || !form.contains(composer)) return;

        event.preventDefault();
        event.stopPropagation();
        event.stopImmediatePropagation();

        const submitButton =
            event.submitter ||
            form.querySelector('button[type="submit"]');

        inspectAndSend(composer, submitButton, form);

    }, true);

    console.log("[KAVACH] Text and PDF security monitor initialized.");
})();
