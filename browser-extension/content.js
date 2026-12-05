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
    // KAVACH MINI COMPOSER SHIELD
    // -----------------------------------------------------

    let kavachShieldHost = null;
    let kavachShieldButton = null;
    let kavachShieldPanel = null;
    let kavachShieldState = "ready";

    function setShieldState(state, message) {
        kavachShieldState = state;

        if (!kavachShieldHost || !kavachShieldHost.shadowRoot) return;

        const root = kavachShieldHost.shadowRoot;
        const button = root.querySelector(".shield-button");
        const label = root.querySelector(".shield-label");
        const detail = root.querySelector(".shield-detail");

        if (!button || !label || !detail) return;

        const states = {
            ready: {
                label: "GUARD ACTIVE",
                detail: "KAVACH is monitoring this composer.",
                color: "#36d399"
            },
            scanning: {
                label: "SCANNING",
                detail: "Inspecting your message and attachments...",
                color: "#fbbf24"
            },
            protected: {
                label: "PROTECTED",
                detail: "All security checks passed.",
                color: "#36d399"
            },
            blocked: {
                label: "BLOCKED",
                detail: message || "Security inspection blocked this submission.",
                color: "#fb4566"
            }
        };

        const current = states[state] || states.ready;

        button.style.setProperty("--shield-color", current.color);
        button.setAttribute("aria-label", "KAVACH " + current.label);
        label.textContent = current.label;
        detail.textContent = message || current.detail;
    }

    function positionMiniShield() {
        if (!kavachShieldHost) return;

        const composer = getComposer();

        if (!composer) {
            kavachShieldHost.style.display = "none";
            return;
        }

        const container = composer.closest("form") || composer.parentElement;
        const rect = container.getBoundingClientRect();

        if (!rect.width || !rect.height) {
            kavachShieldHost.style.display = "none";
            return;
        }

        kavachShieldHost.style.display = "block";

        const shieldSize = 32;

        // Keep the shield inside the composer, before the right controls.
        const preferredLeft = rect.right - 205;

        const left = Math.max(
            rect.left + 12,
            Math.min(preferredLeft, rect.right - shieldSize - 12)
        );

        const top = rect.top + (rect.height - shieldSize) / 2;

        kavachShieldHost.style.left = left + "px";
        kavachShieldHost.style.top = top + "px";
    }

    function attachMiniShield() {
        if (!document.body) return;

        if (kavachShieldHost && kavachShieldHost.isConnected) {
            positionMiniShield();
            return;
        }

        kavachShieldHost = document.createElement("div");
        kavachShieldHost.id = "kavach-mini-shield-host";

        Object.assign(kavachShieldHost.style, {
            position: "fixed",
            zIndex: "2147483646",
            width: "32px",
            height: "32px",
            display: "none",
            pointerEvents: "auto"
        });

        const root = kavachShieldHost.attachShadow({ mode: "open" });

        root.innerHTML = `
            <style>
                * { box-sizing: border-box; }

                .shield-button {
                    width: 32px;
                    height: 32px;
                    border-radius: 50%;
                    border: 1px solid var(--shield-color, #36d399);
                    background: #160d13;
                    color: var(--shield-color, #36d399);
                    display: grid;
                    place-items: center;
                    cursor: pointer;
                    box-shadow: 0 0 12px color-mix(in srgb, var(--shield-color) 35%, transparent);
                    transition: transform .2s ease, box-shadow .2s ease;
                }

                .shield-button:hover {
                    transform: scale(1.08);
                    box-shadow: 0 0 20px color-mix(in srgb, var(--shield-color) 55%, transparent);
                }

                .shield-button.scanning svg {
                    animation: kavach-spin 2s linear infinite;
                }

                .shield-button.blocked {
                    animation: kavach-alert .8s ease-in-out infinite alternate;
                }

                .shield-panel {
                    display: none;
                    position: absolute;
                    right: 0;
                    bottom: 46px;
                    width: 230px;
                    padding: 13px;
                    border: 1px solid #633044;
                    border-radius: 12px;
                    background: #120c12;
                    color: #f5eaf0;
                    font: 12px Arial, sans-serif;
                    box-shadow: 0 8px 30px rgba(0,0,0,.45);
                }

                .shield-panel.open { display: block; }

                .shield-label {
                    display: block;
                    color: var(--shield-color, #36d399);
                    font-size: 11px;
                    font-weight: 800;
                    letter-spacing: 1px;
                    margin-bottom: 6px;
                }

                .shield-detail {
                    color: #c8b9c2;
                    line-height: 1.45;
                    overflow-wrap: anywhere;
                }

                @keyframes kavach-spin {
                    to { transform: rotate(360deg); }
                }

                @keyframes kavach-alert {
                    from { box-shadow: 0 0 5px #fb4566; }
                    to { box-shadow: 0 0 19px #fb4566; }
                }

                @media (prefers-reduced-motion: reduce) {
                    *, *::before, *::after {
                        animation: none !important;
                        transition: none !important;
                    }
                }
            </style>

            <button class="shield-button" type="button"
                aria-label="KAVACH Guard Active"
                title="KAVACH Security Status">
                <svg width="23" height="23" viewBox="0 0 24 24"
                    fill="none" stroke="currentColor"
                    stroke-width="1.8" stroke-linecap="round"
                    stroke-linejoin="round">
                    <path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11z"/>
                    <path d="m9 12 2 2 4-4"/>
                </svg>
            </button>

            <div class="shield-panel">
                <strong class="shield-label">GUARD ACTIVE</strong>
                <div class="shield-detail">
                    KAVACH is monitoring this composer.
                </div>
            </div>
        `;

        kavachShieldButton = root.querySelector(".shield-button");
        kavachShieldPanel = root.querySelector(".shield-panel");

        kavachShieldButton.addEventListener("click", event => {
            event.preventDefault();
            event.stopPropagation();
            kavachShieldPanel.classList.toggle("open");
        });

        document.body.appendChild(kavachShieldHost);

        setShieldState(kavachShieldState);
        positionMiniShield();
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

            setShieldState("scanning");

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

            setShieldState("protected");
            showNotice("KAVACH: All security checks passed.", false);

            replaying = true;

            if (sendButton && sendButton.isConnected) {
                sendButton.click();
            } else if (form && form.isConnected) {
                form.requestSubmit();
            }

        } catch (error) {
            console.error("[KAVACH] Security inspection failed:", error);

            setShieldState("blocked", error.message);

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

    attachMiniShield();

    window.addEventListener("resize", positionMiniShield);
    window.addEventListener("scroll", positionMiniShield, true);

    const kavachComposerObserver = new MutationObserver(() => {
        attachMiniShield();
    });

    kavachComposerObserver.observe(document.documentElement, {
        childList: true,
        subtree: true
    });

    console.log("[KAVACH] Mini shield and security monitor initialized.");
})();


