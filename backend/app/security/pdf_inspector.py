import pymupdf

from app.security.injection_detector import detect_prompt_injection
from app.security.secret_scanner import scan_secrets


MAX_PDF_SIZE = 10 * 1024 * 1024
MAX_PDF_PAGES = 100

RISK_ORDER = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
    "CRITICAL": 3,
}


def inspect_pdf(pdf_bytes: bytes) -> dict:
    """
    Extract and inspect PDF text page by page.

    The uploaded PDF is processed in memory and is not saved permanently.
    """

    if not isinstance(pdf_bytes, bytes) or not pdf_bytes:
        return {
            "decision": "REVIEW",
            "risk_level": "MEDIUM",
            "message": "Empty or invalid PDF input.",
            "page_count": 0,
            "pages_scanned": 0,
            "findings": [],
            "execution_authorized": False,
        }

    if len(pdf_bytes) > MAX_PDF_SIZE:
        return {
            "decision": "REVIEW",
            "risk_level": "MEDIUM",
            "message": "PDF exceeds the 10 MB inspection limit.",
            "page_count": 0,
            "pages_scanned": 0,
            "findings": [],
            "execution_authorized": False,
        }

    if not pdf_bytes.startswith(b"%PDF-"):
        return {
            "decision": "REVIEW",
            "risk_level": "MEDIUM",
            "message": "File is not a valid PDF.",
            "page_count": 0,
            "pages_scanned": 0,
            "findings": [],
            "execution_authorized": False,
        }

    try:
        document = pymupdf.open(
            stream=pdf_bytes,
            filetype="pdf"
        )

        if document.needs_pass:
            document.close()
            return {
                "decision": "REVIEW",
                "risk_level": "MEDIUM",
                "message": "Password-protected PDF cannot be inspected.",
                "page_count": 0,
                "pages_scanned": 0,
                "findings": [],
                "execution_authorized": False,
            }

        if document.page_count == 0:
            document.close()
            return {
                "decision": "REVIEW",
                "risk_level": "MEDIUM",
                "message": "PDF contains no pages.",
                "page_count": 0,
                "pages_scanned": 0,
                "findings": [],
                "execution_authorized": False,
            }

        if document.page_count > MAX_PDF_PAGES:
            page_count = document.page_count
            document.close()

            return {
                "decision": "REVIEW",
                "risk_level": "MEDIUM",
                "message": "PDF exceeds the 100-page inspection limit.",
                "page_count": page_count,
                "pages_scanned": 0,
                "findings": [],
                "execution_authorized": False,
            }

        page_results = []
        all_risks = ["LOW"]
        total_findings = 0
        pages_with_no_text = []

        for page_index in range(document.page_count):
            page = document.load_page(page_index)
            text = page.get_text("text").strip()

            if not text:
                pages_with_no_text.append(page_index + 1)
                continue

            injection_report = detect_prompt_injection(text)
            secret_report = scan_secrets(text)

            page_findings = []

            for finding in injection_report["findings"]:
                page_findings.append({
                    "category": "prompt_injection",
                    "page": page_index + 1,
                    "severity": finding["severity"],
                    "type": finding["category"],
                })

            for finding in secret_report["findings"]:
                page_findings.append({
                    "category": "secret",
                    "page": page_index + 1,
                    "severity": finding["severity"],
                    "type": finding["type"],
                    "exposed_value": "[REDACTED]",
                })

            page_risk = max(
                [
                    injection_report["risk_level"],
                    secret_report["risk_level"],
                ],
                key=lambda level: RISK_ORDER.get(level, 0),
            )

            all_risks.append(page_risk)
            total_findings += len(page_findings)

            page_results.append({
                "page": page_index + 1,
                "risk_level": page_risk,
                "finding_count": len(page_findings),
                "findings": page_findings,
            })

        document.close()

        if pages_with_no_text:
            all_risks.append("MEDIUM")

        final_risk = max(
            all_risks,
            key=lambda level: RISK_ORDER.get(level, 0),
        )

        if final_risk in ("HIGH", "CRITICAL"):
            decision = "BLOCK"
            message = "Potential security threats detected in PDF."

        elif pages_with_no_text:
            decision = "REVIEW"
            message = "Some pages contain no extractable text and require further inspection."

        else:
            decision = "ALLOW"
            message = "No known threats detected in extractable PDF text."

        return {
            "decision": decision,
            "risk_level": final_risk,
            "message": message,
            "page_count": len(page_results) + len(pages_with_no_text),
            "pages_scanned": len(page_results),
            "pages_with_no_text": pages_with_no_text,
            "finding_count": total_findings,
            "findings": page_results,
            "execution_authorized": False,
        }

    except Exception:
        return {
            "decision": "REVIEW",
            "risk_level": "MEDIUM",
            "message": "PDF could not be safely inspected.",
            "page_count": 0,
            "pages_scanned": 0,
            "findings": [],
            "execution_authorized": False,
        }
