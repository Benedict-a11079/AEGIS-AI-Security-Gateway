import base64
from html.parser import HTMLParser

from app.integrations.gmail_auth import get_gmail_service
from app.security.injection_detector import detect_prompt_injection
from app.security.secret_scanner import scan_secrets
from app.security.pdf_inspector import inspect_pdf


MAX_ATTACHMENT_SIZE = 10 * 1024 * 1024

RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


class VisibleTextParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.parts = []

    def handle_data(self, data):
        if data.strip():
            self.parts.append(data.strip())


def decode_data(data):
    if not data:
        return b""
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def get_header(headers, name):
    for header in headers:
        if header.get("name", "").lower() == name.lower():
            return header.get("value", "")
    return ""


def inspect_gmail_message(message_id):
    """Fetch and inspect one Gmail message without modifying it."""

    if not isinstance(message_id, str) or not message_id.strip():
        raise ValueError("A valid Gmail message ID is required.")

    service = get_gmail_service()

    message = service.users().messages().get(
        userId="me",
        id=message_id,
        format="full"
    ).execute()

    payload = message.get("payload", {})
    headers = payload.get("headers", [])

    subject = get_header(headers, "Subject")
    sender = get_header(headers, "From")
    recipient = get_header(headers, "To")
    date = get_header(headers, "Date")

    plain_parts = []
    html_parts = []
    pdf_reports = []
    unsupported = []

    def walk(part):
        mime = part.get("mimeType", "").lower()
        filename = part.get("filename", "")
        body = part.get("body", {})
        attachment_id = body.get("attachmentId")

        if mime.startswith("multipart/"):
            for child in part.get("parts", []):
                walk(child)
            return

        if filename:
            if mime == "application/pdf" or filename.lower().endswith(".pdf"):
                if body.get("size", 0) > MAX_ATTACHMENT_SIZE:
                    pdf_reports.append({
                        "filename": filename,
                        "decision": "REVIEW",
                        "risk_level": "MEDIUM",
                        "message": "PDF exceeds 10 MB limit."
                    })
                    return

                if attachment_id:
                    response = service.users().messages().attachments().get(
                        userId="me",
                        messageId=message_id,
                        id=attachment_id
                    ).execute()
                    pdf_bytes = decode_data(response.get("data", ""))
                else:
                    pdf_bytes = decode_data(body.get("data", ""))

                if not pdf_bytes or len(pdf_bytes) > MAX_ATTACHMENT_SIZE:
                    pdf_reports.append({
                        "filename": filename,
                        "decision": "REVIEW",
                        "risk_level": "MEDIUM",
                        "message": "PDF unavailable or exceeds size limit."
                    })
                    return

                report = inspect_pdf(pdf_bytes)
                pdf_reports.append({
                    "filename": filename,
                    **report
                })
                del pdf_bytes
                return

            unsupported.append({
                "filename": filename,
                "mime_type": mime,
                "decision": "REVIEW"
            })
            return

        data = body.get("data", "")

        if mime == "text/plain" and data:
            plain_parts.append(decode_data(data).decode("utf-8", errors="replace"))

        elif mime == "text/html" and data:
            html_parts.append(decode_data(data).decode("utf-8", errors="replace"))

        for child in part.get("parts", []):
            walk(child)

    walk(payload)

    plain_text = "\n".join(plain_parts)
    raw_html = "\n".join(html_parts)

    parser = VisibleTextParser()
    for html_part in html_parts:
        parser.feed(html_part)

    html_text = "\n".join(parser.parts)

    inspected_content = "\n".join([
        subject, sender, recipient, plain_text, html_text, raw_html
    ])

    injection = detect_prompt_injection(inspected_content)

    secrets = scan_secrets({
        "subject": subject,
        "sender": sender,
        "recipient": recipient,
        "plain_text": plain_text,
        "html_text": html_text,
        "raw_html": raw_html
    })

    risks = [injection["risk_level"], secrets["risk_level"]]
    risks.extend(item.get("risk_level", "MEDIUM") for item in pdf_reports)

    if unsupported:
        risks.append("MEDIUM")

    final_risk = max(risks, key=lambda x: RISK_ORDER.get(x, 1))

    if final_risk in ("HIGH", "CRITICAL"):
        decision = "BLOCK"
    elif final_risk == "MEDIUM":
        decision = "REVIEW"
    else:
        decision = "ALLOW"

    findings = {
        "prompt_injection": injection["findings"],
        "secrets": secrets["findings"],
        "pdf_attachments": pdf_reports,
        "unsupported_attachments": unsupported
    }

    finding_count = (
        injection["finding_count"]
        + secrets["finding_count"]
        + sum(item.get("finding_count", 0) for item in pdf_reports)
    )

    result = {
        "message_id": message_id,
        "sender": sender,
        "recipient": recipient,
        "subject": subject,
        "date": date,
        "decision": decision,
        "risk_level": final_risk,
        "finding_count": finding_count,
        "findings": findings,
        "execution_authorized": False,
        "content_released": decision == "ALLOW"
    }

    if decision == "ALLOW":
        result["email_content"] = {
            "plain_text": plain_text,
            "html_text": html_text
        }

    return result
