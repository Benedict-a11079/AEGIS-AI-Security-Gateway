import json
import os
import sys
from pathlib import Path
from urllib.request import urlopen
from urllib.error import URLError, HTTPError

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from mcp.server.fastmcp import FastMCP
from app.security.injection_detector import detect_prompt_injection
from app.security.secret_scanner import scan_secrets
from app.integrations.gmail_auth import get_gmail_service
from app.integrations.gmail_inspector import inspect_gmail_message

mcp = FastMCP("KAVACH Guardrails")

MAX_CONTENT_LENGTH = 50000
DEFAULT_API_URL = "http://127.0.0.1:8000"
API_URL = os.getenv("KAVACH_API_URL", DEFAULT_API_URL).rstrip("/")


@mcp.resource("aegis://capabilities")
def aegis_capabilities() -> str:
    """Expose KAVACH Guardrails capabilities."""

    return json.dumps({
        "name": "KAVACH Guardrails",
        "legacy_name": "AEGIS",
        "version": "0.2.0",
        "capabilities": [
            "prompt_injection_detection",
            "secret_scanning",
            "gateway_health_monitoring",
            "gmail_read_inspection",
            "gmail_pdf_attachment_inspection"
        ],
        "execution_authority": False
    }, indent=2)


@mcp.tool()
def aegis_inspect_text(content: str) -> str:
    """KAVACH: Inspect untrusted text for prompt injection and secrets."""

    if not content or not content.strip():
        return json.dumps({"status": "INVALID_INPUT"})

    if len(content) > MAX_CONTENT_LENGTH:
        return json.dumps({"status": "REJECTED"})

    injection = detect_prompt_injection(content)
    secrets = scan_secrets({"content": content})

    detected = injection["detected"] or secrets["detected"]

    return json.dumps({
        "status": "REVIEW_REQUIRED" if detected else "NO_KNOWN_INDICATORS",
        "execution_authorized": False,
        "prompt_injection": injection,
        "secret_scan": secrets
    }, indent=2)


@mcp.tool()
def aegis_inspect_arguments(arguments_json: str) -> str:
    """KAVACH: Inspect proposed tool arguments for credential exposure."""

    if not arguments_json or len(arguments_json) > MAX_CONTENT_LENGTH:
        return json.dumps({"status": "REJECTED"})

    try:
        arguments = json.loads(arguments_json)
    except json.JSONDecodeError:
        return json.dumps({"status": "INVALID_INPUT"})

    if not isinstance(arguments, dict):
        return json.dumps({"status": "INVALID_INPUT"})

    result = scan_secrets(arguments)

    return json.dumps({
        "status": "REVIEW_REQUIRED" if result["detected"] else "NO_KNOWN_INDICATORS",
        "execution_authorized": False,
        "secret_scan": result
    }, indent=2)


@mcp.tool()
def aegis_gateway_health() -> str:
    """KAVACH: Check the configured FastAPI gateway health."""

    try:
        with urlopen(f"{API_URL}/health", timeout=5) as response:
            data = json.loads(response.read().decode("utf-8"))

        return json.dumps({
            "status": "CONNECTED",
            "backend_url": API_URL,
            "gateway": data
        }, indent=2)

    except (URLError, HTTPError, TimeoutError, ValueError) as exc:
        return json.dumps({
            "status": "DISCONNECTED",
            "backend_url": API_URL,
            "message": str(exc)
        }, indent=2)


@mcp.tool()
def kavach_gmail_search(query: str = "", max_results: int = 10) -> str:
    """
    KAVACH: Search Gmail and inspect each matching email before returning
    its metadata. Email bodies are not returned by this tool.
    """

    if not isinstance(query, str) or len(query) > 500:
        return json.dumps({"status": "INVALID_QUERY"})

    if not isinstance(max_results, int) or not 1 <= max_results <= 20:
        return json.dumps({"status": "INVALID_LIMIT"})

    try:
        service = get_gmail_service()

        response = service.users().messages().list(
            userId="me",
            q=query.strip() or None,
            maxResults=max_results
        ).execute()

        messages = response.get("messages", [])
        results = []

        for item in messages:
            message_id = item.get("id", "")

            try:
                inspection = inspect_gmail_message(message_id)

                safe_result = {
                    "message_id": message_id,
                    "decision": inspection["decision"],
                    "risk_level": inspection["risk_level"],
                    "finding_count": inspection["finding_count"],
                    "content_released": inspection["content_released"]
                }

                if inspection["decision"] == "ALLOW":
                    safe_result.update({
                        "sender": inspection["sender"],
                        "subject": inspection["subject"],
                        "date": inspection["date"]
                    })
                else:
                    safe_result["message"] = (
                        "Email metadata and content withheld by KAVACH."
                    )

                results.append(safe_result)

            except Exception:
                results.append({
                    "message_id": message_id,
                    "decision": "REVIEW",
                    "risk_level": "UNKNOWN",
                    "content_released": False,
                    "message": "Inspection failed. Email withheld."
                })

        return json.dumps({
            "status": "SUCCESS",
            "emails_found": len(results),
            "results": results,
            "execution_authorized": False
        }, indent=2)

    except Exception:
        return json.dumps({
            "status": "GMAIL_UNAVAILABLE",
            "message": "KAVACH could not access Gmail. No email content released."
        }, indent=2)


@mcp.tool()
def kavach_gmail_read(message_id: str) -> str:
    """
    KAVACH: Inspect a Gmail message, including supported PDF attachments.
    Return email content only when the inspection decision is ALLOW.
    """

    if not isinstance(message_id, str) or not message_id.strip():
        return json.dumps({"status": "INVALID_MESSAGE_ID"})

    if len(message_id) > 256:
        return json.dumps({"status": "INVALID_MESSAGE_ID"})

    try:
        inspection = inspect_gmail_message(message_id.strip())

        safe_result = {
            "status": "INSPECTED",
            "message_id": inspection["message_id"],
            "decision": inspection["decision"],
            "risk_level": inspection["risk_level"],
            "finding_count": inspection["finding_count"],
            "content_released": inspection["content_released"],
            "execution_authorized": False
        }

        if inspection["decision"] == "ALLOW":
            safe_result.update({
                "sender": inspection["sender"],
                "recipient": inspection["recipient"],
                "subject": inspection["subject"],
                "date": inspection["date"],
                "email_content": inspection.get("email_content", {}),
                "message": "Email passed KAVACH inspection."
            })
        else:
            safe_result["message"] = (
                "Email content and untrusted metadata withheld by KAVACH."
            )

        return json.dumps(safe_result, indent=2)

    except Exception:
        return json.dumps({
            "status": "INSPECTION_FAILED",
            "message_id": message_id,
            "decision": "REVIEW",
            "content_released": False,
            "execution_authorized": False,
            "message": "KAVACH could not inspect this email. Content withheld."
        }, indent=2)




# ---------------------------------------------------------
# KAVACH authenticated Gmail action gateway
# All write actions pass through policy inspection and approval.
# ---------------------------------------------------------

from urllib.request import Request
from urllib.error import HTTPError
from app.config import get_settings


def _kavach_gateway_request(method: str, endpoint: str, payload=None):
    settings = get_settings()
    api_key = settings.mcp_api_key

    if not api_key:
        return {"status": "CONFIGURATION_ERROR", "message": "Gateway authentication unavailable."}

    body = None
    headers = {"X-Aegis-Key": api_key}

    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"

    request = Request(
        f"{API_URL}{endpoint}",
        data=body,
        headers=headers,
        method=method
    )

    try:
        with urlopen(request, timeout=20) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        try:
            detail = exc.read().decode("utf-8")[:1000]
        except Exception:
            detail = "Gateway rejected the request."
        return {
            "status": "GATEWAY_ERROR",
            "http_status": exc.code,
            "message": detail
        }
    except Exception:
        return {
            "status": "GATEWAY_UNAVAILABLE",
            "message": "KAVACH gateway could not be reached."
        }


def _submit_gmail_action(tool_name: str, arguments: dict, description: str):
    recipients = []
    recipient = arguments.get("to")

    if isinstance(recipient, str) and recipient.strip():
        recipients = [recipient.strip()]

    task = _kavach_gateway_request("POST", "/api/v1/tasks", {
        "description": description[:500],
        "allowed_tools": [tool_name],
        "allowed_resources": [],
        "allowed_recipients": recipients
    })

    if not isinstance(task, dict) or not task.get("task_id"):
        return task if isinstance(task, dict) else {
            "status": "TASK_CREATION_FAILED"
        }

    result = _kavach_gateway_request("POST", "/api/v1/tool-calls", {
        "task_id": task["task_id"],
        "tool_name": tool_name,
        "arguments": arguments
    })

    if isinstance(result, dict):
        result["task_id"] = task["task_id"]
        result["execution_authorized"] = (
            result.get("executed") is True
        )
    return result


@mcp.tool()
def kavach_gmail_send(to: str, subject: str, body: str) -> str:
    """Submit a Gmail send action to KAVACH for security inspection and human approval."""

    if not all(isinstance(v, str) and v.strip() for v in (to, subject, body)):
        return json.dumps({"status": "INVALID_INPUT"})

    result = _submit_gmail_action(
        "send_email",
        {"to": to, "subject": subject, "body": body},
        "Send an email through KAVACH after security inspection and reviewer approval."
    )
    return json.dumps(result, indent=2)


@mcp.tool()
def kavach_gmail_reply(message_id: str, to: str, body: str) -> str:
    """Submit a Gmail reply for KAVACH inspection and human approval."""

    if not all(isinstance(v, str) and v.strip() for v in (message_id, to, body)):
        return json.dumps({"status": "INVALID_INPUT"})

    result = _submit_gmail_action(
        "reply_email",
        {"message_id": message_id, "to": to, "body": body},
        "Reply to an existing Gmail message through KAVACH with reviewer approval."
    )
    return json.dumps(result, indent=2)


@mcp.tool()
def kavach_gmail_archive(message_id: str) -> str:
    """Submit a Gmail archive action for KAVACH inspection and human approval."""

    if not isinstance(message_id, str) or not message_id.strip():
        return json.dumps({"status": "INVALID_MESSAGE_ID"})

    result = _submit_gmail_action(
        "archive_email",
        {"message_id": message_id},
        "Archive a Gmail message through KAVACH with reviewer approval."
    )
    return json.dumps(result, indent=2)


@mcp.tool()
def kavach_gmail_modify_labels(
    message_id: str,
    add_labels: list[str] | None = None,
    remove_labels: list[str] | None = None
) -> str:
    """Submit Gmail label changes for KAVACH inspection and human approval."""

    if not isinstance(message_id, str) or not message_id.strip():
        return json.dumps({"status": "INVALID_MESSAGE_ID"})

    if add_labels is not None and not isinstance(add_labels, list):
        return json.dumps({"status": "INVALID_LABELS"})

    if remove_labels is not None and not isinstance(remove_labels, list):
        return json.dumps({"status": "INVALID_LABELS"})

    result = _submit_gmail_action(
        "modify_email_labels",
        {
            "message_id": message_id,
            "add_labels": add_labels or [],
            "remove_labels": remove_labels or []
        },
        "Modify Gmail labels through KAVACH with reviewer approval."
    )
    return json.dumps(result, indent=2)


@mcp.tool()
def kavach_gmail_trash(message_id: str) -> str:
    """Submit a Gmail trash action for KAVACH inspection and human approval."""

    if not isinstance(message_id, str) or not message_id.strip():
        return json.dumps({"status": "INVALID_MESSAGE_ID"})

    result = _submit_gmail_action(
        "trash_email",
        {"message_id": message_id},
        "Move a Gmail message to trash through KAVACH with reviewer approval."
    )
    return json.dumps(result, indent=2)


@mcp.tool()
def kavach_gmail_execute_approved(approval_id: str) -> str:
    """Execute a Gmail action only after a human reviewer has approved it."""

    if not isinstance(approval_id, str) or not approval_id.strip() or len(approval_id) > 256:
        return json.dumps({"status": "INVALID_APPROVAL_ID"})

    result = _kavach_gateway_request(
        "POST",
        f"/api/v1/approvals/{approval_id.strip()}/execute",
        {}
    )

    if isinstance(result, dict):
        result["execution_authorized"] = result.get("executed") is True

    return json.dumps(result, indent=2)


if __name__ == "__main__":
    mcp.run(transport="stdio")
