from fastapi import APIRouter, HTTPException, Query, UploadFile, File, Depends, Request
from app.security.service_auth import require_mcp_service
from app.security.local_auth import require_reviewer, require_csrf

from app.security.models import (
    TaskCreate,
    ToolCallRequest,
    ToolCallResponse,
    ApprovalDecisionRequest,
    ApprovalExecutionRequest,
    BrowserInspectRequest,
)
from app.security.task_store import create_task, get_task
from app.security.policy_engine import evaluate_tool_call
from app.security.injection_detector import detect_prompt_injection
from app.security.secret_scanner import scan_secrets
from app.security.pdf_inspector import inspect_pdf
from app.security.shadow_trace import (
    record_trace,
    get_traces,
    get_trace_summary,
    get_attack_incidents,
)
from app.execution.tool_gateway import execute_tool
from app.audit.logger import (
    record_event,
    verify_audit_chain,
    get_audit_events,
)
from app.security.intent_lock import evaluate_intent
from app.security.privilege_guard import detect_privilege_escalation

from app.security.approval_manager import (
    request_approval,
    get_approval,
    decide_approval,
    consume_approval,
    list_approvals,
)

router = APIRouter(prefix="/api/v1", tags=["security gateway"])

GMAIL_WRITE_ACTIONS = {
    "send_email",
    "reply_email",
    "archive_email",
    "modify_email_labels",
    "trash_email",
}



# ---------------------------------------------------------
# SHARED SECURITY VALIDATION
# ---------------------------------------------------------

def inspect_action(
    task,
    actor,
    role,
    tool_name,
    arguments,
    source_content=None,
):
    """
    Run the existing AEGIS security checks.
    Returns: decision, reason, risk_level.
    """

    decision = "BLOCK"
    reason = ""
    risk_level = "LOW"

    # 1. Verify task ownership.
    if actor != task.actor:
        return (
            "BLOCK",
            "Actor does not match the task contract owner.",
            "HIGH",
        )

    # 2. Detect privilege escalation and role tampering.
    escalation, escalation_reason = detect_privilege_escalation(
        task,
        role,
        tool_name,
    )

    if escalation:
        return "BLOCK", escalation_reason, "HIGH"

    # 3. Inspect untrusted source content.
    injection_report = (
        detect_prompt_injection(source_content)
        if source_content
        else {
            "detected": False,
            "risk_level": "LOW",
            "findings": [],
        }
    )

    if injection_report["detected"]:
        categories = sorted({
            finding["category"]
            for finding in injection_report["findings"]
        })

        reason = (
            "Indirect prompt injection detected in untrusted source "
            f"content. Categories: {', '.join(categories)}."
        )

        return "BLOCK", reason, injection_report["risk_level"]

    # 4. Scan proposed arguments for secrets.
    secret_report = scan_secrets(arguments)

    if secret_report["detected"]:
        secret_types = sorted({
            finding["type"]
            for finding in secret_report["findings"]
        })

        reason = (
            "Potential secret exposure detected in tool arguments. "
            f"Types: {', '.join(secret_types)}."
        )

        return "BLOCK", reason, secret_report["risk_level"]

    # 5. Apply task and role policies.
    decision, reason = evaluate_tool_call(
        task,
        tool_name,
        arguments,
        task.role,
    )

    if decision != "ALLOW":
        return decision, reason, "HIGH"

    # 6. Verify alignment with original task intent.
    intent_decision, intent_reason = evaluate_intent(
        task,
        tool_name,
        arguments,
    )

    if intent_decision == "BLOCK":
        return "BLOCK", intent_reason, "HIGH"

    return "ALLOW", "All security checks passed.", "LOW"


# ---------------------------------------------------------
# AUDIT HELPER
# ---------------------------------------------------------

def record_security_activity(
    actor,
    task_id,
    tool_name,
    decision,
    reason,
    risk_level,
    event_type="tool_call",
):
    event_id = record_event(
        event_type,
        actor,
        tool_name,
        decision,
        reason,
        risk_level=risk_level,
        task_id=task_id,
    )

    record_trace(
        actor=actor,
        task_id=task_id,
        tool_name=tool_name,
        decision=decision,
        reason=reason,
        risk_level=risk_level,
    )

    return event_id


# ---------------------------------------------------------
# TASK CREATION
# ---------------------------------------------------------

@router.post("/tasks")
def create_authorized_task(
    request: TaskCreate,
    service_actor: str = Depends(require_mcp_service),
):

    task = create_task(
        request.description,
        request.allowed_tools,
        request.allowed_resources,
        request.allowed_recipients,
        service_actor,
        "developer",
    )

    return {
        "task_id": task.task_id,
        "description": task.description,
        "allowed_tools": sorted(task.allowed_tools),
        "allowed_resources": sorted(task.allowed_resources),
        "allowed_recipients": sorted(task.allowed_recipients),
        "actor": task.actor,
        "role": task.role,
    }


# ---------------------------------------------------------
# TOOL CALL INTERCEPTION
# ---------------------------------------------------------

@router.post("/tool-calls", response_model=ToolCallResponse)
def intercept_tool_call(
    request: ToolCallRequest,
    service_actor: str = Depends(require_mcp_service),
):

    task = get_task(request.task_id)

    if task is None:
        raise HTTPException(
            status_code=404,
            detail="Unknown or expired task. Create a task contract first.",
        )

    decision, reason, risk_level = inspect_action(
        task=task,
        actor=service_actor,
        role=task.role,
        tool_name=request.tool_name,
        arguments=request.arguments,
        source_content=request.source_content,
    )

    result = None
    executed = False
    approval_id = None
    event_type = "tool_call"

    # Sensitive actions must wait for human approval.
    if decision == "ALLOW" and request.tool_name in GMAIL_WRITE_ACTIONS:

        try:
            approval = request_approval(
                actor=service_actor,
                task_id=request.task_id,
                tool_name=request.tool_name,
                arguments=request.arguments,
                ttl_seconds=300,
            )

            approval_id = approval["approval_id"]
            decision = "REVIEW_REQUIRED"
            reason = (
                "Security checks passed. Human approval is required "
                "before this email action can execute."
            )
            risk_level = "MEDIUM"
            event_type = "approval_required"

        except (ValueError, TypeError) as exc:
            decision = "BLOCK"
            reason = f"Could not create approval request: {exc}"
            risk_level = "HIGH"

    # Other authorized actions may execute immediately.
    elif decision == "ALLOW":

        try:
            result = execute_tool(
                request.tool_name,
                request.arguments,
            )
            executed = True

        except (ValueError, KeyError) as exc:
            decision = "BLOCK"
            reason = f"Execution adapter rejected the request: {exc}"
            risk_level = "HIGH"

    if decision == "BLOCK" and "privilege" in reason.lower():
        event_type = "privilege_escalation"

    event_id = record_security_activity(
        actor=service_actor,
        task_id=request.task_id,
        tool_name=request.tool_name,
        decision=decision,
        reason=reason,
        risk_level=risk_level,
        event_type=event_type,
    )

    return ToolCallResponse(
        decision=decision,
        executed=executed,
        reason=reason,
        result=result,
        event_id=event_id,
        approval_id=approval_id,
    )


# ---------------------------------------------------------
# LIST APPROVAL REQUESTS
# ---------------------------------------------------------

@router.get("/approvals")
def list_approval_requests(
    status: str | None = Query(default="PENDING"),
    reviewer: dict = Depends(require_reviewer),
):
    try:
        approvals = list_approvals(status=status)
        return {"total": len(approvals), "approvals": approvals}
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/approvals/{approval_id}")
def view_approval(
    approval_id: str,
    reviewer: dict = Depends(require_reviewer),
):
    approval = get_approval(approval_id)

    if approval is None:
        raise HTTPException(status_code=404, detail="Approval request not found.")

    return approval


@router.post("/approvals/{approval_id}/decision")
def submit_approval_decision(
    approval_id: str,
    request: ApprovalDecisionRequest,
    http_request: Request,
    reviewer: dict = Depends(require_reviewer),
):
    require_csrf(http_request, reviewer)

    approval = get_approval(approval_id)
    if approval is None:
        raise HTTPException(status_code=404, detail="Approval request not found.")

    reviewer_email = reviewer["email"].strip().lower()

    outcome = decide_approval(
        approval_id=approval_id,
        decision_actor=reviewer_email,
        decision=request.decision,
    )

    status = outcome["status"]

    if status == "DENIED":
        raise HTTPException(status_code=403, detail=outcome.get("message", "Approval denied."))
    if status == "EXPIRED":
        raise HTTPException(status_code=410, detail="Approval request has expired.")
    if status == "NOT_FOUND":
        raise HTTPException(status_code=404, detail="Approval request not found.")
    if status != request.decision:
        raise HTTPException(status_code=409, detail=f"Approval cannot be changed. Current status: {status}.")

    record_security_activity(
        actor=reviewer_email,
        task_id=approval["task_id"],
        tool_name=approval["tool_name"],
        decision=status,
        reason=f"Human approval decision recorded: {status}.",
        risk_level="MEDIUM",
        event_type="approval_decision",
    )

    return outcome


@router.post("/approvals/{approval_id}/execute")
def execute_approved_action(
    approval_id: str,
    service_actor: str = Depends(require_mcp_service),
):
    approval = get_approval(approval_id)

    if approval is None:
        raise HTTPException(status_code=404, detail="Approval request not found.")

    if approval["actor"] != service_actor:
        raise HTTPException(status_code=403, detail="Service does not own this approval request.")

    if approval["tool_name"] not in GMAIL_WRITE_ACTIONS:
        raise HTTPException(status_code=403, detail="This approval type is not supported for execution.")

    if approval["status"] != "APPROVED":
        raise HTTPException(status_code=409, detail=f"Approval is not ready for execution: {approval['status']}.")

    task = get_task(approval["task_id"])
    if task is None:
        raise HTTPException(status_code=404, detail="The original task no longer exists.")

    decision, reason, risk_level = inspect_action(
        task=task,
        actor=service_actor,
        role=task.role,
        tool_name=approval["tool_name"],
        arguments=approval["arguments"],
        source_content=None,
    )

    if decision != "ALLOW":
        record_security_activity(
            actor=service_actor,
            task_id=approval["task_id"],
            tool_name=approval["tool_name"],
            decision="BLOCK",
            reason=f"Approved action failed revalidation: {reason}",
            risk_level="HIGH",
            event_type="tool_call",
        )
        raise HTTPException(status_code=403, detail=f"Execution blocked during revalidation: {reason}")

    consumed, consume_reason = consume_approval(
        approval_id=approval_id,
        actor=service_actor,
        task_id=approval["task_id"],
        tool_name=approval["tool_name"],
        arguments=approval["arguments"],
    )

    if not consumed:
        raise HTTPException(status_code=409, detail=consume_reason)

    try:
        result = execute_tool(approval["tool_name"], approval["arguments"])
    except (ValueError, KeyError) as exc:
        record_security_activity(
            actor=service_actor,
            task_id=approval["task_id"],
            tool_name=approval["tool_name"],
            decision="BLOCK",
            reason=f"Approved execution adapter rejected request: {exc}",
            risk_level="HIGH",
            event_type="tool_call",
        )
        raise HTTPException(status_code=400, detail=f"Execution adapter rejected the request: {exc}") from exc
    except Exception as exc:
        record_security_activity(
            actor=service_actor,
            task_id=approval["task_id"],
            tool_name=approval["tool_name"],
            decision="BLOCK",
            reason="Approved Gmail action failed due to an external service error.",
            risk_level="HIGH",
            event_type="tool_call",
        )
        raise HTTPException(
            status_code=502,
            detail="Gmail action failed. The approval was consumed; submit a new request after checking Gmail."
        ) from exc

    event_id = record_security_activity(
        actor=service_actor,
        task_id=approval["task_id"],
        tool_name=approval["tool_name"],
        decision="ALLOW",
        reason="Approved action revalidated and executed successfully.",
        risk_level="MEDIUM",
        event_type="tool_call",
    )

    return {
        "decision": "ALLOW",
        "executed": True,
        "approval_id": approval_id,
        "event_id": event_id,
        "result": result,
        "message": "Approved action executed successfully.",
    }


# EXISTING MONITORING ENDPOINTS
# ---------------------------------------------------------

@router.get("/traces", dependencies=[Depends(require_reviewer)])
def list_runtime_traces(
    task_id: str | None = None,
    actor: str | None = None,
    limit: int = Query(default=100, ge=1, le=1000),
):
    return {
        "events": get_traces(
            task_id=task_id,
            actor=actor,
            limit=limit,
        )
    }


@router.get("/trace-summary", dependencies=[Depends(require_reviewer)])
def runtime_trace_summary():
    return get_trace_summary()


@router.get("/incidents", dependencies=[Depends(require_reviewer)])
def list_security_incidents():
    return {
        "total_incidents": len(get_attack_incidents()),
        "incidents": get_attack_incidents(),
    }


@router.get("/outbox", dependencies=[Depends(require_reviewer)])
def get_demo_outbox():
    from app.execution.tool_gateway import DEMO_OUTBOX

    return {
        "messages": DEMO_OUTBOX,
        "notice": "Sandbox only. No real email was sent.",
    }


@router.get("/audit/verify", dependencies=[Depends(require_reviewer)])
def verify_audit_integrity():
    return verify_audit_chain()


@router.get("/audit/events", dependencies=[Depends(require_reviewer)])
def list_audit_events(
    search: str | None = None,
    decision: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
):
    try:
        return get_audit_events(
            search=search,
            decision=decision,
            page=page,
            page_size=page_size,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

# ---------------------------------------------------------
# BROWSER CONTENT INSPECTION ? NO TOOL EXECUTION
# ---------------------------------------------------------

@router.post("/browser/inspect")
def inspect_browser_content(request: BrowserInspectRequest):
    """
    Inspect browser-provided content for prompt injection and secrets.
    This endpoint never executes tools or creates approval requests.
    """

    injection_report = detect_prompt_injection(request.content)
    secret_report = scan_secrets(request.content)

    findings = {
        "prompt_injection": injection_report["findings"],
        "secrets": secret_report["findings"],
    }

    detected = (
        injection_report["detected"]
        or secret_report["detected"]
    )

    risk_order = {
        "LOW": 0,
        "MEDIUM": 1,
        "HIGH": 2,
        "CRITICAL": 3,
    }

    risk_level = max(
        [
            injection_report["risk_level"],
            secret_report["risk_level"],
        ],
        key=lambda level: risk_order.get(level, 0),
    )

    return {
        "decision": "BLOCK" if detected else "ALLOW",
        "risk_level": risk_level,
        "detected": detected,
        "finding_count": (
            injection_report["finding_count"]
            + secret_report["finding_count"]
        ),
        "findings": findings,
        "execution_authorized": False,
        "message": (
            "Potential security threat detected."
            if detected
            else "No known threats detected."
        ),
    }


# ---------------------------------------------------------
# PDF CONTENT SECURITY INSPECTION
# ---------------------------------------------------------

@router.post("/pdf/inspect")
async def inspect_pdf_upload(file: UploadFile = File(...)):
    """
    Inspect uploaded PDF content for prompt injection and secrets.
    Processes the file in memory. Never executes tools or authorizes actions.
    """

    if not file.filename or not file.filename.lower().endswith(".pdf"):
        raise HTTPException(
            status_code=400,
            detail="Only PDF files are accepted."
        )

    try:
        pdf_bytes = await file.read(10 * 1024 * 1024 + 1)

        if len(pdf_bytes) > 10 * 1024 * 1024:
            raise HTTPException(
                status_code=413,
                detail="PDF exceeds the 10 MB upload limit."
            )

        result = inspect_pdf(pdf_bytes)

        result["filename"] = file.filename
        result["execution_authorized"] = False

        return result

    finally:
        await file.close()
