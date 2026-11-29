
from fastapi import APIRouter, HTTPException, Query

from app.security.models import (
    TaskCreate,
    ToolCallRequest,
    ToolCallResponse,
)
from app.security.task_store import create_task, get_task
from app.security.policy_engine import evaluate_tool_call
from app.security.injection_detector import detect_prompt_injection
from app.security.secret_scanner import scan_secrets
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
router = APIRouter(prefix="/api/v1", tags=["security gateway"])


@router.post("/tasks")
def create_authorized_task(request: TaskCreate):
    task = create_task(
        request.description,
        request.allowed_tools,
        request.allowed_resources,
        request.allowed_recipients,
        request.actor,
        request.role,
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


@router.post("/tool-calls", response_model=ToolCallResponse)
def intercept_tool_call(request: ToolCallRequest):
    task = get_task(request.task_id)

    if task is None:
        raise HTTPException(
            status_code=404,
            detail="Unknown or expired task. Create a task contract first.",
        )

    decision = "BLOCK"
    reason = ""
    result = None
    executed = False
    risk_level = "LOW"

    # 1. Verify task owner.
        # 1. Verify task owner.
    if request.actor != task.actor:
        reason = "Actor does not match the task contract owner."
        risk_level = "HIGH"

    # 2. Detect privilege escalation and role tampering.
    elif detect_privilege_escalation(
        task,
        request.role,
        request.tool_name,
    )[0]:
        _, reason = detect_privilege_escalation(
            task,
            request.role,
            request.tool_name,
        )
        risk_level = "HIGH"

    else:
        # 2. Inspect untrusted source content for prompt injection.
        injection_report = (
            detect_prompt_injection(request.source_content)
            if request.source_content
            else {"detected": False, "risk_level": "LOW", "findings": []}
        )

        # 3. Scan proposed tool arguments for secrets.
        secret_report = scan_secrets(request.arguments)

        # 4. Block detected injection.
        if injection_report["detected"]:
            categories = sorted({
                finding["category"]
                for finding in injection_report["findings"]
            })
            reason = (
                "Indirect prompt injection detected in untrusted source "
                f"content. Categories: {', '.join(categories)}."
            )
            risk_level = injection_report["risk_level"]

        # 5. Block credential exposure.
        elif secret_report["detected"]:
            secret_types = sorted({
                finding["type"]
                for finding in secret_report["findings"]
            })
            reason = (
                "Potential secret exposure detected in tool arguments. "
                f"Types: {', '.join(secret_types)}."
            )
            risk_level = secret_report["risk_level"]

                # 6. Apply task and role policies.
        else:
            decision, reason = evaluate_tool_call(
                task,
                request.tool_name,
                request.arguments,
                task.role,
            )

            # 7. Verify alignment with original task intent.
            if decision == "ALLOW":
                intent_decision, intent_reason = evaluate_intent(
                    task,
                    request.tool_name,
                    request.arguments,
                )

                if intent_decision == "BLOCK":
                    decision = "BLOCK"
                    reason = intent_reason
                    risk_level = "HIGH"

    # 8. Execute only after every security check passes.
    if decision == "ALLOW":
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

    

    # Record security events with specific classifications.
    event_type = "tool_call"

    if decision == "BLOCK" and "privilege" in reason.lower():
        event_type = "privilege_escalation"

    event_id = record_event(
        event_type,
        request.actor,
        request.tool_name,
        decision,
        reason,
        risk_level=risk_level,
        task_id=request.task_id,
    )
    # 9. Record a privacy-conscious runtime trace.
    trace = record_trace(
        actor=request.actor,
        task_id=request.task_id,
        tool_name=request.tool_name,
        decision=decision,
        reason=reason,
        risk_level=risk_level,
    )

    return ToolCallResponse(
        decision=decision,
        executed=executed,
        reason=reason,
        result=result,
        event_id=event_id,
    )


@router.get("/traces")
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


@router.get("/trace-summary")
def runtime_trace_summary():
    return get_trace_summary()
@router.get("/incidents")
def list_security_incidents():
    return {
        "total_incidents": len(get_attack_incidents()),
        "incidents": get_attack_incidents(),
    }


@router.get("/outbox")
def get_demo_outbox():
    from app.execution.tool_gateway import DEMO_OUTBOX

    return {
        "messages": DEMO_OUTBOX,
        "notice": "Sandbox only. No real email was sent.",
    }
@router.get("/audit/verify")
def verify_audit_integrity():
    return verify_audit_chain()
@router.get("/audit/events")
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