from app.security.approval_manager import (
    request_approval,
    get_approval,
    decide_approval,
    consume_approval,
    clear_approvals,
)


def setup_function():
    clear_approvals()


def create_request(ttl_seconds=300):
    return request_approval(
        actor="ai-agent",
        task_id="task-001",
        tool_name="send_email",
        arguments={
            "to": "manager@example.com",
            "subject": "Project update",
            "body": "Weekly report",
        },
        ttl_seconds=ttl_seconds,
    )


def approve_request(request):
    return decide_approval(
        request["approval_id"],
        decision_actor="human-admin",
        decision="APPROVED",
    )


def test_new_approval_starts_pending():
    request = create_request()

    assert request["status"] == "PENDING"


def test_pending_approval_cannot_be_consumed():
    request = create_request()

    allowed, reason = consume_approval(
        request["approval_id"],
        "ai-agent",
        "task-001",
        "send_email",
        {
            "to": "manager@example.com",
            "subject": "Project update",
            "body": "Weekly report",
        },
    )

    assert allowed is False
    assert "PENDING" in reason


def test_requester_cannot_approve_own_action():
    request = create_request()

    result = decide_approval(
        request["approval_id"],
        decision_actor="ai-agent",
        decision="APPROVED",
    )

    assert result["status"] == "DENIED"


def test_approved_action_can_be_consumed_once():
    request = create_request()
    approve_request(request)

    arguments = {
        "to": "manager@example.com",
        "subject": "Project update",
        "body": "Weekly report",
    }

    first = consume_approval(
        request["approval_id"],
        "ai-agent",
        "task-001",
        "send_email",
        arguments,
    )

    second = consume_approval(
        request["approval_id"],
        "ai-agent",
        "task-001",
        "send_email",
        arguments,
    )

    assert first[0] is True
    assert second[0] is False


def test_modified_arguments_are_rejected():
    request = create_request()
    approve_request(request)

    allowed, reason = consume_approval(
        request["approval_id"],
        "ai-agent",
        "task-001",
        "send_email",
        {
            "to": "attacker@example.com",
            "subject": "Project update",
            "body": "Weekly report",
        },
    )

    assert allowed is False
    assert "does not match" in reason


def test_expired_approval_cannot_be_used():
    request = create_request(ttl_seconds=1)

    # Simulate expiration without waiting.
    from app.security import approval_manager
    from datetime import datetime, timedelta, timezone

    approval_manager._APPROVALS[
        request["approval_id"]
    ]["expires_at"] = (
        datetime.now(timezone.utc) - timedelta(seconds=1)
    ).isoformat()

    result = decide_approval(
        request["approval_id"],
        decision_actor="human-admin",
        decision="APPROVED",
    )

    assert result["status"] == "EXPIRED"


def test_rejected_approval_cannot_be_consumed():
    request = create_request()

    decide_approval(
        request["approval_id"],
        decision_actor="human-admin",
        decision="REJECTED",
    )

    allowed, _ = consume_approval(
        request["approval_id"],
        "ai-agent",
        "task-001",
        "send_email",
        {
            "to": "manager@example.com",
            "subject": "Project update",
            "body": "Weekly report",
        },
    )

    assert allowed is False
