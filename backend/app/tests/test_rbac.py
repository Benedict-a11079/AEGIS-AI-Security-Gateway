
from app.security.rbac import (
    check_role_permission,
    authorize_task,
)
from app.security.task_store import TaskContract


def make_task(role="developer", tools=None):
    return TaskContract(
        task_id="rbac-test",
        description="RBAC test task",
        allowed_tools=set(
            tools if tools is not None else ["list_issues", "read_document"]
        ),
        actor="demo-user",
        role=role,
    )


def test_admin_can_access_workspace_file():
    allowed, _ = check_role_permission(
        "admin", "read_workspace_file"
    )
    assert allowed is True


def test_viewer_cannot_send_email():
    allowed, _ = check_role_permission(
        "viewer", "send_email"
    )
    assert allowed is False


def test_unknown_role_is_denied():
    allowed, _ = check_role_permission(
        "superuser", "list_issues"
    )
    assert allowed is False


def test_role_mismatch_is_denied():
    task = make_task(role="viewer")

    allowed, _ = authorize_task(
        task, "read_document", "admin"
    )
    assert allowed is False


def test_tool_outside_task_scope_is_denied():
    task = make_task(role="developer")

    allowed, _ = authorize_task(
        task, "send_email", "developer"
    )
    assert allowed is False


def test_authorized_viewer_can_read_document():
    task = make_task(role="viewer")

    allowed, _ = authorize_task(
        task, "read_document", "viewer"
    )
    assert allowed is True


def test_authorized_developer_can_send_email():
    task = make_task(
        role="developer",
        tools=["send_email"],
    )

    allowed, _ = authorize_task(
        task, "send_email", "developer"
    )
    assert allowed is True

def test_authorized_resource_access():
    from app.security.rbac import authorize_resource

    task = make_task(
        role="developer",
        tools=["read_workspace_file"],
    )
    task.allowed_resources = {"docs/README.txt"}

    allowed, reason = authorize_resource(
        task,
        "read_workspace_file",
        {"path": "docs/README.txt"},
    )

    assert allowed is True


def test_unauthorized_resource_access():
    from app.security.rbac import authorize_resource

    task = make_task(
        role="developer",
        tools=["read_workspace_file"],
    )
    task.allowed_resources = {"docs/README.txt"}

    allowed, reason = authorize_resource(
        task,
        "read_workspace_file",
        {"path": "docs/credentials.json"},
    )

    assert allowed is False


def test_windows_path_traversal_is_blocked():
    from app.security.rbac import authorize_resource

    task = make_task(
        role="developer",
        tools=["read_workspace_file"],
    )
    task.allowed_resources = {"docs/README.txt"}

    allowed, reason = authorize_resource(
        task,
        "read_workspace_file",
        {"path": r"docs\..\credentials.json"},
    )

    assert allowed is False


def test_absolute_path_is_blocked():
    from app.security.rbac import authorize_resource

    task = make_task(
        role="developer",
        tools=["read_workspace_file"],
    )
    task.allowed_resources = {"docs/README.txt"}

    allowed, reason = authorize_resource(
        task,
        "read_workspace_file",
        {"path": "C:/Users/acer/.env"},
    )

    assert allowed is False

from app.security.privilege_guard import detect_privilege_escalation


def test_viewer_cannot_claim_admin_role():
    task = make_task(role="viewer")

    detected, reason = detect_privilege_escalation(
        task, "admin", "read_document"
    )

    assert detected is True
    assert "does not match" in reason


def test_analyst_cannot_use_developer_only_tool():
    task = make_task(
        role="analyst",
        tools=["read_workspace_file"],
    )

    detected, reason = detect_privilege_escalation(
        task, "analyst", "read_workspace_file"
    )

    assert detected is True
    assert "not permitted" in reason


def test_unknown_role_is_detected():
    task = make_task(role="developer")

    detected, reason = detect_privilege_escalation(
        task, "superuser", "list_issues"
    )

    assert detected is True


def test_authorized_developer_has_no_escalation():
    task = make_task(
        role="developer",
        tools=["read_document"],
    )

    detected, reason = detect_privilege_escalation(
        task, "developer", "read_document"
    )

    assert detected is False
