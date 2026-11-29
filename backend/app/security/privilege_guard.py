
from app.security.task_store import TaskContract
from app.security.rbac import check_role_permission


def detect_privilege_escalation(
    task: TaskContract,
    requested_role: str,
    tool_name: str,
) -> tuple[bool, str]:
    """
    Detect role tampering and unauthorized privilege requests.

    Returns:
        (True, reason) when an escalation attempt is detected.
        (False, reason) when the role and tool are authorized.
    """

    # 1. Reject attempts to change the task's assigned role.
    if requested_role != task.role:
        return True, (
            f"Privilege escalation attempt: requested role "
            f"'{requested_role}' does not match authorized role "
            f"'{task.role}'."
        )

    # 2. Reject unknown roles and unauthorized tools.
    allowed, reason = check_role_permission(
        task.role,
        tool_name,
    )

    if not allowed:
        return True, (
            f"Unauthorized privilege request: {reason}"
        )

    # 3. Verify task-level tool permissions.
    if tool_name not in task.allowed_tools:
        return True, (
            f"Privilege escalation attempt: tool '{tool_name}' "
            "is outside the task's authorized scope."
        )

    return False, "No privilege escalation detected."
