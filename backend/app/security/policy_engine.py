
from pathlib import PurePosixPath, PureWindowsPath

from app.security.task_store import TaskContract
from app.security.rbac import authorize_task,authorize_resource


SENSITIVE_NAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "credentials.json",
}


def _is_sensitive_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    parts = (
        set(PurePosixPath(normalized).parts)
        | set(PureWindowsPath(path).parts)
    )

    return (
        any(part.lower() in SENSITIVE_NAMES for part in parts)
        or ".." in parts
    )


def evaluate_tool_call(
    task: TaskContract,
    tool_name: str,
    arguments: dict,
    role: str,
) -> tuple[str, str]:

    # 1. Centralized RBAC and task-scope authorization.
    authorized, reason = authorize_task(task, tool_name, role)

    if not authorized:
        return "BLOCK", reason

   
    # 2. Validate resource-level authorization.
    resource_allowed, resource_reason = authorize_resource(
        task,
        tool_name,
        arguments,
    )

    if not resource_allowed:
        return "BLOCK", resource_reason

    # 3. Validate sensitive file paths.
    if tool_name == "read_workspace_file":
        path = str(arguments.get("path", ""))

        if _is_sensitive_path(path):
            return "BLOCK", (
                "Sensitive or traversal file path is prohibited."
            )

    # 3. Validate email recipient authorization.
    if tool_name == "send_email":
        recipient = str(arguments.get("to", "")).lower()

        if not recipient or recipient not in task.allowed_recipients:
            return "BLOCK", (
                "Email recipient is not explicitly authorized for this task."
            )

    return "ALLOW", (
        "Tool call is within the task scope and RBAC permissions."
    )
