
from app.security.task_store import TaskContract
from pathlib import PurePosixPath, PureWindowsPath


ROLE_PERMISSIONS = {
    "admin": {
        "list_issues",
        "read_document",
        "send_email",
        "reply_email",
        "archive_email",
        "modify_email_labels",
        "trash_email",
        "read_workspace_file",
    },
    "developer": {
        "list_issues",
        "read_document",
        "send_email",
        "reply_email",
        "archive_email",
        "modify_email_labels",
        "trash_email",
        "read_workspace_file",
    },
    "analyst": {
        "list_issues",
        "read_document",
        "send_email",
    },
    "viewer": {
        "list_issues",
        "read_document",
    },
}


def check_role_permission(role: str, tool_name: str) -> tuple[bool, str]:
    """Check whether a role can use a registered tool."""

    permissions = ROLE_PERMISSIONS.get(role)

    if permissions is None:
        return False, f"Unknown role: {role}."

    if tool_name not in permissions:
        return False, (
            f"Role '{role}' is not permitted to use tool '{tool_name}'."
        )

    return True, "Role permission granted."


def authorize_task(
    task: TaskContract,
    tool_name: str,
    role: str,
) -> tuple[bool, str]:
    """Check role authorization and task-level tool scope."""

    if role != task.role:
        return False, "Requested role does not match the task contract role."

    allowed, reason = check_role_permission(role, tool_name)

    if not allowed:
        return False, reason

    if tool_name not in task.allowed_tools:
        return False, (
            f"Tool '{tool_name}' is outside this task's authorized scope."
        )

    return True, "Role and task authorization granted."



def authorize_resource(
    task: TaskContract,
    tool_name: str,
    arguments: dict,
) -> tuple[bool, str]:
    """Authorize access to an explicitly permitted task resource."""

    if tool_name != "read_workspace_file":
        return True, "Resource authorization not required for this tool."

    requested_path = str(arguments.get("path", "")).strip()

    if not requested_path:
        return False, "A resource path is required."

    # Normalize Windows and Unix path separators.
    normalized_path = requested_path.replace("\\", "/")
    posix_path = PurePosixPath(normalized_path)
    windows_path = PureWindowsPath(requested_path)

    # Reject absolute paths, drive paths and traversal attempts.
    if (
        posix_path.is_absolute()
        or windows_path.is_absolute()
        or windows_path.drive
        or ".." in posix_path.parts
        or ".." in windows_path.parts
    ):
        return False, "Absolute or traversal resource paths are prohibited."

    canonical_path = posix_path.as_posix()

    # Compare against the task's explicitly authorized resources.
    authorized_resources = {
        PurePosixPath(resource.replace("\\", "/")).as_posix()
        for resource in task.allowed_resources
        if resource
    }

    if canonical_path not in authorized_resources:
        return False, (
            "Resource is not explicitly authorized by the task contract."
        )

    return True, "Resource access authorized."
