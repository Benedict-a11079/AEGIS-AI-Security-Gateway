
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

    # 3. Validate Gmail action arguments.
    gmail_tools = {
        "send_email",
        "reply_email",
        "archive_email",
        "modify_email_labels",
        "trash_email",
    }

    if tool_name in gmail_tools:
        message_id = str(arguments.get("message_id", "")).strip()

        if tool_name in {"reply_email", "archive_email", "modify_email_labels", "trash_email"}:
            if not message_id or len(message_id) > 256:
                return "BLOCK", "A valid Gmail message ID is required."

        if tool_name in {"send_email", "reply_email"}:
            recipient = str(arguments.get("to", "")).strip().lower()
            subject = str(arguments.get("subject", ""))
            body = str(arguments.get("body", ""))

            if not recipient or recipient not in {
                str(item).strip().lower() for item in task.allowed_recipients
            }:
                return "BLOCK", (
                    "Email recipient is not explicitly authorized for this task."
                )

            if len(recipient) > 254 or "@" not in recipient:
                return "BLOCK", "Invalid email recipient."

            if not body.strip() or len(body) > 50000:
                return "BLOCK", "Email body is empty or exceeds the size limit."

            if len(subject) > 998:
                return "BLOCK", "Email subject exceeds the size limit."

        if tool_name == "modify_email_labels":
            add_labels = arguments.get("add_labels", [])
            remove_labels = arguments.get("remove_labels", [])

            if not isinstance(add_labels, list) or not isinstance(remove_labels, list):
                return "BLOCK", "Labels must be supplied as lists."

            if len(add_labels) + len(remove_labels) > 20:
                return "BLOCK", "Too many label changes requested."

            if any(
                not isinstance(label, str)
                or not label.strip()
                or len(label) > 255
                for label in add_labels + remove_labels
            ):
                return "BLOCK", "Invalid Gmail label identifier."

            protected = {"INBOX", "SENT", "DRAFT", "TRASH", "SPAM"}
            if protected.intersection(remove_labels):
                return "BLOCK", "Protected system labels cannot be removed through this action."

    return "ALLOW", (
        "Tool call is within the task scope and RBAC permissions."
    )
