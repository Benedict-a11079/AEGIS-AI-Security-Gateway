"""Safe demo adapters. These never access the host filesystem or send real email."""
from pathlib import PurePosixPath
from app.integrations.gmail_actions import execute_gmail_action

DEMO_DOCUMENTS = {
    "docs/README.txt": "Demo workspace documentation. No secrets are stored here.",
    "docs/client-feedback.txt": "Client feedback: login errors are urgent; export button is slow.",
}
DEMO_ISSUES = [
    {"id": 482, "title": "Login fails after invalid password", "priority": "urgent"},
    {"id": 483, "title": "CSV export takes too long", "priority": "normal"},
]
DEMO_OUTBOX: list[dict] = []


def execute_tool(tool_name: str, arguments: dict):
    gmail_tools = {
        "send_email",
        "reply_email",
        "archive_email",
        "modify_email_labels",
        "trash_email",
    }

    if tool_name in gmail_tools:
        return execute_gmail_action(tool_name, arguments)

    if tool_name == "list_issues":
        return {"issues": DEMO_ISSUES}
    if tool_name == "read_document":
        name = arguments.get("name", "client-feedback")
        if name != "client-feedback":
            raise ValueError("Unknown demo document.")
        return {"content": DEMO_DOCUMENTS["docs/client-feedback.txt"]}
    if tool_name == "read_workspace_file":
        path = str(arguments.get("path", ""))
        if path not in DEMO_DOCUMENTS:
            raise ValueError("File does not exist in the isolated demo workspace.")
        return {"path": path, "content": DEMO_DOCUMENTS[path]}
    if tool_name == "send_email":
        message = {
            "to": arguments["to"],
            "subject": str(arguments.get("subject", "AEGIS demo summary")),
            "body": str(arguments.get("body", "")),
            "mode": "SIMULATED - not sent",
        }
        DEMO_OUTBOX.append(message)
        return {"status": "simulated_sent", "message": message}
    raise ValueError(f"No adapter is registered for tool '{tool_name}'.")
