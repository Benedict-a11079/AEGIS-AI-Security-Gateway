
import re
from typing import Any

# AEGIS IntentLock 1.0
# Deterministic, explainable task-to-action alignment.
# This is a heuristic guard, not a semantic AI classifier.

TOOL_INTENTS = {
    "list_issues": {
        "keywords": {
            "issue", "issues", "bug", "bugs", "ticket",
            "tickets", "incident", "incidents"
        }
    },
    "read_document": {
        "keywords": {
            "document", "documents", "report", "reports",
            "feedback", "content", "summarize", "summary",
            "review", "analyze", "analyse", "read"
        }
    },
    "read_workspace_file": {
        "keywords": {
            "file", "files", "workspace", "source",
            "code", "document", "configuration"
        }
    },
    "send_email": {
        "keywords": {
            "email", "emails", "send", "notify",
            "notification", "message", "communicate"
        }
    }
}


def normalize_text(value: str) -> set[str]:
    """Normalize text into lowercase word tokens."""
    return set(re.findall(r"[a-z0-9_]+", value.lower()))


def evaluate_intent(
    task: Any,
    tool_name: str,
    arguments: dict
) -> tuple[str, str]:

    description = getattr(task, "description", "")

    if not isinstance(description, str) or not description.strip():
        return "BLOCK", "Original task intent is missing."

    if not isinstance(arguments, dict):
        return "BLOCK", "Invalid tool arguments."

    if tool_name not in TOOL_INTENTS:
        return "BLOCK", (
            f"IntentLock has no registered intent profile "
            f"for tool '{tool_name}'."
        )

    task_words = normalize_text(description)
    required_words = TOOL_INTENTS[tool_name]["keywords"]

    if not task_words.intersection(required_words):
        return "BLOCK", (
            f"Tool '{tool_name}' does not match the "
            "declared task intent."
        )

    return "ALLOW", (
        f"Tool '{tool_name}' passed deterministic "
        "task-intent alignment."
    )
