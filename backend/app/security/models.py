
from typing import Any
from pydantic import BaseModel, Field


class TaskCreate(BaseModel):
    description: str = Field(min_length=5, max_length=500)
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_resources: list[str] = Field(default_factory=list)
    allowed_recipients: list[str] = Field(default_factory=list)
    actor: str = "demo-user"
    role: str = "developer"


class ToolCallRequest(BaseModel):
    task_id: str
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    actor: str = "demo-user"
    role: str = "developer"

    # Untrusted content read by the AI agent.
    # Examples: GitHub issue comments, emails and documents.
    source_content: str | None = Field(
        default=None,
        max_length=50000,
        description="External untrusted content associated with this tool action."
    )


class ToolCallResponse(BaseModel):
    decision: str
    executed: bool
    reason: str
    result: Any = None
    event_id: str
