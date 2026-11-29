from dataclasses import dataclass, field
from uuid import uuid4


@dataclass
class TaskContract:
    task_id: str
    description: str
    allowed_tools: set[str] = field(default_factory=set)
    allowed_resources: set[str] = field(default_factory=set)
    allowed_recipients: set[str] = field(default_factory=set)
    actor: str = "demo-user"
    role: str = "developer"


_TASKS: dict[str, TaskContract] = {}


def create_task(description: str, allowed_tools: list[str],
                allowed_resources: list[str], allowed_recipients: list[str],
                actor: str, role: str) -> TaskContract:
    task = TaskContract(
        task_id=str(uuid4()),
        description=description,
        allowed_tools=set(allowed_tools),
        allowed_resources=set(allowed_resources),
        allowed_recipients={x.lower() for x in allowed_recipients},
        actor=actor,
        role=role,
    )
    _TASKS[task.task_id] = task
    return task


def get_task(task_id: str) -> TaskContract | None:
    return _TASKS.get(task_id)


def clear_tasks() -> None:
    _TASKS.clear()
