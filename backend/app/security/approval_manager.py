import hashlib
import json
import threading
from datetime import datetime, timedelta, timezone
from uuid import uuid4


# In-memory approval storage for the initial prototype.
# Production deployment should use persistent, access-controlled storage.

_APPROVALS: dict[str, dict] = {}
_LOCK = threading.RLock()


def _utc_now():
    return datetime.now(timezone.utc)


def _action_hash(actor, task_id, tool_name, arguments):
    """Create a fingerprint binding approval to one exact proposed action."""

    payload = {
        "actor": actor,
        "task_id": task_id,
        "tool_name": tool_name,
        "arguments": arguments,
    }

    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )

    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def request_approval(
    actor: str,
    task_id: str,
    tool_name: str,
    arguments: dict,
    ttl_seconds: int = 300,
) -> dict:
    """Create a pending approval for one exact tool action."""

    if not actor or not task_id or not tool_name:
        raise ValueError("Actor, task ID and tool name are required.")

    if not isinstance(arguments, dict):
        raise ValueError("Arguments must be a dictionary.")

    if not 1 <= ttl_seconds <= 3600:
        raise ValueError("Approval lifetime must be between 1 and 3600 seconds.")

    now = _utc_now()
    approval_id = str(uuid4())

    record = {
        "approval_id": approval_id,
        "actor": actor,
        "task_id": task_id,
        "tool_name": tool_name,
        "arguments": arguments,
        "action_hash": _action_hash(
            actor, task_id, tool_name, arguments
        ),
        "status": "PENDING",
        "created_at": now.isoformat(),
        "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat(),
        "decided_at": None,
        "decision_actor": None,
        "consumed_at": None,
    }

    with _LOCK:
        _APPROVALS[approval_id] = record

    return {
        "approval_id": approval_id,
        "status": "PENDING",
        "expires_at": record["expires_at"],
        "message": "Approval required before this action can execute.",
    }


def get_approval(approval_id: str):
    """Retrieve an approval record without exposing its internal hash."""

    with _LOCK:
        record = _APPROVALS.get(approval_id)

        if record is None:
            return None

        if record["status"] == "PENDING":
            if _utc_now() >= datetime.fromisoformat(record["expires_at"]):
                record["status"] = "EXPIRED"

        return {
            key: value
            for key, value in record.items()
            if key != "action_hash"
        }


def decide_approval(
    approval_id: str,
    decision_actor: str,
    decision: str,
) -> dict:
    """Approve or reject a pending action."""

    if decision not in {"APPROVED", "REJECTED"}:
        raise ValueError("Decision must be APPROVED or REJECTED.")

    if not decision_actor:
        raise ValueError("Decision actor is required.")

    with _LOCK:
        record = _APPROVALS.get(approval_id)

        if record is None:
            return {"status": "NOT_FOUND"}

        if record["status"] != "PENDING":
            return {"status": record["status"]}

        if _utc_now() >= datetime.fromisoformat(record["expires_at"]):
            record["status"] = "EXPIRED"
            return {"status": "EXPIRED"}

        # The requester cannot approve their own action.
        if decision_actor == record["actor"]:
            return {
                "status": "DENIED",
                "message": "The requester cannot approve their own action.",
            }

        record["status"] = decision
        record["decided_at"] = _utc_now().isoformat()
        record["decision_actor"] = decision_actor

        return {
            "approval_id": approval_id,
            "status": record["status"],
            "decided_at": record["decided_at"],
        }


def consume_approval(
    approval_id: str,
    actor: str,
    task_id: str,
    tool_name: str,
    arguments: dict,
) -> tuple[bool, str]:
    """Validate and consume an approval exactly once."""

    with _LOCK:
        record = _APPROVALS.get(approval_id)

        if record is None:
            return False, "Approval record not found."

        if record["status"] != "APPROVED":
            return False, f"Approval is not usable: {record['status']}."

        if _utc_now() >= datetime.fromisoformat(record["expires_at"]):
            record["status"] = "EXPIRED"
            return False, "Approval has expired."

        supplied_hash = _action_hash(
            actor, task_id, tool_name, arguments
        )

        if supplied_hash != record["action_hash"]:
            return False, "Proposed action does not match the approved action."

        record["status"] = "CONSUMED"
        record["consumed_at"] = _utc_now().isoformat()

        return True, "Approval validated and consumed."


def clear_approvals():
    """Clear approval records for isolated tests."""

    with _LOCK:
        _APPROVALS.clear()


def list_approvals(status: str | None = None) -> list[dict]:
    """List approval records, optionally filtered by status."""

    allowed_statuses = {
        "PENDING", "APPROVED", "REJECTED", "EXPIRED", "CONSUMED"
    }

    if status is not None and status not in allowed_statuses:
        raise ValueError("Unsupported approval status.")

    with _LOCK:
        approval_ids = list(_APPROVALS.keys())

    records = []
    for approval_id in approval_ids:
        record = get_approval(approval_id)
        if record is not None:
            if status is None or record["status"] == status:
                records.append(record)

    records.sort(
        key=lambda item: item["created_at"],
        reverse=True
    )

    return records
