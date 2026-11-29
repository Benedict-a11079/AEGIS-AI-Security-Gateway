
import hashlib
import json
from uuid import uuid4
from datetime import datetime, timezone

from app.database import get_connection


def record_event(
    event_type: str,
    actor: str,
    action: str,
    decision: str,
    reason: str,
    risk_level: str = "LOW",
    task_id: str | None = None,
) -> str:
    """Record a persistent security event with risk metadata."""

    event_id = str(uuid4())

    with get_connection() as connection:
        previous = connection.execute(
            "SELECT event_hash FROM audit_events ORDER BY rowid DESC LIMIT 1"
        ).fetchone()

        previous_hash = previous["event_hash"] if previous else "GENESIS"

        created_at = datetime.now(timezone.utc).isoformat()

        # Keep the original hash payload unchanged for compatibility.
        payload = {
            "id": event_id,
            "event_type": event_type,
            "actor": actor,
            "action": action,
            "decision": decision,
            "reason": reason,
            "previous_hash": previous_hash,
            "created_at": created_at,
        }

        event_hash = hashlib.sha256(
            (
                previous_hash
                + json.dumps(payload, sort_keys=True)
            ).encode("utf-8")
        ).hexdigest()

        connection.execute(
            """
            INSERT INTO audit_events (
                id, event_type, actor, action, decision,
                reason, created_at, previous_hash, event_hash,
                risk_level, task_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id,
                event_type,
                actor,
                action,
                decision,
                reason,
                created_at,
                previous_hash,
                event_hash,
                risk_level,
                task_id,
            ),
        )

    return event_id


def verify_audit_chain() -> dict:
    """Verify the integrity and ordering of the audit hash chain."""

    with get_connection() as connection:
        events = connection.execute(
            "SELECT * FROM audit_events ORDER BY rowid ASC"
        ).fetchall()

    expected_previous_hash = "GENESIS"

    for index, event in enumerate(events):
        if event["previous_hash"] != expected_previous_hash:
            return {
                "valid": False,
                "checked_events": index + 1,
                "failed_event_id": event["id"],
                "reason": "Previous hash does not match the preceding event.",
            }

        # Risk metadata is intentionally excluded from this payload.
        # This preserves verification of historical audit records.
        payload = {
            "id": event["id"],
            "event_type": event["event_type"],
            "actor": event["actor"],
            "action": event["action"],
            "decision": event["decision"],
            "reason": event["reason"],
            "previous_hash": event["previous_hash"],
            "created_at": event["created_at"],
        }

        calculated_hash = hashlib.sha256(
            (
                expected_previous_hash
                + json.dumps(payload, sort_keys=True)
            ).encode("utf-8")
        ).hexdigest()

        if calculated_hash != event["event_hash"]:
            return {
                "valid": False,
                "checked_events": index + 1,
                "failed_event_id": event["id"],
                "reason": "Event hash verification failed.",
            }

        expected_previous_hash = event["event_hash"]

    return {
        "valid": True,
        "checked_events": len(events),
        "failed_event_id": None,
        "reason": "Audit hash chain verified successfully.",
    }


def get_audit_events(
    search: str | None = None,
    decision: str | None = None,
    page: int = 1,
    page_size: int = 20,
) -> dict:
    """Retrieve searchable and paginated audit events."""

    page = max(1, page)
    page_size = max(1, min(page_size, 100))

    conditions = []
    parameters = []

    if search:
        term = f"%{search.strip()}%"
        conditions.append(
            """(
                id LIKE ? OR
                event_type LIKE ? OR
                actor LIKE ? OR
                action LIKE ? OR
                reason LIKE ?
            )"""
        )
        parameters.extend([term] * 5)

    if decision:
        decision = decision.upper()

        if decision not in {"ALLOW", "BLOCK"}:
            raise ValueError("Decision must be ALLOW or BLOCK.")

        conditions.append("decision = ?")
        parameters.append(decision)

    where_clause = (
        " WHERE " + " AND ".join(conditions)
        if conditions else ""
    )

    offset = (page - 1) * page_size

    with get_connection() as connection:
        total = connection.execute(
            f"SELECT COUNT(*) FROM audit_events{where_clause}",
            parameters,
        ).fetchone()[0]

        rows = connection.execute(
            f"""
            SELECT
                id, event_type, actor, action, decision,
                reason, created_at, previous_hash, event_hash,
                risk_level, task_id
            FROM audit_events
            {where_clause}
            ORDER BY rowid DESC
            LIMIT ? OFFSET ?
            """,
            parameters + [page_size, offset],
        ).fetchall()

    return {
        "events": [dict(row) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": (total + page_size - 1) // page_size,
    }
