
from collections import defaultdict
from datetime import datetime, timezone
from threading import Lock
from typing import Any
import uuid

from app.database import get_connection
from app.security.threat_intelligence import analyze_incident


_TRACE_EVENTS: list[dict[str, Any]] = []
_TRACE_LOCK = Lock()

MAX_TRACE_EVENTS = 5000
SUSPICIOUS_RISK_LEVELS = {"HIGH", "CRITICAL"}


def record_trace(
    actor: str,
    task_id: str,
    tool_name: str,
    decision: str,
    reason: str,
    risk_level: str = "LOW",
) -> dict[str, Any]:

    event = {
        "trace_id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": actor,
        "task_id": task_id,
        "tool_name": tool_name,
        "decision": decision,
        "reason": reason,
        "risk_level": risk_level,
    }

    with _TRACE_LOCK:
        _TRACE_EVENTS.append(event)

        if len(_TRACE_EVENTS) > MAX_TRACE_EVENTS:
            del _TRACE_EVENTS[:-MAX_TRACE_EVENTS]

    return event.copy()


def get_traces(
    task_id: str | None = None,
    actor: str | None = None,
    limit: int = 100,
) -> list[dict[str, Any]]:

    limit = max(1, min(limit, 1000))

    with _TRACE_LOCK:
        events = [event.copy() for event in _TRACE_EVENTS]

    if task_id:
        events = [
            event for event in events
            if event["task_id"] == task_id
        ]

    if actor:
        events = [
            event for event in events
            if event["actor"] == actor
        ]

    return events[-limit:][::-1]


def get_trace_summary() -> dict[str, Any]:
    """Generate runtime activity statistics."""

    with _TRACE_LOCK:
        events = [event.copy() for event in _TRACE_EVENTS]

    decisions = defaultdict(int)
    risks = defaultdict(int)
    tools = defaultdict(int)

    for event in events:
        decisions[event["decision"]] += 1
        risks[event["risk_level"]] += 1
        tools[event["tool_name"]] += 1

    return {
        "total_events": len(events),
        "decisions": dict(decisions),
        "risk_levels": dict(risks),
        "tools": dict(tools),
    }


def get_attack_incidents() -> list[dict[str, Any]]:
    """
    Derive incidents from persistent HIGH and CRITICAL
    blocked audit events, grouped by task ID.
    """

    with get_connection() as connection:
        rows = connection.execute(
            """
            SELECT
                id,
                created_at,
                actor,
                task_id,
                action,
                decision,
                reason,
                risk_level
            FROM audit_events
            WHERE UPPER(decision) = 'BLOCK'
              AND UPPER(risk_level) IN ('HIGH', 'CRITICAL')
              AND task_id IS NOT NULL
            ORDER BY created_at ASC
            """
        ).fetchall()

    grouped_events = defaultdict(list)

    for row in rows:
        event = dict(row)

        grouped_events[event["task_id"]].append({
            "trace_id": event["id"],
            "timestamp": event["created_at"],
            "actor": event["actor"],
            "task_id": event["task_id"],
            "tool_name": event["action"],
            "decision": event["decision"],
            "reason": event["reason"],
            "risk_level": event["risk_level"],
        })

    incidents = []

    for task_id, incident_events in grouped_events.items():
        incident_events.sort(
            key=lambda event: event["timestamp"]
        )

        risk_level = (
            "CRITICAL"
            if any(
                event["risk_level"].upper() == "CRITICAL"
                for event in incident_events
            )
            else "HIGH"
        )

        first_event = incident_events[0]
        intelligence = analyze_incident(incident_events)

        incidents.append({
            "incident_id": str(
                uuid.uuid5(
                    uuid.NAMESPACE_URL,
                    f"aegis-incident:{task_id}",
                )
            ),
            "task_id": task_id,
            "actor": first_event["actor"],
            "risk_level": risk_level,
            "event_count": len(incident_events),
            "tools_involved": sorted({
                event["tool_name"]
                for event in incident_events
            }),
            "first_seen": incident_events[0]["timestamp"],
            "last_seen": incident_events[-1]["timestamp"],
            "events": incident_events,
            "status": "OPEN",
            "intelligence": intelligence,
        })

    incidents.sort(
        key=lambda incident: incident["last_seen"],
        reverse=True,
    )

    return incidents


def clear_traces() -> None:
    """Clear runtime traces for isolated tests or demo resets."""

    with _TRACE_LOCK:
        _TRACE_EVENTS.clear()
