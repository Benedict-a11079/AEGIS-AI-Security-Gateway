
from fastapi import APIRouter, Depends
from app.security.local_auth import require_reviewer

from app.database import get_connection
from app.security.shadow_trace import (
    get_traces,
    get_attack_incidents,
)

router = APIRouter(
    prefix="/api/v1/dashboard",
    tags=["security dashboard"],
    dependencies=[Depends(require_reviewer)],
)


def get_persistent_audit_summary():
    """Get security statistics from persistent SQLite audit records."""

    with get_connection() as connection:
        row = connection.execute(
            """
            SELECT
                COUNT(*) AS total_events,

                SUM(
                    CASE WHEN UPPER(decision) = 'ALLOW'
                    THEN 1 ELSE 0 END
                ) AS allowed,

                SUM(
                    CASE WHEN UPPER(decision) = 'BLOCK'
                    THEN 1 ELSE 0 END
                ) AS blocked,

                SUM(
                    CASE WHEN UPPER(risk_level) = 'LOW'
                    THEN 1 ELSE 0 END
                ) AS low,

                SUM(
                    CASE WHEN UPPER(risk_level) = 'HIGH'
                    THEN 1 ELSE 0 END
                ) AS high,

                SUM(
                    CASE WHEN UPPER(risk_level) = 'CRITICAL'
                    THEN 1 ELSE 0 END
                ) AS critical,

                SUM(
                    CASE WHEN risk_level IS NULL
                    THEN 1 ELSE 0 END
                ) AS unclassified

            FROM audit_events
            """
        ).fetchone()

        tool_rows = connection.execute(
            """
            SELECT action, COUNT(*) AS count
            FROM audit_events
            GROUP BY action
            ORDER BY count DESC
            """
        ).fetchall()

    return {
        "total_events": row["total_events"] or 0,

        "decisions": {
            "ALLOW": row["allowed"] or 0,
            "BLOCK": row["blocked"] or 0,
        },

        "risk_levels": {
            "LOW": row["low"] or 0,
            "HIGH": row["high"] or 0,
            "CRITICAL": row["critical"] or 0,
        },

        "unclassified_events": row["unclassified"] or 0,

        "tools": {
            item["action"]: item["count"]
            for item in tool_rows
        },
    }


@router.get("/overview")
def dashboard_overview():
    """Return persistent dashboard statistics and runtime incidents."""

    audit_summary = get_persistent_audit_summary()
    incidents = get_attack_incidents()

    return {
        "security_activity": audit_summary,

        "total_incidents": len(incidents),

        "open_incidents": sum(
            1 for incident in incidents
            if incident["status"] == "OPEN"
        ),

        "critical_incidents": sum(
            1 for incident in incidents
            if incident["risk_level"] == "CRITICAL"
        ),
    }


@router.get("/activity")
def dashboard_activity(limit: int = 100):
    """Return recent runtime security activity."""

    limit = max(1, min(limit, 1000))

    return {
        "events": get_traces(limit=limit),
    }


@router.get("/incidents")
def dashboard_incidents():
    """Return incidents for dashboard investigation."""

    incidents = get_attack_incidents()

    return {
        "total_incidents": len(incidents),
        "incidents": incidents,
    }
