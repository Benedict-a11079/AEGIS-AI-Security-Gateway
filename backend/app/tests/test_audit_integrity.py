
import sqlite3
from contextlib import contextmanager

import pytest

from app.audit import logger


@pytest.fixture
def isolated_audit_db(tmp_path, monkeypatch):
    db_path = tmp_path / "test_audit.db"

    @contextmanager
    def temporary_connection():
        connection = sqlite3.connect(db_path)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    with temporary_connection() as connection:
        connection.execute("""
            CREATE TABLE audit_events (
                id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                decision TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                previous_hash TEXT,
                event_hash TEXT,
                risk_level TEXT,
                task_id TEXT
            )
        """)

    monkeypatch.setattr(logger, "get_connection", temporary_connection)

    return db_path


def test_audit_chain_is_valid(isolated_audit_db):
    logger.record_event(
        "tool_call",
        "test-user",
        "read_document",
        "ALLOW",
        "Authorized test event",
    )

    result = logger.verify_audit_chain()

    assert result["valid"] is True
    assert result["checked_events"] == 1
    assert result["failed_event_id"] is None


def test_audit_chain_detects_tampering(isolated_audit_db):
    event_id = logger.record_event(
        "tool_call",
        "test-user",
        "read_document",
        "ALLOW",
        "Original audit reason",
    )

    # Simulate unauthorized modification of a stored audit record.
    with sqlite3.connect(isolated_audit_db) as connection:
        connection.execute(
            "UPDATE audit_events SET reason = ? WHERE id = ?",
            ("Modified audit reason", event_id),
        )

    result = logger.verify_audit_chain()

    assert result["valid"] is False
    assert result["checked_events"] == 1
    assert result["failed_event_id"] == event_id
    assert result["reason"] == "Event hash verification failed."
