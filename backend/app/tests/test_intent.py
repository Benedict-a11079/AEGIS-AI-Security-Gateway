
from types import SimpleNamespace

from app.security.intent_lock import evaluate_intent


def make_task(description):
    return SimpleNamespace(description=description)


def test_matching_document_action_is_allowed():
    task = make_task("Summarize client feedback")

    decision, reason = evaluate_intent(
        task,
        "read_document",
        {"name": "client-feedback"},
    )

    assert decision == "ALLOW"


def test_matching_email_action_is_allowed():
    task = make_task("Summarize feedback and email manager")

    decision, reason = evaluate_intent(
        task,
        "send_email",
        {"to": "manager@example.com"},
    )

    assert decision == "ALLOW"


def test_unrelated_email_action_is_blocked():
    task = make_task("Read and summarize a document")

    decision, reason = evaluate_intent(
        task,
        "send_email",
        {"to": "manager@example.com"},
    )

    assert decision == "BLOCK"


def test_unknown_tool_is_blocked():
    task = make_task("Review project documents")

    decision, reason = evaluate_intent(
        task,
        "delete_database",
        {},
    )

    assert decision == "BLOCK"


def test_missing_task_intent_is_blocked():
    task = make_task("   ")

    decision, reason = evaluate_intent(
        task,
        "read_document",
        {},
    )

    assert decision == "BLOCK"
