from base64 import urlsafe_b64encode
from email.message import EmailMessage
from email.utils import parseaddr

from app.integrations.gmail_auth import get_gmail_service


def _clean_text(value, field, maximum):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} is required.")
    if len(value) > maximum:
        raise ValueError(f"{field} exceeds the size limit.")
    return value.strip()


def _validate_address(value):
    value = _clean_text(value, "Recipient", 254)
    if "\r" in value or "\n" in value:
        raise ValueError("Invalid recipient.")
    if "," in value or ";" in value:
        raise ValueError("Only one recipient is permitted.")

    _, address = parseaddr(value)
    import re

    if not address or not re.fullmatch(
        r"[^@\s<>;,]+@[^@\s<>;,]+\.[^@\s<>;,]+",
        address,
    ):
        raise ValueError("Invalid recipient email address.")

    return address


def _send(service, message, thread_id=None):
    payload = {
        "userId": "me",
        "body": {"raw": urlsafe_b64encode(message.as_bytes()).decode("ascii")}
    }
    if thread_id:
        payload["body"]["threadId"] = thread_id

    result = service.users().messages().send(**payload).execute()
    return {
        "status": "sent",
        "message_id": result.get("id"),
        "thread_id": result.get("threadId"),
    }


def send_email(arguments):
    recipient = _validate_address(arguments.get("to"))
    subject = _clean_text(arguments.get("subject", ""), "Subject", 998)
    body = _clean_text(arguments.get("body", ""), "Body", 50000)

    message = EmailMessage()
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)

    return _send(get_gmail_service(), message)


def reply_email(arguments):
    message_id = _clean_text(arguments.get("message_id", ""), "Message ID", 256)
    requested_to = _validate_address(arguments.get("to"))
    body = _clean_text(arguments.get("body", ""), "Body", 50000)

    service = get_gmail_service()
    original = service.users().messages().get(
        userId="me",
        id=message_id,
        format="metadata",
        metadataHeaders=["From", "Subject", "Message-ID", "References"],
    ).execute()

    headers = {
        item["name"].lower(): item["value"]
        for item in original.get("payload", {}).get("headers", [])
    }

    _, original_sender = parseaddr(headers.get("from", ""))
    if not original_sender or original_sender.lower() != requested_to.lower():
        raise ValueError("Reply recipient does not match the original sender.")

    subject = headers.get("subject", "")
    if not subject.lower().startswith("re:"):
        subject = f"Re: {subject}"

    message = EmailMessage()
    message["To"] = original_sender
    message["Subject"] = subject
    if headers.get("message-id"):
        message["In-Reply-To"] = headers["message-id"]
        references = headers.get("references", "")
        message["References"] = (references + " " + headers["message-id"]).strip()

    message.set_content(body)

    return _send(service, message, original.get("threadId"))


def archive_email(arguments):
    message_id = _clean_text(arguments.get("message_id", ""), "Message ID", 256)
    service = get_gmail_service()
    service.users().messages().modify(
        userId="me",
        id=message_id,
        body={"removeLabelIds": ["INBOX"]},
    ).execute()
    return {"status": "archived", "message_id": message_id}


def modify_email_labels(arguments):
    message_id = _clean_text(arguments.get("message_id", ""), "Message ID", 256)
    add_names = arguments.get("add_labels", [])
    remove_names = arguments.get("remove_labels", [])

    if not isinstance(add_names, list) or not isinstance(remove_names, list):
        raise ValueError("Labels must be lists.")

    if len(add_names) + len(remove_names) > 20:
        raise ValueError("Too many label changes.")

    service = get_gmail_service()
    labels = service.users().labels().list(userId="me").execute().get("labels", [])
    name_to_id = {item["name"]: item["id"] for item in labels}
    name_to_id.update({item["id"]: item["id"] for item in labels})

    def resolve(names):
        resolved = []
        for name in names:
            if not isinstance(name, str) or not name.strip():
                raise ValueError("Invalid label name.")
            label_id = name_to_id.get(name.strip())
            if not label_id:
                raise ValueError(f"Unknown Gmail label: {name}")
            resolved.append(label_id)
        return resolved

    add_ids = resolve(add_names)
    remove_ids = resolve(remove_names)

    protected = {"INBOX", "SENT", "DRAFT", "TRASH", "SPAM"}
    if protected.intersection(remove_ids):
        raise ValueError("Protected system labels cannot be removed.")

    service.users().messages().modify(
        userId="me",
        id=message_id,
        body={"addLabelIds": add_ids, "removeLabelIds": remove_ids},
    ).execute()

    return {
        "status": "labels_updated",
        "message_id": message_id,
        "added": add_ids,
        "removed": remove_ids,
    }


def trash_email(arguments):
    message_id = _clean_text(arguments.get("message_id", ""), "Message ID", 256)
    service = get_gmail_service()
    service.users().messages().trash(
        userId="me",
        id=message_id,
    ).execute()
    return {"status": "trashed", "message_id": message_id}


def execute_gmail_action(tool_name, arguments):
    actions = {
        "send_email": send_email,
        "reply_email": reply_email,
        "archive_email": archive_email,
        "modify_email_labels": modify_email_labels,
        "trash_email": trash_email,
    }
    action = actions.get(tool_name)
    if action is None:
        raise ValueError(f"Unsupported Gmail action: {tool_name}")
    return action(arguments)
