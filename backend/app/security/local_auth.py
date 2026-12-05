import hashlib
import hmac
import secrets

from fastapi import HTTPException, Request
from itsdangerous import BadSignature, URLSafeTimedSerializer

from app.config import get_settings


settings = get_settings()
SESSION_COOKIE = settings.session_cookie_name
PASSWORD_HASH_ITERATIONS = 600_000
serializer = URLSafeTimedSerializer(
    settings.session_secret or secrets.token_urlsafe(32),
    salt="aegis-reviewer-session",
)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PASSWORD_HASH_ITERATIONS,
    )
    return (
        f"pbkdf2_sha256${PASSWORD_HASH_ITERATIONS}"
        f"${salt.hex()}${password_hash.hex()}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, iterations, salt_hex, expected_hash = stored_hash.split("$")
        if (
            algorithm != "pbkdf2_sha256"
            or int(iterations) != PASSWORD_HASH_ITERATIONS
            or len(expected_hash) != 64
        ):
            return False
        salt = bytes.fromhex(salt_hex)
        if len(salt) != 16:
            return False
        actual_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            PASSWORD_HASH_ITERATIONS,
        ).hex()
    except (ValueError, TypeError):
        return False

    return hmac.compare_digest(actual_hash, expected_hash)


def create_session_token(reviewer: dict) -> str:
    return serializer.dumps(reviewer)


def get_reviewer_from_token(token: str | None) -> dict:
    if not token:
        raise HTTPException(status_code=401, detail="Reviewer login required.")

    try:
        return serializer.loads(
            token,
            max_age=settings.session_max_age_seconds,
        )
    except BadSignature as exc:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired reviewer session.",
        ) from exc


def require_reviewer(request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE)
    return get_reviewer_from_token(token)


def require_csrf(request: Request, reviewer: dict) -> None:
    supplied = request.headers.get("X-Kavach-CSRF", "")
    expected = reviewer.get("csrf_token", "")

    if (
        not supplied
        or not expected
        or not secrets.compare_digest(supplied, expected)
    ):
        raise HTTPException(status_code=403, detail="CSRF validation failed.")
