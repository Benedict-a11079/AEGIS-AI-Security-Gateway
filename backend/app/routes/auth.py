import re
import sqlite3
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from fastapi.responses import JSONResponse

from app.config import get_settings
from app.database import get_connection
from app.security.local_auth import (
    SESSION_COOKIE,
    create_session_token,
    hash_password,
    require_reviewer,
    require_csrf,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["authentication"])
settings = get_settings()
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128


class Credentials(BaseModel):
    email: str
    password: str


def normalize_email(email: str) -> str:
    normalized = email.strip().lower()
    if (
        len(normalized) > 254
        or not EMAIL_PATTERN.fullmatch(normalized)
    ):
        raise HTTPException(status_code=422, detail="Enter a valid email address.")
    return normalized


def make_reviewer(email: str) -> dict:
    return {
        "email": email,
        "name": email,
        "csrf_token": secrets.token_urlsafe(32),
    }


def set_session_cookie(response, reviewer: dict) -> None:
    response.set_cookie(
        key=SESSION_COOKIE,
        value=create_session_token(reviewer),
        max_age=settings.session_max_age_seconds,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
        path="/",
    )


@router.post("/register")
def register(credentials: Credentials):
    email = normalize_email(credentials.email)
    if not MIN_PASSWORD_LENGTH <= len(credentials.password) <= MAX_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Password must be between {MIN_PASSWORD_LENGTH} "
                f"and {MAX_PASSWORD_LENGTH} characters."
            ),
        )

    password_hash = hash_password(credentials.password)
    try:
        with get_connection() as connection:
            connection.execute(
                "INSERT INTO reviewer_accounts (email, password_hash) VALUES (?, ?)",
                (email, password_hash),
            )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists.",
        ) from exc

    reviewer = make_reviewer(email)
    response = JSONResponse({
        "authenticated": True,
        "reviewer": {"email": email, "name": email},
        "csrf_token": reviewer["csrf_token"],
    })
    set_session_cookie(response, reviewer)
    return response


@router.post("/login")
def login(credentials: Credentials):
    email = normalize_email(credentials.email)
    with get_connection() as connection:
        account = connection.execute(
            "SELECT password_hash FROM reviewer_accounts WHERE email = ?",
            (email,),
        ).fetchone()

    if (
        not account
        or len(credentials.password) > MAX_PASSWORD_LENGTH
        or not verify_password(credentials.password, account["password_hash"])
    ):
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    reviewer = make_reviewer(email)
    response = JSONResponse({
        "authenticated": True,
        "reviewer": {"email": email, "name": email},
        "csrf_token": reviewer["csrf_token"],
    })
    set_session_cookie(response, reviewer)
    return response


@router.get("/me")
def current_reviewer(reviewer: dict = Depends(require_reviewer)):
    return {
        "authenticated": True,
        "reviewer": {
            "email": reviewer["email"],
            "name": reviewer["name"],
        },
        "csrf_token": reviewer["csrf_token"],
    }


@router.post("/logout")
def logout(
    request: Request,
    reviewer: dict = Depends(require_reviewer),
):
    require_csrf(request, reviewer)

    response = JSONResponse({"authenticated": False})
    response.delete_cookie(
        key=SESSION_COOKIE,
        path="/",
    )
    return response
