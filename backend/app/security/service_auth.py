import secrets

from fastapi import Header, HTTPException
from app.config import get_settings


def require_mcp_service(
    x_aegis_key: str | None = Header(default=None, alias="X-Aegis-Key"),
) -> str:
    settings = get_settings()
    configured_key = settings.mcp_api_key

    if not configured_key:
        raise HTTPException(
            status_code=503,
            detail="MCP service authentication is not configured.",
        )

    if not x_aegis_key or not secrets.compare_digest(
        x_aegis_key,
        configured_key,
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing MCP service API key.",
        )

    return settings.mcp_service_actor
