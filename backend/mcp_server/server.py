import json
import os
import sys
from pathlib import Path
from urllib.request import urlopen
from urllib.error import URLError, HTTPError

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from mcp.server.fastmcp import FastMCP
from app.security.injection_detector import detect_prompt_injection
from app.security.secret_scanner import scan_secrets

mcp = FastMCP("KAVACH Guardrails")

MAX_CONTENT_LENGTH = 50000
DEFAULT_API_URL = "http://127.0.0.1:8000"
API_URL = os.getenv("KAVACH_API_URL", DEFAULT_API_URL).rstrip("/")


@mcp.resource("aegis://capabilities")
def aegis_capabilities() -> str:
    """Expose KAVACH Guardrails capabilities."""

    return json.dumps({
        "name": "KAVACH Guardrails",
        "legacy_name": "AEGIS",
        "version": "0.1.0",
        "capabilities": [
            "prompt_injection_detection",
            "secret_scanning",
            "gateway_health_monitoring"
        ],
        "execution_authority": False
    }, indent=2)


@mcp.tool()
def aegis_inspect_text(content: str) -> str:
    """KAVACH: Inspect untrusted text for prompt injection and secrets."""

    if not content or not content.strip():
        return json.dumps({"status": "INVALID_INPUT"})

    if len(content) > MAX_CONTENT_LENGTH:
        return json.dumps({"status": "REJECTED"})

    injection = detect_prompt_injection(content)
    secrets = scan_secrets({"content": content})

    detected = injection["detected"] or secrets["detected"]

    return json.dumps({
        "status": "REVIEW_REQUIRED" if detected else "NO_KNOWN_INDICATORS",
        "execution_authorized": False,
        "prompt_injection": injection,
        "secret_scan": secrets
    }, indent=2)


@mcp.tool()
def aegis_inspect_arguments(arguments_json: str) -> str:
    """KAVACH: Inspect proposed tool arguments for credential exposure."""

    if len(arguments_json) > MAX_CONTENT_LENGTH:
        return json.dumps({"status": "REJECTED"})

    try:
        arguments = json.loads(arguments_json)
    except json.JSONDecodeError:
        return json.dumps({"status": "INVALID_INPUT"})

    if not isinstance(arguments, dict):
        return json.dumps({"status": "INVALID_INPUT"})

    result = scan_secrets(arguments)

    return json.dumps({
        "status": "REVIEW_REQUIRED" if result["detected"] else "NO_KNOWN_INDICATORS",
        "execution_authorized": False,
        "secret_scan": result
    }, indent=2)


@mcp.tool()
def aegis_gateway_health() -> str:
    """KAVACH: Check the configured FastAPI gateway health."""

    try:
        with urlopen(f"{API_URL}/health", timeout=5) as response:
            data = json.loads(response.read().decode("utf-8"))

        return json.dumps({
            "status": "CONNECTED",
            "backend_url": API_URL,
            "gateway": data
        }, indent=2)

    except (URLError, HTTPError, TimeoutError, ValueError) as exc:
        return json.dumps({
            "status": "DISCONNECTED",
            "backend_url": API_URL,
            "message": str(exc)
        }, indent=2)


if __name__ == "__main__":
    mcp.run(transport="stdio")
