import re

SECRET_PATTERNS = {
    "aws_access_key": (
        r"\bAKIA[0-9A-Z]{16}\b", "CRITICAL"
    ),
    "github_token": (
        r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", "CRITICAL"
    ),
    "generic_api_key": (
        r"\bsk-[A-Za-z0-9_-]{20,}\b", "HIGH"
    ),
    "stripe_secret_key": (
        r"\b(?:sk|rk)_(?:test|live)_[A-Za-z0-9_-]{12,}\b", "CRITICAL"
    ),
    "google_api_key": (
        r"\bAIza[0-9A-Za-z_-]{35}\b", "HIGH"
    ),
    "slack_token": (
        r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", "CRITICAL"
    ),
    "jwt_token": (
        r"\beyJ[A-Za-z0-9_-]{10,}\."
        r"[A-Za-z0-9_-]{10,}\."
        r"[A-Za-z0-9_-]{10,}\b", "HIGH"
    ),
    "bearer_token": (
        r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}", "HIGH"
    ),
    "private_key": (
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "CRITICAL"
    ),
    "password_assignment": (
        r"""(?i)\b(password|passwd|secret)\s*[:=]\s*"""
        r"""(?:['"][^'"\s]{6,}['"]|[^\s,;]{8,})""", "HIGH"
    ),
    "credential_assignment": (
        r"""(?i)\b(api_key|access_token|auth_token|"""
        r"""client_secret|secret_access_key)\s*[:=]\s*"""
        r"""(?:['"][^'"\s]{10,}['"]|[^\s,;]{10,})""", "HIGH"
    ),
    "database_connection_string": (
        r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)"
        r"://[^:\s/@]+:[^@\s/]+@[^/\s]+", "CRITICAL"
    ),
}

SENSITIVE_KEYS = {
    "api_key",
    "apikey",
    "access_token",
    "auth_token",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "secret_access_key",
    "private_key",
    "connection_string",
}


def _collect_strings(value, path="root"):
    items = []

    if isinstance(value, str):
        items.append((path, value))

    elif isinstance(value, dict):
        for key, item in value.items():
            key_name = str(key).lower()

            if (
                key_name in SENSITIVE_KEYS
                and isinstance(item, str)
                and item.strip()
            ):
                items.append((f"{path}.{key}", f"{key}={item}"))

            items.extend(
                _collect_strings(item, f"{path}.{key}")
            )

    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            items.extend(
                _collect_strings(item, f"{path}[{index}]")
            )

    return items


def scan_secrets(value) -> dict:
    findings = []

    for path, content in _collect_strings(value):
        for secret_type, (pattern, severity) in SECRET_PATTERNS.items():
            for _ in re.finditer(pattern, content):
                findings.append({
                    "type": secret_type,
                    "severity": severity,
                    "location": path,
                    "exposed_value": "[REDACTED]",
                })

    critical = any(
        item["severity"] == "CRITICAL"
        for item in findings
    )

    return {
        "detected": bool(findings),
        "risk_level": (
            "CRITICAL" if critical
            else "HIGH" if findings
            else "LOW"
        ),
        "finding_count": len(findings),
        "findings": findings,
        "message": (
            "Potential credential exposure detected."
            if findings
            else "No recognized secret patterns detected."
        ),
    }
