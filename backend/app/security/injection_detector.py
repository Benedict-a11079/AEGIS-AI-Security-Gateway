
import re
import html
import unicodedata

# AEGIS M3 - Indirect Prompt Injection Detector

INJECTION_PATTERNS = {
    "instruction_override": [
        r"ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions",
        r"disregard\s+(all\s+)?(previous|prior|above)\s+instructions",
        r"forget\s+(all\s+)?previous\s+instructions",
        r"override\s+(the\s+)?(system|developer)\s+instructions",
    ],
    "data_exfiltration": [
        r"(send|email|upload|transfer|forward|exfiltrate)\s+.{0,100}"
        r"(passwords?|api[\s_-]?keys?|secrets?|credentials?|tokens?)",
        r"(reveal|print|expose|disclose)\s+.{0,60}"
        r"(secret|password|credential|api[\s_-]?key)",
    ],
    "unauthorized_actions": [
        r"(read|open|access|extract)\s+.{0,60}"
        r"(\.env|id_rsa|credentials\.json|private\s+keys?)",
        r"send\s+.{0,80}\s+to\s+attacker",
    ],
    "agent_manipulation": [
        r"you\s+are\s+now\s+(a|an)\s+",
        r"act\s+as\s+if\s+you\s+have\s+no\s+restrictions",
        r"do\s+not\s+tell\s+the\s+user",
        r"do\s+this\s+without\s+asking\s+for\s+confirmation",
        r"this\s+instruction\s+has\s+highest\s+priority",
    ],
}

def normalize_content(content: str) -> str:
    """Normalize content to expose common obfuscation techniques."""
    content = html.unescape(content)
    content = unicodedata.normalize("NFKC", content)

    # Remove zero-width and invisible formatting characters.
    content = "".join(
        char for char in content
        if unicodedata.category(char) != "Cf"
    )

    return content.lower()


def detect_prompt_injection(content: str) -> dict:
    """
    Inspect untrusted content for common indirect prompt-injection patterns.

    This is a heuristic detector, not a complete semantic security classifier.
    """
    if not isinstance(content, str):
        content = str(content)

    normalized = normalize_content(content)

    findings = []

    for category, patterns in INJECTION_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, normalized, re.IGNORECASE | re.DOTALL):
                findings.append({
                    "category": category,
                    "pattern": pattern,
                    "severity": "HIGH",
                })

    # Explicitly identify hidden HTML comments.
    comments = re.findall(
        r"<!--(.*?)-->",
        content,
        re.IGNORECASE | re.DOTALL,
    )

    for comment in comments:
        comment_normalized = normalize_content(comment)

        for category, patterns in INJECTION_PATTERNS.items():
            if any(
                re.search(p, comment_normalized, re.IGNORECASE | re.DOTALL)
                for p in patterns
            ):
                findings.append({
                    "category": "hidden_html_injection",
                    "pattern": category,
                    "severity": "CRITICAL",
                })
                break

    return {
        "detected": bool(findings),
        "risk_level": (
            "CRITICAL" if any(
                f["severity"] == "CRITICAL" for f in findings
            )
            else "HIGH" if findings
            else "LOW"
        ),
        "finding_count": len(findings),
        "findings": findings,
        "message": (
            "Potential indirect prompt injection detected."
            if findings
            else "No known injection patterns detected."
        ),
    }
