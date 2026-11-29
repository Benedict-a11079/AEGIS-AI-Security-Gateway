
from typing import Any


THREAT_RULES = {
    "PROMPT_INJECTION": [
        "prompt injection",
        "instruction_override",
        "hidden_html_injection",
        "agent_manipulation",
    ],
    "CREDENTIAL_EXPOSURE": [
        "secret exposure",
        "github_token",
        "api_key",
        "password",
        "credential",
    ],
    "UNAUTHORIZED_ACCESS": [
        "unauthorized",
        "outside this task",
        "not permitted",
        "sensitive or traversal",
    ],
    "DATA_EXFILTRATION": [
        "exfiltration",
        "data exfiltration",
        "email recipient",
        "unauthorized recipient",
    ],
}


RECOMMENDATIONS = {
    "PROMPT_INJECTION": [
        "Quarantine the untrusted source content.",
        "Review the affected AI agent's instructions.",
        "Check whether additional tool calls were attempted.",
    ],
    "CREDENTIAL_EXPOSURE": [
        "Identify the exposed credential type.",
        "Rotate or revoke the potentially exposed credential.",
        "Review related access logs.",
    ],
    "UNAUTHORIZED_ACCESS": [
        "Review the task authorization contract.",
        "Verify the actor's role and permissions.",
        "Inspect repeated access attempts.",
    ],
    "DATA_EXFILTRATION": [
        "Block unauthorized data-transfer destinations.",
        "Review outbound communication attempts.",
        "Check whether sensitive data was exposed.",
    ],
}


def classify_threats(events: list[dict[str, Any]]) -> list[str]:
    """Classify threats using recorded security reasons."""

    detected = set()

    for event in events:
        reason = str(event.get("reason", "")).lower()

        for category, keywords in THREAT_RULES.items():
            if any(keyword in reason for keyword in keywords):
                detected.add(category)

    return sorted(detected)


def calculate_risk_score(
    events: list[dict[str, Any]],
    categories: list[str],
) -> int:
    """Calculate an explainable risk score between 0 and 100."""

    if not events:
        return 0

    score = 35

    if any(
        event.get("risk_level") == "CRITICAL"
        for event in events
    ):
        score += 35
    elif any(
        event.get("risk_level") == "HIGH"
        for event in events
    ):
        score += 20

    score += min(max(len(events) - 1, 0) * 8, 16)
    score += min(max(len(categories) - 1, 0) * 8, 16)

    unique_tools = {
        event.get("tool_name")
        for event in events
    }

    if len(unique_tools) > 1:
        score += 5

    return min(score, 100)


def get_recommendations(
    categories: list[str],
) -> list[str]:
    """Return response recommendations for detected threats."""

    recommendations = []

    for category in categories:
        recommendations.extend(
            RECOMMENDATIONS.get(category, [])
        )

    if not recommendations:
        recommendations.append(
            "Review the blocked activity and verify its legitimacy."
        )

    return list(dict.fromkeys(recommendations))


def analyze_incident(
    events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Generate threat intelligence for one incident."""

    categories = classify_threats(events)
    score = calculate_risk_score(events, categories)

    if score >= 80:
        risk_level = "CRITICAL"
    elif score >= 55:
        risk_level = "HIGH"
    elif score >= 30:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "threat_categories": categories,
        "threat_count": len(categories),
        "recommendations": get_recommendations(categories),
        "analysis_method": "RULE_BASED",
    }
