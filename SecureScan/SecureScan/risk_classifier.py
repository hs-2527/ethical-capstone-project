
def classify_risk(title, description=""):
    """
    Classify an observation into a simple educational risk category.
    This is a basic rule-based classifier, not a CVSS assessment.
    """

    text = f"{title} {description}".lower()

    high_keywords = [
        "remote code execution",
        "arbitrary code execution",
        "critical vulnerability"
    ]

    medium_keywords = [
        "sql injection",
        "cross-site scripting",
        "sensitive information exposure",
        "directory traversal"
    ]

    low_keywords = [
        "content-security-policy",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options"
    ]

    if any(keyword in text for keyword in high_keywords):
        return "High"

    if any(keyword in text for keyword in medium_keywords):
        return "Medium"

    if any(keyword in text for keyword in low_keywords):
        return "Low"

    return "Informational"
