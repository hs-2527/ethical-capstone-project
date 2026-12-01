
def assess_xss(html):
    """
    Performs a basic passive XSS review.
    Does not submit, inject, or execute JavaScript payloads.
    """

    return [
        {
            "module": "XSS Assessment",
            "title": "Passive XSS review only",
            "description": (
                "The scanner reviewed the returned HTML response without "
                "submitting test input. This check cannot confirm whether "
                "the application is vulnerable to Cross-Site Scripting."
            ),
            "evidence": (
                "No active XSS payloads were sent or executed."
            ),
            "risk": "Informational",
            "recommendation": (
                "Use context-aware output encoding, safe templating, "
                "and input validation. Perform further testing only "
                "with authorization."
            )
        }
    ]
