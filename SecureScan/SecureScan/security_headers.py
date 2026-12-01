
def check_security_headers(response_headers):
    """
    Check selected HTTP security headers.
    Missing headers are observations, not proof of an exploitable vulnerability.
    """

    headers = {
        key.lower(): value
        for key, value in response_headers.items()
    }

    checks = [
        {
            "name": "Content-Security-Policy",
            "risk": "Low",
            "recommendation": (
                "Define a Content-Security-Policy appropriate for the website."
            )
        },
        {
            "name": "Strict-Transport-Security",
            "risk": "Low",
            "recommendation": (
                "Configure HTTP Strict Transport Security (HSTS) "
                "for websites served over HTTPS."
            )
        },
        {
            "name": "X-Frame-Options",
            "risk": "Low",
            "recommendation": (
                "Set X-Frame-Options or use the CSP frame-ancestors directive."
            )
        },
        {
            "name": "X-Content-Type-Options",
            "risk": "Low",
            "recommendation": (
                "Set X-Content-Type-Options: nosniff."
            )
        },
        {
            "name": "Referrer-Policy",
            "risk": "Informational",
            "recommendation": (
                "Configure a Referrer-Policy to control referrer information."
            )
        }
    ]

    findings = []

    for check in checks:
        header_name = check["name"]
        header_value = headers.get(header_name.lower())

        if not header_value:
            findings.append({
                "module": "Security Headers",
                "title": f"{header_name} missing or not configured",
                "description": (
                    f"The HTTP response did not include the "
                    f"{header_name} header."
                ),
                "evidence": f"{header_name} header not found in response.",
                "risk": check["risk"],
                "recommendation": check["recommendation"]
            })

    return findings
