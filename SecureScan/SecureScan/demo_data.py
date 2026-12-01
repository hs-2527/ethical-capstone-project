
def build_demo_result():
    """Return clearly labelled synthetic results for a presentation walkthrough."""

    findings = [
        {
            "module": "Security Headers",
            "title": "Content-Security-Policy header missing",
            "description": "The simulated response does not include a Content-Security-Policy header.",
            "evidence": "SIMULATED: Content-Security-Policy header not present.",
            "risk": "Low",
            "recommendation": "Define a Content-Security-Policy suited to the application's scripts, styles, images, and other resources."
        },
        {
            "module": "Security Headers",
            "title": "X-Frame-Options header missing",
            "description": "The simulated response does not include a clickjacking protection header.",
            "evidence": "SIMULATED: X-Frame-Options header not present.",
            "risk": "Low",
            "recommendation": "Set X-Frame-Options or use the CSP frame-ancestors directive."
        },
        {
            "module": "Security Headers",
            "title": "X-Content-Type-Options header missing",
            "description": "The simulated response does not instruct browsers to avoid MIME-type sniffing.",
            "evidence": "SIMULATED: X-Content-Type-Options header not present.",
            "risk": "Low",
            "recommendation": "Set X-Content-Type-Options: nosniff."
        },
        {
            "module": "Security Headers",
            "title": "Referrer-Policy header missing",
            "description": "The simulated response does not define a referrer information policy.",
            "evidence": "SIMULATED: Referrer-Policy header not present.",
            "risk": "Informational",
            "recommendation": "Set a Referrer-Policy that limits unnecessary referrer information."
        },
        {
            "module": "SQL Injection Assessment",
            "title": "No obvious database error phrases observed",
            "description": "The simulated page does not contain the limited database error phrases checked. This does not prove the application is free of SQL injection.",
            "evidence": "SIMULATED passive response-text review only; no SQL payloads were sent.",
            "risk": "Informational",
            "recommendation": "Use parameterized queries and review server-side input handling in an authorized test environment."
        },
        {
            "module": "XSS Assessment",
            "title": "Passive XSS review only",
            "description": "This basic passive check cannot determine whether user input is reflected unsafely.",
            "evidence": "SIMULATED HTML/text response inspected without submitting test input.",
            "risk": "Informational",
            "recommendation": "Use context-aware output encoding, safe templating, and input validation."
        }
    ]

    return {
        "target_url": "SIMULATED TRAINING TARGET (offline demo)",
        "final_url": "Not applicable — no network request was made",
        "website_title": "SecureScan Demonstration Assessment",
        "http_status": "N/A",
        "response_time": 0.0,
        "protocol": "OFFLINE DEMO",
        "server": "Synthetic training data",
        "content_type": "text/html (simulated)",
        "is_demo": True,
        "findings": findings,
        "limitations": [
            "DEMO MODE: all observations in this report are simulated for project demonstration.",
            "No real website was contacted and no live vulnerability was tested.",
            "Missing headers or error text do not by themselves prove exploitability.",
            "SQLi and XSS checks in live mode are passive only; no attack payloads are sent."
        ]
    }
