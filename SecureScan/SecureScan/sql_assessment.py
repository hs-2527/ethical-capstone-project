
import re


DATABASE_ERROR_PATTERNS = [
    r"SQL syntax.*MySQL",
    r"Warning.*mysql_",
    r"PostgreSQL.*ERROR",
    r"Microsoft SQL Server.*Error",
    r"ORA-\d{5}",
    r"SQLite/JDBCDriver",
    r"SQLite.Exception",
    r"Unclosed quotation mark after the character string"
]


def assess_sql_errors(html):
    """
    Passively checks HTML response text for common database error phrases.
    Does not send SQL injection payloads or attempt exploitation.
    """

    findings = []

    for pattern in DATABASE_ERROR_PATTERNS:
        match = re.search(
            pattern,
            html,
            re.IGNORECASE
        )

        if match:
            findings.append({
                "module": "SQL Injection Assessment",
                "title": "Possible database error message detected",
                "description": (
                    "A response phrase resembling a database error "
                    "was observed. This alone does not confirm SQL injection."
                ),
                "evidence": match.group(0)[:200],
                "risk": "Informational",
                "recommendation": (
                    "Review server-side error handling and use parameterized "
                    "queries. Validate further only in an authorized test environment."
                )
            })

            break

    if not findings:
        findings.append({
            "module": "SQL Injection Assessment",
            "title": "No obvious database error phrases observed",
            "description": (
                "The passive response-text review did not identify "
                "the configured database error phrases. This does not "
                "prove that SQL injection is absent."
            ),
            "evidence": (
                "No matching database error phrase found in the returned HTML."
            ),
            "risk": "Informational",
            "recommendation": (
                "Use parameterized queries and review database input handling "
                "through authorized security testing."
            )
        })

    return findings
