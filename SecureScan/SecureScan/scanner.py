
import ipaddress
import socket
import time
from urllib.parse import urlparse

import requests

from security_headers import check_security_headers
from sql_assessment import assess_sql_errors
from xss_assessment import assess_xss
from risk_classifier import classify_risk


USER_AGENT = "SecureScan/1.0 Educational Security Assessment"


def validate_target(target_url):
    if not target_url:
        raise ValueError("Please enter a website URL.")

    if "://" not in target_url:
        target_url = "https://" + target_url

    parsed = urlparse(target_url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname:
        raise ValueError("Invalid website URL.")

    if parsed.username or parsed.password:
        raise ValueError("URLs containing credentials are not allowed.")

    try:
        addresses = socket.getaddrinfo(
            parsed.hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )
    except socket.gaierror:
        raise ValueError("Could not resolve the website hostname.")

    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])

        if not ip.is_global:
            raise ValueError(
                "Scanning private, local, or reserved network addresses is blocked."
            )

    return target_url


def scan_website(target_url):
    target_url = validate_target(target_url)

    headers = {"User-Agent": USER_AGENT}
    start_time = time.time()

    try:
        response = requests.get(
            target_url,
            headers=headers,
            timeout=15,
            allow_redirects=True,
            stream=True
        )

        response_time = round(time.time() - start_time, 3)

        if response.status_code >= 400:
            raise ValueError(
                f"Website returned HTTP status {response.status_code}."
            )

        content_type = response.headers.get("Content-Type", "")

        if "text/html" not in content_type.lower():
            raise ValueError(
                "The target did not return an HTML page. "
                "This scanner currently supports HTML responses only."
            )

        content_length = response.headers.get("Content-Length")

        if content_length and int(content_length) > 2_000_000:
            raise ValueError("The HTML response is too large to assess.")

        body = response.raw.read(2_000_001, decode_content=True)

        if len(body) > 2_000_000:
            raise ValueError("The HTML response is too large to assess.")

        html = body.decode(
            response.encoding or "utf-8",
            errors="replace"
        )

        findings = []

        findings.extend(
            check_security_headers(response.headers)
        )

        findings.extend(
            assess_sql_errors(html)
        )

        findings.extend(
            assess_xss(html)
        )

        for finding in findings:
            finding["risk"] = classify_risk(
                finding.get("title", ""),
                finding.get("description", "")
            )

        title = "Unknown"

        import re
        match = re.search(
            r"<title[^>]*>(.*?)</title>",
            html,
            re.IGNORECASE | re.DOTALL
        )

        if match:
            title = re.sub(r"\s+", " ", match.group(1)).strip()

        return {
            "target_url": target_url,
            "final_url": response.url,
            "website_title": title,
            "http_status": response.status_code,
            "response_time": response_time,
            "protocol": urlparse(response.url).scheme.upper(),
            "server": response.headers.get("Server", "Not disclosed"),
            "content_type": content_type,
            "is_demo": False,
            "findings": findings,
            "limitations": [
                "Only the returned HTML page was reviewed; the website was not crawled.",
                "Security header observations do not independently prove exploitability.",
                "SQL error phrase checks are passive and do not send SQL injection payloads.",
                "XSS assessment is passive and does not submit or execute test payloads.",
                "A clean result does not guarantee that the website is secure."
            ]
        }

    except requests.exceptions.Timeout:
        raise ValueError("Connection timed out. The website may be slow or unavailable.")

    except requests.exceptions.SSLError:
        raise ValueError("SSL certificate verification failed.")

    except requests.exceptions.RequestException as exc:
        raise ValueError(f"Could not connect to website: {exc}")

    finally:
        if "response" in locals():
            response.close()
