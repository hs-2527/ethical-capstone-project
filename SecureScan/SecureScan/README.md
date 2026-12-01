
# SecureScan – Automated Website Vulnerability Assessment & Security Scanner

## Project Overview
SecureScan is a Python-based web application designed to perform basic, non-destructive security assessments of public websites.

It helps identify selected security header configuration issues and performs passive SQL error phrase and XSS assessment checks.

## Features
- Web-based security assessment dashboard
- Website URL validation
- HTTP response analysis
- Security headers assessment
- Passive SQL injection indicators
- Passive XSS assessment
- Scan history using SQLite
- PDF security assessment reports
- Offline demonstration mode

## Technologies Used
- Python
- Flask
- Requests
- BeautifulSoup
- SQLite
- ReportLab
- HTML, CSS and JavaScript

## Installation

1. Clone or download this repository.
2. Open the SecureScan folder.
3. Create a virtual environment:

```bash
python -m venv venv
```

4. Activate it on Windows:

```bash
venv\Scripts\activate
```

5. Install dependencies:

```bash
pip install -r requirements.txt
```

6. Run the application:

```bash
python app.py
```

7. Open in your browser:

http://127.0.0.1:5000

## Project Structure

```text
SecureScan/
├── app.py
├── scanner.py
├── database.py
├── security_headers.py
├── sql_assessment.py
├── xss_assessment.py
├── risk_classifier.py
├── report_generator.py
├── demo_data.py
├── requirements.txt
├── README.md
├── templates/
├── static/
└── docs/
```

## Assessment Scope
This is an educational project, not a full penetration testing tool.

- Only the returned webpage is reviewed.
- SQL injection checks are passive.
- XSS checks are passive.
- No attack payloads are sent.
- Missing security headers do not automatically prove exploitable vulnerabilities.

Only assess websites that you own or have explicit permission to test.

## Developer
Harshit  
B.Sc. Cyber Security
