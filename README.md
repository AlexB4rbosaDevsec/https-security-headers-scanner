# 🛡️ HTTPS Security Headers Scanner

<p align="center">

**A passive HTTPS security configuration scanner built with Python**

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python\&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/Tests-Pytest-green?logo=pytest)](https://pytest.org/)
[![Security](https://img.shields.io/badge/Security-Passive%20Analysis-orange)](#-security-model)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](#-license)

</p>

---

## 👨‍💻 Author

**Alex Barbosa**

**Cybersecurity & DevSecOps Professional**

Focused on:

* 🔐 Cybersecurity
* ☁️ Cloud Security
* 🚀 DevSecOps
* 🐳 Container Security
* ⚙️ Security Automation
* 🛠️ Secure Software Development

---

# 📌 Overview

**HTTPS Security Headers Scanner** is a Python-based security assessment tool designed to perform **passive analysis of HTTPS configurations**.

The tool connects to a target over HTTPS, analyzes its security-related HTTP headers, evaluates TLS configuration, inspects cookie security attributes, and generates a risk-oriented security report.

The goal is not to exploit vulnerabilities.

Instead, the scanner focuses on identifying **security hardening opportunities and potentially insecure configurations** that can be addressed by developers, DevOps engineers, cloud engineers, and security teams.

---

# 🎯 Project Goals

This project was designed to demonstrate practical knowledge of:

* Web security
* HTTPS and TLS
* HTTP security headers
* Cookie security
* Security configuration assessment
* Risk-based scoring
* Secure coding
* Python automation
* Automated testing
* Defensive security engineering
* Security tooling development

The project follows a simple security principle:

> **Identify security weaknesses without exploiting the target.**

---

# ✨ Features

## 🔐 HTTPS Validation

The scanner verifies that the target is accessed using HTTPS.

It also validates:

* TLS certificate
* Certificate hostname
* TLS version
* Negotiated cipher

---

## 🛡️ HTTP Security Headers

The scanner evaluates several commonly used security headers.

### Supported headers

| Header                      | Purpose                                     | Severity |
| --------------------------- | ------------------------------------------- | -------- |
| `Strict-Transport-Security` | Protects against protocol downgrade attacks | High     |
| `Content-Security-Policy`   | Helps mitigate XSS and content injection    | High     |
| `X-Content-Type-Options`    | Prevents MIME sniffing                      | Medium   |
| `X-Frame-Options`           | Helps mitigate clickjacking                 | Medium   |
| `Referrer-Policy`           | Controls referrer information exposure      | Low      |
| `Permissions-Policy`        | Controls browser capabilities               | Low      |

---

# 🍪 Cookie Security Analysis

The scanner also analyzes `Set-Cookie` headers.

It checks for:

### `Secure`

Ensures that cookies are transmitted only over HTTPS.

```text
Secure
```

### `HttpOnly`

Helps prevent normal JavaScript access to cookies.

```text
HttpOnly
```

### `SameSite`

Helps control cross-site cookie behavior.

Examples:

```text
SameSite=Strict
SameSite=Lax
SameSite=None
```

---

# 🔒 TLS Security

The scanner establishes a TLS connection and validates the server certificate.

It checks:

```text
TLS Certificate
       │
       ├── Certificate validity
       │
       ├── Hostname validation
       │
       ├── TLS version
       │
       └── Negotiated cipher
```

Supported secure TLS versions include:

```text
TLS 1.2
TLS 1.3
```

---

# 🧠 Context-Aware Security Analysis

One of the most important design decisions in this project is that **missing security headers are not automatically treated as critical vulnerabilities**.

For example:

```text
Missing Permissions-Policy
```

does not necessarily mean:

```text
CRITICAL VULNERABILITY
```

Instead, the scanner distinguishes between:

* `PASS`
* `INFO`
* `WARN`
* `FAIL`

and assigns a severity based on the potential security impact.

---

# 🎯 CSP & Clickjacking Awareness

The scanner also recognizes that multiple security mechanisms can provide similar protection.

For example, clickjacking protection can be provided through:

```text
X-Frame-Options
```

or:

```text
Content-Security-Policy:
frame-ancestors 'none'
```

Therefore, the scanner does not automatically report a missing `X-Frame-Options` header as a vulnerability when an equivalent CSP control is present.

This reduces false positives.

---

# 📊 Security Scoring

The scanner generates a score from:

```text
0 ─────────────────────────────── 100
```

The score is based on security findings and their estimated impact.

### Risk classification

|  Score | Risk        |
| -----: | ----------- |
| 90–100 | 🟢 LOW      |
|  75–89 | 🟡 MEDIUM   |
|  50–74 | 🟠 HIGH     |
|   0–49 | 🔴 CRITICAL |

The score should be interpreted as a **configuration-hardening indicator**, not as a formal vulnerability severity rating.

---

# 🏗️ Architecture

```text
                         ┌─────────────────────┐
                         │       TARGET        │
                         │    HTTPS WEBSITE    │
                         └──────────┬──────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │   HTTPS SCANNER     │
                         │                     │
                         │ • HTTP Request      │
                         │ • TLS Connection    │
                         │ • Cookie Capture    │
                         └──────────┬──────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │  SECURITY ANALYZER  │
                         │                     │
                         │ • Headers           │
                         │ • Cookies           │
                         │ • TLS               │
                         │ • CSP               │
                         │ • Clickjacking      │
                         └──────────┬──────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │    RISK ENGINE      │
                         │                     │
                         │ • Findings          │
                         │ • Severity          │
                         │ • Score              │
                         │ • Risk Level        │
                         └──────────┬──────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │   SECURITY REPORT   │
                         │                     │
                         │ PASS / WARN / FAIL  │
                         │ Score /100          │
                         │ Recommendations     │
                         └─────────────────────┘
```

---

# 📂 Project Structure

```text
https-security-headers-scanner/
│
├── src/
│   ├── __init__.py
│   ├── analyzer.py
│   ├── models.py
│   └── scanner.py
│
├── tests/
│   ├── __init__.py
│   ├── test_analyzer.py
│   └── test_scanner.py
│
├── main.py
├── requirements.txt
├── .gitignore
├── LICENSE
└── README.md
```

---

# 🧩 Components

## `main.py`

The command-line interface.

Responsible for:

* Parsing command-line arguments
* Starting the scanner
* Executing the analysis
* Calculating the final score
* Displaying the security report
* Handling errors

---

## `src/scanner.py`

Responsible for communication with the target.

Handles:

* HTTPS requests
* Redirects
* TLS connections
* Certificate validation
* Header collection
* `Set-Cookie` collection

---

## `src/analyzer.py`

Contains the security analysis engine.

Responsible for:

* Security header analysis
* CSP analysis
* Clickjacking protection analysis
* Cookie security analysis
* TLS analysis
* Risk scoring
* Recommendations

---

## `src/models.py`

Contains the application's data models.

Defines:

* `SecurityFinding`
* `TLSInfo`
* `ScanResult`

This keeps security findings and scan results structured and predictable.

---

## `tests/`

Contains automated tests using `pytest`.

The tests validate:

* URL handling
* HTTPS validation
* Security header analysis
* HSTS configuration
* CSP behavior
* Clickjacking protection
* Cookie attributes
* TLS validation
* Score boundaries

---

# 💻 Requirements

To run this project you need:

* Windows, Linux, or macOS
* Python 3.10 or newer
* pip
* Git

Python 3.14 is also supported.

---

# 🚀 Installation

If you have **never run this project before**, follow these steps.

---

## 1️⃣ Install Python

Download Python from the official website:

https://www.python.org/downloads/

During installation on Windows, make sure to enable:

```text
☑ Add python.exe to PATH
```

After installation, open a **new terminal**.

Verify:

```powershell
python --version
```

Example:

```text
Python 3.14.7
```

Also verify pip:

```powershell
python -m pip --version
```

---

# 2️⃣ Clone the repository

Clone the project:

```powershell
git clone https://github.com/AlexB4rbosaDevsec/https-security-headers-scanner.git
```

Enter the project directory:

```powershell
cd https-security-headers-scanner
```

---

# 3️⃣ Create a Virtual Environment

Creating a virtual environment is recommended.

Run:

```powershell
python -m venv .venv
```

Activate it on Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

After activation, you should see something similar to:

```text
(.venv) PS C:\...\https-security-headers-scanner>
```

---

# 4️⃣ Install Dependencies

Install all required Python packages:

```powershell
python -m pip install -r requirements.txt
```

The project currently uses:

```text
requests
pytest
```

---

# 🧪 5️⃣ Run Automated Tests

Before scanning anything, verify that the application passes its automated tests.

Run:

```powershell
python -m pytest -v
```

Expected output:

```text
============================= test session starts =============================

tests/test_analyzer.py ...........
tests/test_scanner.py ....

============================= XX passed =======================================
```

The exact number of tests may change as the project evolves.

---

# ▶️ 6️⃣ Run the Scanner

The basic command is:

```powershell
python main.py https://example.com
```

For example:

```powershell
python main.py https://google.com
```

---

# 🖥️ Example Output

Example:

```text
[*] Scanning target...

======================================================================
             HTTPS SECURITY HEADERS SCANNER
======================================================================

Target: https://example.com/
HTTP Status: 200

Security Findings
----------------------------------------------------------------------

[PASS]   Strict-Transport-Security        INFO
[PASS]   Content-Security-Policy          INFO
[PASS]   X-Content-Type-Options          INFO
[PASS]   Clickjacking Protection          INFO
[WARN]   Referrer-Policy                  LOW
[INFO]   Permissions-Policy               LOW
[PASS]   TLS Certificate                   INFO
[PASS]   Certificate Hostname              INFO
[PASS]   TLS Version                       INFO

======================================================================
SECURITY SCORE: 91/100
RISK LEVEL: LOW
======================================================================

Recommendations
----------------------------------------------------------------------

[LOW] Referrer-Policy:
Configure an explicit Referrer-Policy.
```

> Output will vary depending on the target's actual configuration.

---

# ⚡ Quick Start

If Python is already installed and you just want to run the tool:

```powershell
git clone https://github.com/YOUR_USERNAME/https-security-headers-scanner.git

cd https-security-headers-scanner

python -m venv .venv

.\.venv\Scripts\Activate.ps1

python -m pip install -r requirements.txt

python -m pytest -v

python main.py https://example.com
```

That's it.

---

# 🧪 Testing Development Changes

Whenever you modify the scanner:

```powershell
python -m pytest -v
```

Then test the CLI:

```powershell
python main.py https://example.com
```

Recommended development workflow:

```text
Modify Code
     │
     ▼
Run Tests
     │
     ▼
Fix Failures
     │
     ▼
Run Scanner
     │
     ▼
Review Results
     │
     ▼
Commit Changes
```

---

# 🔍 Security Model

This project performs **passive security analysis**.

The scanner:

* Makes standard HTTPS requests
* Reads HTTP response headers
* Reads `Set-Cookie` attributes
* Establishes a TLS connection
* Validates certificate information
* Does not attempt exploitation

It does **not** perform:

* SQL injection
* XSS exploitation
* Brute-force attacks
* Credential attacks
* Directory brute-forcing
* Port scanning
* Denial-of-service testing
* Authentication bypass
* Vulnerability exploitation

---

# ⚠️ Responsible Use

Only scan systems that you own or have explicit authorization to assess.

This tool is intended for:

* Personal security testing
* Development environments
* Security labs
* Authorized penetration testing
* Defensive security assessments
* Educational purposes

Do not use this tool to bypass authorization or conduct unauthorized security testing.

The author is not responsible for misuse of this software.

---

# 🔐 Privacy

The scanner does not intentionally store target passwords, credentials, or authentication information.

It does not require an external security API for its core functionality.

The target URL and HTTP response information are processed locally by the application.

---

# 🛠️ Technology Stack

| Technology | Purpose                      |
| ---------- | ---------------------------- |
| Python     | Core implementation          |
| Requests   | HTTPS/HTTP communication     |
| SSL        | TLS validation               |
| Socket     | Direct TLS connection        |
| Pytest     | Automated testing            |
| Git        | Version control              |
| GitHub     | Source control and portfolio |

---

# 📚 Security Concepts

This project demonstrates practical understanding of:

### Web Security

* HTTP Security Headers
* HTTPS
* TLS
* Cookies
* CSP
* Clickjacking Protection
* Browser Security Controls

### Secure Development

* Input validation
* Exception handling
* Separation of concerns
* Structured data models
* Automated testing

### Security Engineering

* Security posture assessment
* Risk scoring
* Severity classification
* Security recommendations
* False-positive reduction
* Defensive automation

---

# 🧠 Design Philosophy

The project intentionally avoids treating every missing header as a vulnerability.

Security assessments should consider:

```text
Finding
   │
   ▼
Context
   │
   ▼
Potential Impact
   │
   ▼
Severity
   │
   ▼
Recommendation
```

This is preferable to a simplistic:

```text
Header Missing → CRITICAL
```

approach.

---

# 🚧 Current Limitations

This is a lightweight security configuration scanner and is **not intended to replace enterprise-grade web application security platforms**.

Current limitations include:

* Limited HTTP security header coverage
* No full web application crawling
* No authenticated scanning
* No vulnerability exploitation
* No large-scale vulnerability database
* Limited CSP semantic analysis
* No historical scan comparison
* No dashboard
* No distributed scanning

The scanner should therefore be interpreted as a **security hardening assessment tool**.

---

# 🔮 Roadmap

Future versions may include:

* [ ] JSON report output
* [ ] CSV report output
* [ ] HTML security report
* [ ] CLI options
* [ ] Custom timeout configuration
* [ ] Custom user-agent
* [ ] Expanded CSP analysis
* [ ] More TLS configuration checks
* [ ] HSTS preload detection
* [ ] Security.txt analysis
* [ ] DNS security checks
* [ ] Docker image
* [ ] GitHub Actions CI
* [ ] SAST integration
* [ ] Automated security testing
* [ ] Configurable security policies
* [ ] Historical scan comparison

---

# 🏆 Portfolio Context

This project is part of my cybersecurity portfolio and demonstrates how security concepts can be translated into practical automation tools.

The project focuses on the intersection of:

```text
Cybersecurity
      +
Software Engineering
      +
Automation
      +
DevSecOps
```

The objective is to build security tooling that can eventually be incorporated into modern development and deployment workflows.

---

# 📄 License

This project is licensed under the **MIT License**.

See the [`LICENSE`](LICENSE) file for the complete license text.

---

# ⭐ Contributing

Contributions, suggestions, bug reports, and improvements are welcome.

If you find an issue:

1. Open an issue describing the problem.
2. Include the relevant error/output.
3. Explain how the issue can be reproduced.
4. Submit a pull request if you have a proposed fix.

---

# 👤 About the Author

**Alex Barbosa**

Cybersecurity & DevSecOps Professional.

Interested in building practical solutions around:

```text
Cybersecurity
DevSecOps
Cloud Security
AWS
Security Automation
Secure Software Development
Infrastructure Security
```

---

<p align="center">

**Built with Python 🐍 and a security-first mindset 🔐**

</p>
