# VUNTER

VUNTER is a Python-based web vulnerability scanner designed to help identify common security issues in web applications through automated testing.

## Features

- **Web Crawling:** Automatically explores web applications and collects URLs and relevant information.
- **SQL Injection Detection:** Tests for SQL injection vulnerabilities using error-based, boolean-based, time-based, and UNION-based techniques.
- **SQL Login Bypass Detection:** Identifies potential authentication bypass vulnerabilities caused by improper SQL query handling.
- **Open Redirect Detection:** Identifies endpoints that may allow redirection to external websites.
- **Path Traversal Detection:** Checks for potential directory traversal vulnerabilities.
- **Security Headers Analysis:** Examines HTTP security headers and evaluates their configuration.
- **Parameter Discovery:** Identifies GET and POST parameters to expand the scanning scope.
- **Authentication Support:** Supports scanning authenticated areas of web applications.
- **False Positive Reduction:** Uses different verification and confirmation techniques to improve detection accuracy and reduce false positives.
- **Customizable Scanning:** Provides several command-line options to control and customize the scanning process.
- **Report Generation:** Generates detailed reports in HTML and JSON formats.

## Installation

Clone the repository and navigate to the project directory:

```bash
git clone https://github.com/Vunter-scanner/VUNTER

cd VUNTER 
```
## Install the required dependencies:
```bash
pip install -r requirements.txt
```
## Verify the installation

```bash
python run.py --help
```

<img width="1336" height="621" alt="Vunter" src="https://github.com/user-attachments/assets/364bf337-5dc4-4d7a-b348-beb995a898d4" />
<img width="1231" height="604" alt="17" src="https://github.com/user-attachments/assets/88f1ec69-c8ff-4966-b164-f90cc3b8003e" />

## Reports

VUNTER generates two report formats:

HTML: A readable report designed to make scan results easy to navigate and understand.
JSON: A structured output format that can be used for further analysis or integration with other tools.

Reports contain detailed findings, including vulnerability type, severity, affected URLs, parameters, payloads, and recommended remediation steps to help developers understand and fix identified security issues.

## Disclaimer
This project is created for educational purposes and security research. Do not use it for malicious activities 
Only scan web applications that you own or have explicit permission to test. The developers are not responsible for any misuse of this tool.
