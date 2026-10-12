# VUNTER
A Python-based web vulnerability scanner that helps identify common security issues in web applications.

The project combines a web crawler with several scanning modules to discover pages, collect parameters, and test for potential vulnerabilities. Scan results can be saved as HTML or JSON reports for further analysis.

Features:
Web crawling and URL discovery
Directory and file discovery using wordlists
GET and POST parameter collection
SQL injection testing
Open redirect testing
Path traversal testing
HTTP security headers analysis
Information disclosure checks
HTML and JSON reports

Requirements:
Python 3
Requests
Beautiful Soup 4
Colorama

Installation:
git clone https://github.com/YOUR-USERNAME/YOUR-REPOSITORY.git
cd YOUR-REPOSITORY
pip install -r requirements.txt

Usage:
Run a full scan against a test application:
python run.py --url https://target.com --all --verbose

To see the available options:
python run.py --help
python run.py

Disclaimer:
This project is intended for learning and authorized security testing. Only use it against applications you own or have permission to test.
