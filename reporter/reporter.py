import json
import os
import sys
from datetime import datetime
from colorama import Fore, Style

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from colors import banner, addr, label, vuln, warn, err, info

REMEDIATION = {
    "SQLi":              "Use parameterised queries / prepared statements. Never concatenate user input into SQL.",
    "SQLi (Auth Bypass)":"Use parameterised queries for authentication logic, and never build login queries via string concatenation.",
    "XSS":               "Encode all output. Use Content-Security-Policy. Validate and sanitise input server-side.",
    "IDOR":              "Enforce server-side authorisation checks on every object access. Use UUIDs instead of sequential IDs.",
    "Security Headers":  "Configure headers in your web server / framework (e.g. Helmet.js for Node, django-csp for Django).",
    "Open Redirect":     "Use a whitelist of allowed redirect destinations. Never pass raw URLs from user input to Location headers.",
    "Path Traversal":    "Never build filesystem paths from user input directly. Resolve to a canonical path and verify it stays within an allowed base directory (e.g. os.path.realpath + a prefix check).",
    "Information Disclosure": "Suppress or genericize the Server header at the server/proxy level (e.g. ServerTokens Prod on Apache, server_tokens off on nginx) so it doesn't name specific software or versions.",
}

def _group_by_scan_type(findings):
    groups = {}
    order = []
    for f in findings:
        scan_type = f.get("scan_type", "Unauthenticated")
        if scan_type not in groups:
            groups[scan_type] = []
            order.append(scan_type)
        groups[scan_type].append(f)
    return order, groups

def print_summary(findings, target):
    print("\n" + banner(f"SCAN REPORT: {target}"))
    print(f"  {label('Date')}  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  {label('Total')} : {len(findings)} finding(s)\n")

    if not findings:
        print(f"{Fore.GREEN}  No vulnerabilities found.{Style.RESET_ALL}\n")
        return

    sev_colorizer = {"HIGH": err, "MEDIUM": warn, "LOW": info}
    order, groups = _group_by_scan_type(findings)

    counter = 1
    for scan_type in order:
        group_findings = groups[scan_type]
        print(f"  {label('Scan Type')}: {scan_type} ({len(group_findings)} finding(s))\n")
        for f in group_findings:
            colorize = sev_colorizer.get(f["severity"], lambda t: t)
            print(f"  {counter}. [{colorize(f['severity'])}] {f['module']} ({f.get('rating', '')})")
            print(f"     {label('URL    ')}: {addr(f['url'])}")
            print(f"     {label('Param  ')}: {addr(f['param'])}")
            print(f"     {label('Payload')}: {addr(f['payload'][:80])}")
            print(f"     {label('OWASP  ')}: {f.get('owasp', 'N/A')}")
            print(f"     {label('Fix    ')}: {REMEDIATION.get(f['module'], 'See OWASP guidelines.')}")
            print()
            counter += 1

def save_json(findings, output_dir, target):
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "report.json")
    order, groups = _group_by_scan_type(findings)
    data = {
        "target":    target,
        "date":      datetime.now().isoformat(),
        "findings":  findings,
        "scan_types": [
            {
                "scan_type": scan_type,
                "total": len(groups[scan_type]),
                "high":   sum(1 for f in groups[scan_type] if f["severity"] == "HIGH"),
                "medium": sum(1 for f in groups[scan_type] if f["severity"] == "MEDIUM"),
                "low":    sum(1 for f in groups[scan_type] if f["severity"] == "LOW"),
            }
            for scan_type in order
        ],
        "summary": {
            "total":  len(findings),
            "high":   sum(1 for f in findings if f["severity"] == "HIGH"),
            "medium": sum(1 for f in findings if f["severity"] == "MEDIUM"),
            "low":    sum(1 for f in findings if f["severity"] == "LOW"),
        }
    }
    with open(path, "w") as fp:
        json.dump(data, fp, indent=2)
    return path

def save_html(findings, output_dir, target):
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, "report.html")

    order, groups = _group_by_scan_type(findings)

    sections = ""
    for scan_type in order:
        group_findings = groups[scan_type]
        rows = ""
        for f in group_findings:
            sev_color = {"HIGH": "#e74c3c", "MEDIUM": "#e67e22", "LOW": "#3498db"}.get(f["severity"], "#888")
            rows += f"""
            <tr>
              <td><span class="badge" style="background:{sev_color}">{f['severity']}</span></td>
              <td>{f['module']}</td>
              <td style="word-break:break-all">{f['url']}</td>
              <td>{f['param']}</td>
              <td><code>{f['payload'][:80]}</code></td>
              <td>{f.get('owasp', 'N/A')}</td>
              <td>{REMEDIATION.get(f['module'], 'See OWASP.')}</td>
            </tr>"""
        sections += f"""
<h2>Scan Type: {scan_type} ({len(group_findings)} finding(s))</h2>
<table>
<thead><tr><th>Severity</th><th>Module</th><th>URL</th><th>Param</th><th>Payload</th><th>OWASP</th><th>Remediation</th></tr></thead>
<tbody>{rows if rows else '<tr><td colspan="7" style="text-align:center;color:#27ae60">No vulnerabilities found.</td></tr>'}</tbody>
</table>"""

    if not order:
        sections = '<p style="text-align:center;color:#27ae60">No vulnerabilities found.</p>'

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Scan Report — {target}</title>
<style>
  body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f6fa; color: #2d3436; }}
  h1   {{ color: #2d3436; }} h2 {{ color: #636e72; }}
  table {{ border-collapse: collapse; width: 100%; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 8px #0001; }}
  th   {{ background: #2d3436; color: #fff; padding: 10px 14px; text-align: left; font-size: 13px; }}
  td   {{ padding: 10px 14px; border-bottom: 1px solid #dfe6e9; font-size: 13px; vertical-align: top; }}
  tr:last-child td {{ border-bottom: none; }}
  .badge {{ color:#fff; padding: 3px 8px; border-radius: 4px; font-size:11px; font-weight:bold; }}
  code {{ background:#f0f0f0; padding:2px 6px; border-radius:3px; font-size:12px; }}
  .summary {{ display:flex; gap:20px; margin-bottom:30px; }}
  .card {{ background:#fff; border-radius:8px; padding:20px 30px; box-shadow:0 2px 8px #0001; text-align:center; }}
  .card .num {{ font-size:36px; font-weight:bold; }} .card .lbl {{ color:#636e72; font-size:13px; }}
</style>
</head>
<body>
<h1>Web Vulnerability Scanner Report</h1>
<p><strong>Target:</strong> {target} &nbsp;|&nbsp; <strong>Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
<div class="summary">
  <div class="card"><div class="num">{len(findings)}</div><div class="lbl">Total</div></div>
  <div class="card"><div class="num" style="color:#e74c3c">{sum(1 for f in findings if f['severity']=='HIGH')}</div><div class="lbl">High</div></div>
  <div class="card"><div class="num" style="color:#e67e22">{sum(1 for f in findings if f['severity']=='MEDIUM')}</div><div class="lbl">Medium</div></div>
  <div class="card"><div class="num" style="color:#3498db">{sum(1 for f in findings if f['severity']=='LOW')}</div><div class="lbl">Low</div></div>
</div>
{sections}
</body></html>"""

    with open(path, "w") as fp:
        fp.write(html)
    return path
