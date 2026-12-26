# VulnHunter Pro

A website security configuration scanner written in Python. It checks security headers, cookies, SSL/TLS and common misconfigurations, then saves the results as HTML, JSON and TXT reports.

**Version:** 1.0
**Coded by:** Cyber OTC

> **Legal warning:** Scan only systems that you own or have written permission to test. Unauthorized scanning may be illegal. You are responsible for how you use this tool.

## Features

| Area | What is checked |
|---|---|
| Security headers | HSTS (presence and max-age), Content-Security-Policy (including `unsafe-inline` / `unsafe-eval`), X-Frame-Options or `frame-ancestors`, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |
| Information disclosure | Version number in `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version` |
| Cookies | Missing `Secure`, `HttpOnly` and `SameSite` flags |
| SSL/TLS | Certificate trust and expiry, weak negotiated cipher, TLS 1.0 / 1.1 / 1.2 / 1.3 support |
| HTTPS usage | Site served without HTTPS, HTTP not redirected to HTTPS |
| Exposed files | `/.git/HEAD`, `/.env`, `/.svn/wc.db`, `/.htpasswd`, `/phpinfo.php`, `/server-status`, `/.DS_Store` |
| Other | Directory listing, risky HTTP methods (PUT, DELETE, TRACE, CONNECT), CORS policy |

## Requirements

- Python 3.8 or newer (standard CPython)
- No third-party packages (nothing to `pip install`)
- Network access to the target

## Usage

Interactive mode (asks for the URL and for permission confirmation):

```bash
python3 vulnhunter_pro.py
```

Scan a specific website:

```bash
python3 vulnhunter_pro.py https://example.com
```

Skip the permission prompt, set the report folder and the timeout:

```bash
python3 vulnhunter_pro.py https://example.com --authorized -o my_reports -t 15
```

On Windows, use `python` instead of `python3`. If you enter an address without `http://` or `https://`, HTTPS is assumed.

### Options

| Option | Description | Default |
|---|---|---|
| `url` | Website to scan | asked if omitted |
| `-o`, `--output` | Folder for reports | `reports` |
| `-t`, `--timeout` | Timeout in seconds per request | `8` |
| `--authorized` | Confirms you own the target or have written permission | off |
| `-h`, `--help` | Show help | |

## Reports

Each scan prints a text report on screen and saves three files:

```
reports/
├── example.com_YYYYMMDD_HHMMSS.html
├── example.com_YYYYMMDD_HHMMSS.json
└── example.com_YYYYMMDD_HHMMSS.txt
```

Each report contains the target, scan date, score, grade, severity summary, SSL/TLS details, findings with suggested fixes, and notes about checks that could not be completed.

## Scoring

The score starts at 100. Points are deducted for every finding, with a minimum of 0.

| Severity | Points deducted |
|---|---|
| CRITICAL | 30 |
| HIGH | 15 |
| MEDIUM | 7 |
| LOW | 3 |
| INFO | 0 |

| Score | Grade |
|---|---|
| 90 - 100 | A |
| 75 - 89 | B |
| 60 - 74 | C |
| 40 - 59 | D |
| 0 - 39 | F |

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Scan completed (even if issues were found) |
| `1` | Scan cancelled at the permission prompt |
| `2` | Invalid input or the target could not be scanned |
| `130` | Stopped by the user (Ctrl+C) |

## Limitations

- This is a configuration checker, not a full penetration testing tool. It does not test for SQL injection, XSS, authentication flaws or application logic bugs.
- It does not crawl the website. Header and cookie checks use the main page only.
- Redirects are followed only on the same host. A different host must be scanned separately.
- Exposed files are checked at the site root only.
- The HTTP methods check relies on the `Allow` header and does not try the methods.
- Some TLS versions may show as `not tested` if your computer's OpenSSL does not support them.
- A high score does not guarantee that a website is secure. Verify findings manually.

## Privacy

Cookie values and the contents of exposed files are not written to the reports. Reports still describe a site's weaknesses, so store and share them carefully.
