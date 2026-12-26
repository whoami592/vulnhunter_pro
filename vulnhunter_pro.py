#!/usr/bin/env python3
"""
VulnHunter Pro - website security configuration scanner
Coded by Cyber OTC

Checks: security headers, cookies, SSL/TLS, common misconfigurations.
Reports: HTML, JSON, TXT.
Needs Python 3.8+ only (no pip packages).

Use it only on systems you own or have written permission to test.
"""

import argparse
import datetime as dt
import html
import http.client
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import warnings
from urllib.parse import urljoin, urlsplit

VERSION = "1.0"

BANNER = r"""
⣿⣿⣿⣿⣿⣿⣿⣿⣿⠿⠿⠛⠛⠛⢛⣉⣉⣉⣉⣉⣉⣉⣉⣉⣉⡛⠛⠛⠛⠿⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⠿⠋⣉⣤⣶⣶⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣶⣶⣤⣉⠙⠿⣿⣿⣿⣿⣿
⣿⣿⣿⣿⠃⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣦⠘⣿⣿⣿⣿
⣿⣿⣿⣿⠀⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡀⣿⣿⣿⣿
⣿⣿⣿⡿⢰⣿⣿⠟⡋⠭⠭⠭⢭⠄⠋⠭⣛⠿⣿⣿⣿⣿⣿⢟⡋⠍⡃⠠⠍⠭⠭⢙⠻⣿⣿⡇⢹⣿⣿⣿
⣿⣿⣿⡇⢸⣿⠅⠀⣐⣒⣒⠀⠤⢀⠀⠈⠀⠑⠜⣿⣿⡟⠕⠉⠄⠀⠀⠀⠄⢐⣒⣒⠀⠈⢻⡇⢸⣿⣿⣿
⣿⣿⣿⡇⠸⣇⣤⣿⣿⡟⣫⣥⣄⡀⠀⠀⠀⠀⠘⣿⣿⢏⠀⠀⠀⠀⠀⣐⣫⡛⣿⣿⣶⣄⡈⢷⠸⣿⣿⣿
⣿⣿⡿⠇⢈⠘⣿⣿⣿⣿⣶⣶⣮⣭⣂⠀⠀⢀⣠⡟⡻⣮⣀⠀⠀⢀⣪⣵⣶⣾⣿⣿⣿⣿⠏⢸⠀⠿⠿⣿
⡇⢀⠀⠀⡘⠆⠈⠻⠟⠋⠀⠀⠀⠀⠈⠙⢦⠈⢻⣏⣃⡿⠁⠠⠘⠉⠀⠀⠀⠀⠈⠛⠟⠃⠠⢊⠀⠀⠀⢸
⣇⣀⣀⠀⠐⠠⢂⣀⠀⠀⠀⠀⠀⠀⢀⣀⣈⠀⠸⣿⣿⡇⠀⡇⣀⣀⠀⠀⠀⠀⢀⣂⣀⡀⠀⠸⠀⣀⣀⣸
⣿⣿⣿⡆⢐⣰⣾⣿⠿⢗⡲⠿⣿⣿⣿⣿⣯⣴⢸⣿⣿⣇⣧⣿⣿⣿⣿⣷⣾⠿⠾⠿⣿⣿⣶⡈⢠⣿⣿⣿
⣿⣿⣿⡇⠘⣿⣿⣿⣬⣽⣯⣭⣼⣿⣿⣿⣿⣿⣾⣿⣿⡏⣿⣿⣿⣿⣿⣿⣧⣭⣿⣥⣾⣿⡿⠁⢸⣿⣿⣿
⣿⣿⣿⣿⠀⠘⣿⣿⣿⣿⣿⣿⣿⠿⠿⠛⢩⡇⣿⡟⣵⡱⣧⢸⡙⠟⠻⣿⣿⣿⣿⣿⣿⠟⢁⠀⣿⣿⣿⣿
⣿⣿⣿⣿⣇⠠⠀⠩⠛⠛⠫⠉⣀⣠⣴⠇⠟⠃⢿⣧⣛⣡⠿⠘⠇⢐⣦⣀⡋⠩⠟⠏⠁⠠⠂⢸⣿⣿⣿⣿
⣿⣿⣿⣿⣿⡀⢃⠠⠀⠀⠀⠙⢿⣿⣿⣧⣴⡦⠀⠈⠉⠁⠤⣶⣤⣾⣿⡿⠃⠀⠀⠀⠠⠁⢀⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⣷⡀⢢⠡⡀⠀⠀⠀⠀⠈⠉⠀⠀⠀⠀⣄⠀⠀⠀⠁⠁⠀⠀⠀⠀⠀⠠⠡⠀⣾⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣷⡀⢃⠐⠄⢄⠠⣤⣀⣀⣀⡀⣀⣈⠉⣀⣀⣀⣀⣀⣠⡤⢀⠎⡰⡠⢁⣼⣿⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣿⣷⡀⠢⡈⠈⢳⣤⣉⡉⠉⠁⠛⠛⠃⠉⠉⣋⠉⣭⣴⣾⠋⠔⡔⢁⣾⣿⣿⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣿⣿⣿⣄⠑⢄⢀⢻⣿⣏⡩⠶⠿⠂⠀⠰⠷⠮⣉⣿⡿⠃⢪⠊⣠⣿⣿⣿⣿⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣧⡈⠣⡠⠹⣿⣿⡟⠅⠀⠀⠀⢸⣿⣿⡿⢁⠔⢁⣼⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣦⡘⢶⣿⣿⡇⡆⠀⠀⠀⣼⣿⣿⡷⠋⣴⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣷⣄⡙⠻⣷⣤⠀⠀⢠⣿⠿⢋⣠⣾⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿
⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣶⣤⣌⣁⣀⣉⣤⣶⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿
"""

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
PENALTY = {"CRITICAL": 30, "HIGH": 15, "MEDIUM": 7, "LOW": 3, "INFO": 0}


def clean(value, limit=200):
    """Server data is untrusted: strip control characters and shorten."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value))[:limit]


class Scanner:
    def __init__(self, url, timeout=8):
        if "://" not in url:
            url = "https://" + url
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError("Give a valid http:// or https:// address")
        self.scheme = parts.scheme
        self.host = parts.hostname
        self.port = parts.port or (443 if self.scheme == "https" else 80)
        self.path = parts.path or "/"
        netloc = f"[{self.host}]" if ":" in self.host else self.host
        if parts.port:
            netloc += f":{parts.port}"
        self.base = f"{self.scheme}://{netloc}"
        self.timeout = timeout
        self.findings = []
        self.errors = []
        self.tls_info = {}

    def add(self, severity, category, title, detail, fix):
        self.findings.append({
            "severity": severity, "category": category, "title": title,
            "detail": clean(detail, 400), "fix": fix,
        })

    # ---------------- HTTP ----------------
    def request(self, url, method="GET", headers=None):
        """One request, no automatic redirects. Returns (status, headers, body)."""
        p = urlsplit(url)
        if p.scheme == "https":
            # Certificate problems are reported by check_tls(); here we only
            # need to read the response, so verification is off.
            ctx = ssl._create_unverified_context()
            conn = http.client.HTTPSConnection(p.hostname, p.port or 443,
                                               timeout=self.timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(p.hostname, p.port or 80,
                                              timeout=self.timeout)
        try:
            target = (p.path or "/") + (f"?{p.query}" if p.query else "")
            hdrs = {"User-Agent": f"VulnHunterPro/{VERSION}", "Accept": "*/*"}
            hdrs.update(headers or {})
            conn.request(method, target, headers=hdrs)
            r = conn.getresponse()
            body = r.read(65536)
            return r.status, r.msg, body
        finally:
            conn.close()

    def fetch_main(self):
        """Follow redirects, but never leave the target host."""
        url = self.base + self.path
        for _ in range(5):
            status, headers, body = self.request(url)
            location = headers.get("Location")
            if status in (301, 302, 303, 307, 308) and location:
                nxt = urljoin(url, location)
                p = urlsplit(nxt)
                if p.hostname == self.host and p.scheme in ("http", "https"):
                    url = nxt
                    continue
                self.add("INFO", "Misconfiguration", "Redirects to another host",
                         f"{url} -> {nxt}. That host was not scanned.",
                         "Scan the final address separately if you own it.")
            return url, status, headers, body
        return url, status, headers, body

    # ---------------- Security headers ----------------
    def check_headers(self, url, headers):
        https = url.startswith("https://")
        csp = headers.get("Content-Security-Policy", "")

        def missing(sev, name, fix):
            self.add(sev, "Headers", f"Missing {name}",
                     f"{url} does not send {name}.", fix)

        if https:
            hsts = headers.get("Strict-Transport-Security")
            if not hsts:
                missing("HIGH", "Strict-Transport-Security",
                        "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains")
            else:
                m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
                if not m or int(m.group(1)) < 15552000:
                    self.add("LOW", "Headers", "Weak HSTS max-age", hsts,
                             "Use max-age of at least 15552000 (6 months).")
        if not csp:
            missing("MEDIUM", "Content-Security-Policy",
                    "Start with: default-src 'self' (test in Report-Only mode first).")
        elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
            self.add("LOW", "Headers", "CSP allows unsafe scripts or styles", csp,
                     "Remove 'unsafe-inline' and 'unsafe-eval'; use nonces or hashes.")
        if not headers.get("X-Frame-Options") and "frame-ancestors" not in csp:
            missing("MEDIUM", "X-Frame-Options",
                    "Add X-Frame-Options: DENY, or CSP frame-ancestors 'none'.")
        if headers.get("X-Content-Type-Options", "").strip().lower() != "nosniff":
            missing("LOW", "X-Content-Type-Options",
                    "Add: X-Content-Type-Options: nosniff")
        if not headers.get("Referrer-Policy"):
            missing("LOW", "Referrer-Policy",
                    "Add: Referrer-Policy: strict-origin-when-cross-origin")
        if not headers.get("Permissions-Policy"):
            missing("LOW", "Permissions-Policy",
                    "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()")

        server = headers.get("Server", "")
        if re.search(r"\d+\.\d+", server):
            self.add("LOW", "Misconfiguration", "Server version disclosed", server,
                     "Hide version numbers (nginx: server_tokens off; Apache: ServerTokens Prod).")
        for h in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"):
            if headers.get(h):
                self.add("LOW", "Misconfiguration", f"{h} header discloses technology",
                         headers[h], f"Remove the {h} header.")

    def check_cookies(self, url, headers):
        for raw in headers.get_all("Set-Cookie") or []:
            name = clean(raw.split("=", 1)[0], 60)
            attrs = [a.strip().lower() for a in raw.split(";")[1:]]
            gaps = []
            if url.startswith("https://") and "secure" not in attrs:
                gaps.append("Secure")
            if "httponly" not in attrs:
                gaps.append("HttpOnly")
            if not any(a.startswith("samesite") for a in attrs):
                gaps.append("SameSite")
            if gaps:
                sev = "MEDIUM" if "Secure" in gaps or "HttpOnly" in gaps else "LOW"
                self.add(sev, "Cookies", f"Cookie '{name}' missing {', '.join(gaps)}",
                         "Cookie value not recorded.",
                         "Set the flags on session and sensitive cookies.")

    # ---------------- SSL / TLS ----------------
    def tls_connect(self, ctx):
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as s:
            with ctx.wrap_socket(s, server_hostname=self.host) as t:
                return (t.version(), t.cipher(), t.getpeercert(),
                        t.getpeercert(binary_form=True))

    def supports(self, version):
        """True / False, or None when this computer cannot test the version."""
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                ctx.minimum_version = version
                ctx.maximum_version = version
            try:
                ctx.set_ciphers("ALL:@SECLEVEL=0")
            except ssl.SSLError:
                pass
        except (ValueError, ssl.SSLError):
            return None
        try:
            self.tls_connect(ctx)
            return True
        except ssl.SSLError as e:
            if "NO_PROTOCOLS_AVAILABLE" in str(e) or "NO_CIPHERS" in str(e):
                return None
            return False
        except ConnectionResetError:
            return False
        except OSError:
            return None

    @staticmethod
    def decode_der(der):
        """Read an untrusted certificate's fields (CPython helper)."""
        path = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
                f.write(ssl.DER_cert_to_PEM_cert(der))
                path = f.name
            return ssl._ssl._test_decode_cert(path)
        except Exception:
            return {}
        finally:
            if path:
                os.unlink(path)

    def check_tls(self):
        verify_error = None
        try:
            version, cipher, cert, der = self.tls_connect(ssl.create_default_context())
        except ssl.SSLCertVerificationError as e:
            verify_error = e.verify_message
        except OSError as e:
            self.errors.append(f"TLS check failed: {clean(e)}")
            return
        if verify_error:
            try:
                version, cipher, _, der = self.tls_connect(ssl._create_unverified_context())
            except OSError as e:
                self.errors.append(f"TLS check failed: {clean(e)}")
                return
            cert = self.decode_der(der)
            self.add("HIGH", "SSL/TLS", "Certificate is not trusted", verify_error,
                     "Install a valid certificate with the full chain (e.g. Let's Encrypt).")

        self.tls_info = {"protocol": version, "cipher": cipher[0], "bits": cipher[2]}

        if cert.get("notAfter"):
            expires = dt.datetime.fromtimestamp(
                ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
            days = (expires - dt.datetime.now(dt.timezone.utc)).days
            self.tls_info["expires"] = expires.strftime("%Y-%m-%d")
            self.tls_info["days_left"] = days
            issuer = dict(x[0] for x in cert.get("issuer", ()))
            self.tls_info["issuer"] = clean(issuer.get("organizationName")
                                            or issuer.get("commonName", "?"))
            if days < 0:
                self.add("CRITICAL", "SSL/TLS", "Certificate expired",
                         f"Expired on {expires:%Y-%m-%d}.", "Renew the certificate now.")
            elif days < 30:
                self.add("MEDIUM", "SSL/TLS", "Certificate expires soon",
                         f"{days} days left.", "Renew it and turn on auto-renewal.")

        if cipher[2] < 128 or re.search(r"RC4|3DES|DES-CBC|NULL|EXPORT|MD5", cipher[0]):
            self.add("HIGH", "SSL/TLS", "Weak cipher negotiated", cipher[0],
                     "Allow only AES-GCM or ChaCha20 cipher suites.")

        tested = {}
        for label, ver, old in (("TLSv1.0", ssl.TLSVersion.TLSv1, True),
                                ("TLSv1.1", ssl.TLSVersion.TLSv1_1, True),
                                ("TLSv1.2", ssl.TLSVersion.TLSv1_2, False),
                                ("TLSv1.3", ssl.TLSVersion.TLSv1_3, False)):
            result = self.supports(ver)
            tested[label] = {True: "enabled", False: "disabled", None: "not tested"}[result]
            if old and result:
                self.add("MEDIUM", "SSL/TLS", f"Old protocol {label} enabled",
                         f"The server accepts {label}.", "Allow only TLS 1.2 and TLS 1.3.")
        self.tls_info["versions"] = tested
        if tested["TLSv1.3"] == "disabled":
            self.add("LOW", "SSL/TLS", "TLS 1.3 not enabled",
                     "The server does not accept TLS 1.3.", "Enable TLS 1.3.")

    # ---------------- Misconfiguration ----------------
    def check_https_redirect(self):
        if self.scheme == "http":
            url = self.base + self.path
        elif self.port == 443:
            url = f"http://{urlsplit(self.base).netloc.split(':443')[0]}/"
        else:
            return
        try:
            status, headers, _ = self.request(url)
        except (OSError, http.client.HTTPException):
            return  # port 80 closed is fine
        location = urljoin(url, headers.get("Location", ""))
        if not (300 <= status < 400 and location.startswith("https://")):
            self.add("HIGH", "Misconfiguration", "HTTP is not redirected to HTTPS",
                     f"{url} answered {status} without redirecting to HTTPS.",
                     "Redirect all HTTP traffic to HTTPS with a 301.")

    def check_exposed_files(self):
        # (path, severity, title, content signature that avoids false alarms)
        checks = [
            ("/.git/HEAD", "CRITICAL", "Git repository exposed", rb"^ref: refs/"),
            ("/.env", "CRITICAL", "Environment file exposed",
             rb"(?m)^\s*(APP_|DB_|SECRET|API_|AWS_|MAIL_)[A-Z0-9_]*\s*="),
            ("/.svn/wc.db", "HIGH", "SVN database exposed", rb"^SQLite format 3"),
            ("/.htpasswd", "CRITICAL", "Password file exposed",
             rb"(?m)^[^:\s<]+:(\$apr1\$|\$2[aby]\$|\{SHA\})"),
            ("/phpinfo.php", "HIGH", "phpinfo() page exposed", rb"phpinfo\(\)|PHP Version"),
            ("/server-status", "MEDIUM", "Apache server-status exposed", rb"Apache Server Status"),
            ("/.DS_Store", "LOW", ".DS_Store file exposed", rb"^\x00\x00\x00\x01Bud1"),
        ]
        for path, severity, title, signature in checks:
            try:
                status, _, body = self.request(self.base + path)
            except (OSError, http.client.HTTPException) as e:
                self.errors.append(f"{path}: {clean(e)}")
                continue
            if status == 200 and re.search(signature, body):
                self.add(severity, "Misconfiguration", title,
                         f"{self.base}{path} is publicly readable. Content not recorded.",
                         "Remove the file or block it in the web server; "
                         "change any password or key it contained.")

    def check_directory_listing(self, body):
        if re.search(rb"<title>\s*Index of /|Directory listing for /", body, re.I):
            self.add("MEDIUM", "Misconfiguration", "Directory listing enabled",
                     "The page shows a file index.",
                     "Turn off auto-indexing (nginx: autoindex off; Apache: Options -Indexes).")

    def check_methods(self, url):
        try:
            _, headers, _ = self.request(url, "OPTIONS")
        except (OSError, http.client.HTTPException) as e:
            self.errors.append(f"OPTIONS: {clean(e)}")
            return
        allowed = {m.strip().upper() for m in headers.get("Allow", "").split(",")}
        risky = sorted(allowed & {"PUT", "DELETE", "TRACE", "CONNECT"})
        if risky:
            self.add("MEDIUM", "Misconfiguration", "Risky HTTP methods advertised",
                     ", ".join(risky), "Disable the methods your site does not use.")

    def check_cors(self, url):
        origin = "https://vulnhunter-test.invalid"
        try:
            _, headers, _ = self.request(url, headers={"Origin": origin})
        except (OSError, http.client.HTTPException) as e:
            self.errors.append(f"CORS: {clean(e)}")
            return
        allow = headers.get("Access-Control-Allow-Origin")
        creds = headers.get("Access-Control-Allow-Credentials", "").lower() == "true"
        if allow == origin:
            self.add("HIGH" if creds else "MEDIUM", "Misconfiguration",
                     "CORS trusts any origin",
                     f"A foreign origin was reflected (credentials: {creds}).",
                     "Allow only a fixed list of trusted origins.")
        elif allow == "*":
            self.add("INFO", "Misconfiguration", "CORS allows every origin (*)",
                     "Fine for public data only.", "Restrict it for private APIs.")

    # ---------------- Run ----------------
    def run(self):
        print(f"\n[*] Target: {clean(self.base + self.path)}")
        print("[*] Checking headers and cookies...")
        url, status, headers, body = self.fetch_main()
        if status >= 400:
            self.errors.append(f"Main page answered HTTP {status}; header results "
                               "describe that error page.")
        self.check_headers(url, headers)
        self.check_cookies(url, headers)
        if url.startswith("https://"):
            if self.scheme == "http":
                final = urlsplit(url)
                self.port = final.port or 443
            print("[*] Analysing SSL/TLS...")
            self.check_tls()
        else:
            self.add("HIGH", "SSL/TLS", "Site is served without HTTPS",
                     f"{url} is unencrypted.", "Install a certificate and use HTTPS.")
        print("[*] Looking for misconfigurations...")
        self.check_https_redirect()
        self.check_exposed_files()
        self.check_directory_listing(body)
        self.check_methods(url)
        self.check_cors(url)
        self.findings.sort(key=lambda f: SEVERITIES.index(f["severity"]))
        return self.result()

    def result(self):
        counts = {s: sum(f["severity"] == s for f in self.findings) for s in SEVERITIES}
        score = max(0, 100 - sum(PENALTY[f["severity"]] for f in self.findings))
        grade = next(g for limit, g in ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))
                     if score >= limit)
        return {
            "tool": f"VulnHunter Pro {VERSION}", "coded_by": "Cyber OTC",
            "target": clean(self.base + self.path),
            "scanned_at": dt.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M %z"),
            "score": score, "grade": grade, "summary": counts,
            "tls": self.tls_info, "findings": self.findings, "errors": self.errors,
        }


# ---------------- Reports ----------------
def text_report(r):
    lines = ["VULNHUNTER PRO - VULNERABILITY REPORT", "Coded by Cyber OTC", "=" * 60,
             f"Target : {r['target']}", f"Date   : {r['scanned_at']}",
             f"Score  : {r['score']}/100 (Grade {r['grade']})",
             "Summary: " + "  ".join(f"{k}={v}" for k, v in r["summary"].items())]
    if r["tls"]:
        lines.append("\nSSL/TLS")
        lines += [f"  {k}: {v}" for k, v in r["tls"].items()]
    lines.append("\nFINDINGS")
    if not r["findings"]:
        lines.append("  No issues found by these checks.")
    for i, f in enumerate(r["findings"], 1):
        lines += [f"\n{i}. [{f['severity']}] {f['title']}  ({f['category']})",
                  f"   Detail: {f['detail']}", f"   Fix   : {f['fix']}"]
    if r["errors"]:
        lines.append("\nNOT COMPLETED / NOTES")
        lines += [f"  - {e}" for e in r["errors"]]
    return "\n".join(lines) + "\n"


def html_report(r):
    e = lambda v: html.escape(str(v))
    colors = {"CRITICAL": "#ff3b5c", "HIGH": "#ff8c1a", "MEDIUM": "#ffd21a",
              "LOW": "#29d3ff", "INFO": "#9aa5ad"}
    cards = "".join(
        f'<div class="box" style="border-color:{colors[k]}"><b style="color:{colors[k]}">'
        f'{v}</b><br>{k}</div>' for k, v in r["summary"].items())
    rows = "".join(
        f'<tr><td style="color:{colors[f["severity"]]}"><b>{f["severity"]}</b></td>'
        f'<td>{e(f["category"])}</td><td><b>{e(f["title"])}</b><br>{e(f["detail"])}</td>'
        f'<td>{e(f["fix"])}</td></tr>' for f in r["findings"]
    ) or '<tr><td colspan="4">No issues found by these checks.</td></tr>'
    tls = "".join(f"<li>{e(k)}: {e(v)}</li>" for k, v in r["tls"].items()) or "<li>Not available</li>"
    notes = "".join(f"<li>{e(x)}</li>" for x in r["errors"]) or "<li>None</li>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VulnHunter Pro Report</title><style>
body{{background:#050a07;color:#d7ffe3;font-family:Consolas,monospace;margin:20px}}
pre{{color:#00ff66;font-size:9px;line-height:1.1}}
h1,h2{{color:#00ff66}}
.box{{display:inline-block;border:2px solid;padding:10px 18px;margin:4px;text-align:center}}
.box b{{font-size:24px}}
table{{width:100%;border-collapse:collapse}}
td,th{{border:1px solid #1d4d2c;padding:8px;vertical-align:top;text-align:left;word-break:break-word}}
</style></head><body>
<pre>{e(BANNER)}</pre>
<h1>VulnHunter Pro - Vulnerability Report</h1>
<p>Coded by <b>Cyber OTC</b></p>
<p>Target: {e(r["target"])}<br>Date: {e(r["scanned_at"])}<br>
Score: <b>{r["score"]}/100</b> (Grade <b>{r["grade"]}</b>)</p>
{cards}
<h2>SSL/TLS</h2><ul>{tls}</ul>
<h2>Findings</h2>
<table><tr><th>Severity</th><th>Category</th><th>Issue</th><th>How to fix</th></tr>{rows}</table>
<h2>Notes</h2><ul>{notes}</ul>
</body></html>"""


def save_reports(r, folder):
    os.makedirs(folder, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9.-]+", "_", urlsplit(r["target"]).netloc)
    stem = os.path.join(folder, f"{safe}_{dt.datetime.now():%Y%m%d_%H%M%S}")
    outputs = {".html": html_report(r), ".txt": text_report(r),
               ".json": json.dumps(r, indent=2)}
    for ext, content in outputs.items():
        with open(stem + ext, "w", encoding="utf-8") as f:
            f.write(content)
    return [stem + ext for ext in outputs]


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(description="VulnHunter Pro - coded by Cyber OTC")
    ap.add_argument("url", nargs="?", help="website to scan, e.g. https://example.com")
    ap.add_argument("-o", "--output", default="reports", help="report folder")
    ap.add_argument("-t", "--timeout", type=float, default=8, help="seconds per request")
    ap.add_argument("--authorized", action="store_true",
                    help="confirm you own the target or have written permission")
    args = ap.parse_args()

    color = sys.stdout.isatty()
    if color and os.name == "nt":
        os.system("")  # enable ANSI colors on Windows
    green, reset = ("\033[92m", "\033[0m") if color else ("", "")
    print(green + BANNER + f"\n        VULNHUNTER PRO v{VERSION}  |  Coded by Cyber OTC\n" + reset)

    try:
        url = args.url or input("Enter website URL: ").strip()
        if not args.authorized:
            answer = input("Do you own this site or have written permission? (yes/no): ")
            if answer.strip().lower() != "yes":
                print("Scan cancelled.")
                return 1
        scanner = Scanner(url, args.timeout)
        result = scanner.run()
    except ValueError as e:
        print(f"[!] {e}")
        return 2
    except (OSError, http.client.HTTPException) as e:
        print(f"[!] Could not scan the target: {clean(e)}")
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\nStopped.")
        return 130

    print("\n" + text_report(result))
    for path in save_reports(result, args.output):
        print(f"[+] Saved: {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
