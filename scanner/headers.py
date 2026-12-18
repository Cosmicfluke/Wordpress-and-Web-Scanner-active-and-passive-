"""
HTTP security header checks, CORS policy, cookie flags, and server info disclosure.
These are passive — they inspect the homepage response (plus one extra
request with an Origin header for the CORS test).

Severities here are deliberately modest. A missing header is a missing
defence-in-depth layer, not an exploitable flaw, and a report that rates
"no CSP" the same as a SQL injection teaches its reader to ignore Highs.
"""

import re
from urllib.parse import urlparse

from colorama import Fore, Style

from utils.http import get
from utils.severity import finding, badge, HIGH, MEDIUM, LOW, INFO, CONFIRMED, FIRM

SECURITY_HEADERS = [
    {
        "header"     : "Strict-Transport-Security",
        "https_only" : True,
        "severity"   : MEDIUM,
        "title"      : "Missing HTTP Strict Transport Security (HSTS)",
        "description": "The Strict-Transport-Security header is not set. Browsers will not enforce HTTPS connections.",
        "impact"     : "A network attacker can downgrade a visitor's first request to HTTP and intercept it.",
        "remediation": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    {
        "header"     : "Content-Security-Policy",
        "severity"   : MEDIUM,
        "title"      : "Missing Content Security Policy (CSP)",
        "description": "No Content-Security-Policy header is present.",
        "impact"     : "No browser-level mitigation if an XSS flaw exists. Does not create a vulnerability by itself.",
        "remediation": "Define a CSP. Start in report-only mode and tighten it: Content-Security-Policy: default-src 'self'",
    },
    {
        "header"     : "X-Content-Type-Options",
        "severity"   : LOW,
        "title"      : "Missing X-Content-Type-Options Header",
        "description": "X-Content-Type-Options: nosniff is not set.",
        "impact"     : "Browsers may MIME-sniff responses, which can turn an uploaded file into executable script.",
        "remediation": "Add: X-Content-Type-Options: nosniff",
    },
    {
        "header"     : "X-Frame-Options",
        "severity"   : MEDIUM,
        "title"      : "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
        "description": "Neither X-Frame-Options nor a CSP frame-ancestors directive is set.",
        "impact"     : "The site can be embedded in a frame on another origin, enabling clickjacking.",
        "remediation": "Add: Content-Security-Policy: frame-ancestors 'self' (and X-Frame-Options: SAMEORIGIN for older browsers)",
    },
    {
        "header"     : "Referrer-Policy",
        "severity"   : LOW,
        "title"      : "Missing Referrer-Policy Header",
        "description": "Referrer-Policy is not configured.",
        "impact"     : "Full URLs, including query strings, may be sent to third-party sites in the Referer header.",
        "remediation": "Add: Referrer-Policy: strict-origin-when-cross-origin",
    },
    {
        "header"     : "Permissions-Policy",
        "severity"   : INFO,
        "title"      : "Missing Permissions-Policy Header",
        "description": "Permissions-Policy (formerly Feature-Policy) is not set.",
        "impact"     : "Browser features such as camera, microphone and geolocation are not restricted for embedded content.",
        "remediation": "Add: Permissions-Policy: geolocation=(), microphone=(), camera=()",
    },
]

SERVER_HEADERS    = ["Server", "X-Powered-By", "X-Generator", "X-AspNet-Version", "X-AspNetMvc-Version"]
SESSION_COOKIE    = re.compile(r"sess|sid|auth|token|login|logged_in|wordpress_|jwt|remember", re.I)
MIN_HSTS_MAX_AGE  = 15552000   # 180 days
EVIL_ORIGIN       = "https://lotr-cors-probe.example"


def check_header_quality(resp, is_https):
    """Headers that are present but too weak to do their job."""
    findings = []

    hsts = resp.headers.get("Strict-Transport-Security", "")
    if hsts and is_https:
        m = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
        if not m or int(m.group(1)) < MIN_HSTS_MAX_AGE:
            findings.append(finding(
                title="Weak HSTS Policy (Short max-age)", severity=LOW, confidence=CONFIRMED,
                description="Strict-Transport-Security is set, but max-age is missing or shorter than 180 days.",
                impact="Browsers forget the HTTPS-only rule quickly, reopening the downgrade window.",
                remediation="Use max-age=31536000 (one year) or longer.",
                evidence=f"Strict-Transport-Security: {hsts}",
            ))

    csp = resp.headers.get("Content-Security-Policy", "")
    if csp:
        directives = {}
        for part in csp.split(";"):
            bits = part.strip().split()
            if bits:
                directives[bits[0].lower()] = bits[1:]
        script_src = directives.get("script-src", directives.get("default-src"))
        weak = []
        if script_src is None:
            weak.append("no script-src or default-src directive")
        else:
            has_nonce = any(s.startswith(("'nonce-", "'sha")) or s == "'strict-dynamic'" for s in script_src)
            if "'unsafe-inline'" in script_src and not has_nonce:
                weak.append("script-src allows 'unsafe-inline'")
            if "'unsafe-eval'" in script_src:
                weak.append("script-src allows 'unsafe-eval'")
            if any(s in ("*", "http:", "https:", "data:") for s in script_src):
                weak.append("script-src allows any host or data: URIs")
        if weak:
            findings.append(finding(
                title="Content Security Policy Is Too Permissive", severity=LOW, confidence=CONFIRMED,
                description="A CSP is present, but it would not stop injected script: " + "; ".join(weak) + ".",
                impact="The policy provides little or no XSS mitigation in its current form.",
                remediation="Move inline scripts to nonces or hashes and remove 'unsafe-inline', 'unsafe-eval' and wildcard sources from script-src.",
                evidence=f"Content-Security-Policy: {csp[:300]}",
            ))

    xcto = resp.headers.get("X-Content-Type-Options", "")
    if xcto and xcto.strip().lower() != "nosniff":
        findings.append(finding(
            title="Invalid X-Content-Type-Options Value", severity=LOW, confidence=CONFIRMED,
            description="X-Content-Type-Options is set to something other than 'nosniff', so browsers ignore it.",
            impact="MIME sniffing is not disabled.", remediation="Set: X-Content-Type-Options: nosniff",
            evidence=f"X-Content-Type-Options: {xcto}",
        ))

    return findings


def check_cors(base_url, resp, cookie=None):
    """
    The dangerous CORS mistake is reflecting whatever Origin the request
    carries while also allowing credentials: any website can then read
    authenticated responses. That needs a request with an Origin header to
    detect, which the first version never sent.

    "ACAO: * with credentials" is listed as Critical in a lot of scanners,
    but browsers refuse that combination outright, so it is reported here
    as a misconfiguration, not as account takeover.
    """
    findings = []

    probe = get(base_url + "/", headers={"Origin": EVIL_ORIGIN}, cookie=cookie)
    if probe is not None:
        acao = probe.headers.get("Access-Control-Allow-Origin", "")
        acac = probe.headers.get("Access-Control-Allow-Credentials", "").lower()
        if acao == EVIL_ORIGIN and acac == "true":
            findings.append(finding(
                title="CORS: Arbitrary Origin Reflected With Credentials",
                severity=HIGH, confidence=FIRM,
                description="The server copies any Origin header into Access-Control-Allow-Origin and sets Access-Control-Allow-Credentials: true.",
                impact="Any website a logged-in user visits can make authenticated requests to this origin and read the responses, if the session cookie is sent cross-site (SameSite=None).",
                remediation="Compare the Origin header against an explicit allowlist before echoing it.",
                evidence=f"Request Origin: {EVIL_ORIGIN}\nAccess-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                url=base_url + "/",
            ))
            return findings
        if acao == EVIL_ORIGIN:
            findings.append(finding(
                title="CORS: Arbitrary Origin Reflected",
                severity=LOW, confidence=FIRM,
                description="The server copies any Origin header into Access-Control-Allow-Origin (without credentials).",
                impact="Any website can read this origin's unauthenticated responses. Matters only if they contain data that relies on network location for protection.",
                remediation="Compare the Origin header against an explicit allowlist before echoing it.",
                evidence=f"Request Origin: {EVIL_ORIGIN}\nAccess-Control-Allow-Origin: {acao}",
                url=base_url + "/",
            ))
            return findings

    acao = resp.headers.get("Access-Control-Allow-Origin", "")
    acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()
    if acao == "*" and acac == "true":
        findings.append(finding(
            title="CORS: Wildcard Origin Combined With Credentials (Invalid)",
            severity=LOW, confidence=CONFIRMED,
            description="Access-Control-Allow-Origin: * is sent together with Access-Control-Allow-Credentials: true.",
            impact="Browsers reject this combination, so it is not directly exploitable, but it shows the CORS policy was not set deliberately.",
            remediation="Allowlist specific origins if credentialed cross-origin access is needed, otherwise drop the credentials header.",
            evidence=f"ACAO: {acao} | ACAC: {acac}",
        ))
    elif acao == "*":
        findings.append(finding(
            title="CORS: Wildcard Origin Allowed",
            severity=INFO, confidence=CONFIRMED,
            description="Access-Control-Allow-Origin: * lets any origin read unauthenticated responses.",
            impact="Fine for public content. A concern only if the same responses include data meant to stay internal.",
            remediation="Restrict ACAO to trusted origins unless the content is intentionally public.",
            evidence=f"ACAO: {acao}",
        ))
    return findings


def _set_cookie_headers(resp):
    """Every Set-Cookie header across the redirect chain, as separate strings."""
    out = []
    for r in list(getattr(resp, "history", [])) + [resp]:
        raw = getattr(r, "raw", None)
        hdrs = getattr(raw, "headers", None)
        if hdrs is not None and hasattr(hdrs, "getlist"):
            out.extend(hdrs.getlist("Set-Cookie"))
        elif r.headers.get("Set-Cookie"):
            out.append(r.headers["Set-Cookie"])
    return out


def check_cookies(resp, is_https):
    """
    Inspect Set-Cookie headers for missing security attributes.

    Attributes are parsed properly: the old check looked for the substring
    "secure" anywhere in the header, so a cookie named "wp_secure_x" or a
    value containing "httponly" counted as flagged.
    """
    findings = []
    seen = set()

    for cookie in _set_cookie_headers(resp):
        parts = [p.strip() for p in cookie.split(";")]
        name  = parts[0].split("=", 1)[0].strip()
        if not name or name in seen:
            continue
        seen.add(name)

        attrs      = {p.split("=", 1)[0].strip().lower() for p in parts[1:]}
        is_session = bool(SESSION_COOKIE.search(name))
        severity   = MEDIUM if is_session else LOW
        # Never put the cookie VALUE in a report, it may be a live session.
        shown      = f"{name}=<redacted>; " + "; ".join(parts[1:])

        if "secure" not in attrs and is_https:
            findings.append(finding(
                title=f"Cookie Missing Secure Flag: {name}", severity=severity, confidence=CONFIRMED,
                description=f"The cookie '{name}' does not have the Secure flag set.",
                impact="The cookie is also sent over plain HTTP, where it can be intercepted.",
                remediation="Set the Secure flag on all cookies.", evidence=shown[:160],
            ))
        if "httponly" not in attrs and is_session:
            findings.append(finding(
                title=f"Session Cookie Missing HttpOnly Flag: {name}", severity=MEDIUM, confidence=CONFIRMED,
                description=f"The cookie '{name}' looks like a session or auth cookie and is readable by JavaScript.",
                impact="An XSS flaw could steal it.",
                remediation="Set the HttpOnly flag.", evidence=shown[:160],
            ))
        if "samesite" not in attrs and is_session:
            findings.append(finding(
                title=f"Session Cookie Missing SameSite Attribute: {name}", severity=LOW, confidence=CONFIRMED,
                description=f"The cookie '{name}' has no SameSite attribute.",
                impact="Behaviour falls back to the browser default (Lax in most, None in some), weakening CSRF protection.",
                remediation="Set SameSite=Lax or SameSite=Strict explicitly.", evidence=shown[:160],
            ))

    return findings


def check_server_disclosure(resp):
    """Only version numbers are worth reporting. "Server: nginx" tells an attacker nothing they couldn't fingerprint."""
    disclosed = []
    for h in SERVER_HEADERS:
        val = resp.headers.get(h)
        if val and re.search(r"\d+\.\d+", val):
            disclosed.append(f"{h}: {val}")
    if not disclosed:
        return []
    return [finding(
        title       = "Software Versions Disclosed in Response Headers",
        severity    = LOW,
        confidence  = CONFIRMED,
        description = "Response headers reveal exact server software versions.",
        impact      = "Makes it easier to match the server against known vulnerabilities for those versions.",
        remediation = "Suppress version details (server_tokens off, ServerTokens Prod, expose_php = Off).",
        evidence    = "\n".join(disclosed),
    )]


def run(base_url, resp=None, cookie=None):
    print(f"{Fore.CYAN}[*] Checking HTTP security headers, CORS, cookies...{Style.RESET_ALL}")
    findings = []

    if resp is None:
        resp = get(base_url + "/")
    if resp is None:
        raise RuntimeError("could not fetch the target for header checks")

    is_https = urlparse(resp.url or base_url).scheme == "https"
    csp      = resp.headers.get("Content-Security-Policy", "")

    for check in SECURITY_HEADERS:
        if check["header"] in resp.headers:
            continue
        if check.get("https_only") and not is_https:
            continue   # HSTS over plain HTTP is ignored by browsers; "no HTTPS" is reported by the TLS module
        if check["header"] == "X-Frame-Options" and "frame-ancestors" in csp.lower():
            continue
        evidence = "Header absent from response"
        if check["header"] == "Content-Security-Policy" and "Content-Security-Policy-Report-Only" in resp.headers:
            evidence = "Only Content-Security-Policy-Report-Only is set, which reports violations but does not block them"
        findings.append(finding(
            title=check["title"], severity=check["severity"], confidence=CONFIRMED,
            description=check["description"], impact=check["impact"],
            remediation=check["remediation"], evidence=evidence,
        ))

    findings += check_header_quality(resp, is_https)
    findings += check_cors(base_url, resp, cookie)
    findings += check_cookies(resp, is_https)
    findings += check_server_disclosure(resp)

    for f in findings:
        print(f"  {badge(f['severity'])} {f['title']}")
    if not findings:
        print(f"{Fore.GREEN}[+] All security headers present{Style.RESET_ALL}")

    return findings
