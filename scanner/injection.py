# Injection and active vulnerability checks.
# Everything in this module is active only, it only runs when --active is passed.
#
# Each check works on a list of injection points, (url, parameter) pairs
# gathered from the target URL, the crawler and GET forms. Checks compare
# against a clean baseline response for the same point, and only report
# when the payload changed the response in the specific way a real
# vulnerability would.

import re
import secrets

from colorama import Fore, Style
from urllib.parse import urlparse

from utils.http import get, post
from utils.params import get_param, set_param
from utils.severity import finding, badge, CRITICAL, HIGH, MEDIUM, LOW, CONFIRMED, FIRM, TENTATIVE


# Tried against the site root in addition to whatever the crawler finds.
COMMON_PARAMS = ["s", "q", "search", "query", "id", "page", "name", "lang"]

SQLI_ERROR_PATTERNS = [
    r"You have an error in your SQL syntax",
    r"WordPress database error",
    r"Warning.{0,40}mysqli?_",
    r"supplied argument is not a valid MySQL",
    r"SQLSTATE\[\w+\]",
    r"PDOException",
    r"ORA-[0-9]{5}",
    r"Microsoft OLE DB Provider",
    r"ODBC SQL Server Driver",
    r"Unclosed quotation mark after the character string",
    r"pg_query\(\)|PG::SyntaxError|unterminated quoted string",
    r"SQLite3?::|sqlite3\.OperationalError|SQLITE_ERROR",
]

SQLI_ERROR_PROBES = ["'", "\"", "'\")"]

# Time-based blind SQLi payloads for the three most common backends.
# {d} is the delay in seconds. The same payload is sent with d=0 as a
# control: a real injection is slow with d=5 and fast with d=0.
SQLI_TIME_PAYLOADS = [
    ("MySQL / MariaDB", "' AND SLEEP({d})-- -"),
    ("MySQL / MariaDB", " AND SLEEP({d})"),
    ("PostgreSQL",      "'; SELECT pg_sleep({d})-- -"),
    ("MSSQL",           "'; WAITFOR DELAY '0:0:{d}'-- -"),
]

SQLI_DELAY_SECONDS        = 5
SQLI_BASELINE_MAX_SECONDS = 2    # if the normal request is already slow, skip time-based testing
SQLI_TIME_MAX_POINTS      = 6    # time-based testing is slow, cap how many points get it

# Command injection canary. The shell evaluates $((1300+37)) and prints
# LOTR1337. If the payload is merely reflected, the page shows the literal
# "LOTR$((1300+37))", which does not match. Reading /etc/passwd or running
# id/whoami would prove the same thing while pulling real data off the box.
CMD_CANARY   = "LOTR1337"
CMD_PAYLOADS = [
    ";echo LOTR$((1300+37))",
    "|echo LOTR$((1300+37))",
    "&&echo LOTR$((1300+37))",
    "$(echo LOTR$((1300+37)))",
    "`echo LOTR$((1300+37))`",
]
CMD_PARAMS = ["cmd", "exec", "command", "run", "ping", "host", "ip", "target", "domain"]

REDIRECT_PARAMS = ["redirect_to", "redirect", "next", "url", "return", "return_url",
                   "returnto", "continue", "dest", "destination", "goto", "r", "u"]
EVIL_HOST = "evil.example.com"


def _timed_get(url, timeout=None):
    """Returns (response, seconds). Uses the server's own response time, not wall-clock,
    so stealth-mode jitter sleeps never count towards the measurement."""
    resp = get(url, timeout=timeout)
    if resp is None:
        return None, None
    return resp, resp.elapsed.total_seconds()


# --- Reflected XSS ----------------------------------------------------------

def _reflection_context(body, index):
    """Where does a reflected value sit: inside <script>, inside a tag (attribute), or in HTML text?"""
    before = body[:index]
    lower  = before.lower()
    if lower.rfind("<script") > lower.rfind("</script"):
        return "script"
    if before.rfind("<") > before.rfind(">"):
        return "attribute"
    return "html"


def check_reflected_xss(points):
    """
    Sends a harmless canary carrying the characters that matter for XSS
    ( < > " ' ) between two random markers, then looks at what came back
    between the markers and where it landed.

    Reported only when the characters needed to break out of that specific
    context arrive unencoded in an HTML response. A payload that is echoed
    back HTML-encoded, or echoed into a JSON body, is not XSS.
    """
    findings = []
    reported = set()

    for url, param in points:
        marker = "lotr" + secrets.token_hex(3)
        probe  = f"{marker}<x>\"'{marker}"
        resp   = get(set_param(url, param, probe))

        if resp is None or marker not in resp.text:
            continue
        if "html" not in resp.headers.get("Content-Type", "").lower():
            continue

        broke_out = None
        for m in re.finditer(re.escape(marker) + r"(.{0,40}?)" + re.escape(marker), resp.text, re.S):
            middle  = m.group(1)
            context = _reflection_context(resp.text, m.start())

            if context == "html" and "<x>" in middle:
                broke_out = (context, "angle brackets are not encoded, new tags can be injected", FIRM)
            elif context == "attribute" and '"' in middle:
                broke_out = (context, "double quotes are not encoded inside a tag attribute", FIRM)
            elif context == "attribute" and "<x>" in middle:
                broke_out = (context, "angle brackets are not encoded inside a tag", FIRM)
            elif context == "attribute" and "'" in middle:
                broke_out = (context, "single quotes are not encoded inside a tag attribute "
                                      "(exploitable only if the attribute is single-quoted)", TENTATIVE)
            elif context == "script" and ("<x>" in middle or '"' in middle or "'" in middle):
                broke_out = (context, "quote or bracket characters are not escaped inside a <script> block", FIRM)

            if broke_out:
                break

        if not broke_out:
            continue

        path = urlparse(url).path
        if (path, param) in reported:
            continue
        reported.add((path, param))

        context, why, confidence = broke_out
        csp = resp.headers.get("Content-Security-Policy", "")
        findings.append(finding(
            title       = f"Reflected XSS via '{param}' Parameter ({context} context)",
            severity    = HIGH,
            confidence  = confidence,
            description = (
                f"The '{param}' parameter on {path} is reflected into the page in {context} context and {why}."
            ),
            impact      = (
                "An attacker can craft a URL that executes JavaScript in the victim's browser, "
                "enabling session hijacking, credential theft, or actions on the victim's behalf."
                + (" A Content-Security-Policy is present and may limit exploitation." if csp else "")
            ),
            remediation = (
                "Encode user input for the context it is written into (HTML body, attribute, JavaScript). "
                "In WordPress use esc_html(), esc_attr() and esc_js() / wp_json_encode() respectively."
            ),
            evidence    = f"Probe: {probe}\nReflected as: {m.group(0)[:120]}\nContext: {context}",
            url         = set_param(url, param, probe),
        ))

    return findings


# --- SQL injection ----------------------------------------------------------

def _sql_error(text):
    for pattern in SQLI_ERROR_PATTERNS:
        m = re.search(pattern, text, re.I)
        if m:
            return m.group(0)
    return None


def check_sqli_error_based(points):
    findings = []

    for url, param in points:
        original = get_param(url, param, "1")
        baseline = get(url)
        # If the clean page already contains SQL error text (a tutorial, a
        # broken widget) then error text after our probe proves nothing.
        if baseline is None or _sql_error(baseline.text):
            continue

        for probe in SQLI_ERROR_PROBES:
            fuzzed = set_param(url, param, original + probe)
            resp   = get(fuzzed)
            if resp is None:
                continue
            error = _sql_error(resp.text)
            if error:
                findings.append(finding(
                    title       = f"SQL Injection (Error-Based) via '{param}' Parameter",
                    severity    = CRITICAL,
                    confidence  = FIRM,
                    description = (
                        f"Appending {probe!r} to the '{param}' parameter on {urlparse(url).path} produced a "
                        f"database error that is absent from the normal response."
                    ),
                    impact      = (
                        "Database content may be readable or modifiable. Depending on DB "
                        "permissions, could lead to full server compromise."
                    ),
                    remediation = (
                        "Use prepared statements and parameterised queries ($wpdb->prepare() in WordPress). "
                        "Turn off error display in production."
                    ),
                    evidence    = f"Probe: {original + probe}\nError: {error[:160]}",
                    url         = fuzzed,
                ))
                break

    return findings


def check_sqli_time_based(points):
    """
    Time-based blind SQLi detection.

    One slow response proves nothing: networks stall, caches miss, WAFs
    tarpit. A hit is only reported when all three hold for the same payload:
        1. delay payload  -> slow
        2. control (same payload, zero delay) -> fast
        3. delay payload again -> slow again
    """
    findings  = []
    threshold = SQLI_DELAY_SECONDS - 0.5

    for url, param in points[:SQLI_TIME_MAX_POINTS]:
        _, base_time = _timed_get(url)
        if base_time is None:
            continue
        if base_time > SQLI_BASELINE_MAX_SECONDS:
            print(f"{Fore.YELLOW}    [i] {urlparse(url).path}?{param}: baseline too slow "
                  f"({base_time:.1f}s), skipping time-based SQLi{Style.RESET_ALL}")
            continue

        original = get_param(url, param, "1")
        hit      = False

        for db_engine, template in SQLI_TIME_PAYLOADS:
            slow_url    = set_param(url, param, original + template.format(d=SQLI_DELAY_SECONDS))
            control_url = set_param(url, param, original + template.format(d=0))

            _, first = _timed_get(slow_url, timeout=SQLI_DELAY_SECONDS + 12)
            if first is None or first < threshold:
                continue

            _, control = _timed_get(control_url, timeout=SQLI_DELAY_SECONDS + 12)
            if control is None or control > SQLI_BASELINE_MAX_SECONDS:
                continue

            _, second = _timed_get(slow_url, timeout=SQLI_DELAY_SECONDS + 12)
            if second is None or second < threshold:
                continue

            findings.append(finding(
                title       = f"Time-Based Blind SQL Injection via '{param}' Parameter ({db_engine})",
                severity    = CRITICAL,
                confidence  = FIRM,
                description = (
                    f"A {db_engine} delay payload in '{param}' slowed the response to {first:.1f}s and "
                    f"{second:.1f}s on two separate attempts, while the same payload with a zero delay "
                    f"returned in {control:.1f}s (baseline {base_time:.1f}s)."
                ),
                impact      = (
                    "Confirms SQL injection even where error messages are suppressed. "
                    "Database content may be extracted using timing as a side channel."
                ),
                remediation = (
                    "Use prepared statements and parameterised queries everywhere. "
                    "Never concatenate user input into SQL strings."
                ),
                evidence    = (
                    f"Payload: {template.format(d=SQLI_DELAY_SECONDS)}\n"
                    f"Baseline {base_time:.1f}s | delay {first:.1f}s | control {control:.1f}s | delay again {second:.1f}s"
                ),
                url         = slow_url,
            ))
            hit = True
            break

        if hit:
            continue

    return findings


# --- OS command injection ---------------------------------------------------

def check_command_injection(points):
    findings = []

    for url, param in points:
        original = get_param(url, param, "1")
        baseline = get(url)
        if baseline is None or CMD_CANARY in baseline.text:
            continue

        for payload in CMD_PAYLOADS:
            fuzzed = set_param(url, param, original + payload)
            resp   = get(fuzzed)
            if resp is not None and CMD_CANARY in resp.text:
                findings.append(finding(
                    title       = f"OS Command Injection via '{param}' Parameter",
                    severity    = CRITICAL,
                    confidence  = CONFIRMED,
                    description = (
                        f"The '{param}' parameter on {urlparse(url).path} is passed to a shell. The payload asked "
                        f"the shell to evaluate 1300+37 and the response contained the computed result."
                    ),
                    impact      = (
                        "An attacker can execute arbitrary operating system commands on "
                        "the server, this is typically full server compromise."
                    ),
                    remediation = (
                        "Never pass user input to a shell. Use language-native APIs instead "
                        "of shell commands where possible. If shelling out is unavoidable, "
                        "use strict allowlisting and parameterised subprocess calls."
                    ),
                    evidence    = f"Payload: {payload}\nResponse contained: {CMD_CANARY}",
                    url         = fuzzed,
                ))
                break

    return findings


# --- xmlrpc pingback --------------------------------------------------------

def check_xmlrpc_pingback(base_url):
    """
    Is pingback.ping callable? That is the method behind xmlrpc-based
    SSRF / port-scanning and DDoS reflection.

    The earlier version fired a pingback at the cloud metadata address and
    called it SSRF whenever the reply lacked "faultCode". WordPress answers
    every failed pingback with a fault, so that either never fired or fired
    on a WAF page that happened to return 200. Asking the server which
    methods it exposes is both more accurate and doesn't make the target
    send requests into its own internal network.
    """
    findings = []
    url  = f"{base_url}/xmlrpc.php"
    body = "<?xml version='1.0'?><methodCall><methodName>system.listMethods</methodName></methodCall>"
    resp = post(url, data=body, headers={"Content-Type": "text/xml"})

    if resp is None or resp.status_code != 200 or "<methodResponse>" not in resp.text:
        return findings

    if "pingback.ping" in resp.text:
        findings.append(finding(
            title       = "xmlrpc.php Pingback Method Enabled",
            severity    = LOW,
            confidence  = FIRM,
            description = "xmlrpc.php lists pingback.ping among its callable methods.",
            impact      = (
                "Pingbacks make the server issue HTTP requests to attacker-chosen URLs. This has been "
                "abused for DDoS reflection and for probing hosts reachable from the web server. "
                "Current WordPress releases block private address ranges, older ones do not."
            ),
            remediation = (
                "Disable xmlrpc.php if it is not needed. Otherwise remove the pingback methods with the "
                "xmlrpc_methods filter and keep WordPress core up to date."
            ),
            evidence    = "system.listMethods response includes pingback.ping",
            url         = url,
        ))

    return findings


# --- Open redirect ----------------------------------------------------------

def _redirects_offsite(location):
    """True only when the Location header's *host* is ours. A canonical redirect that
    merely carries our value along in its query string is not an open redirect."""
    if not location:
        return False
    loc = location.strip()
    if loc.startswith("//"):
        loc = "https:" + loc
    return (urlparse(loc).hostname or "").lower() == EVIL_HOST


def check_open_redirect(points, base_url):
    findings = []
    candidates = []

    for url, param in points:
        value = get_param(url, param)
        if param.lower() in REDIRECT_PARAMS or value.startswith(("http", "/")):
            candidates.append((url, param))

    seen = {(urlparse(u).path, p) for u, p in candidates}
    for path in ("/", "/wp-login.php"):
        for param in REDIRECT_PARAMS:
            if (path, param) not in seen:
                candidates.append((f"{base_url}{path}?{param}=1", param))

    reported = set()
    for url, param in candidates:
        if param in reported:
            continue
        for payload in (f"https://{EVIL_HOST}/", f"//{EVIL_HOST}/"):
            fuzzed = set_param(url, param, payload)
            resp   = get(fuzzed, allow_redirects=False)
            if resp is None or resp.status_code not in (301, 302, 303, 307, 308):
                continue
            location = resp.headers.get("Location", "")
            if _redirects_offsite(location):
                reported.add(param)
                findings.append(finding(
                    title       = f"Open Redirect via '{param}' Parameter",
                    severity    = MEDIUM,
                    confidence  = CONFIRMED,
                    description = (
                        f"{urlparse(url).path} redirects the browser to an arbitrary external host "
                        f"supplied in the '{param}' parameter."
                    ),
                    impact      = "Phishing attacks using legitimate-looking URLs that redirect to attacker-controlled sites.",
                    remediation = (
                        f"Validate '{param}' against an allowlist of internal paths or trusted hosts "
                        f"(wp_safe_redirect() / wp_validate_redirect() in WordPress)."
                    ),
                    evidence    = f"HTTP {resp.status_code}\nLocation: {location}",
                    url         = fuzzed,
                ))
                break

    return findings


def run(base_url, points=None):
    print(f"{Fore.CYAN}[*] Running injection checks (active)...{Style.RESET_ALL}")
    findings = []
    points   = points or []

    cmd_points = [(u, p) for u, p in points if p.lower() in CMD_PARAMS]
    seen = {(urlparse(u).path, p) for u, p in cmd_points}
    for name in CMD_PARAMS:
        if ("/", name) not in seen:
            cmd_points.append((f"{base_url}/?{name}=1", name))

    print(f"{Fore.CYAN}    {len(points)} injection point(s) under test{Style.RESET_ALL}")

    checks = [
        ("Reflected XSS",               lambda: check_reflected_xss(points)),
        ("SQL Injection (error-based)", lambda: check_sqli_error_based(points)),
        ("SQL Injection (time-based)",  lambda: check_sqli_time_based(points)),
        ("Command Injection",           lambda: check_command_injection(cmd_points)),
        ("xmlrpc pingback",             lambda: check_xmlrpc_pingback(base_url)),
        ("Open Redirect",               lambda: check_open_redirect(points, base_url)),
    ]

    for label, check_fn in checks:
        for f in check_fn():
            findings.append(f)
            print(f"  {badge(f['severity'])} {f['title']}")

    if not findings:
        print(f"{Fore.GREEN}[+] No injection issues found{Style.RESET_ALL}")

    return findings
