"""
WordPress authentication checks: login page exposure, CAPTCHA, lockout
behaviour, xmlrpc multicall amplification, and (opt-in) default credentials.
Active checks — only runs with --active.

Order matters here. The lockout test deliberately gets the scanner's IP
throttled, so everything that needs a working login form runs before it.

Default-credential testing is opt-in (--test-default-creds). It submits
real login attempts against real accounts, which on a production site can
lock genuine users out and will show up in the client's security logs.
That needs to be an explicit decision by the tester, not a side effect of
--active.
"""

import re

from colorama import Fore, Style

from utils import redact
from utils.http import get, post
from utils.severity import finding, badge, CRITICAL, MEDIUM, LOW, CONFIRMED, TENTATIVE

DEFAULT_CREDS = [
    ("admin", "admin"),
    ("admin", "password"),
    ("admin", "123456"),
    ("admin", "wordpress"),
    ("administrator", "administrator"),
    ("admin", "letmein"),
]

MAX_USERS_FOR_CRED_TEST = 3
LOCKOUT_ATTEMPTS        = 10

LOCKOUT_PATTERNS = [
    r"too many failed login", r"locked out", r"temporarily blocked", r"too many attempts",
    r"slow down", r"rate limit", r"attempts? remaining", r"exceeded the maximum number of login",
    r"access from your area has been temporarily limited",
]

CAPTCHA_PATTERNS = [r"g-recaptcha", r"recaptcha", r"hcaptcha", r"cf-turnstile", r"captcha"]


def _login_url(base_url):
    return f"{base_url}/wp-login.php"


def _login_form(base_url):
    """Returns the wp-login.php response if it is a real WordPress login form, else None."""
    resp = get(_login_url(base_url))
    if resp is not None and resp.status_code == 200 and "user_login" in resp.text and "wp-submit" in resp.text:
        return resp
    return None


def _is_locked_out(resp):
    if resp is None:
        return False
    if resp.status_code in (429, 403, 503):
        return True
    return any(re.search(p, resp.text, re.I) for p in LOCKOUT_PATTERNS)


def _attempt_login(base_url, username, password):
    """One login attempt. Returns (response, logged_in)."""
    resp = post(_login_url(base_url), data={
        "log": username,
        "pwd": password,
        "wp-submit": "Log In",
        "redirect_to": f"{base_url}/wp-admin/",
        "testcookie": "1",
    }, headers={"Cookie": "wordpress_test_cookie=WP%20Cookie%20check"}, allow_redirects=False)

    if resp is None:
        return None, False

    # The only reliable success signal: WordPress issues the logged-in cookie.
    # (Checking for "wp-admin" in the final URL misses interstitials such as
    # the admin e-mail confirmation screen, and can match error redirects.)
    set_cookie = resp.headers.get("Set-Cookie", "")
    return resp, "wordpress_logged_in_" in set_cookie


def check_login_page_exposed(base_url, form):
    if form is None:
        return []
    return [finding(
        title       = "WordPress Login Page Publicly Accessible",
        severity    = LOW,
        confidence  = CONFIRMED,
        description = "The wp-login.php page is publicly accessible with no access restriction.",
        impact      = "Enables targeted password guessing against discovered usernames.",
        remediation = "Restrict wp-login.php by IP or SSO where practical, and enforce MFA for all privileged accounts.",
        evidence    = "HTTP 200, login form present",
        url         = _login_url(base_url),
    )]


def check_captcha(form):
    if form is None:
        return []
    if any(re.search(p, form.text, re.I) for p in CAPTCHA_PATTERNS):
        print(f"{Fore.GREEN}[+] CAPTCHA detected on login page{Style.RESET_ALL}")
        return []
    return [finding(
        title       = "No CAPTCHA on Login Page",
        severity    = LOW,
        confidence  = TENTATIVE,
        description = "No CAPTCHA or bot challenge was found in the WordPress login form markup.",
        impact      = "Automated login attempts are not challenged. (Invisible, risk-based challenges would not be seen by this check.)",
        remediation = "Add a bot challenge to the login form, or front it with a WAF rule that does the same.",
        evidence    = "No CAPTCHA pattern in wp-login.php HTML",
    )]


def check_default_creds(base_url, discovered_users=None):
    """Opt-in. Tries a handful of default/obvious passwords, stops at the first sign of lockout."""
    findings = []
    creds    = list(DEFAULT_CREDS)

    for u in (discovered_users or [])[:MAX_USERS_FOR_CRED_TEST]:
        slug = u.get("slug") or ""
        if slug:
            creds = [(slug, slug), (slug, "password")] + creds

    seen = set()
    for username, password in creds:
        if (username, password) in seen:
            continue
        seen.add((username, password))

        resp, logged_in = _attempt_login(base_url, username, password)
        if resp is None:
            continue

        if logged_in:
            findings.append(finding(
                title       = f"Weak / Default Credentials Valid for User '{username}'",
                severity    = CRITICAL,
                confidence  = CONFIRMED,
                description = f"WordPress issued a logged-in session cookie for user '{username}' with a default or trivially guessable password.",
                impact      = "Authenticated access to WordPress as this user. For an administrator this is complete site compromise.",
                remediation = "Change the password immediately, review the account's recent activity, enforce a strong password policy and MFA.",
                # The password is masked in the report, it is printed once to the terminal for the tester.
                evidence    = f"Login as '{username}' succeeded. Password: {redact.secret(password, keep=1)}",
                url         = _login_url(base_url),
            ))
            print(f"{Fore.RED}[!!!] VALID CREDENTIALS: {username} / {password}{Style.RESET_ALL}")
            break

        if _is_locked_out(resp):
            print(f"{Fore.YELLOW}    [i] Lockout triggered during credential test, stopping{Style.RESET_ALL}")
            break

    return findings


def check_lockout(base_url):
    """
    Send LOCKOUT_ATTEMPTS failed logins for a user that does not exist and
    watch for blocking. Using a non-existent user means no real account can
    be locked by this test.
    """
    findings = []
    processed = 0

    for i in range(LOCKOUT_ATTEMPTS):
        resp, _ = _attempt_login(base_url, "lotr_lockout_probe_xzqw", f"wrong_password_{i}")
        if resp is None:
            break
        if _is_locked_out(resp):
            print(f"{Fore.GREEN}[+] Login lockout / rate limiting triggered after {i + 1} attempt(s){Style.RESET_ALL}")
            return findings
        if "login_error" in resp.text or "wp-submit" in resp.text:
            processed += 1

    # Only draw a conclusion if WordPress really processed the attempts.
    if processed >= LOCKOUT_ATTEMPTS - 1:
        findings.append(finding(
            title       = f"No Login Lockout Observed After {LOCKOUT_ATTEMPTS} Failed Attempts",
            severity    = MEDIUM,
            confidence  = TENTATIVE,
            description = (
                f"{LOCKOUT_ATTEMPTS} consecutive failed logins were processed without any block, delay "
                f"message or rate-limit response."
            ),
            impact      = (
                "Password guessing against the login form is not throttled at this volume. A lockout "
                f"threshold higher than {LOCKOUT_ATTEMPTS} (some plugins default to 20), or one keyed on "
                "existing usernames only, would not be seen by this test."
            ),
            remediation = "Enable login attempt limiting (Wordfence, Limit Login Attempts Reloaded, or a WAF rate rule) and confirm its threshold.",
            evidence    = f"{processed} of {LOCKOUT_ATTEMPTS} failed attempts returned the normal login error page",
            url         = _login_url(base_url),
        ))

    return findings


def _build_multicall_payload(attempt_count):
    """Build a system.multicall request wrapping N distinct fake login attempts."""
    calls = ""
    for i in range(attempt_count):
        calls += f"""
    <value><struct>
      <member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member>
      <member><name>params</name><value><array><data>
        <value><string>lotr_probe_user</string></value>
        <value><string>lotr_probe_pw_{i}</string></value>
      </data></array></value></member>
    </struct></value>"""

    return f"""<?xml version="1.0"?>
<methodCall>
  <methodName>system.multicall</methodName>
  <params><param><value><array><data>{calls}
  </data></array></value></param></params>
</methodCall>"""


def check_xmlrpc_bruteforce(base_url):
    """
    Does system.multicall process several login attempts inside one HTTP
    request? Three attempts for a non-existent user are batched; if three
    separate per-call faults come back, each was processed individually.
    A single top-level fault means multicall itself was refused.
    """
    findings      = []
    url           = f"{base_url}/xmlrpc.php"
    attempt_count = 3

    resp = post(url, data=_build_multicall_payload(attempt_count), headers={"Content-Type": "text/xml"})
    if resp is None or resp.status_code != 200 or "<methodResponse>" not in resp.text:
        return findings

    fault_codes = len(re.findall(r"<name>\s*faultCode\s*</name>", resp.text))
    top_level   = bool(re.search(r"<methodResponse>\s*<fault>", resp.text))

    if not top_level and fault_codes >= attempt_count:
        findings.append(finding(
            title       = "xmlrpc.php system.multicall Batches Multiple Auth Attempts",
            severity    = MEDIUM,
            confidence  = CONFIRMED,
            description = (
                f"{attempt_count} login attempts wrapped in one system.multicall request each came back "
                f"with their own result, so the server evaluated all of them from a single HTTP request."
            ),
            impact      = (
                "Hundreds of password guesses fit in one request, defeating rate limits that count "
                "requests rather than login attempts."
            ),
            remediation = "Disable xmlrpc.php if unused. Otherwise block system.multicall and restrict xmlrpc.php to trusted IPs.",
            evidence    = f"{attempt_count} attempts sent in one request, {fault_codes} individual results returned",
            url         = url,
        ))

    return findings


def run(base_url, discovered_users=None, test_default_creds=False):
    print(f"{Fore.CYAN}[*] Running authentication checks (active)...{Style.RESET_ALL}")
    findings = []

    form = _login_form(base_url)
    if form is None:
        print(f"{Fore.YELLOW}    [i] No standard login form at /wp-login.php (hidden, moved or blocked): "
              f"login-form checks skipped{Style.RESET_ALL}")

    checks = [
        lambda: check_login_page_exposed(base_url, form),
        lambda: check_captcha(form),
        lambda: check_xmlrpc_bruteforce(base_url),
    ]

    if form is not None:
        if test_default_creds:
            checks.append(lambda: check_default_creds(base_url, discovered_users))
        else:
            print(f"{Fore.YELLOW}    [i] Default-credential test not run (opt in with --test-default-creds){Style.RESET_ALL}")
        checks.append(lambda: check_lockout(base_url))   # always last: it gets this IP throttled

    for check_fn in checks:
        for f in check_fn():
            findings.append(f)
            print(f"  {badge(f['severity'])} {f['title']}")

    return findings
