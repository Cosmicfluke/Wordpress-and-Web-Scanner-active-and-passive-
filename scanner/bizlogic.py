"""
Business logic checks: wp-cron exposure and username enumeration through
the login and password-reset forms.

Exposed-file checks (git, backups, upload listings) moved to misconfig.py
so each issue is reported once.
"""

import re

from colorama import Fore, Style

from utils.http import get, post
from utils.severity import finding, badge, LOW, INFO, CONFIRMED, FIRM

PROBE_USER = "lotr_no_such_user_xq7"


def check_wpcron_external_trigger(base_url):
    """
    wp-cron.php responding to external requests is the default on nearly
    every WordPress install. Info only.
    """
    findings = []
    url  = f"{base_url}/wp-cron.php"
    resp = get(url)
    # A working wp-cron.php returns 200 with an empty body.
    if resp is not None and resp.status_code == 200 and len(resp.text.strip()) == 0:
        findings.append(finding(
            title       = "wp-cron.php Externally Accessible (Default Behaviour)",
            severity    = INFO,
            confidence  = FIRM,
            description = "wp-cron.php responds to external requests, which is standard unless DISABLE_WP_CRON is set.",
            impact      = "Low: repeated triggering can add load on sites with heavy scheduled tasks.",
            remediation = "Optional hardening: set DISABLE_WP_CRON and run wp-cron from a system cron job.",
            evidence    = "HTTP 200 with empty body",
            url         = url,
        ))
    return findings


def check_reset_enumeration(base_url):
    """
    Submit the lost-password form for a user that does not exist. If
    WordPress answers with its "no account with that username" error, the
    form confirms which usernames are valid.

    Active: it submits a form. No e-mail is sent because the user does not
    exist. (The earlier version looked for the error text on the empty form
    without submitting anything, so it could never fire.)
    """
    findings = []
    url  = f"{base_url}/wp-login.php?action=lostpassword"
    form = get(url)
    if form is None or form.status_code != 200 or "user_login" not in form.text:
        return findings

    resp = post(url, data={"user_login": PROBE_USER, "redirect_to": "", "wp-submit": "Get New Password"},
                allow_redirects=False)
    if resp is None or resp.status_code != 200:
        return findings

    if re.search(r"There is no account with that username or email address|Invalid username or email|"
                 r"no user registered with that", resp.text, re.I):
        findings.append(finding(
            title       = "Username Enumeration via Password Reset Form",
            severity    = LOW,
            confidence  = CONFIRMED,
            description = "The lost-password form states explicitly when a username or e-mail address does not exist.",
            impact      = "An attacker can test which usernames and e-mail addresses have accounts on the site.",
            remediation = "Return one generic message for every submission, e.g. 'If an account exists, a reset link has been sent.'",
            evidence    = f"Submitting '{PROBE_USER}' returned an account-not-found error",
            url         = url,
        ))
    return findings


def check_login_enumeration(base_url):
    """wp-login.php tells you whether the username or the password was wrong, unless that message is filtered."""
    findings = []
    url  = f"{base_url}/wp-login.php"
    resp = post(url, data={"log": PROBE_USER, "pwd": "x", "wp-submit": "Log In", "testcookie": "1"},
                headers={"Cookie": "wordpress_test_cookie=WP%20Cookie%20check"}, allow_redirects=False)
    if resp is None or resp.status_code != 200:
        return findings
    if re.search(r"is not registered on this site|Unknown username|Invalid username", resp.text, re.I):
        findings.append(finding(
            title       = "Username Enumeration via Login Error Message",
            severity    = LOW,
            confidence  = CONFIRMED,
            description = "The login form reports that a username is not registered, rather than a generic failure.",
            impact      = "Valid usernames can be confirmed one at a time through the login form.",
            remediation = "Filter login_errors to return one generic message for all failures.",
            evidence    = f"Login as '{PROBE_USER}' returned a username-specific error",
            url         = url,
        ))
    return findings


def run(base_url, active=False):
    print(f"{Fore.CYAN}[*] Running business logic checks...{Style.RESET_ALL}")
    findings = []

    checks = [(check_wpcron_external_trigger, (base_url,))]
    if active:
        checks += [(check_reset_enumeration, (base_url,)), (check_login_enumeration, (base_url,))]

    for fn, args in checks:
        for f in fn(*args):
            findings.append(f)
            print(f"  {badge(f['severity'])} {f['title']}")

    if not findings:
        print(f"{Fore.GREEN}[+] No business logic issues found{Style.RESET_ALL}")

    return findings
