"""
Information disclosure checks: PHP path errors, non-public content and
personal data exposed through the REST API.

Evidence in this module can contain personal data (e-mail addresses).
It is masked through utils.redact before it reaches a report.
"""

import re

from colorama import Fore, Style

from utils import redact
from utils.http import get
from utils.severity import finding, badge, HIGH, MEDIUM, LOW, CONFIRMED

# A filesystem path as PHP prints it in an error: "... in /var/www/html/x.php on line 3".
# Matching the error shape (not just "/home/...") is what keeps ordinary
# links such as href="/home/about" from being reported as path disclosure.
PATH_IN_ERROR = re.compile(
    r"\sin\s(?:<b>)?((?:/|[A-Za-z]:\\)[^<>\n\"']{2,200}?\.php)(?:</b>)?(?:\son line\s|:\d+)", re.I)


def _json_list(url):
    resp = get(url)
    if resp is None or resp.status_code != 200:
        return None
    try:
        data = resp.json()
    except ValueError:
        return None
    return data if isinstance(data, list) else None


def check_path_disclosure(base_url):
    """Core files that throw a PHP error when requested directly, if display_errors is on."""
    findings = []
    triggers = [
        "/wp-includes/rss-functions.php",
        "/wp-includes/blocks/archives.php",
        "/wp-content/themes/twentytwentyone/index.php",
        "/wp-content/plugins/akismet/class.akismet.php",
        "/?author[]=1",
    ]
    for path in triggers:
        resp = get(base_url + path)
        if resp is None:
            continue
        m = PATH_IN_ERROR.search(resp.text)
        if m:
            findings.append(finding(
                title       = "Full Server Path Disclosed in PHP Error",
                severity    = LOW,
                confidence  = CONFIRMED,
                description = f"Requesting {path} produced a PHP error message containing an absolute file path.",
                impact      = "Reveals the server's directory layout and hosting account name, and shows display_errors is enabled.",
                remediation = "Set display_errors = Off for production and deny direct access to PHP files under wp-includes and wp-content.",
                evidence    = f"Path: {m.group(1)[:160]}",
                url         = base_url + path,
            ))
            break
    return findings


def check_wpjson_private_posts(base_url):
    """
    Ask the REST API for content in non-public states and check the STATUS
    of what comes back. Only an item that is really draft/private/pending/
    future counts. (The media listing was previously included, which is
    public on every WordPress site and was reported every time.)
    """
    findings = []
    non_public = {"draft", "private", "pending", "future", "trash", "auto-draft"}

    for kind in ("posts", "pages"):
        for status in ("draft", "private", "pending", "future"):
            data = _json_list(f"{base_url}/wp-json/wp/v2/{kind}?status={status}&per_page=5")
            if not data:
                continue
            leaked = [i for i in data if isinstance(i, dict) and i.get("status") in non_public]
            if leaked:
                findings.append(finding(
                    title       = f"REST API Returns Non-Public {kind.capitalize()} Without Authentication",
                    severity    = HIGH,
                    confidence  = CONFIRMED,
                    description = f"/wp-json/wp/v2/{kind}?status={status} returned {len(leaked)} item(s) whose status is '{leaked[0].get('status')}' to an unauthenticated request.",
                    impact      = "Unpublished or private content is readable by anyone.",
                    remediation = "A plugin or custom code is overriding REST permission checks. Find and fix the permission_callback involved.",
                    evidence    = f"{len(leaked)} item(s), first ID: {leaked[0].get('id')}",
                    url         = f"{base_url}/wp-json/wp/v2/{kind}?status={status}",
                ))
                break
    return findings


def check_rest_email_exposure(base_url):
    """E-mail addresses returned to anonymous REST requests (comments and users)."""
    findings = []
    for label, url, field in [
        ("comments", f"{base_url}/wp-json/wp/v2/comments?per_page=20", "author_email"),
        ("users",    f"{base_url}/wp-json/wp/v2/users?per_page=20",    "email"),
    ]:
        data = _json_list(url)
        if not data:
            continue
        emails = [i.get(field) for i in data if isinstance(i, dict) and isinstance(i.get(field), str) and "@" in i.get(field)]
        if emails:
            findings.append(finding(
                title       = f"E-mail Addresses Exposed via REST API ({label})",
                severity    = MEDIUM,
                confidence  = CONFIRMED,
                description = f"/wp-json/wp/v2/{label} returns the '{field}' field to unauthenticated requests.",
                impact      = "Personal data disclosure. Addresses can be harvested for phishing or credential stuffing.",
                remediation = "WordPress core does not expose this field publicly: a plugin or custom code is adding it. Remove the field from the public REST response.",
                evidence    = f"{len(emails)} address(es) returned, e.g. {redact.email(emails[0])}",
                url         = url,
            ))
    return findings


def run(base_url):
    print(f"{Fore.CYAN}[*] Checking for information disclosure...{Style.RESET_ALL}")
    findings = []

    # User-sitemap and wp-json index checks now live in wp_enum.py, and the
    # mu-plugins listing check in misconfig.py, so nothing is reported twice.
    for fn in (check_path_disclosure, check_wpjson_private_posts, check_rest_email_exposure):
        for f in fn(base_url):
            findings.append(f)
            print(f"  {badge(f['severity'])} {f['title']}")

    if not findings:
        print(f"{Fore.GREEN}[+] No information disclosure issues found{Style.RESET_ALL}")

    return findings
