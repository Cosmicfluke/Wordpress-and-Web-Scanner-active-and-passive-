"""
Application-level checks: PHP error leakage, open registration, and
author disclosure in feeds.
"""

import re

from colorama import Fore, Style

from utils.http import get
from utils.severity import finding, badge, MEDIUM, LOW, FIRM, CONFIRMED

# PHP's own error format: "<b>Warning</b>: message in <b>/path/file.php</b> on line <b>12</b>"
# (or the plain-text equivalent). Requiring the "in <file> on line <n>" tail keeps
# ordinary page text that happens to say "Warning:" from matching.
PHP_ERROR = re.compile(
    r"(?:<b>)?(Fatal error|Parse error|Warning|Notice|Deprecated)(?:</b>)?:\s.{0,300}?\sin\s(?:<b>)?"
    r"([A-Za-z]:\\[^<\n]{3,200}|/[^<\n]{3,200}?\.php)(?:</b>)?\son line\s(?:<b>)?\d+",
    re.S,
)


def check_debug_mode(base_url, html):
    findings = []
    m = PHP_ERROR.search(html or "")
    if m:
        findings.append(finding(
            title       = "PHP Errors Displayed to Visitors",
            severity    = MEDIUM,
            confidence  = CONFIRMED,
            description = f"A PHP {m.group(1).lower()} with a full file path is printed in the page source.",
            impact      = "Reveals server paths, plugin/theme internals and sometimes query fragments. Indicates WP_DEBUG_DISPLAY or display_errors is on in production.",
            remediation = "Set WP_DEBUG_DISPLAY to false (and display_errors = Off). Log errors to a file outside the web root instead.",
            evidence    = re.sub(r"<[^>]+>", "", m.group(0))[:200],
            url         = base_url + "/",
        ))
    return findings


def check_open_registration(base_url):
    findings = []
    url  = f"{base_url}/wp-login.php?action=register"
    resp = get(url)
    if resp is not None and resp.status_code == 200 and "user_login" in resp.text and "user_email" in resp.text:
        findings.append(finding(
            title       = "Open User Registration Enabled",
            severity    = LOW,
            confidence  = CONFIRMED,
            description = "Anyone can create an account at /wp-login.php?action=register.",
            impact      = "Gives an attacker an authenticated foothold. Many plugin vulnerabilities require only a subscriber-level account.",
            remediation = 'Disable "Anyone can register" in Settings > General unless it is required, and confirm the default role is Subscriber.',
            evidence    = "Registration form returned (user_login and user_email fields present)",
            url         = url,
        ))
    return findings


def check_feed_disclosure(base_url):
    findings = []
    for path in ["/feed/", "/?feed=rss2"]:
        url  = base_url + path
        resp = get(url)
        if resp is None or resp.status_code != 200 or "<rss" not in resp.text:
            continue
        creators = list(dict.fromkeys(re.findall(r"<dc:creator>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</dc:creator>", resp.text)))
        if creators:
            findings.append(finding(
                title       = "RSS Feed Discloses Author Names",
                severity    = LOW,
                confidence  = FIRM,
                description = f"The feed at {path} names the author of each post.",
                impact      = "Display names are often identical or close to login names, which helps username guessing.",
                remediation = "Set a display name that differs from the login name for every author, or filter the_author in feeds.",
                evidence    = f"{len(creators)} distinct author name(s) in feed, e.g. {creators[0][:40]}",
                url         = url,
            ))
        break
    return findings


def run(base_url, html, active=False):
    print(f"{Fore.CYAN}[*] Running application-level checks...{Style.RESET_ALL}")
    findings = []

    # Not reported any more: "XML sitemap publicly accessible" and "oEmbed
    # discloses author". A public sitemap is the point of a sitemap, and the
    # oEmbed author is now folded into user enumeration (wp_enum.py).
    for check_fn, args in [
        (check_debug_mode,        (base_url, html)),
        (check_open_registration, (base_url,)),
        (check_feed_disclosure,   (base_url,)),
    ]:
        for f in check_fn(*args):
            findings.append(f)
            print(f"  {badge(f['severity'])} {f['title']}")

    if not findings:
        print(f"{Fore.GREEN}[+] No application-level issues found{Style.RESET_ALL}")

    return findings
