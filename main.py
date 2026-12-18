#!/usr/bin/env python3
#
# LOTR — One scanner to rule them all.
#
# Usage:
#   python main.py -u https://target.com --markdown report.md
#   python main.py -u https://target.com --active --markdown report.md
#   python main.py -u https://target.com --mode wordpress --markdown report.md
#   python main.py -u "https://target.com/account/order?id=1001" --cookie-file a.txt --cookie2-file b.txt --active
#
# Secrets (WPScan token, session cookies) are best supplied through the
# environment or a file, not as command-line arguments: arguments end up in
# shell history and are visible to every user on the machine via `ps`.
#   WPSCAN_API_TOKEN, LOTR_COOKIE, LOTR_COOKIE2, or --cookie-file / --cookie2-file

import argparse
import os
import sys

from colorama import init as colorama_init
colorama_init(autoreset=True)

from scanner.core import run_scan
from reporter import report
from reporter import markdown as md_report
from reporter.common import collect_findings
from utils import http, redact, wporg
from utils.pathsafe import safe_output_path
from utils.severity import SEVERITY_ORDER

BANNER = r"""
  _      ___ _____ ___
 | |    / _ \_   _| _ \
 | |__ | (_) || | |   /
 |____| \___/ |_| |_|_\

 One scanner to rule them all.
 Only use against targets you have written authorisation to test.
"""


def parse_args():
    p = argparse.ArgumentParser(
        description     = "LOTR — web application and WordPress security scanner",
        formatter_class = argparse.RawTextHelpFormatter,
    )

    p.add_argument("-u", "--url", required=True, help="Target URL (include a query string to fuzz its parameters)")
    p.add_argument("--base-url", metavar="URL",
                   help="Application root, when -u is a deep link into an app installed in a sub-directory\n"
                        "(default: the host root for deep links, otherwise the -u URL itself)")

    mode = p.add_argument_group("Mode")
    mode.add_argument(
        "--mode",
        choices = ["web", "wordpress"],
        default = "web",
        help    = "web: any web app (default)\nwordpress: web + WordPress-specific checks",
    )

    scan = p.add_argument_group("Scan options")
    scan.add_argument("--active",  action="store_true", help="Enable active checks (prompts for confirmation)")
    scan.add_argument("--yes",     action="store_true", help="Skip active mode confirmation")
    scan.add_argument("--stealth", action="store_true", help="Random delays + UA rotation")
    scan.add_argument("--crawl-pages", type=int, default=25, metavar="N", help="Max pages to crawl for parameters and forms (default 25, 0 disables)")
    scan.add_argument("--active-plugins", action="store_true", help="WordPress: probe plugin wordlist actively")
    scan.add_argument("--plugin-wordlist", metavar="FILE",     help="WordPress: custom plugin slug wordlist")
    scan.add_argument("--test-default-creds", action="store_true",
                      help="WordPress, with --active: try a few default passwords against the login form.\n"
                           "Sends real login attempts to real accounts, get explicit sign-off first.")

    auth = p.add_argument_group("Authentication")
    auth.add_argument("--cookie",       metavar="COOKIE", help="Session cookie for authenticated checks (prefer --cookie-file or LOTR_COOKIE)")
    auth.add_argument("--cookie-file",  metavar="FILE",   help="Read the session cookie from a file")
    auth.add_argument("--cookie2",      metavar="COOKIE", help="Second account's cookie, enables cross-account IDOR test (or LOTR_COOKIE2)")
    auth.add_argument("--cookie2-file", metavar="FILE",   help="Read the second account's cookie from a file")

    net = p.add_argument_group("Network")
    net.add_argument("--proxy",   metavar="URL", help="Send target traffic through a proxy, e.g. http://127.0.0.1:8080 (Burp)")
    net.add_argument("--timeout", type=float, default=10, metavar="SEC", help="Per-request timeout (default 10)")
    net.add_argument("--delay",   type=float, default=0,  metavar="SEC", help="Minimum delay between requests, to respect rate limits")
    net.add_argument("--offline", action="store_true", help="Do not contact api.wordpress.org for patch-level checks")

    out = p.add_argument_group("Output")
    out.add_argument("--json",     metavar="FILE", help="Write results to JSON")
    out.add_argument("--markdown", metavar="FILE", help="Write Markdown report")
    out.add_argument("--no-redact", action="store_true", help="Do not mask e-mail addresses and secrets in report evidence")
    out.add_argument("--fail-on", choices=["critical", "high", "medium", "low"], metavar="SEVERITY",
                     help="Exit with code 2 if any finding of this severity or higher exists (for CI pipelines)")

    api = p.add_argument_group("API")
    api.add_argument("--api-token", metavar="TOKEN", help="WPScan API token for CVE lookups (prefer the WPSCAN_API_TOKEN env var)")

    return p.parse_args()


def _read_file(raw_path, what):
    try:
        safe_path = safe_output_path(raw_path)
        with open(safe_path, encoding="utf-8") as f:
            return f.read()
    except (ValueError, OSError) as e:
        print(f"[!] Could not read {what}: {e}")
        sys.exit(1)


def load_plugin_wordlist(raw_path):
    wordlist = [line.strip() for line in _read_file(raw_path, "wordlist").splitlines()
                if line.strip() and not line.startswith("#")]
    print(f"[*] Loaded {len(wordlist)} plugin slugs")
    return wordlist


def _secret(cli_value, file_path, env_name, what):
    if file_path:
        return _read_file(file_path, what).strip()
    if cli_value:
        print(f"\033[33m[!] {what} passed on the command line is visible in shell history and the process list. "
              f"Prefer {env_name} or a file.\033[0m")
        return cli_value
    return os.environ.get(env_name) or None


def main():
    args = parse_args()
    print(BANNER)

    if args.api_token:
        print("\033[33m[!] --api-token is visible in shell history and the process list. Prefer WPSCAN_API_TOKEN.\033[0m")
        os.environ["WPSCAN_API_TOKEN"] = args.api_token

    cookie  = _secret(args.cookie,  args.cookie_file,  "LOTR_COOKIE",  "Session cookie")
    cookie2 = _secret(args.cookie2, args.cookie2_file, "LOTR_COOKIE2", "Second session cookie")

    http.configure(timeout=args.timeout, delay=args.delay, proxy=args.proxy)
    redact.ENABLED = not args.no_redact
    wporg.ENABLED  = not args.offline

    if args.stealth:
        from utils import stealth
        stealth.enable()
        print("\033[33m[*] Stealth mode enabled\033[0m")

    if args.test_default_creds and not args.active:
        print("[!] --test-default-creds has no effect without --active")

    wordlist = load_plugin_wordlist(args.plugin_wordlist) if args.plugin_wordlist else None

    options = {
        "mode"               : args.mode,
        "active"             : args.active,
        "active_confirmed"   : args.yes,
        "cookie"             : cookie,
        "cookie2"            : cookie2,
        "active_plugin_probe": args.active_plugins,
        "plugin_wordlist"    : wordlist,
        "test_default_creds" : args.test_default_creds,
        "crawl_pages"        : max(0, args.crawl_pages),
        "base_url"           : args.base_url,
    }

    results = run_scan(args.url, options=options)
    report.summary(results)

    if args.json:
        report.to_json(results, args.json)
    if args.markdown:
        md_report.generate(results, args.markdown)

    if results.get("aborted"):
        sys.exit(1)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on.capitalize()]
        if any(SEVERITY_ORDER.get(f.get("severity"), 99) <= threshold for f in collect_findings(results)):
            sys.exit(2)


if __name__ == "__main__":
    main()
