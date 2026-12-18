# Core orchestrator.
#
# Order of work:
#
#   1. Normalise the target, fetch the homepage once, follow any move to a
#      canonical host, and learn what this server's "not found" looks like.
#   2. WAF detection (both modes), so evasion is in place before probing.
#   3. Map the attack surface (crawl). Parameter-based checks feed on this.
#   4. Layer 1, any web app: headers, TLS, upload discovery; with --active
#      also injection, traversal, IDOR, upload bypass, auth bypass.
#   5. Layer 2, --mode wordpress: recon, users, plugins/themes + CVEs,
#      exposed files, REST disclosure; with --active also login checks.
#
# Passive mode sends no attack payloads at all. (Traversal and IDOR fuzzing
# used to run in passive mode, as did the WAF trigger request.)
#
# Every check runs inside _run(), which records whether it completed, was
# skipped or crashed. One module throwing an exception no longer takes the
# whole scan (and all results so far) down with it, and the report can say
# what was NOT tested instead of implying a clean bill of health.

import time
import traceback

from colorama import Fore, Style

from scanner import (
    headers, ssl as ssl_mod, injection, traversal, idor, fileupload, authbypass, crawler,
)
from utils import baseline as baseline_mod
from utils import http, stealth
from utils.target import normalise, origin, same_host, TargetError


def _section(title):
    print(f"\n{Fore.MAGENTA}[{title}]{Style.RESET_ALL}")


def _confirm_active():
    """Prompt the user before running active checks."""
    print(f"\n{Fore.YELLOW}{'=' * 60}")
    print("  [!] ACTIVE MODE")
    print("  Active checks will send probing requests including")
    print("  injection payloads, upload bypass attempts, and")
    print("  auth manipulation. Only continue if you have explicit")
    print("  written authorisation to test this target.")
    print(f"{'=' * 60}{Style.RESET_ALL}")

    try:
        answer = input("  Continue? [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        answer = "n"

    return answer == "y"


def _run(results, name, key, fn, *args, default=None, **kwargs):
    """Run one check, record its outcome in results["coverage"], never raise."""
    _section(name)
    entry = {"check": name, "status": "ok", "note": ""}
    results["coverage"].append(entry)
    try:
        value = fn(*args, **kwargs)
    except KeyboardInterrupt:
        raise
    except Exception as e:
        entry["status"] = "error"
        entry["note"]   = f"{type(e).__name__}: {e}"
        results["errors"].append({"check": name, "error": entry["note"],
                                  "trace": traceback.format_exc(limit=4)})
        print(f"{Fore.RED}[!] {name} did not complete: {entry['note']}{Style.RESET_ALL}")
        value = default if default is not None else []
    if key:
        results[key] = value
    return value


def _skip(results, name, reason):
    results["coverage"].append({"check": name, "status": "skipped", "note": reason})


def _run_layer1(ctx, results):
    """Layer 1: checks that apply to any web application."""
    base_url, target_url = ctx["base_url"], ctx["target_url"]
    active, cookie       = ctx["active"], ctx["cookie"]
    surface, base        = ctx["surface"], ctx["baseline"]

    _run(results, "HTTP Security Headers / CORS / Cookies", "header_findings",
         headers.run, base_url, resp=ctx["homepage"], cookie=cookie)

    _run(results, "TLS / SSL", "ssl_findings", ssl_mod.run, base_url)
    for note in ssl_mod.NOTES:
        results["coverage"].append({"check": "TLS / SSL", "status": "partial", "note": note})

    _run(results, "File Upload", "fileupload_findings",
         fileupload.run, base_url, surface=surface, cookie=cookie, active=active, baseline=base)

    active_checks = ["Injection (XSS, SQLi, command injection, open redirect)", "Directory Traversal",
                     "IDOR", "Auth Bypass / Privilege Escalation"]
    if not active:
        for name in active_checks:
            _skip(results, name, "active check, run with --active")
        for key in ("injection_findings", "traversal_findings", "idor_findings", "authbypass_findings"):
            results[key] = []
        return

    points = crawler.injection_points(target_url, surface, extra_params=injection.COMMON_PARAMS, base_url=base_url)
    results["surface"]["injection_points"] = len(points)

    _run(results, active_checks[0], "injection_findings", injection.run, base_url, points=points)
    _run(results, active_checks[1], "traversal_findings", traversal.run, base_url, points=points)

    _run(results, active_checks[2], "idor_findings", idor.run, target_url,
         points=points, cookie=cookie, cookie2=ctx["cookie2"], not_found=base.is_not_found)
    if not cookie:
        results["coverage"][-1].update(status="partial", note="no --cookie: object-level IDOR tests need an authenticated session")

    _run(results, active_checks[3], "authbypass_findings", authbypass.run, base_url,
         target_url=target_url, cookie=cookie, baseline=base)


def _run_layer2(ctx, results):
    """Layer 2: WordPress-specific checks. Runs on top of Layer 1 when --mode wordpress is used."""
    from scanner import (
        recon, wp_enum as enum_mod, plugins, themes, misconfig, appcheck,
        infodisclosure, authcheck, bizlogic, cves,
    )
    from utils import wpscan_db

    base_url, active = ctx["base_url"], ctx["active"]
    options, base    = ctx["options"], ctx["baseline"]

    recon_result = _run(results, "WordPress Recon + Fingerprinting", None, recon.run, base_url,
                        homepage=ctx["homepage"], default={"is_wordpress": False, "version": None, "html": "", "findings": []})
    html   = recon_result.pop("html", "")
    wp_ver = recon_result.get("version")
    results["recon"]          = recon_result
    results["recon_findings"] = recon_result.pop("findings", [])

    if not recon_result["is_wordpress"]:
        print(f"{Fore.RED}[-] WordPress not detected — skipping WP-specific checks{Style.RESET_ALL}")
        _skip(results, "WordPress-specific checks", "target was not identified as WordPress")
        return

    enum_result = _run(results, "User Enumeration", None, enum_mod.run, base_url,
                       default={"users": [], "findings": [], "xmlrpc_enabled": False})
    results["enumeration_findings"] = enum_result.pop("findings", [])
    results["enumeration"]          = enum_result

    plugin_result = _run(
        results, "Plugin Detection + CVE Lookup", None, plugins.run, base_url,
        html         = html,
        wordlist     = options.get("plugin_wordlist"),
        active_probe = options.get("active_plugin_probe", False),
        waf_detected = results["waf"]["detected"],
        core_version = wp_ver,
        namespaces   = enum_result.get("rest_namespaces"),
        baseline     = base,
        extra_html   = ctx["page_html"],
        default      = ({}, []),
    )
    results["plugins"], results["plugin_findings"] = plugin_result
    if not options.get("active_plugin_probe"):
        results["coverage"][-1].update(
            status="partial",
            note="passive detection only: plugins that load no front-end assets are missed (add --active-plugins)")

    theme_result = _run(results, "Theme Detection + CVE Lookup", None, themes.run, base_url, html,
                        core_version=wp_ver, default=({}, []))
    results["themes"], results["theme_findings"] = theme_result

    core_vulns = wpscan_db.wordpress_vulns(wp_ver) if wp_ver else []
    results["core_vulnerabilities"] = core_vulns
    results["core_findings"] = cves.to_findings(
        "WordPress core", "WordPress", wp_ver, core_vulns, recon_result.get("version_confidence") or "medium")
    if core_vulns:
        print(f"\n{Fore.RED}[!] WordPress {wp_ver} has {len(core_vulns)} known vulnerabilities{Style.RESET_ALL}")
    if not wp_ver:
        _skip(results, "WordPress core CVE lookup", "core version could not be fingerprinted")

    _run(results, "Misconfigurations + Sensitive Files", "misconfigurations_findings", misconfig.run, base_url, baseline=base)
    _run(results, "Application Checks", "app_findings", appcheck.run, base_url, html, active=active)
    _run(results, "Information Disclosure", "infodisclosure_findings", infodisclosure.run, base_url)
    _run(results, "Business Logic", "bizlogic_findings", bizlogic.run, base_url, active=active)

    if active:
        _run(results, "WordPress Auth Checks", "auth_findings", authcheck.run, base_url,
             discovered_users   = enum_result.get("users", []),
             test_default_creds = options.get("test_default_creds", False))
        if not options.get("test_default_creds"):
            _skip(results, "Default credential test", "opt-in, run with --test-default-creds")
    else:
        results["auth_findings"] = []
        _skip(results, "WordPress Auth Checks", "active check, run with --active")

    results["wpscan_api"] = dict(wpscan_db.STATUS)
    for problem in wpscan_db.STATUS["problems"]:
        results["coverage"].append({"check": "WPScan CVE database", "status": "partial", "note": problem})


def run_scan(raw_url, options=None):
    options = options or {}
    mode    = options.get("mode", "web")
    active  = options.get("active", False)
    cookie  = options.get("cookie")
    started = time.time()

    results = {
        "target": raw_url, "mode": mode, "active_mode": active,
        "coverage": [], "errors": [], "surface": {},
    }

    try:
        base_url, target_url = normalise(raw_url, options.get("base_url"))
    except TargetError as e:
        results["aborted"] = f"Invalid target URL: {e}"
        print(f"{Fore.RED}[!] {results['aborted']}{Style.RESET_ALL}")
        return results

    # Confirm active mode before doing anything
    if active and not options.get("active_confirmed"):
        if not _confirm_active():
            print(f"{Fore.YELLOW}[!] Active mode cancelled — running passive only{Style.RESET_ALL}")
            active = False
            results["active_mode"] = False

    # Reachability. If we cannot fetch the target at all, say so and stop: a
    # scan that silently gets None for every request "finds nothing".
    homepage = http.get(base_url + "/", cookie=cookie)
    if homepage is None:
        results["aborted"] = (f"Could not connect to {base_url} (DNS, connection, TLS or timeout error). "
                              f"Nothing was tested.")
        print(f"{Fore.RED}[!] {results['aborted']}{Style.RESET_ALL}")
        return results

    # apex -> www, http -> https: scan the host the site actually lives on.
    if origin(homepage.url) != origin(base_url) and homepage.history:
        new_origin = origin(homepage.url)
        if same_host(new_origin, base_url) or \
                new_origin.split("://")[1].removeprefix("www.") == origin(base_url).split("://")[1].removeprefix("www."):
            print(f"{Fore.YELLOW}[*] Target redirects to {new_origin}, scanning that origin{Style.RESET_ALL}")
            target_url = new_origin + target_url[len(origin(target_url)):]
            base_url   = new_origin + base_url[len(origin(base_url)):]
        else:
            print(f"{Fore.YELLOW}[!] Target redirects off-host to {new_origin}. Staying on {origin(base_url)} "
                  f"(out of scope unless you pass that URL explicitly).{Style.RESET_ALL}")

    results["target"]   = target_url
    results["base_url"] = base_url

    print(f"\n{Fore.MAGENTA}{'=' * 60}{Style.RESET_ALL}")
    print(f"{Fore.MAGENTA}  LOTR  |  {base_url}{Style.RESET_ALL}")
    print(f"{Fore.MAGENTA}  Mode: {mode.upper()}  |  Active: {'YES' if active else 'NO'}{Style.RESET_ALL}")
    print(f"{Fore.MAGENTA}{'=' * 60}{Style.RESET_ALL}")

    if homepage.status_code >= 400:
        print(f"{Fore.YELLOW}[!] Homepage returned HTTP {homepage.status_code}. Results will be limited.{Style.RESET_ALL}")
        results["coverage"].append({"check": "Target reachability", "status": "partial",
                                    "note": f"homepage returned HTTP {homepage.status_code}"})

    from scanner import waf
    waf_out = _run(results, "WAF Detection", None, waf.run, base_url, resp=homepage, active=active,
                   default=({"detected": False, "name": None, "confidence": None}, []))
    results["waf"], results["waf_findings"] = waf_out
    if results["waf"]["detected"]:
        stealth.enable_waf_evasion()

    base = baseline_mod.for_target(base_url)
    if base.wildcard:
        print(f"{Fore.YELLOW}[*] Server answers HTTP 200 for non-existent paths. "
              f"Path checks will compare against that not-found page.{Style.RESET_ALL}")
    results["soft_404"] = base.wildcard

    surface = _run(results, "Attack Surface Mapping", None, crawler.run, base_url,
                   start_url=target_url if "?" not in target_url else None,
                   start_html=homepage.text if homepage.status_code == 200 and target_url == base_url + "/" else None,
                   max_pages=options.get("crawl_pages", 25), cookie=cookie,
                   default={"pages": [], "param_urls": [], "forms": []})
    results["surface"] = {
        "pages"      : len(surface["pages"]),
        "param_urls" : surface["param_urls"],
        "forms"      : [{k: f[k] for k in ("action", "method", "has_file", "page")} for f in surface["forms"]],
    }

    # A few extra pages' HTML helps plugin detection: plugins often load
    # assets only on the pages that use them (shop, contact, checkout).
    page_html = []
    if mode == "wordpress":
        for url in surface["pages"][1:6]:
            resp = http.get(url, cookie=cookie)
            if resp is not None and resp.status_code == 200:
                page_html.append(resp.text)

    ctx = {
        "base_url": base_url, "target_url": target_url, "active": active, "cookie": cookie,
        "cookie2": options.get("cookie2"), "options": options, "homepage": homepage,
        "surface": surface, "baseline": base, "page_html": page_html,
    }

    try:
        _run_layer1(ctx, results)
        if mode == "wordpress":
            _run_layer2(ctx, results)
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[!] Interrupted. Writing partial results.{Style.RESET_ALL}")
        results["coverage"].append({"check": "Scan", "status": "partial", "note": "interrupted by operator"})

    # Was the scanner being blocked? If so the negatives mean less.
    results["http_stats"] = dict(http.STATS)
    ratio = http.blocked_ratio()
    if ratio >= 0.25 and http.STATS["requests"] >= 20:
        note = (f"{ratio:.0%} of requests were answered 403/429/503: the target (or a WAF) was blocking the "
                f"scanner, so missing findings are not evidence of absence")
        results["coverage"].append({"check": "Scan reliability", "status": "partial", "note": note})
        print(f"\n{Fore.YELLOW}[!] {note}{Style.RESET_ALL}")

    elapsed = round(time.time() - started, 1)
    results["elapsed_seconds"] = elapsed

    print(f"\n{Fore.MAGENTA}{'=' * 60}{Style.RESET_ALL}")
    print(f"{Fore.MAGENTA}  Scan complete in {elapsed}s  ({http.STATS['requests']} requests){Style.RESET_ALL}")
    print(f"{Fore.MAGENTA}{'=' * 60}{Style.RESET_ALL}")

    return results
