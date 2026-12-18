# Plugin detection: passive scan from HTML + WAF-aware active wordlist probing.
# When WAF evasion mode is on, cover requests are interspersed between probes.
#
# Getting the VERSION right matters more than anything else in this file,
# because every CVE match downstream depends on it. Things that used to go
# wrong:
#
#   - ?ver= on a plugin asset is often not the plugin's version. When a
#     plugin enqueues a file without a version, WordPress appends the CORE
#     version. A site on WP 6.4.3 made every such plugin look like "6.4.3".
#   - Different assets of one plugin carry different ?ver= values, and the
#     last one seen won.
#   - A plugin found with no version was looked up anyway and every CVE in
#     its history was reported as present.
#
# Now: asset versions equal to the core version are ignored, the most
# common remaining value wins, readme.txt is consulted as a second source,
# and each plugin records where its version came from.

import random
import re
from collections import Counter, defaultdict

from colorama import Fore, Style

from scanner import cves
from utils import wpscan_db, wporg, stealth
from utils.http import get
from utils.severity import finding, MEDIUM, LOW, FIRM, TENTATIVE

_rng = random.SystemRandom()

VERSION     = r"\d+(?:\.\d+){1,3}"
PLUGIN_REF  = re.compile(r"wp-content\\?/plugins\\?/([a-zA-Z0-9_\-]+)\\?/[^'\"\s<>]*?\?ver=(" + VERSION + r")")
PLUGIN_ANY  = re.compile(r"wp-content\\?/plugins\\?/([a-zA-Z0-9_\-]+)\\?/")

# REST API namespaces that identify a plugin even when no asset is loaded on the page.
NAMESPACE_TO_SLUG = {
    "contact-form-7": "contact-form-7", "wc": "woocommerce", "yoast": "wordpress-seo",
    "jetpack": "jetpack", "elementor": "elementor", "wordfence": "wordfence",
    "rankmath": "seo-by-rank-math", "akismet": "akismet", "redirection": "redirection",
    "litespeed": "litespeed-cache", "wpforms": "wpforms-lite", "tribe": "the-events-calendar",
    "gf": "gravityforms", "acf": "advanced-custom-fields", "mailpoet": "mailpoet",
    "wp-rocket": "wp-rocket", "updraftplus": "updraftplus", "aioseo": "all-in-one-seo-pack",
    "wpml": "sitepress-multilingual-cms", "wordpress-popular-posts": "wordpress-popular-posts",
    "wp-statistics": "wp-statistics", "buddypress": "buddypress", "bbp-api": "bbpress",
    "learnpress": "learnpress", "ldlms": "sfwd-lms", "wp-mail-smtp": "wp-mail-smtp",
    "google-site-kit": "google-site-kit", "wpcf7r": "wpcf7-redirect", "forminator": "forminator",
}

# Real wordpress.org slugs (several entries in the old list were product
# names, e.g. "yoast-seo" and "rankmath", which never match a plugin directory).
DEFAULT_WORDLIST = [
    "akismet", "wordpress-seo", "elementor", "elementor-pro", "contact-form-7", "woocommerce",
    "jetpack", "wp-super-cache", "wpforms-lite", "all-in-one-seo-pack", "seo-by-rank-math",
    "duplicate-post", "classic-editor", "really-simple-ssl", "wordfence", "updraftplus",
    "ninja-forms", "wp-fastest-cache", "litespeed-cache", "w3-total-cache", "wp-rocket",
    "wp-mail-smtp", "sucuri-scanner", "better-wp-security", "all-in-one-wp-security-and-firewall",
    "loginizer", "limit-login-attempts-reloaded", "wp-file-manager", "wps-hide-login",
    "advanced-custom-fields", "advanced-custom-fields-pro", "gravityforms", "bbpress", "buddypress",
    "woocommerce-subscriptions", "woocommerce-memberships", "woocommerce-payments",
    "the-events-calendar", "tablepress", "wp-migrate-db", "duplicator", "backupbuddy",
    "backwpup", "all-in-one-wp-migration", "worker", "mainwp-child", "wp-optimize",
    "wp-smushit", "imagify", "shortpixel-image-optimiser", "ewww-image-optimizer",
    "essential-addons-for-elementor-lite", "elementskit-lite", "happy-elementor-addons",
    "premium-addons-for-elementor", "header-footer-elementor", "royal-elementor-addons",
    "js_composer", "revslider", "LayerSlider", "bb-plugin", "beaver-builder-lite-version",
    "divi-builder", "fusion-builder", "brizy", "oxygen", "kingcomposer", "siteorigin-panels",
    "user-role-editor", "members", "profile-builder", "ultimate-member", "paid-memberships-pro",
    "restrict-content", "learnpress", "lifterlms", "tutor", "sfwd-lms", "sensei-lms",
    "easy-digital-downloads", "give", "stripe", "woocommerce-gateway-stripe",
    "polylang", "sitepress-multilingual-cms", "translatepress-multilingual", "weglot", "loco-translate",
    "wp-seopress", "autodescription", "broken-link-checker", "google-analytics-for-wordpress",
    "google-site-kit", "cookie-law-info", "complianz-gdpr", "gdpr-cookie-compliance",
    "wp-cerber", "cleantalk-spam-protect", "insert-headers-and-footers",
    "header-footer-code-manager", "code-snippets", "custom-post-type-ui", "pods",
    "ninja-tables", "popup-maker", "mailchimp-for-wp", "mailpoet", "fluent-smtp", "post-smtp",
    "fluentform", "formidable", "forminator", "autoptimize", "wp-asset-clean-up",
    "svg-support", "safe-svg", "enhanced-media-library", "media-library-assistant",
    "wp-cloudflare-page-cache", "sg-cachepress", "hummingbird-performance", "redis-cache",
    "redirection", "wp-statistics", "social-warfare", "wp-google-maps", "wp-fastest-cache",
    "nextgen-gallery", "the-plus-addons-for-elementor-page-builder", "wp-automatic",
    "backup-backup", "wpvivid-backuprestore", "file-manager-advanced", "litespeed-cache",
]


def detect_from_html(html, core_version=None):
    """
    Returns {slug: {"version": str|None, "source": str}}.
    A ?ver= value equal to the core version is treated as "no version".
    """
    seen = defaultdict(Counter)
    for slug, ver in PLUGIN_REF.findall(html or ""):
        seen[slug][ver] += 1

    found = {}
    for slug, counts in seen.items():
        if core_version:
            counts.pop(core_version, None)
        if counts:
            found[slug] = {"version": counts.most_common(1)[0][0], "source": "asset ?ver="}
        else:
            found[slug] = {"version": None, "source": "asset path (?ver= equals core version, ignored)"}

    for slug in PLUGIN_ANY.findall(html or ""):
        found.setdefault(slug, {"version": None, "source": "asset path"})

    return found


def detect_from_namespaces(namespaces):
    found = {}
    for ns in namespaces or []:
        slug = NAMESPACE_TO_SLUG.get(ns.split("/")[0].lower())
        if slug:
            found[slug] = {"version": None, "source": f"REST namespace {ns}"}
    return found


def readme_version(base_url, slug, baseline=None):
    """
    Read the plugin's readme.txt. Returns (exists, version).
    "Stable tag" is preferred, falling back to the first changelog heading
    when the stable tag is "trunk" or missing.
    """
    for name in ("readme.txt", "README.txt"):
        path = f"/wp-content/plugins/{slug}/{name}"
        resp = get(base_url + path)
        if resp is None or resp.status_code != 200:
            continue
        if baseline is not None and baseline.is_not_found(resp, path):
            continue
        text = resp.text
        # Must look like a WordPress plugin readme, not an HTML error page.
        if "<html" in text[:500].lower() or not re.search(r"===.+===|Stable tag|Requires at least|Tested up to", text):
            continue
        m = re.search(r"^[ \t]*Stable tag:[ \t]*(" + VERSION + r")", text, re.I | re.M)
        if m:
            return True, m.group(1)
        m = re.search(r"==\s*Changelog\s*==.*?^[ \t]*=+[ \t]*v?(" + VERSION + r")", text, re.I | re.S | re.M)
        if m:
            return True, m.group(1)
        return True, None
    return False, None


def probe_wordlist(base_url, wordlist, waf_detected=False, baseline=None):
    found = {}
    slugs = list(dict.fromkeys(wordlist))

    if waf_detected:
        _rng.shuffle(slugs)

    for i, slug in enumerate(slugs):
        exists, ver = readme_version(base_url, slug, baseline)
        if exists:
            found[slug] = {"version": ver, "source": "readme.txt (wordlist probe)"}

        if waf_detected and i % 3 == 2:
            stealth.cover_request(base_url)

    return found


def run(base_url, html, wordlist=None, active_probe=False, waf_detected=False,
        core_version=None, namespaces=None, baseline=None, extra_html=()):
    """Returns (plugins_dict, findings)."""
    print(f"{Fore.CYAN}[*] Detecting plugins from page source...{Style.RESET_ALL}")

    plugins = detect_from_namespaces(namespaces)
    for page in list(extra_html) + [html]:
        for slug, info in detect_from_html(page, core_version).items():
            if slug not in plugins or (info["version"] and not plugins[slug]["version"]):
                plugins[slug] = info

    if active_probe:
        wl   = wordlist or DEFAULT_WORDLIST
        mode = "WAF-evasion mode" if waf_detected else "standard mode"
        print(f"{Fore.CYAN}[*] Active plugin probe ({len(wl)} slugs, {mode})...{Style.RESET_ALL}")
        for slug, info in probe_wordlist(base_url, wl, waf_detected, baseline).items():
            if slug not in plugins or not plugins[slug]["version"]:
                plugins[slug] = info

    results, findings = {}, []
    if not plugins:
        print(f"{Fore.YELLOW}[!] No plugins detected{Style.RESET_ALL}")
        return results, findings

    outdated = []

    for slug, info in sorted(plugins.items()):
        version, source = info["version"], info["source"]
        confidence = "medium"

        # Cross-check (or fill in) the version from readme.txt.
        if "readme.txt" not in source:
            _, rv = readme_version(base_url, slug, baseline)
            if rv and not version:
                version, source = rv, "readme.txt"
            elif rv and version and rv == version:
                confidence = "high"
            elif rv and version and rv != version:
                source += f" (readme.txt says {rv})"
                confidence = "low"
        if not version:
            confidence = None

        print(f"{Fore.GREEN}[+] Plugin: {slug} (version: {version or 'unknown'}"
              f"{', via ' + source if source else ''}){Style.RESET_ALL}")

        vulns = wpscan_db.plugin_vulns(slug, version)
        for v in vulns:
            tag = "" if v["status"] == "verified" else " [UNVERIFIED: version unknown]"
            print(f"{Fore.RED}    [CVE] {v['title']} (CVSS: {v.get('cvss') or '?'}){tag}{Style.RESET_ALL}")
        findings += cves.to_findings("Plugin", slug, version, vulns, "high" if confidence == "high" else "medium")

        info_org = wporg.plugin_info(slug)
        latest   = info_org["latest"] if info_org else None
        if info_org and info_org.get("closed"):
            findings.append(finding(
                title       = f"Plugin Removed From WordPress.org: {slug}",
                severity    = MEDIUM,
                confidence  = TENTATIVE,
                description = f"The plugin '{slug}' is installed, but WordPress.org has closed its listing"
                              + (f" (reason given: {info_org['reason']})." if info_org.get("reason") else "."),
                impact      = "Closed plugins receive no further updates. Closures are frequently the result of an unpatched security issue.",
                remediation = "Find out why the plugin was closed and replace it with a maintained alternative.",
                evidence    = f"api.wordpress.org reports '{slug}' as closed. Installed version: {version or 'unknown'}",
            ))
        elif latest and version and wporg.is_outdated(version, latest):
            outdated.append(f"{slug}: installed {version}, current {latest}")

        results[slug] = {
            "version": version, "version_source": source, "version_confidence": confidence,
            "latest_version": latest, "vulnerabilities": vulns,
        }

    if outdated:
        findings.append(finding(
            title       = f"{len(outdated)} Plugin(s) Out of Date",
            severity    = LOW,
            confidence  = FIRM,
            description = "Installed plugin versions are behind the current release on WordPress.org.",
            impact      = "Outdated plugins are the most common route to WordPress compromise. Specific known vulnerabilities are listed separately where a WPScan token was supplied.",
            remediation = "Update the listed plugins and enable auto-updates where change control allows.",
            evidence    = "\n".join(outdated),
        ))

    return results, findings
