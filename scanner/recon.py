# WordPress recon module.
# Confirms target is WordPress and fingerprints the core version.
# Always tries alternate paths alongside homepage detection — handles
# Cloudflare caching and custom themes that strip WP indicators.
#
# Version fingerprinting collects every signal it can find and reports the
# best one together with where it came from. Sources, most to least
# trustworthy:
#   generator meta tag / feed generator / OPML generator   (WordPress says so itself)
#   ?ver= on core-only assets                              (strong, cache-bust string)
#   readme.html                                            (old installs only)

import re
from collections import Counter

from colorama import Fore, Style

from utils import wporg
from utils.http import get
from utils.severity import finding, HIGH, LOW, FIRM, TENTATIVE

GENERATOR_META = [
    re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']WordPress ([\d.]+)', re.I),
    re.compile(r'<meta[^>]+content=["\']WordPress ([\d.]+)["\'][^>]+name=["\']generator["\']', re.I),
]

# Assets shipped with core and versioned with the core version.
CORE_ASSET_VER = re.compile(
    r'wp-includes/(?:js/wp-emoji-release\.min\.js|css/dist/block-library/style(?:\.min)?\.css|'
    r'js/wp-embed(?:\.min)?\.js|css/dashicons(?:\.min)?\.css|css/buttons(?:\.min)?\.css)\?ver=(\d+\.\d+(?:\.\d+)?)'
)

FEED_GENERATOR = re.compile(r"<generator>https?://wordpress\.org/\?v=([\d.]+)</generator>", re.I)
OPML_GENERATOR = re.compile(r'generator="WordPress/([\d.]+)"', re.I)

WP_INDICATORS = ["wp-content/", "wp-includes/", "/wp-json/"]


def _is_wp_html(html):
    return any(s in html for s in WP_INDICATORS)


def _has_api_link(resp):
    # WordPress adds  Link: <.../wp-json/>; rel="https://api.w.org/"  to every
    # front-end response, even when the body has been stripped by a CDN.
    return "api.w.org" in resp.headers.get("Link", "")


def _detect_via_fallback(base_url):
    """
    Try known WordPress paths to confirm detection when the homepage
    doesn't contain WP indicators (Cloudflare cache, custom themes, etc).
    """
    for path in ["/wp-login.php", "/wp-json/", "/feed/", "/wp-includes/css/dist/block-library/style.min.css"]:
        resp = get(base_url + path)
        if resp is None:
            continue

        if _has_api_link(resp):
            return True, resp.text

        if resp.status_code != 200:
            continue

        if path == "/wp-login.php" and "user_login" in resp.text and "wp-submit" in resp.text:
            return True, resp.text
        if path == "/wp-json/" and '"namespaces"' in resp.text and "wp/v2" in resp.text:
            return True, resp.text
        if path == "/feed/" and FEED_GENERATOR.search(resp.text):
            return True, resp.text
        if path.endswith(".css") and "wp-block" in resp.text:
            return True, ""

    return False, ""


def is_wordpress(base_url, homepage=None):
    resp = homepage if homepage is not None else get(base_url + "/")
    if resp is None:
        return False, ""

    html = resp.text

    # Hard block on homepage — go straight to fallback.
    if resp.status_code in (401, 403, 406, 429, 503):
        print(f"{Fore.YELLOW}[!] Homepage blocked ({resp.status_code}) — trying alternate paths{Style.RESET_ALL}")
        return _detect_via_fallback(base_url)

    if _is_wp_html(html) or _has_api_link(resp):
        return True, html

    print(f"{Fore.YELLOW}[!] WP indicators not found on homepage — trying alternate paths{Style.RESET_ALL}")
    confirmed, fallback_html = _detect_via_fallback(base_url)
    if confirmed:
        return True, html or fallback_html

    return False, html


def fingerprint_version(base_url, html):
    """Returns (version, source, confidence) or (None, None, None)."""
    for pattern in GENERATOR_META:
        m = pattern.search(html)
        if m:
            return m.group(1), "generator meta tag", "high"

    for path, pattern, source in [
        ("/feed/",            FEED_GENERATOR, "RSS feed generator tag"),
        ("/wp-links-opml.php", OPML_GENERATOR, "OPML generator attribute"),
    ]:
        resp = get(base_url + path)
        if resp is not None and resp.status_code == 200:
            m = pattern.search(resp.text)
            if m:
                return m.group(1), source, "high"

    # Core assets: take the most common version string across them.
    versions = Counter(CORE_ASSET_VER.findall(html))
    if versions:
        version, _ = versions.most_common(1)[0]
        return version, "?ver= on core assets", "medium"

    # Old installs print the version in readme.html. Recent ones don't.
    resp = get(base_url + "/readme.html")
    if resp is not None and resp.status_code == 200 and "WordPress" in resp.text:
        m = re.search(r"<br\s*/?>\s*Version (\d+\.\d+(?:\.\d+)?)", resp.text)
        if m:
            return m.group(1), "readme.html", "medium"

    # NOTE: the /wp-json/ index does not expose the core version. An earlier
    # fallback read "gmt_offset" from it, which reported the site's UTC
    # offset (e.g. "10" for Sydney) as the WordPress version.
    return None, None, None


def core_patch_findings(version, source, confidence):
    """Use WordPress.org's own release status to say whether this core version is behind on security fixes."""
    status, newest = wporg.core_status(version)
    if status == "insecure":
        return [finding(
            title       = f"WordPress Core {version} Is Missing Security Updates",
            severity    = HIGH,
            confidence  = FIRM if confidence == "high" else TENTATIVE,
            description = (
                f"WordPress {version} is marked 'insecure' by WordPress.org: security releases have been "
                f"published for this branch that are not installed."
            ),
            impact      = "Publicly documented core vulnerabilities fixed in later releases remain exploitable.",
            remediation = f"Update WordPress core (current release: {newest or 'see wordpress.org'}) and enable automatic minor updates.",
            evidence    = f"Detected version {version} via {source}. api.wordpress.org stable-check: insecure",
        )]
    if status == "outdated":
        return [finding(
            title       = f"WordPress Core {version} Is Not the Latest Release",
            severity    = LOW,
            confidence  = FIRM if confidence == "high" else TENTATIVE,
            description = f"WordPress {version} is not the newest release, though WordPress.org does not flag it as insecure.",
            impact      = "The site is running behind on maintenance releases.",
            remediation = f"Plan an update to {newest or 'the current release'}.",
            evidence    = f"Detected version {version} via {source}. api.wordpress.org stable-check: outdated",
        )]
    return []


def run(base_url, homepage=None):
    print(f"{Fore.CYAN}[*] Checking if target is WordPress...{Style.RESET_ALL}")

    confirmed, html = is_wordpress(base_url, homepage)
    result = {"is_wordpress": confirmed, "version": None, "version_source": None,
              "version_confidence": None, "html": html, "findings": []}

    if not confirmed:
        print(f"{Fore.RED}[-] Target does not appear to be WordPress{Style.RESET_ALL}")
        return result

    print(f"{Fore.GREEN}[+] WordPress confirmed{Style.RESET_ALL}")

    version, source, confidence = fingerprint_version(base_url, html)
    result.update(version=version, version_source=source, version_confidence=confidence)

    if version:
        print(f"{Fore.GREEN}[+] WordPress version: {version} (source: {source}, confidence: {confidence}){Style.RESET_ALL}")
        result["findings"] = core_patch_findings(version, source, confidence)
        if source in ("generator meta tag", "RSS feed generator tag", "OPML generator attribute"):
            result["findings"].append(finding(
                title       = "WordPress Version Disclosed",
                severity    = LOW,
                confidence  = FIRM,
                description = f"The exact WordPress core version ({version}) is published in the {source}.",
                impact      = "Lets an attacker match the site against known core vulnerabilities without any probing.",
                remediation = "Remove the generator output (remove_action('wp_head', 'wp_generator') and the_generator filter). Keeping core patched matters far more than hiding the version.",
                evidence    = f"WordPress {version} via {source}",
            ))
    else:
        print(f"{Fore.YELLOW}[!] Could not fingerprint WordPress version{Style.RESET_ALL}")

    return result
