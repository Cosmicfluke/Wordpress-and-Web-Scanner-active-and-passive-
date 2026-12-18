"""
Theme detection: identify the active theme (and its parent, for child
themes) from HTML, fingerprint the version from style.css, CVE lookup.

style.css is the authority for a theme's version: WordPress itself reads
the "Version:" header from it. The ?ver= on theme assets is frequently the
core version or a build hash, so it is only used when style.css can't be read.
"""

import re
from collections import Counter

from colorama import Fore, Style

from scanner import cves
from utils import wpscan_db, wporg
from utils.http import get
from utils.severity import finding, LOW, FIRM

VERSION   = r"\d+(?:\.\d+){1,3}"
THEME_REF = re.compile(r"wp-content\\?/themes\\?/([a-zA-Z0-9_\-]+)\\?/")
THEME_VER = re.compile(r"wp-content\\?/themes\\?/([a-zA-Z0-9_\-]+)\\?/[^'\"\s<>]*?\?ver=(" + VERSION + r")")


def detect_themes(html):
    """Theme slugs referenced in the page, most-referenced first (the child theme usually loads style.css)."""
    counts = Counter(THEME_REF.findall(html or ""))
    return [slug for slug, _ in counts.most_common()]


def read_style_css(base_url, slug):
    """Returns {"version": ..., "template": parent_slug_or_None, "name": ...} or None."""
    resp = get(f"{base_url}/wp-content/themes/{slug}/style.css")
    if resp is None or resp.status_code != 200 or "Theme Name" not in resp.text[:4000]:
        return None
    head = resp.text[:4000]

    def _field(name):
        m = re.search(rf"^[ \t*]*{name}:[ \t]*(.+?)\s*$", head, re.I | re.M)
        return m.group(1).strip() if m else None

    version = _field("Version")
    if version and not re.fullmatch(VERSION + r"[\w.\-]*", version):
        version = None
    return {"version": version, "template": _field("Template"), "name": _field("Theme Name")}


def run(base_url, html, core_version=None):
    """Returns (themes_dict, findings)."""
    print(f"{Fore.CYAN}[*] Detecting active theme...{Style.RESET_ALL}")
    slugs = detect_themes(html)

    if not slugs:
        print(f"{Fore.YELLOW}[!] Could not detect active theme{Style.RESET_ALL}")
        return {}, []

    asset_versions = {}
    for slug, ver in THEME_VER.findall(html or ""):
        if ver != core_version:
            asset_versions.setdefault(slug, ver)

    results, findings, queue, done = {}, [], list(slugs[:3]), set()

    while queue:
        slug = queue.pop(0)
        if slug in done:
            continue
        done.add(slug)

        style = read_style_css(base_url, slug)
        if style and style["version"]:
            version, source = style["version"], "style.css"
        elif slug in asset_versions:
            version, source = asset_versions[slug], "asset ?ver="
        else:
            version, source = None, None

        # Child theme: the parent holds most of the code, look it up too.
        if style and style.get("template") and style["template"] not in done:
            queue.append(style["template"])

        role = "child of " + style["template"] if style and style.get("template") else "theme"
        print(f"{Fore.GREEN}[+] Theme: {slug} ({role}, version: {version or 'unknown'}){Style.RESET_ALL}")

        vulns = wpscan_db.theme_vulns(slug, version)
        for v in vulns:
            tag = "" if v["status"] == "verified" else " [UNVERIFIED: version unknown]"
            print(f"{Fore.RED}    [CVE] {v['title']} (CVSS: {v.get('cvss') or '?'}){tag}{Style.RESET_ALL}")
        findings += cves.to_findings("Theme", slug, version, vulns, "high" if source == "style.css" else "medium")

        info   = wporg.theme_info(slug)
        latest = info["latest"] if info else None
        if latest and version and wporg.is_outdated(version, latest):
            findings.append(finding(
                title       = f"Theme Out of Date: {slug}",
                severity    = LOW,
                confidence  = FIRM,
                description = f"Theme '{slug}' is at {version}, the current release is {latest}.",
                impact      = "Missing theme updates can include security fixes.",
                remediation = f"Update '{slug}' to {latest}.",
                evidence    = f"Installed {version} (from {source}), current {latest}",
            ))

        results[slug] = {"version": version, "version_source": source,
                         "latest_version": latest, "vulnerabilities": vulns}

    return results, findings
