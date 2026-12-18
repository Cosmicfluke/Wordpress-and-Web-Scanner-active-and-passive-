# WPScan Vulnerability Database client.
# Free API key: https://wpscan.com/register
# Set the WPSCAN_API_TOKEN env var (preferred, keeps the token out of shell
# history and the process list) or pass --api-token on the CLI.
#
# Lookups never fail silently any more: a rejected token, an exhausted
# daily quota or a network error is recorded in STATUS and surfaced in the
# report. "0 CVEs" and "we could not ask" are very different results.

import os

from packaging.version import Version, InvalidVersion

from utils.http import api_get

API_BASE = "https://wpscan.com/api/v3"

STATUS = {
    "token_present" : False,
    "lookups"       : 0,
    "ok"            : 0,
    "not_in_db"     : 0,     # 404: slug/version unknown to WPScan
    "failed"        : 0,
    "problems"      : [],    # human-readable, de-duplicated
}

_cache = {}
_halted = False   # set once the token is rejected or the quota is gone


def _token():
    return os.environ.get("WPSCAN_API_TOKEN", "")


def _auth():
    return {"Authorization": f"Token token={_token()}"}


def _problem(msg):
    if msg not in STATUS["problems"]:
        STATUS["problems"].append(msg)


def _fetch(path):
    """Returns parsed JSON, or None. Records why when it's None."""
    global _halted

    STATUS["token_present"] = bool(_token())
    if not _token():
        _problem("No WPScan API token supplied: plugin, theme and core CVE lookups were skipped.")
        return None
    if _halted:
        STATUS["failed"] += 1
        return None
    if path in _cache:
        return _cache[path]

    STATUS["lookups"] += 1
    resp = api_get(f"{API_BASE}/{path}", headers=_auth())

    if resp is None:
        STATUS["failed"] += 1
        _problem("WPScan API unreachable (network or TLS error): some CVE lookups failed.")
        return None

    if resp.status_code == 200:
        try:
            data = resp.json()
        except ValueError:
            STATUS["failed"] += 1
            _problem("WPScan API returned a non-JSON response.")
            return None
        STATUS["ok"] += 1
        _cache[path] = data
        return data

    if resp.status_code == 404:
        STATUS["not_in_db"] += 1
        _cache[path] = {}
        return {}

    STATUS["failed"] += 1
    if resp.status_code in (401, 403):
        _halted = True
        _problem("WPScan API rejected the token (HTTP %d): CVE lookups were NOT performed." % resp.status_code)
    elif resp.status_code == 429:
        _halted = True
        _problem("WPScan API daily request limit reached (HTTP 429): remaining CVE lookups were NOT performed.")
    else:
        _problem(f"WPScan API returned HTTP {resp.status_code} for {path}.")
    return None


def _clean_version(version):
    """Return a packaging Version, or None when we don't really know the version."""
    if not version:
        return None
    try:
        return Version(str(version).strip())
    except InvalidVersion:
        return None


def _parse(data, key, installed_version):
    try:
        entries = data.get(key, {}).get("vulnerabilities", []) or []
    except AttributeError:
        return []

    installed = _clean_version(installed_version)
    results   = []

    for entry in entries:
        fixed_in      = entry.get("fixed_in")
        introduced_in = entry.get("introduced_in")
        fixed         = _clean_version(fixed_in)
        introduced    = _clean_version(introduced_in)

        # verified   the installed version is known and falls in the affected range
        # unverified we don't know the installed version, so this *may* apply
        if installed is None:
            status = "unverified"
        else:
            if fixed is not None and installed >= fixed:
                continue          # already patched
            if introduced is not None and installed < introduced:
                continue          # predates the bug
            status = "verified"

        refs = entry.get("references") or {}
        cvss = entry.get("cvss") or {}
        results.append({
            "title"         : entry.get("title", "Unknown"),
            "cvss"          : cvss.get("score") if isinstance(cvss, dict) else None,
            "cve"           : [f"CVE-{c}" if not str(c).upper().startswith("CVE") else str(c)
                               for c in (refs.get("cve") or [])],
            "fixed_in"      : fixed_in,
            "introduced_in" : introduced_in,
            "url"           : refs.get("url") or [],
            "vuln_type"     : entry.get("vuln_type"),
            "status"        : status,
        })

    return results


def plugin_vulns(slug, version=None):
    data = _fetch(f"plugins/{slug}")
    return _parse(data, slug, version) if data else []


def theme_vulns(slug, version=None):
    data = _fetch(f"themes/{slug}")
    return _parse(data, slug, version) if data else []


def wordpress_vulns(version):
    if not version:
        return []
    data = _fetch(f"wordpresses/{version.replace('.', '')}")
    return _parse(data, version, version) if data else []
