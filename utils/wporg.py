# api.wordpress.org lookups. No token needed.
#
# Gives the scanner something useful to say about patch level even without
# a WPScan token:
#   - core:    is this release still the latest in its branch, or flagged insecure?
#   - plugins: what is the current version, and is the plugin still listed?
#
# Only the WordPress version and public plugin slugs are sent, never the
# target's hostname. Disable entirely with --offline.

from packaging.version import Version, InvalidVersion

from utils.http import api_get

ENABLED = True

_core_cache   = None
_plugin_cache = {}
_theme_cache  = {}


def core_status(version):
    """
    Returns ("latest" | "outdated" | "insecure" | None, newest_version_or_None).
    "insecure" is WordPress.org's own label for releases with known security fixes outstanding.
    """
    global _core_cache
    if not ENABLED or not version:
        return None, None

    if _core_cache is None:
        resp = api_get("https://api.wordpress.org/core/stable-check/1.0/")
        try:
            _core_cache = resp.json() if resp is not None and resp.status_code == 200 else {}
        except ValueError:
            _core_cache = {}

    if not isinstance(_core_cache, dict) or not _core_cache:
        return None, None

    newest = None
    for v, state in _core_cache.items():
        if state == "latest":
            newest = v
    return _core_cache.get(version), newest


def _info(kind, slug):
    cache = _plugin_cache if kind == "plugins" else _theme_cache
    if slug in cache:
        return cache[slug]
    action = "plugin_information" if kind == "plugins" else "theme_information"
    resp = api_get(f"https://api.wordpress.org/{kind}/info/1.2/?action={action}&request[slug]={slug}")
    result = None
    if resp is not None:
        try:
            data = resp.json()
        except ValueError:
            data = None
        if isinstance(data, dict):
            if data.get("error"):
                # "closed" means WordPress.org pulled the plugin, very often for an
                # unpatched security issue. Anything else: not hosted on wp.org
                # (premium/custom), which tells us nothing.
                closed = "closed" in str(data.get("error")).lower() or bool(data.get("closed"))
                result = {"listed": False, "closed": closed, "latest": None,
                          "reason": data.get("reason_text") or data.get("description")}
            elif data.get("version"):
                result = {"listed": True, "closed": False, "latest": str(data["version"]),
                          "last_updated": data.get("last_updated")}
    cache[slug] = result
    return result


def plugin_info(slug):
    return _info("plugins", slug) if ENABLED else None


def theme_info(slug):
    return _info("themes", slug) if ENABLED else None


def is_outdated(installed, latest):
    try:
        return Version(str(installed)) < Version(str(latest))
    except (InvalidVersion, TypeError):
        return False
