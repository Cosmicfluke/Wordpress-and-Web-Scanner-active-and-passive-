# Target URL handling.
#
# The CLI takes one URL, but modules need two different things from it:
#
#   base_url    scheme://host[:port][/subdir]  with no query string and no
#               trailing slash. Everything that builds paths ("/wp-login.php",
#               "/.git/config") appends to this.
#
#   target_url  the URL exactly as given, query string included. Parameter
#               fuzzing (IDOR, traversal, injection) starts from this.
#
# The first version used the raw CLI value for both, so
#   -u "https://site/page.php?id=5"
# made every path probe request "https://site/page.php?id=5/wp-login.php".

import re
from urllib.parse import urlparse, urlunparse


class TargetError(ValueError):
    pass


def normalise(raw, base_override=None):
    """
    Returns (base_url, target_url).

    A bare site URL (https://site or https://site/blog/) is its own base.
    A deep link (a query string, or a last segment with a file extension)
    is treated as a page of the site at the host root, because there is no
    way to tell from /shop/account/order?id=5 where the application starts.
    For an app installed in a sub-directory AND a deep-link target, pass
    --base-url to say where the root is.
    """
    raw = (raw or "").strip()
    if not raw:
        raise TargetError("empty target URL")

    # No scheme given: assume https rather than silently scanning nothing.
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", raw):
        raw = "https://" + raw

    parsed = urlparse(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        raise TargetError(f"unsupported scheme: {parsed.scheme}")
    if not parsed.hostname:
        raise TargetError(f"no host in URL: {raw}")

    path = parsed.path or "/"

    target_url = urlunparse((parsed.scheme.lower(), parsed.netloc, path, parsed.params, parsed.query, ""))

    if base_override:
        base_url, _ = normalise(base_override)
        if urlparse(base_url).hostname != parsed.hostname:
            raise TargetError("--base-url must be on the same host as the target URL")
        return base_url, target_url

    is_deep_link = bool(parsed.query) or bool(re.search(r"\.[A-Za-z0-9]{1,5}$", path))
    base_path    = "" if is_deep_link else path
    base_url     = urlunparse((parsed.scheme.lower(), parsed.netloc, base_path.rstrip("/"), "", "", ""))

    return base_url.rstrip("/"), target_url


def origin(url):
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def same_host(a, b):
    return (urlparse(a).hostname or "").lower() == (urlparse(b).hostname or "").lower()
