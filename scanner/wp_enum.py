# WordPress user enumeration and endpoint exposure checks.
#
# Every enumeration vector is tried and the results are merged, so the
# report can say exactly which ones are open. (Previously the author scan
# only ran if the REST API returned nothing, and a hardened REST API with
# an open author archive looked the same as a fully open one.)

import re

from colorama import Fore, Style

from utils.http import get, post
from utils.severity import finding, LOW, INFO, CONFIRMED, FIRM


def _rest_users(url):
    resp = get(url)
    if resp is None or resp.status_code != 200:
        return []
    try:
        data = resp.json()
    except ValueError:
        return []
    # An error or a filtered response can be a JSON object rather than a list.
    if not isinstance(data, list):
        return []
    users = []
    for u in data:
        if isinstance(u, dict) and u.get("slug"):
            users.append({"id": u.get("id"), "name": u.get("name"), "slug": u.get("slug")})
    return users


def _users_from_rest(base_url):
    """Standard route, then the ?rest_route= form, which often survives rules that only block /wp-json/."""
    for label, url in [
        ("/wp-json/wp/v2/users",            f"{base_url}/wp-json/wp/v2/users?per_page=100"),
        ("/?rest_route=/wp/v2/users",       f"{base_url}/?rest_route=/wp/v2/users&per_page=100"),
    ]:
        users = _rest_users(url)
        if users:
            return users, label
    return [], None


def _users_from_author_scan(base_url, max_id=10):
    # WordPress redirects ?author=N to /author/<slug>/ revealing usernames.
    # With plain permalinks there is no redirect, the slug shows up in the
    # body class instead.
    users = []
    for uid in range(1, max_id + 1):
        resp = get(f"{base_url}/?author={uid}", allow_redirects=False)
        if resp is None:
            continue
        slug = None
        m = re.search(r"/author/([^/?#]+)", resp.headers.get("Location", ""))
        if m:
            slug = m.group(1)
        elif resp.status_code == 200:
            m = re.search(r'<body[^>]+class="[^"]*\bauthor-([a-z0-9_.\-]+)\b', resp.text, re.I)
            if m and not m.group(1).isdigit():
                slug = m.group(1)
        if slug:
            users.append({"id": uid, "name": None, "slug": slug})
    return users


def _users_from_oembed(base_url):
    resp = get(f"{base_url}/wp-json/oembed/1.0/embed?url={base_url}/")
    if resp is None or resp.status_code != 200:
        return []
    try:
        data = resp.json()
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    m = re.search(r"/author/([^/?#]+)", str(data.get("author_url") or ""))
    return [{"id": None, "name": data.get("author_name"), "slug": m.group(1)}] if m else []


def _users_from_sitemaps(base_url):
    users = []
    for path in ("/wp-sitemap-users-1.xml", "/author-sitemap.xml"):
        resp = get(base_url + path)
        if resp is not None and resp.status_code == 200 and "<urlset" in resp.text:
            for slug in dict.fromkeys(re.findall(r"/author/([^/<?#]+)", resp.text)):
                users.append({"id": None, "name": None, "slug": slug})
    return users


def _check_xmlrpc(base_url):
    url  = f"{base_url}/xmlrpc.php"
    body = "<?xml version='1.0'?><methodCall><methodName>system.listMethods</methodName></methodCall>"
    resp = post(url, data=body, headers={"Content-Type": "text/xml"})
    return bool(resp is not None and resp.status_code == 200 and "<methodResponse>" in resp.text)


def run(base_url):
    results = {"users": [], "user_vectors": [], "xmlrpc_enabled": False,
               "rest_api_exposed": False, "findings": []}

    print(f"{Fore.CYAN}[*] Enumerating users (REST API, author archives, oEmbed, sitemaps)...{Style.RESET_ALL}")

    merged, vectors = {}, []

    def _merge(found, label):
        if not found:
            return
        vectors.append(f"{label} ({len(found)})")
        for u in found:
            cur = merged.setdefault(u["slug"], {"id": None, "name": None, "slug": u["slug"]})
            cur["id"]   = cur["id"] or u.get("id")
            cur["name"] = cur["name"] or u.get("name")

    rest_users, rest_label = _users_from_rest(base_url)
    _merge(rest_users, f"REST API {rest_label}" if rest_label else "REST API")
    _merge(_users_from_author_scan(base_url), "author archive ?author=N")
    _merge(_users_from_oembed(base_url), "oEmbed author_url")
    _merge(_users_from_sitemaps(base_url), "user sitemap")

    users = list(merged.values())
    results["users"]        = users
    results["user_vectors"] = vectors

    if users:
        print(f"{Fore.GREEN}[+] Found {len(users)} user(s) via: {', '.join(vectors)}{Style.RESET_ALL}")
        for u in users:
            print(f"    - {u['slug']} (id: {u.get('id') or '?'})")
        results["findings"].append(finding(
            title       = "WordPress Usernames Can Be Enumerated",
            severity    = LOW,
            confidence  = CONFIRMED,
            description = f"{len(users)} account login name(s) were recovered without authentication.",
            impact      = "Valid usernames are half of a credential pair, they make password guessing and phishing more targeted.",
            remediation = (
                "Restrict /wp/v2/users to authenticated requests, block ?author=N redirects, and exclude "
                "users from sitemaps. Enforce MFA so a known username is not enough to matter."
            ),
            evidence    = "Vectors open: " + "; ".join(vectors) + "\nUsers: " + ", ".join(u["slug"] for u in users[:10]),
        ))
    else:
        print(f"{Fore.GREEN}[+] No users enumerated{Style.RESET_ALL}")

    print(f"{Fore.CYAN}[*] Checking xmlrpc.php...{Style.RESET_ALL}")
    results["xmlrpc_enabled"] = _check_xmlrpc(base_url)
    if results["xmlrpc_enabled"]:
        print(f"{Fore.RED}[!] xmlrpc.php enabled{Style.RESET_ALL}")
        results["findings"].append(finding(
            title       = "xmlrpc.php Enabled",
            severity    = LOW,
            confidence  = CONFIRMED,
            description = "xmlrpc.php answers XML-RPC method calls from the internet.",
            impact      = "Provides a second authentication endpoint (password guessing, including batched attempts via system.multicall) and the pingback mechanism.",
            remediation = "Disable XML-RPC if nothing depends on it (Jetpack and some mobile/desktop clients do). Otherwise restrict it to the IP ranges that need it.",
            evidence    = "system.listMethods returned a methodResponse",
            url         = f"{base_url}/xmlrpc.php",
        ))
    else:
        print(f"{Fore.GREEN}[+] xmlrpc.php not answering method calls{Style.RESET_ALL}")

    resp = get(f"{base_url}/wp-json/")
    exposed = False
    if resp is not None and resp.status_code == 200:
        try:
            data    = resp.json()
            exposed = isinstance(data, dict) and "namespaces" in data
        except ValueError:
            data = None
        if exposed:
            print(f"{Fore.GREEN}[+] REST API reachable{Style.RESET_ALL}")
            namespaces = [n for n in data.get("namespaces", []) if not n.startswith(("wp/", "oembed/", "wp-site-health", "wp-block-editor"))]
            results["rest_namespaces"] = namespaces
            results["findings"].append(finding(
                title       = "WordPress REST API Index Publicly Readable",
                severity    = INFO,
                confidence  = FIRM,
                description = "The REST API index lists every registered route, including those added by plugins.",
                impact      = "Reconnaissance aid: reveals installed plugins and their API routes.",
                remediation = "Normal for most sites. Restrict if the site has no public API consumers.",
                evidence    = "Plugin namespaces: " + (", ".join(namespaces[:20]) or "none beyond core"),
                url         = f"{base_url}/wp-json/",
            ))
    results["rest_api_exposed"] = exposed

    return results
