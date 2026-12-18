# Attack-surface discovery.
#
# The parameter-based checks (IDOR, traversal, XSS, SQLi, open redirect)
# can only test what they know about. Before this module existed they only
# ever saw the single URL passed on the command line, which usually has no
# query string at all, so they tested nothing and reported "no issues".
#
# This is a small, polite, same-host crawler: breadth-first, capped by
# page count and depth. It collects
#   - URLs that carry query parameters
#   - forms (action, method, field names, whether they take file uploads)
#
# It only issues GET requests and never submits a form.

import re
from collections import deque
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse, urldefrag, parse_qsl

from colorama import Fore, Style

from utils.http import get

SKIP_EXT = re.compile(
    r"\.(?:jpe?g|png|gif|webp|svg|ico|css|js|mjs|map|woff2?|ttf|eot|otf|pdf|zip|gz|tar|rar|7z|"
    r"mp[34]|avi|mov|webm|ogg|wav|docx?|xlsx?|pptx?|exe|dmg|iso)$", re.I)

# Never follow links that change state just by being visited.
SKIP_URL = re.compile(r"(log[-_]?out|sign[-_]?out|action=logout|delete|remove|unsubscribe|add-to-cart|_wpnonce)", re.I)


class _Parser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links = []
        self.forms = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {
                "action" : a.get("action") or "",
                "method" : (a.get("method") or "get").lower(),
                "enctype": (a.get("enctype") or "").lower(),
                "inputs" : [],
            }
            self.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = a.get("name")
            if name:
                self._form["inputs"].append({
                    "name" : name,
                    "type" : (a.get("type") or ("textarea" if tag == "textarea" else "text")).lower(),
                    "value": a.get("value") or "",
                })

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def parse_html(html, page_url):
    """Extract absolute links and forms from one page."""
    parser = _Parser()
    try:
        parser.feed(html or "")
    except Exception:
        pass  # malformed markup: keep whatever was parsed before the error

    links = []
    for href in parser.links:
        href = href.strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
            continue
        links.append(urldefrag(urljoin(page_url, href))[0])

    forms = []
    for f in parser.forms:
        f = dict(f)
        f["action"]   = urldefrag(urljoin(page_url, f["action"] or page_url))[0]
        f["page"]     = page_url
        f["has_file"] = any(i["type"] == "file" for i in f["inputs"])
        forms.append(f)

    return links, forms


def _in_scope(url, base_url):
    b, u = urlparse(base_url), urlparse(url)
    if u.scheme not in ("http", "https"):
        return False
    if (u.hostname or "").lower() != (b.hostname or "").lower():
        return False
    if (u.port or None) != (b.port or None):
        return False
    return u.path.startswith(b.path or "/") or not b.path


def crawl(base_url, start_url=None, start_html=None, max_pages=25, max_depth=2, cookie=None):
    """
    Returns {"pages": [...], "param_urls": [...], "forms": [...]}.
    start_html lets the caller reuse a homepage it has already fetched.
    """
    start_url = start_url or base_url + "/"
    queue     = deque([(start_url, 0)])
    seen      = {start_url}
    pages, forms = [], []
    param_urls   = {}
    form_keys    = set()

    def _note_params(url):
        p = urlparse(url)
        if not p.query:
            return
        names = tuple(sorted(k for k, _ in parse_qsl(p.query, keep_blank_values=True)))
        if names:
            param_urls.setdefault((p.path, names), url)

    _note_params(start_url)

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()

        if url == start_url and start_html:
            html = start_html
        else:
            resp = get(url, cookie=cookie)
            if resp is None or resp.status_code != 200:
                continue
            if "html" not in resp.headers.get("Content-Type", "").lower():
                continue
            html = resp.text

        pages.append(url)
        links, page_forms = parse_html(html, url)

        for f in page_forms:
            key = (f["action"], f["method"], tuple(sorted(i["name"] for i in f["inputs"])))
            if key not in form_keys and _in_scope(f["action"], base_url):
                form_keys.add(key)
                forms.append(f)

        for link in links:
            if not _in_scope(link, base_url) or SKIP_URL.search(link):
                continue
            _note_params(link)
            if link in seen or SKIP_EXT.search(urlparse(link).path):
                continue
            seen.add(link)
            if depth + 1 <= max_depth:
                queue.append((link, depth + 1))

    return {"pages": pages, "param_urls": list(param_urls.values()), "forms": forms}


def run(base_url, start_url=None, start_html=None, max_pages=25, cookie=None):
    print(f"{Fore.CYAN}[*] Mapping attack surface (max {max_pages} pages, same host only)...{Style.RESET_ALL}")
    surface = crawl(base_url, start_url=start_url, start_html=start_html, max_pages=max_pages, cookie=cookie)
    uploads = sum(1 for f in surface["forms"] if f["has_file"])
    print(f"{Fore.GREEN}[+] {len(surface['pages'])} page(s), "
          f"{len(surface['param_urls'])} parameterised URL(s), "
          f"{len(surface['forms'])} form(s), {uploads} with file upload{Style.RESET_ALL}")
    return surface


def injection_points(target_url, surface, extra_params=(), base_url=None, limit=40):
    """
    Build a de-duplicated list of (url, param_name) GET injection points from:
      - the target URL's own query string
      - parameterised URLs found while crawling
      - GET forms (search boxes and the like)
      - optional well-known parameter names tried against the site root
    """
    from urllib.parse import urlencode

    points, seen = [], set()

    def _add(url, name):
        p   = urlparse(url)
        key = (p.path, name)
        if key not in seen and len(points) < limit:
            seen.add(key)
            points.append((url, name))

    urls = [target_url] + list((surface or {}).get("param_urls", []))
    for url in urls:
        for name, _ in parse_qsl(urlparse(url).query, keep_blank_values=True):
            _add(url, name)

    for f in (surface or {}).get("forms", []):
        if f["method"] != "get":
            continue
        fields = [(i["name"], i["value"] or "1") for i in f["inputs"]
                  if i["type"] not in ("submit", "button", "image", "file", "reset")]
        if not fields:
            continue
        action = f["action"].split("?")[0]
        url    = f"{action}?{urlencode(fields)}"
        for name, _ in fields:
            _add(url, name)

    root = (base_url or target_url).split("?")[0].rstrip("/") + "/"
    for name in extra_params:
        _add(f"{root}?{name}=1", name)

    return points
