# Shared HTTP wrapper. All modules go through here so stealth mode,
# header rotation, SSL handling, proxying, rate limiting and URL validation
# stay in one place.
#
# IMPORTANT: a requests.Response is *falsy* for any 4xx/5xx status
# (Response.__bool__ returns .ok). Never write `if resp:` or `if not resp:`
# to test whether a request succeeded at the network level, always use
# `resp is None` / `resp is not None`. Half the false negatives in the
# first version of this tool came from that one gotcha.

import time
from collections import Counter
from http.cookiejar import DefaultCookiePolicy
from urllib.parse import urlparse

import requests
import urllib3

from utils import stealth

# Certificate verification is deliberately disabled for requests to the
# TARGET. This tool is used on live pentest engagements where self-signed
# certs, expired certs, and internal CAs are common and expected. This is
# a known SonarQube finding (S4830) that has been reviewed and accepted.
#
# It is NOT disabled for third-party APIs (WPScan, api.wordpress.org),
# those go through api_get() below, which always verifies. Sending an API
# token over an unverified TLS connection would hand it to anyone on-path.
VERIFY_SSL = False

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)

ALLOWED_SCHEMES = {"http", "https"}

CONFIG = {
    "timeout": 10,     # seconds, per request
    "delay"  : 0.0,    # fixed delay between requests (--delay)
    "retries": 1,      # retries on connection errors / timeouts
    "proxy"  : None,   # e.g. http://127.0.0.1:8080 for Burp
}

# Request statistics. Surfaced in the report so "no findings" can be told
# apart from "the WAF blocked everything".
STATS = Counter()

_session = requests.Session()
# Never persist cookies between requests. Several checks rely on sending a
# request that is genuinely unauthenticated, a cookie jar would quietly
# re-attach whatever the server handed out earlier.
_session.cookies.set_policy(DefaultCookiePolicy(allowed_domains=[]))
# Ignore HTTP(S)_PROXY from the environment for target traffic, the
# operator sets the proxy explicitly with --proxy.
_session.trust_env = False

_last_request_at = 0.0


def configure(timeout=None, delay=None, retries=None, proxy=None):
    if timeout is not None:
        CONFIG["timeout"] = timeout
    if delay is not None:
        CONFIG["delay"] = delay
    if retries is not None:
        CONFIG["retries"] = retries
    if proxy:
        CONFIG["proxy"] = proxy
        _session.proxies = {"http": proxy, "https": proxy}


def _validate_url(url):
    """
    Reject anything that isn't a plain http/https URL before it reaches
    requests. Stops file://, gopher://, and similar scheme abuse from
    ever being attempted, regardless of where the URL string originated.
    """
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError(f"Refusing to request non-http(s) URL: {url!r}")
    if not parsed.netloc:
        raise ValueError(f"Refusing to request URL with no host: {url!r}")
    return True


def _headers(extra=None, cookie=None):
    if stealth.WAF_EVASION_MODE or stealth.STEALTH_MODE:
        h = stealth.random_headers()
    else:
        h = {"User-Agent": DEFAULT_UA}
    if extra:
        h.update(extra)
    if cookie:
        h["Cookie"] = cookie
    return h


def _throttle(heavy=False):
    global _last_request_at
    if heavy:
        stealth.jitter()
    else:
        stealth.short_jitter()
    delay = CONFIG["delay"]
    if delay:
        wait = delay - (time.time() - _last_request_at)
        if wait > 0:
            time.sleep(wait)
    _last_request_at = time.time()


def request(method, url, *, headers=None, cookie=None, data=None, json=None,
            files=None, allow_redirects=True, timeout=None, raw_url=False,
            stream=False):
    """
    Send one request to the target. Returns a Response, or None when the
    request could not be completed (bad URL, connection error, timeout).

    raw_url=True sends the URL exactly as written. requests normally
    collapses dot-segments (/a/../b -> /b) and re-quotes the query, which
    silently neuters path-traversal payloads before they leave the machine.
    """
    try:
        _validate_url(url)
    except ValueError:
        STATS["invalid_url"] += 1
        return None

    timeout = timeout or CONFIG["timeout"]
    attempts = 1 + max(0, CONFIG["retries"])

    for attempt in range(attempts):
        _throttle(heavy=method.upper() != "GET")
        try:
            req = requests.Request(
                method.upper(), url,
                headers=_headers(headers, cookie),
                data=data, json=json, files=files,
            )
            prepared = _session.prepare_request(req)
            if raw_url:
                prepared.url = url
            resp = _session.send(
                prepared,
                allow_redirects=allow_redirects,
                timeout=timeout,
                verify=VERIFY_SSL,
                stream=stream,
                proxies=_session.proxies,
            )
        except requests.exceptions.RequestException as e:
            STATS["requests"] += 1
            last_error = type(e).__name__
            if attempt + 1 < attempts:
                continue
            STATS["errors"] += 1
            STATS[f"error_{last_error}"] += 1
            return None

        STATS["requests"] += 1
        STATS[f"status_{resp.status_code}"] += 1

        # Back off once on 429 rather than hammering a rate limiter and
        # recording a pile of meaningless negatives.
        if resp.status_code == 429 and attempt + 1 < attempts:
            try:
                wait = min(float(resp.headers.get("Retry-After", 2)), 15)
            except ValueError:
                wait = 2
            time.sleep(wait)
            continue

        return resp

    return None


def get(url, allow_redirects=True, timeout=None, headers=None, cookie=None,
        raw_url=False, stream=False):
    return request("GET", url, headers=headers, cookie=cookie,
                   allow_redirects=allow_redirects, timeout=timeout,
                   raw_url=raw_url, stream=stream)


def post(url, data, headers=None, allow_redirects=True, timeout=None, cookie=None, files=None):
    return request("POST", url, data=data, files=files, headers=headers, cookie=cookie,
                   allow_redirects=allow_redirects, timeout=timeout)


def post_json(url, payload, headers=None, timeout=None, cookie=None):
    return request("POST", url, json=payload, headers=headers, cookie=cookie, timeout=timeout)


def api_get(url, headers=None, timeout=15):
    """
    GET for third-party APIs (WPScan, api.wordpress.org). Certificate
    verification is always on, no stealth headers, no jitter, and the
    target proxy is not used.
    """
    try:
        _validate_url(url)
        h = {"User-Agent": "LOTR-scanner"}
        if headers:
            h.update(headers)
        STATS["api_requests"] += 1
        return requests.get(url, headers=h, timeout=timeout)
    except (ValueError, requests.exceptions.RequestException):
        STATS["api_errors"] += 1
        return None


def blocked_ratio():
    """Share of target responses that were 403/429/503, a rough 'we are being blocked' signal."""
    total = STATS["requests"]
    if not total:
        return 0.0
    blocked = STATS["status_403"] + STATS["status_429"] + STATS["status_503"]
    return blocked / total
