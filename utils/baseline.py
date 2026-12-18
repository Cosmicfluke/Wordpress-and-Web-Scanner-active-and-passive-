# Soft-404 baseline and response similarity helpers.
#
# Plenty of sites (and most WAF block pages, SPAs and "pretty" 404 themes)
# answer HTTP 200 for paths that don't exist. Any check of the form
# "request /backup.zip, flag it if the status is 200" lights up like a
# Christmas tree on those targets.
#
# Before path probing starts we request a few paths that cannot exist and
# remember what the server says. Later, a response only counts as "this
# path exists" if it doesn't look like one of those not-found answers.

import re
import secrets
from difflib import SequenceMatcher

from utils.http import get

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_cache = {}

LOGIN_URL_HINTS = ("wp-login.php", "/login", "/signin", "/sign-in", "/sso", "/oauth", "/auth/")
PASSWORD_FIELD  = re.compile(r"<input[^>]+type=[\"']?password", re.I)


def _title(text):
    m = _TITLE.search(text or "")
    return m.group(1).strip().lower() if m else ""


def _normalise(text, strip=()):
    """Trim a body down to something comparable: drop the probed path, digits and whitespace runs."""
    text = (text or "")[:4000]
    for s in strip:
        if s:
            text = text.replace(s, "")
    text = re.sub(r"\d+", "0", text)
    return re.sub(r"\s+", " ", text)


def _ratio(na, nb):
    """SequenceMatcher.ratio() is quadratic. Try equality and the cheap upper bounds first."""
    if na == nb:
        return 1.0
    if not na or not nb:
        return 0.0
    sm = SequenceMatcher(None, na, nb, autojunk=False)
    if sm.real_quick_ratio() < 0.5 or sm.quick_ratio() < 0.5:
        return sm.quick_ratio()
    return sm.ratio()


def similarity(a, b):
    """0.0 - 1.0 similarity between two response bodies."""
    if a is None or b is None:
        return 0.0
    return _ratio(_normalise(a), _normalise(b))


def looks_like_login(resp):
    """True when a response is a login page or a redirect that ended on one."""
    if resp is None:
        return False
    final = (getattr(resp, "url", "") or "").lower()
    if any(h in final for h in LOGIN_URL_HINTS):
        return True
    return bool(PASSWORD_FIELD.search(resp.text[:200000]))


class Baseline:
    def __init__(self, base_url):
        self.base_url = base_url.rstrip("/")
        self.samples  = []   # (status, length, title, normalised body)
        self.wildcard = False
        self._probe()

    def _probe(self):
        token = secrets.token_hex(6)
        for path in (f"/lotr-{token}", f"/lotr-{token}/", f"/lotr-{token}.php", f"/wp-content/lotr-{token}.txt"):
            resp = get(self.base_url + path)
            if resp is None:
                continue
            body = resp.text
            sample = (resp.status_code, len(body), _title(body),
                      _normalise(body, strip=(path, path.strip("/"))))
            if not any(s[0] == sample[0] and s[3] == sample[3] for s in self.samples):
                self.samples.append(sample)
        # The server answers "found" for garbage paths: every 200 is suspect.
        self.wildcard = any(s[0] == 200 for s in self.samples)

    def is_not_found(self, resp, path=""):
        """True if a response is a 404, or indistinguishable from this server's not-found page."""
        if resp is None:
            return True
        if resp.status_code in (404, 410):
            return True
        if not self.samples:
            return False

        body  = resp.text
        norm  = _normalise(body, strip=(path, path.strip("/")))
        title = _title(body)

        for status, length, s_title, s_norm in self.samples:
            if status != resp.status_code:
                continue
            if not norm and not s_norm:
                return True
            if title and title == s_title and abs(len(body) - length) <= max(200, length * 0.15):
                return True
            if norm and s_norm and _ratio(norm, s_norm) > 0.92:
                return True
        return False

    def exists(self, resp, path=""):
        """A 200 that isn't the not-found page."""
        return resp is not None and resp.status_code == 200 and not self.is_not_found(resp, path)


def for_target(base_url):
    key = base_url.rstrip("/")
    if key not in _cache:
        _cache[key] = Baseline(key)
    return _cache[key]
