# IDOR detection module (active).
#
# IDOR is an authorisation bug: user A can reach an object that belongs to
# user B. It cannot be detected by noticing that ?id=1 and ?id=2 return
# different pages, that is just what public content does, and it is what
# the first version of this module reported as High on every blog and shop.
#
# What we do instead:
#
#   1. Only test objects that are actually protected: the URL must return
#      something different with the session cookie than without it.
#   2. With one account (--cookie): step the ID and see whether a different
#      protected object comes back. Reported as Tentative, because we can't
#      know who owns the neighbouring object.
#   3. With two accounts (--cookie and --cookie2): request account 1's
#      object using account 2's session. If account 2 gets account 1's
#      object, that is a direct observation of broken access control.
#
# Without --cookie this module only runs the unauthenticated JSON check.

import json
import re
import uuid
from urllib.parse import urlparse

from colorama import Fore, Style

from utils import redact
from utils.baseline import similarity, looks_like_login
from utils.http import get
from utils.params import get_param, set_param
from utils.severity import finding, badge, HIGH, MEDIUM, FIRM, TENTATIVE


# Parameters that almost certainly reference objects by ID.
ID_PARAM_NAMES = [
    "id", "user_id", "userid", "account_id", "order_id", "invoice_id", "doc_id",
    "document_id", "file_id", "post_id", "comment_id", "message_id",
    "ticket_id", "customer_id", "product_id", "report_id", "record_id",
    "uid", "pid", "oid", "aid", "cid", "tid", "rid", "order", "invoice", "user", "account",
]

UUID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)

SAME_OBJECT      = 0.90   # responses this similar are treated as the same object
SAME_AS_UNAUTH   = 0.90   # responses this similar to the logged-out view are "access denied"


def _candidates(value):
    if re.fullmatch(r"\d+", value):
        num = int(value)
        out = [num + 1, num - 1, 1, 2]
        return [str(c) for c in dict.fromkeys(out) if c >= 1 and c != num]
    if UUID_PATTERN.match(value):
        return ["00000000-0000-0000-0000-000000000001", str(uuid.uuid4())]
    return ["1", "2"]


def _is_denied(resp, unauth_resp, not_found=None):
    """Did the server refuse, or hand back the same thing a logged-out visitor sees?"""
    if resp is None or resp.status_code != 200:
        return True
    if looks_like_login(resp):
        return True
    if not_found is not None and not_found(resp):
        return True
    if unauth_resp is not None and similarity(resp.text, unauth_resp.text) >= SAME_AS_UNAUTH:
        return True
    return False


def _test_point(url, param, cookie, cookie2=None, not_found=None):
    findings = []
    value    = get_param(url, param)
    path     = urlparse(url).path

    authed = get(url, cookie=cookie)
    unauth = get(url)

    if authed is None or authed.status_code != 200:
        return findings

    # Public object: same content with or without a session. Nothing to protect.
    if unauth is not None and unauth.status_code == 200 and \
            similarity(authed.text, unauth.text) >= SAME_AS_UNAUTH and not looks_like_login(authed):
        return findings

    # Two-account test: the strongest signal we can get automatically.
    if cookie2:
        other = get(url, cookie=cookie2)
        if not _is_denied(other, unauth, not_found) and similarity(other.text, authed.text) >= SAME_OBJECT:
            findings.append(finding(
                title       = f"IDOR: Second Account Can Read First Account's Object via '{param}'",
                severity    = HIGH,
                confidence  = FIRM,
                description = (
                    f"{path}?{param}={value} is not available to logged-out visitors, yet the session "
                    f"supplied with --cookie2 received essentially the same response as the owning session."
                ),
                impact      = (
                    "Any authenticated user can read (and possibly modify) other users' records by "
                    "changing the identifier in the request."
                ),
                remediation = (
                    "Enforce object-level authorisation on every request: confirm the authenticated user "
                    "owns or is permitted to access the requested object before returning it."
                ),
                evidence    = (
                    f"Account 1: HTTP {authed.status_code}, {len(authed.text)} bytes\n"
                    f"Account 2: HTTP {other.status_code}, {len(other.text)} bytes "
                    f"(similarity {similarity(other.text, authed.text):.2f})\n"
                    f"Logged out: HTTP {unauth.status_code if unauth is not None else 'n/a'}\n"
                    f"Confirm manually that this object is not legitimately shared between the two accounts."
                ),
                url         = url,
            ))
            return findings

    # Single-account test: neighbouring identifiers.
    for candidate in _candidates(value):
        fuzzed_url = set_param(url, param, candidate)
        fuzzed     = get(fuzzed_url, cookie=cookie)

        if _is_denied(fuzzed, unauth, not_found):
            continue
        if similarity(fuzzed.text, authed.text) >= 0.995:
            continue   # the parameter is ignored, same page came back

        # Would a logged-out visitor get this object too? Then it's public.
        fuzzed_unauth = get(fuzzed_url)
        if fuzzed_unauth is not None and fuzzed_unauth.status_code == 200 and \
                similarity(fuzzed.text, fuzzed_unauth.text) >= SAME_AS_UNAUTH:
            continue

        findings.append(finding(
            title       = f"Potential IDOR via '{param}' Parameter",
            severity    = MEDIUM,
            confidence  = TENTATIVE,
            description = (
                f"Changing {param}={value} to {param}={candidate} on {path} returned a different object "
                f"that is only available to authenticated sessions. The scanner cannot tell whether "
                f"that object belongs to the test account."
            ),
            impact      = (
                "If the returned object belongs to another user, an attacker can access other users' "
                "data by iterating the identifier."
            ),
            remediation = (
                "Enforce object-level authorisation on every request. Never rely on identifiers "
                "being hard to guess."
            ),
            evidence    = (
                f"{param}={value}: {len(authed.text)} bytes | {param}={candidate}: {len(fuzzed.text)} bytes\n"
                f"Verify ownership manually, or re-run with --cookie2 (a second account) for a direct test."
            ),
            url         = fuzzed_url,
        ))
        break

    return findings


def _looks_like_real_email(value):
    return bool(re.match(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", value.strip(), re.I))


def _looks_like_real_token(value):
    # Real secrets are long and high-entropy. Short or low-variety
    # strings (like UI labels) don't qualify.
    value = value.strip()
    return len(value) >= 20 and len(set(value)) >= 10


def _check_unauthenticated_json(target_url):
    """
    Does a JSON endpoint hand out e-mail addresses or secrets to a
    logged-out visitor? Restricted to genuine JSON responses, and to values
    that look like the real thing rather than just a matching key name.
    """
    findings = []

    resp = get(target_url)
    if resp is None or resp.status_code != 200:
        return findings
    if "json" not in resp.headers.get("Content-Type", "").lower():
        return findings

    try:
        data = json.loads(resp.text)
    except ValueError:
        return findings

    secret_keys = {"password", "passwd", "token", "api_key", "apikey", "secret", "access_token"}

    def _scan(node, depth=0):
        hits = []
        if depth > 8:
            return hits
        if isinstance(node, dict):
            for key, value in node.items():
                k = str(key).lower()
                if isinstance(value, str):
                    if k in ("email", "user_email", "mail") and _looks_like_real_email(value):
                        hits.append((key, redact.email(value)))
                    elif k in secret_keys and _looks_like_real_token(value):
                        hits.append((key, redact.secret(value)))
                hits.extend(_scan(value, depth + 1))
        elif isinstance(node, list):
            for item in node[:200]:
                hits.extend(_scan(item, depth + 1))
        return hits

    matches = _scan(data)
    if matches:
        sample = ", ".join(f"{k}={v}" for k, v in matches[:3])
        findings.append(finding(
            title       = "Sensitive Data in Unauthenticated JSON Response",
            severity    = MEDIUM,
            confidence  = TENTATIVE,
            description = (
                "A JSON endpoint returned e-mail addresses or secret-looking values "
                "without requiring authentication."
            ),
            impact      = (
                "Any unauthenticated visitor can read this data. Depending on what it is, "
                "this may constitute a personal data disclosure."
            ),
            remediation = (
                "Require authentication on endpoints that return user data. "
                "Return 401 for unauthenticated requests and 403 for unauthorised ones."
            ),
            evidence    = f"{len(matches)} field(s), e.g. {sample}",
            url         = target_url,
        ))

    return findings


def run(target_url, points=None, cookie=None, cookie2=None, not_found=None):
    print(f"{Fore.CYAN}[*] Testing for IDOR vulnerabilities...{Style.RESET_ALL}")

    findings = _check_unauthenticated_json(target_url)

    if not cookie:
        print(f"{Fore.YELLOW}    [i] No --cookie supplied: IDOR needs an authenticated session, "
              f"object-level checks skipped{Style.RESET_ALL}")
    else:
        id_points = []
        for url, param in (points or []):
            value = get_param(url, param)
            if re.fullmatch(r"\d+", value) or UUID_PATTERN.match(value) or param.lower() in ID_PARAM_NAMES:
                id_points.append((url, param))

        if not id_points:
            print(f"{Fore.YELLOW}    [i] No ID-like parameters found to test. Point -u at a URL such as "
                  f"/account/orders?id=123{Style.RESET_ALL}")
        if not cookie2 and id_points:
            print(f"{Fore.YELLOW}    [i] Tip: add --cookie2 (a second account) for a direct cross-account test"
                  f"{Style.RESET_ALL}")

        for url, param in id_points:
            findings.extend(_test_point(url, param, cookie, cookie2, not_found))

    for f in findings:
        print(f"  {badge(f['severity'])} {f['title']}")

    if not findings:
        print(f"{Fore.GREEN}[+] No IDOR issues detected{Style.RESET_ALL}")

    return findings
