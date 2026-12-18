# Authentication bypass and privilege escalation module (active).
#
# We look for logic flaws, not brute force:
#   - Forced browsing to protected endpoints
#   - HTTP method switching (GET blocked, POST/PUT/PATCH not)
#   - Role parameter manipulation / mass assignment
#   - JWT handling: alg=none acceptance, missing expiry
#
# Every check here compares against a reference response (the server's
# not-found page, the logged-out view, a control request) instead of
# trusting a bare "HTTP 200".

import base64
import json
import re

from colorama import Fore, Style

from utils.baseline import similarity, looks_like_login
from utils.http import get, request
from utils.severity import finding, badge, CRITICAL, HIGH, MEDIUM, LOW, CONFIRMED, FIRM, TENTATIVE


# Paths that normally sit behind a login.
PROTECTED_PATHS = [
    "/admin", "/admin/", "/admin/dashboard", "/admin/users", "/admin/settings",
    "/administrator/", "/dashboard", "/account", "/account/settings",
    "/api/admin", "/api/v1/admin", "/api/users", "/api/v1/users", "/api/v2/users",
    "/api/settings", "/api/v1/settings", "/manage", "/management", "/panel",
    "/controlpanel", "/console", "/internal", "/staff", "/superuser",
    "/actuator", "/actuator/env", "/server-status", "/phpmyadmin/", "/adminer.php",
]

# WordPress admin screens. A logged-out request must end up on wp-login.php.
WP_ADMIN_PATHS = [
    "/wp-admin/", "/wp-admin/users.php", "/wp-admin/options-general.php",
    "/wp-admin/plugins.php", "/wp-admin/edit.php",
]
WP_ADMIN_MARKERS = ("id=\"wpadminbar\"", "id=\"adminmenu\"", "id=\"wpbody-content\"", "wp-admin/css/")

JWT_PATTERN       = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
JWT_NONE_VARIANTS = ["none", "None", "NONE", "nOnE"]


def _check_forced_browsing(base_url, baseline):
    """
    Request protected endpoints without a session.

    WordPress admin screens are reported individually and with confidence,
    because there are unmistakable markers for "this is the real admin UI".
    Generic paths (/admin, /dashboard, ...) could be anything, so they are
    grouped into a single low-severity "review these" item instead of one
    High per path.
    """
    findings = []

    for path in WP_ADMIN_PATHS:
        url  = base_url + path
        resp = get(url)
        if resp is None or resp.status_code != 200 or looks_like_login(resp):
            continue
        if any(marker in resp.text for marker in WP_ADMIN_MARKERS):
            findings.append(finding(
                title       = f"WordPress Admin Screen Accessible Without Authentication: {path}",
                severity    = CRITICAL,
                confidence  = FIRM,
                description = f"{path} returned the WordPress admin interface to a request with no session cookie.",
                impact      = "Administrative functionality is exposed to anonymous visitors.",
                remediation = "Investigate immediately: a plugin, must-use plugin or server rule is bypassing auth_redirect().",
                evidence    = f"HTTP 200, admin UI markers present, final URL {resp.url}",
                url         = url,
            ))

    reachable = []
    for path in PROTECTED_PATHS:
        url  = base_url + path
        resp = get(url)
        if resp is None or resp.status_code != 200:
            continue
        if len(resp.text.strip()) < 50 or looks_like_login(resp):
            continue
        if baseline is not None and baseline.is_not_found(resp, path):
            continue
        reachable.append(f"{path}  (HTTP 200, {len(resp.text)} bytes)")

    if reachable:
        findings.append(finding(
            title       = "Sensitive-Looking Paths Reachable Without Authentication",
            severity    = LOW,
            confidence  = TENTATIVE,
            description = (
                f"{len(reachable)} path(s) that usually sit behind a login returned real content (not a login "
                f"form, not the site's not-found page) to an unauthenticated request."
            ),
            impact      = "If any of these expose administrative or user functionality, it is reachable without logging in.",
            remediation = "Review each path. Enforce authentication in middleware so it applies before the route handler runs.",
            evidence    = "\n".join(reachable[:15]),
            url         = base_url,
        ))

    return findings


def _check_method_switching(base_url, baseline):
    """
    Some frameworks attach auth middleware to one verb only. If GET is
    refused (401/403) but POST/PUT/PATCH returns real content, the control
    is method-dependent.

    HEAD and OPTIONS are not tested: HEAD has no body to judge, and a 200
    to OPTIONS is a normal CORS preflight answer. DELETE is never sent.
    """
    findings = []
    test_paths = ["/admin", "/api/users", "/api/admin", "/dashboard", "/api/v1/users"]

    for path in test_paths:
        url      = base_url + path
        get_resp = get(url)
        if get_resp is None or get_resp.status_code not in (401, 403):
            continue

        for method in ("POST", "PUT", "PATCH"):
            resp = request(method, url)
            if resp is None or resp.status_code != 200:
                continue
            if len(resp.text.strip()) < 50 or looks_like_login(resp):
                continue
            if baseline is not None and baseline.is_not_found(resp, path):
                continue
            findings.append(finding(
                title       = f"Possible Auth Bypass via HTTP Method Switching: {method} {path}",
                severity    = MEDIUM,
                confidence  = TENTATIVE,
                description = (
                    f"GET {path} is refused with HTTP {get_resp.status_code}, but {method} {path} "
                    f"returned HTTP 200 with content and no authentication."
                ),
                impact      = "Access controls that depend on the HTTP verb can be sidestepped by changing it.",
                remediation = "Apply authentication at the route level for every verb the resource accepts.",
                evidence    = f"GET -> {get_resp.status_code} | {method} -> {resp.status_code} ({len(resp.text)} bytes)",
                url         = url,
            ))
            break

    return findings


def _json_contains(node, key, value, depth=0):
    if depth > 6:
        return False
    if isinstance(node, dict):
        for k, v in node.items():
            if str(k).lower() == key.lower() and str(v).lower() == str(value).lower():
                return True
            if _json_contains(v, key, value, depth + 1):
                return True
    elif isinstance(node, list):
        return any(_json_contains(i, key, value, depth + 1) for i in node[:100])
    return False


def _check_role_parameter_manipulation(base_url, baseline, cookie=None):
    """
    Mass assignment: does a registration / user endpoint accept a role
    field the client should never control?

    Evidence required: the endpoint answers in JSON, and the parsed
    response contains our key with our value, while a control request
    without that field does not. (The first version searched the raw page
    for the value, and "1", "true" and "admin" occur on nearly every page.)

    NOTE: if this succeeds it may have created or modified a record on the
    target. The finding says so, clean up after the engagement.
    """
    findings = []
    endpoints = ["/register", "/signup", "/api/register", "/api/v1/register", "/api/v1/users", "/api/users"]
    role_payloads = [
        {"role": "admin"}, {"is_admin": True}, {"account_type": "admin"},
        {"user_type": "admin"}, {"permissions": "admin"}, {"privilege": "superuser"},
    ]

    for endpoint in endpoints:
        url   = base_url + endpoint
        probe = get(url)
        if probe is None or probe.status_code in (404, 410):
            continue
        if baseline is not None and baseline.is_not_found(probe, endpoint):
            continue

        control = request("POST", url, json={"lotr_probe": "1"}, cookie=cookie)
        try:
            control_json = control.json() if control is not None else None
        except ValueError:
            control_json = None
        if control is None or control_json is None:
            continue   # not a JSON API, nothing we can judge reliably

        for payload in role_payloads:
            (key, value), = payload.items()
            if _json_contains(control_json, key, value):
                continue
            resp = request("POST", url, json=dict(payload, lotr_probe="1"), cookie=cookie)
            if resp is None or resp.status_code not in (200, 201):
                continue
            try:
                data = resp.json()
            except ValueError:
                continue
            if _json_contains(data, key, value):
                findings.append(finding(
                    title       = f"Possible Mass Assignment / Role Escalation via '{key}' Field",
                    severity    = HIGH,
                    confidence  = TENTATIVE,
                    description = (
                        f"POST {endpoint} with '{key}': {json.dumps(value)} returned HTTP {resp.status_code} and a "
                        f"JSON body in which that field carries the supplied value. A control request "
                        f"without the field did not."
                    ),
                    impact      = "A client may be able to assign itself an elevated role by sending an extra field.",
                    remediation = (
                        "Bind request bodies to an explicit allowlist of fields. Never map user-supplied "
                        "objects straight onto the data model."
                    ),
                    evidence    = (
                        f"Endpoint: {endpoint} | Payload: {json.dumps(payload)} | Status: {resp.status_code}\n"
                        f"CLEAN-UP: this request may have created or changed a record on the target."
                    ),
                    url         = url,
                ))
                break

    return findings


def _b64url_decode(part):
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _decode_jwt(token):
    """Base64-decode a JWT header and payload without verification."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return None, None
        return json.loads(_b64url_decode(parts[0])), json.loads(_b64url_decode(parts[1]))
    except Exception:
        return None, None


def _build_none_jwt(header, payload, alg="none"):
    header = dict(header, alg=alg)
    enc = lambda obj: base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()
    return f"{enc(header)}.{enc(payload)}."


def _check_jwt(target_url, cookie=None):
    """
    JWT checks on tokens found in the supplied cookie.

    The alg=none test needs a page that behaves differently for logged-in
    and logged-out visitors, otherwise there is nothing to measure. The
    forged token is swapped in for the original, in place, in the same
    cookie. It is accepted only if the response matches the authenticated
    view and not the logged-out one. (The first version sent the forged
    token in a cookie called "token" to the homepage and reported Critical
    on any HTTP 200, which a public homepage always returns.)
    """
    findings = []
    if not cookie:
        return findings

    tokens = JWT_PATTERN.findall(cookie)
    if not tokens:
        return findings

    authed = get(target_url, cookie=cookie)
    unauth = get(target_url)
    differential = (
        authed is not None and unauth is not None and authed.status_code == 200
        and (unauth.status_code != 200 or similarity(authed.text, unauth.text) < 0.90)
    )

    for token in tokens:
        header, payload = _decode_jwt(token)
        if header is None or not isinstance(payload, dict):
            continue

        alg = str(header.get("alg", "")).lower()

        if alg in ("none", ""):
            findings.append(finding(
                title       = "Session JWT Uses alg=none (Unsigned Token)",
                severity    = HIGH,
                confidence  = FIRM,
                description = "The JWT in the session cookie declares no signature algorithm.",
                impact      = "If the server honours this token, its claims can be edited freely by the client.",
                remediation = "Issue signed tokens only and reject alg=none on verification.",
                evidence    = f"JWT header: {json.dumps(header)}",
                url         = target_url,
            ))
            continue

        if "exp" not in payload:
            findings.append(finding(
                title       = "Session JWT Has No Expiry Claim",
                severity    = LOW,
                confidence  = FIRM,
                description = "The JWT in the session cookie carries no 'exp' claim.",
                impact      = "A stolen token stays valid indefinitely unless the server tracks revocation separately.",
                remediation = "Issue short-lived tokens with an exp claim and rotate them.",
                evidence    = f"JWT claims present: {', '.join(sorted(payload.keys()))}",
                url         = target_url,
            ))

        if not differential:
            print(f"{Fore.YELLOW}    [i] JWT found, but {target_url} looks the same logged in and out. "
                  f"Point -u at an authenticated-only page to test alg=none.{Style.RESET_ALL}")
            continue

        for variant in JWT_NONE_VARIANTS:
            forged      = _build_none_jwt(header, payload, variant)
            forged_resp = get(target_url, cookie=cookie.replace(token, forged))
            if forged_resp is None or forged_resp.status_code != 200:
                continue
            like_authed = similarity(forged_resp.text, authed.text)
            like_unauth = similarity(forged_resp.text, unauth.text)
            if like_authed >= 0.90 and like_unauth < 0.90:
                findings.append(finding(
                    title       = "JWT alg=none Accepted: Signature Not Verified",
                    severity    = CRITICAL,
                    confidence  = CONFIRMED,
                    description = (
                        "The server returned the authenticated view for a token whose signature was removed "
                        f"and whose header was changed to alg={variant}."
                    ),
                    impact      = (
                        "An attacker can forge a token with any claims, including other users' identities "
                        "or elevated roles, without knowing the signing key."
                    ),
                    remediation = (
                        "Verify signatures with a fixed, server-side algorithm allowlist. Never take the "
                        "algorithm from the token header."
                    ),
                    evidence    = (
                        f"Original alg: {alg} | forged alg: {variant}\n"
                        f"Similarity to authenticated view: {like_authed:.2f} | to logged-out view: {like_unauth:.2f}"
                    ),
                    url         = target_url,
                ))
                break

    return findings


def run(base_url, target_url=None, cookie=None, baseline=None):
    print(f"{Fore.CYAN}[*] Testing for auth bypass and privilege escalation...{Style.RESET_ALL}")
    findings = []

    checks = [
        lambda: _check_forced_browsing(base_url, baseline),
        lambda: _check_method_switching(base_url, baseline),
        lambda: _check_role_parameter_manipulation(base_url, baseline, cookie),
        lambda: _check_jwt(target_url or base_url + "/", cookie),
    ]

    for check_fn in checks:
        for f in check_fn():
            findings.append(f)
            print(f"  {badge(f['severity'])} {f['title']}")

    if not findings:
        print(f"{Fore.GREEN}[+] No auth bypass or privilege escalation issues found{Style.RESET_ALL}")

    return findings
