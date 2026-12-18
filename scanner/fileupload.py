# File upload vulnerability module.
#
# Phase 1 — Discovery: upload forms found by the crawler (with their real
#           action URL and field name) plus a short list of common endpoints.
# Phase 2 — Bypass (active only): submit a harmless PHP stub using a few
#           classic filter-evasion tricks and see what the server did with it.
#
# A bypass is only reported when the server's response refers to OUR file
# (the probe marker appears in it). When the response gives us a URL for
# the stored file we fetch it once and grade the result:
#
#   stub executed        Critical / Confirmed   (response body is the stub's output)
#   stub served as text  High     / Confirmed   (stored with a script extension, PHP not run here)
#   stored as *.php      High     / Firm        (could not retrieve it to check)
#
# A JPEG-with-PHP-inside that is stored as .jpg is NOT a finding: it will
# never be executed by its name alone.
#
# The stub prints a fixed string and nothing else. Uploaded probe files are
# listed in the evidence so they can be removed after the engagement.

import re
import secrets
from urllib.parse import urljoin, urlparse

from colorama import Fore, Style

from utils.baseline import looks_like_login
from utils.http import get, post
from utils.severity import finding, badge, CRITICAL, HIGH, INFO, CONFIRMED, FIRM


UPLOAD_ENDPOINTS = [
    "/upload", "/upload.php", "/file/upload", "/files/upload",
    "/api/upload", "/api/v1/upload", "/api/v2/upload",
    "/media/upload", "/image/upload", "/images/upload",
    "/attachment/upload", "/document/upload", "/documents/upload",
    "/admin/upload", "/filemanager/upload", "/assets/upload", "/storage/upload",
    "/user/avatar", "/profile/avatar", "/profile/photo", "/account/avatar",
]

PHP_OUTPUT  = "LOTR-UPLOAD-PROBE-OK"
PHP_STUB    = f"<?php /* LOTR-SCANNER-PROBE */ echo '{PHP_OUTPUT}'; ?>".encode()
JPEG_MAGIC  = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00"
MIME_JPEG   = "image/jpeg"
PROBE_MARKER = "lotr_probe"


def _discover_forms(surface):
    """Upload forms from the crawl: POST forms containing an <input type=file>."""
    targets = []
    for f in (surface or {}).get("forms", []):
        if not f.get("has_file"):
            continue
        field = next((i["name"] for i in f["inputs"] if i["type"] == "file"), "file")
        extra = {i["name"]: i["value"] for i in f["inputs"]
                 if i["type"] not in ("file", "submit", "button", "image", "reset")}
        targets.append({"url": f["action"], "field": field, "extra": extra, "source": f"form on {f['page']}"})
    return targets


def _discover_endpoints(base_url, baseline):
    """
    Probe well-known upload paths. A hit is a path that exists (200, or 401 /
    405 "wrong method") and is not this server's generic not-found page.
    """
    targets = []
    for path in UPLOAD_ENDPOINTS:
        url  = base_url + path
        resp = get(url)
        if resp is None:
            continue
        if resp.status_code not in (200, 401, 405):
            continue
        if baseline is not None and baseline.is_not_found(resp, path):
            continue
        if resp.status_code == 200 and looks_like_login(resp):
            continue
        targets.append({"url": url, "field": "file", "extra": {}, "source": f"path probe (HTTP {resp.status_code})"})
        print(f"{Fore.YELLOW}    [i] Possible upload endpoint: {url} (HTTP {resp.status_code}){Style.RESET_ALL}")
    return targets


def _techniques(tag):
    name = f"{PROBE_MARKER}_{tag}"
    return [
        ("PHP file with image Content-Type", f"{name}.php",         PHP_STUB,                      True),
        ("Double extension (.php.jpg)",      f"{name}.php.jpg",     PHP_STUB,                      False),
        ("Null byte in filename",            f"{name}.php\x00.jpg", PHP_STUB,                      True),
        ("JPEG header + PHP body as .php",   f"{name}_p.php",       JPEG_MAGIC + b"\n" + PHP_STUB, True),
    ]


def _stored_reference(resp, tag):
    """Find a reference to our uploaded file in the response. Returns the path/URL string or None."""
    if resp is None or resp.status_code not in (200, 201):
        return None
    if looks_like_login(resp):
        return None
    # Quoted URL/path values first (JSON fields, src/href attributes), then bare filenames.
    m = re.search(rf'["\'(]([^"\'()\s<>]*{PROBE_MARKER}_{tag}[\w.\-]*)', resp.text)
    if m:
        return m.group(1).replace("\\/", "/")
    m = re.search(rf'{PROBE_MARKER}_{tag}[\w.\-]*', resp.text)
    return m.group(0) if m else None


def _grade(endpoint_url, stored):
    """
    Work out what the server did with the file.
    Returns (severity, confidence, verdict) or None if this is not a finding.
    """
    stored_name = stored.split("?")[0]
    is_script   = bool(re.search(r"\.(php\d?|phtml|phar)$", stored_name, re.I))

    if "/" in stored or stored.startswith("http"):
        file_url = urljoin(endpoint_url, stored)
        if urlparse(file_url).hostname == urlparse(endpoint_url).hostname:
            resp = get(file_url)
            if resp is not None and resp.status_code == 200:
                body = resp.text
                if PHP_OUTPUT in body and "<?php" not in body:
                    return CRITICAL, CONFIRMED, f"the stub was executed by the server when requested at {file_url}"
                if "LOTR-SCANNER-PROBE" in body and is_script:
                    return HIGH, CONFIRMED, (f"the file is stored with a script extension and served back as "
                                             f"plain text at {file_url} (PHP not executed in that location)")
                if "LOTR-SCANNER-PROBE" in body:
                    return None   # stored under a harmless extension and served as data

    if is_script:
        return HIGH, FIRM, "the server reports storing the file with a script extension (could not retrieve it to test execution)"

    return None


def run(base_url, surface=None, cookie=None, active=False, baseline=None):
    print(f"{Fore.CYAN}[*] Checking for file upload vulnerabilities...{Style.RESET_ALL}")
    findings = []

    targets = _discover_forms(surface) + _discover_endpoints(base_url, baseline)
    seen, unique = set(), []
    for t in targets:
        if t["url"] not in seen:
            seen.add(t["url"])
            unique.append(t)
    targets = unique

    if not targets:
        print(f"{Fore.GREEN}[+] No upload endpoints found{Style.RESET_ALL}")
        return findings

    findings.append(finding(
        title       = "File Upload Functionality Discovered",
        severity    = INFO,
        confidence  = FIRM,
        description = f"Found {len(targets)} upload form(s) / endpoint(s).",
        impact      = "Not a vulnerability by itself. Upload handlers are high-risk attack surface and should be reviewed.",
        remediation = (
            "Validate uploads against an allowlist of extensions and by content, rename stored files, "
            "and store them outside the web root or in a location where script execution is disabled."
        ),
        evidence    = "\n".join(f"{t['url']}  [{t['source']}, field '{t['field']}']" for t in targets[:10]),
    ))

    if not active:
        print(f"{Fore.YELLOW}    [i] Run with --active to attempt bypass techniques{Style.RESET_ALL}")
        return findings

    print(f"{Fore.CYAN}[*] Attempting upload bypass techniques...{Style.RESET_ALL}")
    bypassed = 0

    for t in targets:
        tag = secrets.token_hex(3)
        for name, filename, content, _ in _techniques(tag):
            resp = post(
                t["url"],
                data   = t["extra"] or None,
                files  = {t["field"]: (filename, content, MIME_JPEG)},
                cookie = cookie,
            )
            stored = _stored_reference(resp, tag)
            if not stored:
                continue

            graded = _grade(t["url"], stored)
            if not graded:
                continue

            severity, confidence, verdict = graded
            bypassed += 1
            findings.append(finding(
                title       = f"Unrestricted File Upload: {name}",
                severity    = severity,
                confidence  = confidence,
                description = (
                    f"The upload handler at {t['url']} accepted a PHP stub disguised with '{name}', and {verdict}."
                ),
                impact      = (
                    "An attacker can upload a server-side script. Where the storage location executes PHP "
                    "this is remote code execution."
                ),
                remediation = (
                    "Allowlist extensions and verify content server-side, generate the stored filename "
                    "yourself, and disable script execution in the upload directory. "
                    "Remove the scanner's probe file listed in the evidence."
                ),
                evidence    = (
                    f"Endpoint: {t['url']}\nSubmitted filename: {filename!r}\nStored as: {stored}\n"
                    f"CLEAN-UP: delete this probe file from the server."
                ),
                url         = t["url"],
            ))
            print(f"  {badge(severity)} Upload bypass: {name} on {t['url']}")
            break   # one confirmed bypass per endpoint is enough

    if not bypassed:
        print(f"{Fore.GREEN}[+] Upload endpoints found but no bypasses succeeded{Style.RESET_ALL}")

    return findings
