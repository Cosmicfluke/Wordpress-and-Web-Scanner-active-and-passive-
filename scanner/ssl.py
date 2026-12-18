"""
TLS/SSL checks: HTTPS enforcement, certificate validity and expiry,
legacy protocol support, negotiated cipher.
Uses the ssl module — no extra dependencies.

What changed from the first version, and why it matters:

  - Legacy protocols are now actually probed. Before, only the protocol
    the handshake *negotiated* was inspected. A modern client always
    negotiates the best version on offer, so a server that still accepts
    TLS 1.0 alongside TLS 1.3 was reported as fine. (The probing function
    existed but nothing called it.)
  - The certificate is now actually checked. getpeercert() returns an
    empty dict when verification is disabled, so expiry and trust were
    never looked at.
"""

import socket
import ssl
import time
import warnings
from urllib.parse import urlparse

from colorama import Fore, Style

from utils.http import get
from utils.severity import finding, badge, HIGH, MEDIUM, LOW, CONFIRMED

LEGACY_PROTOCOLS = [
    ("TLSv1.0", "TLSv1"),
    ("TLSv1.1", "TLSv1_1"),
]

WEAK_CIPHER_KEYWORDS = ["RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "ADH", "AECDH", "MD5"]
EXPIRY_WARN_DAYS     = 30

# Things this module could not test on the last run. core.py copies these into the report.
NOTES = []


def _handshake(hostname, port, ctx, timeout=8):
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            return ssock.version(), ssock.cipher(), ssock.getpeercert()


def _negotiated(hostname, port):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    try:
        proto, cipher, _ = _handshake(hostname, port, ctx)
        return {"protocol": proto, "cipher": cipher}
    except Exception as e:
        return {"error": str(e)}


def _verify_certificate(hostname, port):
    """
    Handshake with full verification, the way a browser would.
    Returns (ok, detail, days_left). ok is None when the check itself could not run.
    """
    ctx = ssl.create_default_context()
    try:
        _, _, cert = _handshake(hostname, port, ctx)
    except ssl.SSLCertVerificationError as e:
        return False, e.verify_message or str(e), None
    except Exception as e:
        return None, str(e), None

    days_left = None
    not_after = cert.get("notAfter") if cert else None
    if not_after:
        days_left = int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)
    return True, not_after, days_left


def _supports_protocol(hostname, port, attr):
    """
    Offer exactly one legacy protocol version and see whether the server
    takes it. Returns True / False / None (None: this machine's OpenSSL
    cannot speak that version, so the test was not possible).
    """
    version = getattr(ssl.TLSVersion, attr, None)
    if version is None:
        return None
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname  = False
            ctx.verify_mode     = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
            # Distro OpenSSL builds refuse TLS < 1.2 at the default security level.
            ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        return None

    try:
        _handshake(hostname, port, ctx, timeout=5)
        return True
    except ssl.SSLError as e:
        reason = (getattr(e, "reason", "") or str(e)).upper()
        # Raised locally before anything is sent: we could not test.
        if "NO_PROTOCOLS_AVAILABLE" in reason or "NO_CIPHERS_AVAILABLE" in reason:
            return None
        return False
    except (OSError, socket.timeout):
        return False


def _check_http_redirect(parsed):
    """Does plain HTTP send visitors to HTTPS?"""
    if parsed.port not in (None, 443):
        return []
    http_url = f"http://{parsed.hostname}/"
    resp = get(http_url, allow_redirects=False)
    if resp is None:
        return []   # port 80 closed: nothing served in the clear
    location = resp.headers.get("Location", "")
    if resp.status_code in (301, 302, 307, 308) and location.lower().startswith("https://"):
        return []
    return [finding(
        title       = "HTTP Is Not Redirected to HTTPS",
        severity    = MEDIUM,
        confidence  = CONFIRMED,
        description = f"{http_url} answered HTTP {resp.status_code} without redirecting to HTTPS.",
        impact      = "Visitors who arrive over plain HTTP stay on an unencrypted connection, exposing cookies and form data to interception.",
        remediation = "Redirect all HTTP requests to HTTPS with a 301 and enable HSTS.",
        evidence    = f"GET {http_url} -> HTTP {resp.status_code}" + (f", Location: {location}" if location else ""),
        url         = http_url,
    )]


def run(base_url):
    print(f"{Fore.CYAN}[*] Checking TLS configuration...{Style.RESET_ALL}")
    findings = []
    NOTES.clear()

    parsed = urlparse(base_url)
    if parsed.scheme != "https":
        findings.append(finding(
            title       = "Site Not Using HTTPS",
            severity    = HIGH,
            confidence  = CONFIRMED,
            description = "The target URL uses HTTP, not HTTPS.",
            impact      = "All traffic is transmitted in plaintext. Credentials, session tokens, and data are exposed to interception.",
            remediation = "Enforce HTTPS site-wide and redirect all HTTP to HTTPS.",
            evidence    = f"URL scheme: {parsed.scheme}",
            url         = base_url,
        ))
        print(f"  {badge('High')} Site not served over HTTPS")
        return findings

    hostname = parsed.hostname
    port     = parsed.port or 443

    info = _negotiated(hostname, port)
    if "error" in info:
        print(f"{Fore.YELLOW}[!] TLS check failed: {info['error']}{Style.RESET_ALL}")
        raise RuntimeError(f"TLS handshake failed: {info['error']}")

    proto       = info.get("protocol") or ""
    cipher_name = (info.get("cipher") or ("", "", ""))[0]
    print(f"  [i] Negotiated: {proto} / {cipher_name}")

    # --- certificate
    ok, detail, days_left = _verify_certificate(hostname, port)
    if ok is False:
        findings.append(finding(
            title       = "TLS Certificate Is Not Trusted",
            severity    = MEDIUM,
            confidence  = CONFIRMED,
            description = f"Certificate verification failed: {detail}.",
            impact      = "Browsers show a security warning. Users trained to click through warnings cannot tell this site from an interception attempt.",
            remediation = "Install a certificate from a publicly trusted CA that covers this hostname, with the full intermediate chain.",
            evidence    = f"{hostname}:{port} verification error: {detail}",
        ))
    elif ok and days_left is not None and days_left <= EXPIRY_WARN_DAYS:
        findings.append(finding(
            title       = f"TLS Certificate Expires in {days_left} Day(s)",
            severity    = LOW,
            confidence  = CONFIRMED,
            description = f"The certificate's notAfter date is {detail}.",
            impact      = "If it is not renewed in time the site becomes unreachable for most visitors.",
            remediation = "Renew the certificate and automate renewal.",
            evidence    = f"notAfter: {detail}",
        ))
    elif ok is None:
        NOTES.append(f"certificate verification could not be performed ({detail})")
        print(f"{Fore.YELLOW}    [i] Certificate verification could not be performed: {detail}{Style.RESET_ALL}")

    # --- legacy protocol support
    supported, untestable = [], []
    for label, attr in LEGACY_PROTOCOLS:
        result = _supports_protocol(hostname, port, attr)
        if result is True:
            supported.append(label)
        elif result is None:
            untestable.append(label)

    if supported:
        findings.append(finding(
            title       = f"Deprecated TLS Protocol(s) Supported: {', '.join(supported)}",
            severity    = MEDIUM,
            confidence  = CONFIRMED,
            description = f"The server completed a handshake using {', '.join(supported)}, deprecated by RFC 8996.",
            impact      = "Legacy protocol versions have known weaknesses (BEAST, POODLE-class attacks) and fail PCI DSS and most compliance baselines.",
            remediation = "Disable TLS 1.0 and 1.1. Support TLS 1.2 and 1.3 only.",
            evidence    = f"Handshake succeeded with: {', '.join(supported)} (best version negotiated: {proto})",
        ))
    if untestable:
        NOTES.append(f"{', '.join(untestable)} support could not be tested with this machine's OpenSSL build")
        print(f"{Fore.YELLOW}    [i] Could not test {', '.join(untestable)}: not available in this machine's OpenSSL build. "
              f"Use testssl.sh or sslscan to confirm.{Style.RESET_ALL}")

    # --- negotiated cipher
    if any(kw in cipher_name.upper() for kw in WEAK_CIPHER_KEYWORDS):
        findings.append(finding(
            title       = f"Weak Cipher Suite Negotiated: {cipher_name}",
            severity    = HIGH,
            confidence  = CONFIRMED,
            description = f"The server chose the weak cipher suite {cipher_name} with a modern client.",
            impact      = "Weak ciphers can be broken, exposing encrypted traffic to decryption.",
            remediation = "Disable weak cipher suites. Prefer ECDHE with AES-GCM or CHACHA20-POLY1305.",
            evidence    = f"Cipher: {cipher_name}",
        ))

    findings += _check_http_redirect(parsed)

    for f in findings:
        print(f"  {badge(f['severity'])} {f['title']}")
    if not findings:
        print(f"{Fore.GREEN}[+] TLS configuration looks acceptable ({proto} / {cipher_name}){Style.RESET_ALL}")

    return findings
