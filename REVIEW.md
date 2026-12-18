# Code review: findings and changes

Reviewed at commit `cbea0bd`. Every item below was fixed in this change set unless marked *not changed*.

## How the before/after was measured

`tests/mock_sites.py` contains two local sites. Both scanners were run against both with
`--mode wordpress --active --yes`.

| Target | Original | Revised |
|---|---|---|
| **Clean site** that answers HTTP 200 for every path (nothing wrong with it) | 118 findings: 27 Critical, 72 High, 15 Medium | 3 findings: plain HTTP, a version header, "upload form exists" (all true of the mock) |
| **Vulnerable site** with one planted instance of each issue | 33 findings. Missed XSS, both SQLi, command injection, traversal, open redirect, IDOR, upload bypass and `admin/admin` | All planted issues found (41 findings with two session cookies and `--test-default-creds`) |

The mock sites are synthetic, built to exercise each check. They show the logic is right, not how
the scanner behaves on any particular production site.

## 1. Bugs that broke whole classes of checks

1. **`requests.Response` is falsy for 4xx/5xx.** `if resp and resp.status_code in (403, ...)` can never
   be true, and `if not resp: continue` skips every error response. Effects: the WAF block-trigger
   never fired, upload endpoints answering 401/405 were never recorded, path-disclosure on 500 pages
   never matched, the WordPress `Link` header was not read on blocked pages. All tests are now
   `is None` / `is not None`.
2. **Nothing was fuzzed on a normal run.** Traversal, IDOR and injection only looked at the query
   string of the `-u` URL. With `-u https://site/` there is none, so they tested nothing and printed
   "no issues found". There is now a crawler (`scanner/crawler.py`) feeding them parameterised URLs
   and GET forms.
3. **A URL with a query string broke every path probe.** Paths were appended to the raw CLI value, so
   `-u "https://site/p.php?id=5"` requested `https://site/p.php?id=5/wp-login.php`. Target and base
   URL are now separate (`utils/target.py`).
4. **A URL without a scheme scanned nothing, silently.** Every request was rejected by URL validation,
   returned `None`, and the report came out clean. `https://` is now assumed, and an unreachable
   target aborts with an explicit message and exit code 1.
5. **Layer 1 ran before the homepage was fetched**, so upload-form discovery always received an empty
   string.
6. **One exception ended the scan and lost all results.** e.g. `/wp-json/wp/v2/users` returning a JSON
   object instead of a list raised `AttributeError`. Each check now runs isolated and failures are
   listed in the report.
7. **Stealth / WAF-evasion mode advertised `Accept-Encoding: br`** without brotli installed. requests
   cannot decode that, so every body-based check matched nothing while evasion was on.
8. **Traversal payloads never reached the server intact.** The HTTP library collapsed
   `/files/../../etc/passwd` to `/etc/passwd`, and `urlencode` re-encoded `%2F` to `%252F` and `%00`
   to `%2500`.
9. **`&& whoami` split the query string**, leaving the tested parameter empty.
10. **Time-based SQLi timed the stealth sleep as well as the request**, so under stealth the baseline
    was always "too slow" and the check skipped itself.
11. **WordPress version from `gmt_offset`.** The `/wp-json/` fallback read the site's UTC offset, so a
    Sydney-hosted site could be reported as WordPress "10" or "11". The REST index does not expose the
    version at all.
12. **Legacy TLS was never tested.** `_check_weak_protocol` existed but was never called. Only the
    negotiated protocol was inspected, which is always the newest one.
13. **The certificate was never inspected.** `getpeercert()` returns `{}` under `CERT_NONE`.
14. **`check_sitemap` operator precedence**: `a and b and c or (resp and d)` ignored the status code
    in the second branch.
15. **Username enumeration via password reset could never fire**: it searched the empty form for the
    error message without submitting anything.

## 2. False positives

16. **No soft-404 handling.** Any "request path, flag if 200" check fired on catch-all sites: 12
    sensitive files, 10 backup archives, 4 VCS paths, uploads and mu-plugins listings.
    Fixed with a not-found baseline (`utils/baseline.py`) and per-file content validators.
17. **Upload bypass = Critical on any page containing `"url": "..."`**, which includes every page with
    JSON-LD. Now requires the response to reference the uploaded probe file, then fetches it and
    grades the result.
18. **JWT `alg=none` = Critical on any HTTP 200**, sent in a cookie named `token` to the homepage.
    Now swaps the token in place and compares against logged-in and logged-out views.
19. **Mass assignment = High if the value appeared anywhere in the page.** The values were `admin`,
    `true`, `1` and `9999`. Now requires a JSON response echoing the key with the value, plus a control.
20. **IDOR = High whenever `?id=1` and `?id=2` differed in size by 5%**, i.e. on all public content.
    Redesigned around authenticated-only objects and an optional second account.
21. **Open redirect matched the payload anywhere in `Location`**, including canonical redirects that
    carry the query string along. Now compares the redirect's host.
22. **SSRF via pingback = "HTTP 200 without `faultCode`"**, which is any WAF or soft-404 page.
    Replaced by a `system.listMethods` check (also stops the scanner asking the target to call its own
    metadata endpoint).
23. **Reflected XSS checked for the raw payload with no notion of context or content type.**
    Now a canary with context detection (HTML text, attribute, script).
24. **Time-based SQLi reported on a single slow response.** Now needs slow, fast control, slow again.
25. **Error-based SQLi included "Division by zero"** and had no baseline.
26. **Command injection matched `^root$` / `^daemon$`** on any line of any page. Now an arithmetic
    canary that only a shell can produce.
27. **Traversal matched `/bin/bash`, `/bin/sh`, `/usr/sbin/nologin`**, which appear on tutorial pages.
28. **Path disclosure matched any `/home/…` or `/opt/…` string**, including ordinary links.
29. **`/wp-json/wp/v2/media` reported as "non-public content"** on every WordPress site.
30. **Forced browsing**: flagged any 200 without the words login/password, and was silenced site-wide
    by a "Log in" link in the nav.
31. **Method switching** flagged `OPTIONS 200` (a normal CORS preflight) and `HEAD 200`.
32. **"No brute-force protection" (High) on sites with no login page**, and after only 6 attempts.
33. **CVEs for plugins with unknown version**: every historical advisory was listed as present. The
    literal string `"detected"` was also passed to the version comparison.
34. **Plugin version taken from any `?ver=`**, which is the *core* version when the plugin registers
    an asset without one. Last asset seen won.
35. **Cookie flags by substring**: a cookie named `wp_secure_x` passed the Secure check.
36. **CORS `*` + credentials rated Critical "account takeover"**. Browsers reject that combination.
    The exploitable case, a reflected Origin, was not tested.
37. **`Server: nginx` with no version** reported as disclosure.
38. **Duplicates**: `.git/config` and the uploads listing were each reported by two or three modules.

## 3. Severity calibration

39. Missing HSTS and CSP were High. They are now Medium, with other headers Low/Info, HSTS is not
    reported on plain-HTTP sites, and weak values (short `max-age`, `unsafe-inline`) are checked.
40. `readme.html` and `license.txt` were Medium "may reveal credentials". A real `wp-config` backup
    was also Medium. Now Info and Critical respectively.

## 4. Things that were reported nowhere

41. Known CVEs were kept out of the findings list, so the executive summary could say "0 High"
    for a site with a critical plugin vulnerability.
42. Enumerated users and `xmlrpc.php` being enabled were printed but were not findings.
43. WPScan API failures (bad token, 429 quota, network) all returned `[]`, indistinguishable from
    "no known vulnerabilities".
44. Nothing recorded which checks were skipped or failed.

## 5. Safety and data handling

45. **A client scan report is still in this public repository's history.** Commit `da8ac3f`
    ("Remove client-specific scan report from repo") deleted the file, but it remains retrievable from
    the initial commit. *Not changed here, needs your action*: rewrite history with `git filter-repo`,
    force-push, and handle it under your incident / client-notification process.
46. `.gitignore` lived in `utils/`, so it only applied there. `__pycache__` was committed and report
    files in the repo root were not ignored. Moved to the root.
47. The WPScan API token was sent with certificate verification disabled (shared `verify=False`).
    Third-party API calls now always verify.
48. "Passive" mode sent attack strings: traversal payloads, ID fuzzing and the WAF trigger. These are
    now active-only.
49. Default-credential testing ran automatically under `--active`, with up to three guesses per
    enumerated real user, after the lockout test had already throttled the scanner's IP. Now opt-in,
    capped, runs before the lockout test and stops at the first lockout signal.
50. Reports contained raw harvested e-mail addresses, cookie values, working passwords and up to 200
    bytes of traversed file content. Evidence is now masked by default.
51. Backup archives were downloaded in full into memory to measure their length. Now streamed, first
    8 KB only.
52. The JSON export included the full homepage HTML twice.
53. Token and cookie on the command line are visible in shell history and `ps`. Env-var and file
    alternatives added, with a warning.
54. Upload and method-switch requests bypassed the shared HTTP wrapper (no proxy, no stealth,
    `python-requests` user agent).

## 6. Smaller items

55. Many entries in the plugin wordlist were product names, not directory slugs (`yoast-seo`,
    `rankmath`, `smush`, `wpml`, `monsterinsights`, …) and could never match.
56. Theme detection took the first theme path in the page (often the parent), and trusted `?ver=`.
57. REST user enumeration read the first page only and did not try `?rest_route=`.
58. `results["aborted"]` was read by the reporter but never set.
59. Markdown tables broke on `|` in evidence.
60. `utils/gowitness.py` is unused. *Not changed.*

## New capabilities

Crawler and injection-point model · soft-404 baseline · confidence levels · coverage section ·
core patch level and outdated/closed plugins via api.wordpress.org · CVEs as first-class findings ·
two-account IDOR · CORS origin reflection · certificate and legacy-protocol checks · content-verified
exposed-file list (70 paths) · `--proxy`, `--delay`, `--timeout`, `--fail-on`, `--base-url`,
`--offline`, `--cookie-file` · test suite with mock targets.

## Suggested next steps

- Run it against a target you know well and compare with WPScan and Burp. The mock sites prove the
  logic, a real site will show what still needs tuning.
- POST-form testing (stored XSS, CSRF tokens) behind an explicit flag.
- Authenticated WordPress checks (nonce handling, subscriber-level access to admin-ajax actions).
- SARIF or JUnit output for Azure DevOps.
