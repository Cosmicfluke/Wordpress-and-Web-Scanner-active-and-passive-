# LOTR: One Scanner to Rule Them All

An ODE to Tolkein

"In the code where shadows lie,
One scanner watches all,
Finding the hidden paths,
Binding each flaw into a chain of insight."

A security scanner for web applications and WordPress, built for penetration testers.

Runs a full set of checks against any web app (headers, TLS, IDOR, directory traversal,
file upload, auth bypass, injection), and adds a deep WordPress-specific layer on top
when you need it (plugin/theme CVEs, user enumeration, xmlrpc abuse, WAF-aware scanning).

Every finding comes with severity, impact, and a fix, not just a raw alert. Output goes
to the terminal in colour, or to a clean JSON / Markdown report you can drop straight
into a client deliverable.

---

## Table of contents

- [What it checks](#what-it-checks)
- [How findings are rated](#how-findings-are-rated)
- [Setup](#setup)
- [Usage](#usage)
- [Flag reference](#flag-reference)
- [Handling secrets and report data](#handling-secrets-and-report-data)
- [Project structure](#project-structure)
- [Testing](#testing)
- [Notes and limitations](#notes-and-limitations)
- [Legal](#legal)

---

## What it checks

**Runs on any web app** (no `--mode` flag needed):

| Check | Mode | What it does |
|---|---|---|
| Attack surface mapping | passive | Same-host crawl (GET only) that collects parameterised URLs and forms for the checks below |
| Security headers | passive | HSTS, CSP (presence and strength), clickjacking protection, Referrer-Policy, cookie flags, version disclosure |
| CORS | passive | Sends an `Origin` header and checks whether it is reflected, with or without credentials |
| TLS / SSL | passive | Certificate trust and expiry, TLS 1.0 / 1.1 support (actually probed), weak ciphers, HTTP to HTTPS redirect |
| File upload | passive / active | Finds upload forms and endpoints. Active: submits a harmless PHP stub and grades what the server did with it |
| Injection | active | Context-aware reflected XSS, error-based SQLi, time-based SQLi with a zero-delay control, OS command injection, open redirect |
| Directory traversal | active | Path-like parameters and URL path segments, sent un-normalised |
| IDOR | active | Needs `--cookie`. Cross-account test with `--cookie2`, neighbouring-ID test with one account |
| Auth bypass | active | Unauthenticated access to admin screens, verb switching, mass assignment on JSON APIs, JWT `alg=none` |

**Adds on top with `--mode wordpress`:**

| Check | Mode | What it does |
|---|---|---|
| Recon | passive | Confirms WordPress, fingerprints the core version and records which source it came from |
| Core patch level | passive | Asks api.wordpress.org whether the detected core release is flagged insecure or outdated (no token needed) |
| WAF detection | passive / active | Cloudflare, Sucuri, Wordfence, Akamai, Imperva, ModSecurity, SiteLock, AWS WAF. The block-trigger request is active only |
| User enumeration | passive | REST API (both route forms), author archives, oEmbed, user sitemaps. Reports which vectors are open |
| Plugins / themes | passive (+ `--active-plugins`) | Detection from page source, REST namespaces and readme.txt, with version cross-checking. Child and parent themes. Outdated and closed plugins via api.wordpress.org. CVEs via WPScan |
| Exposed files | passive | 70 paths: config backups, `.env`, VCS metadata, logs, SQL dumps, backup archives, directory listings, installers. Each verified by content, not status code |
| REST disclosure | passive | Non-public posts/pages, e-mail addresses in comment and user responses |
| xmlrpc | passive / active | Enabled, pingback available, `system.multicall` batching |
| Login checks | active | CAPTCHA, lockout after 10 failed attempts (non-existent user), username enumeration via login and reset forms |
| Default credentials | active, opt-in | `--test-default-creds` only. Sends real login attempts to real accounts |

**Passive mode sends no attack payloads.** It requests pages and well-known paths, and makes one read-only XML-RPC capability query.

---

## How findings are rated

Every finding has a **severity** (Critical / High / Medium / Low / Info) and a **confidence**:

| Confidence | Meaning |
|---|---|
| Confirmed | The scanner observed the vulnerable behaviour directly (file content matched, command output computed, session cookie issued) |
| Firm | A specific signature matched |
| Tentative | Heuristic. Verify manually before it goes in a report |

CVE-backed findings take their severity from the WPScan CVSS score. Where WPScan returns no score the finding says so, no score is invented. A CVE matched against a plugin whose version could not be determined is reported as *unverified*, never as present.

The report also has a **Coverage and Limitations** section: which checks ran, which were skipped or failed and why, and how many requests were blocked. No findings in an area that was not tested is not a clean result, and the report says which is which.

---

## Setup

```bash
git clone https://github.com/Cosmicfluke/Wordpress-and-Web-Scanner-active-and-passive-.git
cd Wordpress-and-Web-Scanner-active-and-passive-
pip install -r requirements.txt
```

Requires Python 3.9+.

---

## Usage

Passive scan of any web app:

```bash
python main.py -u https://target.com --markdown report.md
```

Full active WordPress scan:

```bash
export WPSCAN_API_TOKEN=your_token_here
python main.py -u https://target.com --mode wordpress --active --active-plugins --markdown report.md --json report.json
```

Fuzz the parameters of a specific page (the crawler finds others on its own):

```bash
python main.py -u "https://target.com/products.php?cat=3" --active --markdown report.md
```

Authenticated scan with a cross-account IDOR test. Log in as two different test users and save each `Cookie` header value to a file:

```bash
python main.py -u "https://target.com/account/order?id=1001" \
  --cookie-file account_a.txt --cookie2-file account_b.txt --active --markdown report.md
```

Through Burp, rate limited:

```bash
python main.py -u https://target.com --mode wordpress --proxy http://127.0.0.1:8080 --delay 0.5
```

In a pipeline (exit code 2 if anything High or above is found, 1 if the scan could not run):

```bash
python main.py -u https://staging.target.com --mode wordpress --json out.json --fail-on high
```

WAF evasion mode (browser-like headers, cover requests, shuffled probe order) switches on automatically when a firewall is detected. `--stealth` adds random delays for the whole scan.

---

## Flag reference

| Flag | Description |
|---|---|
| `-u, --url` | Target URL (required). Include a query string to fuzz those parameters |
| `--base-url` | Application root, when `-u` is a deep link into an app installed in a sub-directory |
| `--mode` | `web` (default) or `wordpress` |
| `--active` | Enable active checks, prompts for confirmation |
| `--yes` | Skip the active mode confirmation prompt (for scripting) |
| `--stealth` | Random delays + user-agent rotation |
| `--crawl-pages N` | Max pages to crawl (default 25, 0 disables) |
| `--active-plugins` | WordPress: actively probe a plugin wordlist |
| `--plugin-wordlist` | WordPress: path to a custom plugin slug wordlist |
| `--test-default-creds` | WordPress, with `--active`: try a few default passwords. Opt-in, see below |
| `--cookie`, `--cookie-file` | Session cookie for authenticated checks (or `LOTR_COOKIE`) |
| `--cookie2`, `--cookie2-file` | A second account's cookie, for the cross-account IDOR test (or `LOTR_COOKIE2`) |
| `--proxy` | Send target traffic through a proxy |
| `--timeout`, `--delay` | Per-request timeout, minimum delay between requests |
| `--offline` | Do not contact api.wordpress.org |
| `--json`, `--markdown` | Report output files |
| `--no-redact` | Do not mask e-mail addresses and secrets in evidence |
| `--fail-on` | Exit 2 if a finding of this severity or higher exists |
| `--api-token` | WPScan API token (prefer the `WPSCAN_API_TOKEN` env var) |

---

## Handling secrets and report data

- **Tokens and cookies.** Anything passed as a command-line argument lands in shell history and is visible in the process list. Use `WPSCAN_API_TOKEN`, `LOTR_COOKIE`, `LOTR_COOKIE2` or the `--cookie-file` options. The tool warns when a secret is passed as an argument.
- **Evidence is masked by default.** E-mail addresses, tokens, cookie values and working passwords are masked in reports. File contents (config backups, dumps, logs) are never copied into a report, only proof that the file is there. Sensitive files are identified from their first 8 KB and not downloaded in full.
- **Reports are written with owner-only permissions** (0600). They still describe how to attack the target, so store and share them as you would any other engagement data.
- **Never commit scan output.** `.gitignore` covers the default report names. If a report has ever been committed, deleting it in a later commit does not remove it from history: rewrite the history (`git filter-repo`) and force-push.
- **Third parties.** The WPScan API receives plugin and theme slugs and the core version. api.wordpress.org receives the same. Neither receives the target hostname. TLS verification is always on for these calls.
- **Things the tool leaves behind.** A successful upload test leaves a probe file on the target, and a successful mass-assignment test may have created a record. Both findings carry a `CLEAN-UP` line in their evidence.
- **Default credential testing** submits login attempts against real accounts. On production that can lock users out and will appear in the client's logs. Get it written into the rules of engagement before using `--test-default-creds`.

---

## Project structure

```
main.py                CLI entrypoint

scanner/
  core.py               Orchestrator: per-check isolation, coverage tracking
  crawler.py            Attack surface mapping: parameterised URLs and forms
  recon.py              WordPress detection, version fingerprint, core patch level   (WordPress)
  waf.py                WAF detection + evasion trigger
  wp_enum.py            User enumeration, xmlrpc, REST API                           (WordPress)
  plugins.py            Plugin detection, version cross-check, CVE lookup            (WordPress)
  themes.py             Theme (child + parent) detection, CVE lookup                 (WordPress)
  cves.py               WPScan records -> findings
  misconfig.py          Exposed files, content-verified                              (WordPress)
  appcheck.py           PHP error leakage, open registration, feeds                  (WordPress)
  infodisclosure.py     Path errors, REST data leaks                                 (WordPress)
  bizlogic.py           wp-cron, username enumeration via forms                      (WordPress)
  authcheck.py          Login protection, default creds (opt-in), active             (WordPress)
  headers.py            Security headers, CORS, cookies
  ssl.py                Certificate, legacy protocols, ciphers, HTTPS redirect
  injection.py          XSS, SQLi, command injection, open redirect, active
  traversal.py          Directory traversal, active
  idor.py               IDOR: cross-account and neighbouring-ID tests, active
  fileupload.py         Upload discovery + bypass grading
  authbypass.py         Forced browsing, verb switching, mass assignment, JWT, active

reporter/
  common.py             Finding collection, de-duplication, sorting
  report.py             Terminal summary + JSON export
  markdown.py           Pentest-ready Markdown report

utils/
  http.py               Shared request wrapper: session, proxy, retries, stats
  baseline.py           Soft-404 fingerprint and response similarity
  target.py             Target URL normalisation
  params.py             Query-string manipulation for fuzzing
  redact.py             Evidence masking
  severity.py           Finding structure, severity and confidence tiers
  stealth.py            UA rotation, jitter, cover requests
  wpscan_db.py          WPScan Vulnerability Database client
  wporg.py              api.wordpress.org patch-level lookups

tests/
  mock_sites.py         A deliberately vulnerable mock site and a clean soft-404 site
  test_scanner.py       End-to-end and unit tests, no network needed
```

---

## Testing

```bash
python -m unittest discover -s tests -v
```

The suite starts two local sites on 127.0.0.1. One has an instance of every issue the scanner claims to detect, and every one must be found. The other has nothing wrong with it but answers HTTP 200 with the same page for every path, and must produce no vulnerability findings. Add a case to `mock_sites.py` whenever you add a check, in both directions.

To poke at the mock sites by hand: `python tests/mock_sites.py`.

---

## Notes and limitations

- Automated findings should be manually verified before going into a report. This tool reduces the grunt work, it doesn't replace judgement.
- POST forms are discovered but never submitted with payloads, because contact, comment and checkout forms have side effects. Stored XSS, CSRF, and anything behind a POST need manual testing.
- The crawler does not execute JavaScript. Single-page apps will show very little attack surface; feed specific URLs with `-u`.
- TLS certificate verification is intentionally disabled for requests to the target (`utils/http.py`, `VERIFY_SSL`). It is always enabled for third-party API calls.
- TLS 1.0 / 1.1 probing depends on the local OpenSSL build still supporting those versions. When it doesn't, the report says the test could not be performed instead of reporting a pass.
- The lockout test uses 10 attempts. A plugin configured with a higher threshold will be reported as "no lockout observed" (Tentative).
- Behind a WAF, results reflect what got through. Check the blocked-request count in the Coverage section.
- The free WPScan API tier has a small daily request limit and does not return CVSS scores. When the limit is hit the report says the remaining lookups were not performed.

---

## Legal

Only run this against targets you have explicit written authorisation to test. Active mode
prompts for confirmation before firing, but that confirmation is not a substitute for having
actual permission from the target's owner.
