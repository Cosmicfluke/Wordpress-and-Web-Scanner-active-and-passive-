# Sensitive file and misconfiguration checks.
#
# A path is only reported when the response CONTENT proves what it is.
# "HTTP 200" alone is not evidence: custom 404 pages, WAF challenge pages
# and catch-all routes all answer 200. Each entry below carries a validator
# that recognises the real file (DB_PASSWORD in a wp-config backup, [core]
# in .git/config, a ZIP header in a backup archive, ...).
#
# This is the single home for exposed-file checks. They used to be split
# across misconfig.py, bizlogic.py and infodisclosure.py, which reported
# .git/config and the uploads listing twice under different titles.
#
# Bodies are streamed and only the first few KB are read. We need to
# recognise a database dump, not download it.

import re

from colorama import Fore, Style

from utils import redact
from utils.http import get
from utils.severity import finding, badge, CRITICAL, HIGH, MEDIUM, LOW, INFO, CONFIRMED

MAX_READ = 8192


def _has(*needles):
    return lambda head, text: any(n in text for n in needles)


def _regex(pattern, flags=re.I | re.M):
    rx = re.compile(pattern, flags)
    return lambda head, text: bool(rx.search(text))


def _magic(*signatures):
    return lambda head, text: any(head.startswith(sig) for sig in signatures)


def _not_html(inner):
    return lambda head, text: "<html" not in text[:1000].lower() and "<!doctype" not in text[:200].lower() and inner(head, text)


WP_CONFIG = _has("DB_PASSWORD", "DB_NAME", "table_prefix")
ARCHIVE   = _magic(b"PK\x03\x04", b"\x1f\x8b", b"Rar!", b"7z\xbc\xaf", b"BZh")
SQL_DUMP  = _not_html(_regex(r"^(-- MySQL dump|-- phpMyAdmin SQL Dump|CREATE TABLE|INSERT INTO|DROP TABLE)"))
LISTING   = _regex(r"<title>Index of /|<h1>Index of /|Directory listing for /")

# (path, validator, title, severity, impact, remediation)
CHECKS = [
    # --- wp-config backups and editor leftovers: database credentials and auth salts
    *[(p, WP_CONFIG, "WordPress Configuration Backup Exposed", CRITICAL,
       "Discloses database credentials and the authentication keys/salts used to sign login cookies.",
       "Delete the file, then rotate the database password and regenerate the keys and salts.")
      for p in ["wp-config.php.bak", "wp-config.php~", "wp-config.php.save", "wp-config.php.old",
                "wp-config.php.orig", "wp-config.php.txt", "wp-config.txt", "wp-config.bak",
                "wp-config.old", "wp-config.php.swp", ".wp-config.php.swp", "wp-config.php.1",
                "wp-config-backup.php.txt", "wp-content/uploads/wp-config.php.bak"]],

    (".env", _not_html(_regex(r"^[A-Z][A-Z0-9_]{2,}\s*=\s*\S+")), "Environment File Exposed (.env)", CRITICAL,
     "Environment files usually hold database passwords, API keys and other secrets.",
     "Remove .env from the web root or deny access to dotfiles, then rotate every secret in it."),

    # --- version control metadata: full source recovery
    (".git/config", _has("[core]", "[remote "), "Git Repository Exposed (.git)", HIGH,
     "The repository can be downloaded and the full source history rebuilt, including any committed secrets.",
     "Deny access to .git at the web server and deploy from a build artefact instead of a working copy."),
    (".git/HEAD", _regex(r"^(ref: refs/|[0-9a-f]{40}\s*$)"), "Git Repository Exposed (.git)", HIGH,
     "The repository can be downloaded and the full source history rebuilt, including any committed secrets.",
     "Deny access to .git at the web server and deploy from a build artefact instead of a working copy."),
    (".svn/entries", _not_html(_regex(r"^(\d+\s*$|dir$|svn:)")), "Subversion Metadata Exposed (.svn)", HIGH,
     "Source code and repository URLs can be recovered.", "Deny access to .svn at the web server."),
    (".svn/wc.db", _magic(b"SQLite format 3"), "Subversion Metadata Exposed (.svn)", HIGH,
     "Source code and repository URLs can be recovered.", "Deny access to .svn at the web server."),

    # --- logs
    ("wp-content/debug.log", _regex(r"^\[\d{2}-\w{3}-\d{4} [\d:]+ [^\]]*\]\s+PHP |PHP (Notice|Warning|Fatal error|Deprecated)"),
     "WordPress Debug Log Publicly Readable", HIGH,
     "debug.log records file paths, plugin errors, SQL fragments and sometimes user data or secrets.",
     "Disable WP_DEBUG_LOG in production or move the log outside the web root, and delete the existing file."),
    ("error_log", _regex(r"^\[\d{2}-\w{3}-\d{4} [\d:]+ [^\]]*\]\s+PHP "), "PHP Error Log Publicly Readable", MEDIUM,
     "Discloses server paths and application errors.", "Move the error log outside the web root."),

    # --- database dumps and site backups
    *[(p, SQL_DUMP, "Database Dump Exposed", CRITICAL,
       "A SQL dump contains the entire database: user records, password hashes, e-mail addresses, orders.",
       "Remove the file immediately and treat its contents as disclosed.")
      for p in ["backup.sql", "database.sql", "db.sql", "dump.sql", "wordpress.sql", "wp.sql", "site.sql",
                "db_backup.sql", "wp-content/backup.sql", "wp-content/uploads/backup.sql", "wp-content/mysql.sql"]],
    *[(p, ARCHIVE, "Backup Archive Exposed", HIGH,
       "Site backups normally contain wp-config.php (database credentials) and often a database dump.",
       "Remove backups from the web root and store them somewhere that is not web-accessible.")
      for p in ["backup.zip", "backup.tar.gz", "backup.tgz", "site.zip", "wordpress.zip", "wp.zip",
                "www.zip", "public_html.zip", "html.zip", "wp-content.zip", "wp-content/backup.zip",
                "wp-backup.zip", "backup.sql.gz", "db.sql.gz", "{host}.zip", "{host}.tar.gz", "{host_}.zip"]],

    # --- directory listings
    *[(p, LISTING, "Directory Listing Enabled", sev,
       "The contents of the directory can be browsed, exposing files that were never meant to be linked.",
       "Disable directory indexes (Options -Indexes in Apache, autoindex off in nginx).")
      for p, sev in [("wp-content/uploads/", MEDIUM), ("wp-content/", MEDIUM), ("wp-content/plugins/", MEDIUM),
                     ("wp-content/mu-plugins/", MEDIUM), ("wp-content/themes/", MEDIUM), ("wp-includes/", LOW),
                     ("wp-content/backups/", HIGH), ("wp-content/updraft/", HIGH), ("wp-content/ai1wm-backups/", HIGH),
                     ("wp-content/backup-db/", HIGH), ("wp-content/backups-dup-lite/", HIGH), ("wp-content/uploads/backups/", HIGH)]],

    # --- admin tools and installers left behind
    ("phpinfo.php", _has("<title>phpinfo()</title>", "PHP Version"), "phpinfo() Page Exposed", MEDIUM,
     "Discloses PHP configuration, loaded modules, server paths and environment variables.", "Delete the file."),
    ("info.php", _has("<title>phpinfo()</title>"), "phpinfo() Page Exposed", MEDIUM,
     "Discloses PHP configuration, loaded modules, server paths and environment variables.", "Delete the file."),
    ("adminer.php", _has("Adminer", "adminer.org"), "Adminer Database Tool Exposed", HIGH,
     "A database administration interface is reachable from the internet.", "Remove it or restrict it by IP."),
    ("wp-admin/install.php", _regex(r"id=\"setup\"|name=\"weblog_title\""), "WordPress Installer Is Open (Site Not Yet Installed)", CRITICAL,
     "Anyone can complete the installation and become administrator.", "Finish or remove the installation."),
    ("wp-admin/setup-config.php", _regex(r"name=\"dbname\"|Before getting started"), "WordPress Setup Wizard Is Open (No wp-config.php)", CRITICAL,
     "Anyone can point the site at a database they control and take it over.", "Complete setup or remove the files."),

    # --- low-value disclosure, kept honest about its severity
    ("readme.html", _has("WordPress", "wordpress.org"), "WordPress readme.html Present", INFO,
     "Confirms the site runs WordPress. Recent releases no longer print the version here.", "Optional: delete readme.html after each core update."),
    (".DS_Store", _magic(b"\x00\x00\x00\x01Bud1"), "macOS .DS_Store File Exposed", LOW,
     "Lists the names of files and folders in the directory it was uploaded from.", "Delete the file and exclude it from deployments."),
    ("composer.json", _not_html(_has('"require"')), "composer.json Publicly Readable", LOW,
     "Lists PHP dependencies and versions.", "Deny access to dependency manifests at the web server."),
    ("wp-content/uploads/wpcf7_uploads/", LISTING, "Contact Form 7 Upload Directory Listing", HIGH,
     "Files that visitors submitted through forms can be browsed.", "Disable directory indexes and clear the directory."),
]


def _expand(path, host):
    return path.replace("{host}", host).replace("{host_}", host.replace(".", "_").replace("-", "_"))


def _fetch_head(url):
    """Streamed GET: returns (response, first MAX_READ bytes) or (None, b'')."""
    resp = get(url, stream=True)
    if resp is None:
        return None, b""
    try:
        head = resp.raw.read(MAX_READ, decode_content=True) or b""
    except Exception:
        head = b""
    finally:
        resp.close()
    return resp, head


def run(base_url, baseline=None):
    """Returns a list of findings."""
    from urllib.parse import urlparse

    print(f"{Fore.CYAN}[*] Checking for exposed sensitive files ({len(CHECKS)} paths, content-verified)...{Style.RESET_ALL}")
    host     = urlparse(base_url).hostname or "site"
    findings = []
    reported = set()

    for path, validator, title, severity, impact, remediation in CHECKS:
        path = _expand(path, host)
        if title in reported and "Directory Listing" not in title:
            continue   # e.g. .git/config already proved the repo is exposed, don't repeat for .git/HEAD

        url        = f"{base_url}/{path}"
        resp, head = _fetch_head(url)
        if resp is None or resp.status_code != 200 or not head:
            continue

        text = head.decode("utf-8", errors="replace")
        if not validator(head, text):
            continue

        reported.add(title)
        size    = resp.headers.get("Content-Length")
        snippet = ""
        if severity not in (CRITICAL,) and head[:1].isascii() and b"\x00" not in head[:200]:
            snippet = "\nFirst line: " + redact.text(text.strip().splitlines()[0][:100]) if text.strip() else ""

        findings.append(finding(
            title       = f"{title}: /{path}",
            severity    = severity,
            confidence  = CONFIRMED,
            description = f"/{path} is publicly accessible and its content matches the expected file type.",
            impact      = impact,
            remediation = remediation,
            # File contents are deliberately not copied into the report.
            evidence    = f"HTTP 200, Content-Type: {resp.headers.get('Content-Type', '?')}"
                          + (f", {size} bytes" if size else "") + snippet,
            url         = url,
        ))
        print(f"  {badge(severity)} {title}: /{path}")

    if not findings:
        print(f"{Fore.GREEN}[+] No exposed sensitive files found{Style.RESET_ALL}")

    return findings
