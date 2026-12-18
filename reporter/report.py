# Terminal summary and JSON export.

import json
import os
from collections import Counter

from colorama import Fore, Style

from reporter.common import collect_findings
from utils.pathsafe import safe_output_path


def write_private(path, text):
    """
    Write a report readable by the current user only (0600 on POSIX).
    Reports contain usernames, vulnerability details and occasionally
    credentials. They should not be world-readable on a shared box.
    """
    safe_path = safe_output_path(path)
    fd = os.open(safe_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    return safe_path


def to_json(results, outfile):
    # Raw page HTML is not part of the report: it bloats the file and can
    # carry personal data that has nothing to do with any finding.
    export = {k: v for k, v in results.items() if k != "html"}
    export["findings"] = collect_findings(results)
    safe_path = write_private(outfile, json.dumps(export, indent=2, default=str))
    print(f"{Fore.GREEN}[+] JSON report written to {safe_path}{Style.RESET_ALL}")


def summary(results):
    print(f"\n{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}  SUMMARY{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}")

    if results.get("aborted"):
        print(f"{Fore.RED}Scan aborted: {results['aborted']}{Style.RESET_ALL}")
        return

    recon   = results.get("recon", {})
    waf     = results.get("waf", {})
    users   = results.get("enumeration", {}).get("users", [])
    plugins = results.get("plugins", {})
    themes  = results.get("themes", {})

    all_findings = collect_findings(results)
    sev_counts   = Counter(f.get("severity") for f in all_findings)
    tentative    = sum(1 for f in all_findings if f.get("confidence") == "Tentative")

    if recon.get("version"):
        print(f"WordPress version : {recon['version']} (via {recon.get('version_source')})")
    if waf.get("name"):
        print(f"WAF               : {waf['name']}")
    if users:
        print(f"Users found       : {len(users)}")
    if plugins:
        unknown = sum(1 for p in plugins.values() if not p.get("version"))
        print(f"Plugins detected  : {len(plugins)}" + (f"  ({unknown} with unknown version)" if unknown else ""))
    if themes:
        print(f"Themes detected   : {len(themes)}")

    print()
    colors = {"Critical": Fore.RED, "High": Fore.RED, "Medium": Fore.YELLOW, "Low": Fore.BLUE, "Info": Fore.CYAN}
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        count = sev_counts.get(sev, 0)
        if count:
            print(f"  {colors[sev]}{sev:<10}{Style.RESET_ALL}: {count}")
    if not all_findings:
        print("  No findings.")
    if tentative:
        print(f"\n  {tentative} finding(s) are Tentative and need manual verification.")

    # What was not tested matters as much as what was found.
    gaps = [c for c in results.get("coverage", []) if c["status"] != "ok"]
    if gaps:
        print(f"\n{Fore.YELLOW}  Not fully tested ({len(gaps)}):{Style.RESET_ALL}")
        for c in gaps:
            print(f"   - [{c['status']}] {c['check']}: {c['note']}")

    print(f"{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}")
