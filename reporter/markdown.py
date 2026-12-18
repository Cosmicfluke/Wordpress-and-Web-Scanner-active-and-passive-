# Markdown report generator.
# Output is structured to paste directly into a pentest report.
# Findings are sorted Critical -> High -> Medium -> Low -> Info, then by confidence.

from collections import Counter
from datetime import datetime

from reporter.common import collect_findings
from reporter.report import write_private

SEVERITY_EMOJI = {
    "Critical": "🔴", "High": "🟠", "Medium": "🟡", "Low": "🔵", "Info": "⚪",
}


def _cell(text):
    """Make arbitrary text safe inside a Markdown table cell."""
    return str(text or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|")


def _code(text):
    """Make arbitrary text safe inside a fenced code block."""
    return str(text or "").replace("```", "'''")


def _finding_block(f, index):
    sev   = f.get("severity", "Info")
    emoji = SEVERITY_EMOJI.get(sev, "⚪")
    lines = [
        f"### {index}. {emoji} {_cell(f['title'])}",
        "",
        "| Field | Detail |",
        "|---|---|",
        f"| **Severity** | {sev} |",
        f"| **Confidence** | {f.get('confidence', 'Firm')} |",
    ]
    if f.get("url"):
        lines.append(f"| **URL** | `{_cell(f['url'])}` |")
    lines += [
        f"| **Description** | {_cell(f.get('description'))} |",
        f"| **Impact** | {_cell(f.get('impact'))} |",
        f"| **Remediation** | {_cell(f.get('remediation'))} |",
    ]
    evidence = (f.get("evidence") or "").strip()
    if evidence:
        lines += ["", "**Evidence:**", "```", _code(evidence), "```"]
    lines.append("")
    return "\n".join(lines)


def generate(results, outfile):
    target  = results.get("target", "Unknown")
    elapsed = results.get("elapsed_seconds", 0)
    now     = datetime.now().strftime("%Y-%m-%d %H:%M")
    recon   = results.get("recon", {})
    mode    = results.get("mode", "web").upper()
    stats   = results.get("http_stats", {})

    lines = ["# Security Assessment Report", ""]

    if results.get("aborted"):
        lines += [f"**Scan aborted:** {results['aborted']}", "", "No checks were performed."]
        write_private(outfile, "\n".join(lines))
        return

    all_findings = collect_findings(results)
    sev_counts   = Counter(f.get("severity") for f in all_findings)
    conf_counts  = Counter(f.get("confidence", "Firm") for f in all_findings)
    plugins      = results.get("plugins", {})
    themes       = results.get("themes", {})

    lines += [
        "| | |",
        "|---|---|",
        f"| **Target** | {_cell(target)} |",
        f"| **Date** | {now} |",
        f"| **Mode** | {mode} ({'active' if results.get('active_mode') else 'passive'}) |",
    ]
    if recon.get("version"):
        lines.append(f"| **WordPress** | {recon['version']} (source: {recon.get('version_source')}) |")
    if results.get("waf", {}).get("detected"):
        lines.append(f"| **WAF** | {results['waf']['name']} ({results['waf']['confidence']} confidence) |")
    lines += [
        f"| **Duration** | {elapsed}s, {stats.get('requests', 0)} requests |",
        "| **Tool** | LOTR |",
        "",
        "---",
        "",
        "## Executive Summary",
        "",
        f"This assessment identified **{len(all_findings)} findings**.",
        "",
        "| Severity | Count |",
        "|---|---|",
        f"| 🔴 Critical | {sev_counts.get('Critical', 0)} |",
        f"| 🟠 High | {sev_counts.get('High', 0)} |",
        f"| 🟡 Medium | {sev_counts.get('Medium', 0)} |",
        f"| 🔵 Low | {sev_counts.get('Low', 0)} |",
        f"| ⚪ Info | {sev_counts.get('Info', 0)} |",
        "",
        f"Confidence: {conf_counts.get('Confirmed', 0)} confirmed, {conf_counts.get('Firm', 0)} firm, "
        f"{conf_counts.get('Tentative', 0)} tentative. Tentative findings are heuristic and must be "
        f"verified manually before they are relied on.",
        "",
    ]

    # --- Coverage: what ran, what didn't, and how reliable the negatives are.
    coverage = results.get("coverage", [])
    gaps     = [c for c in coverage if c["status"] != "ok"]
    lines += ["---", "", "## Coverage and Limitations", ""]
    blocked = stats.get("status_403", 0) + stats.get("status_429", 0) + stats.get("status_503", 0)
    lines += [
        f"- Requests sent: {stats.get('requests', 0)} "
        f"(failed to connect: {stats.get('errors', 0)}, answered 403/429/503: {blocked})",
        f"- Pages crawled: {results.get('surface', {}).get('pages', 0)}, "
        f"parameterised URLs: {len(results.get('surface', {}).get('param_urls', []))}, "
        f"forms: {len(results.get('surface', {}).get('forms', []))}"
        + (f", injection points tested: {results['surface']['injection_points']}"
           if "injection_points" in results.get("surface", {}) else ""),
    ]
    if results.get("soft_404"):
        lines.append("- The server returns HTTP 200 for non-existent paths. Path-based checks were compared against its not-found page.")
    lines.append("- POST forms were not submitted with attack payloads (contact, comment and checkout forms have side effects). Test these manually.")
    lines.append("")
    if gaps:
        lines += ["The following checks did not run or did not complete. **Absence of findings in these areas is not evidence of security.**", "",
                  "| Check | Status | Reason |", "|---|---|---|"]
        for c in gaps:
            lines.append(f"| {_cell(c['check'])} | {c['status']} | {_cell(c['note'])} |")
        lines.append("")
    lines.append(f"Checks completed: {sum(1 for c in coverage if c['status'] == 'ok')} of {len(coverage)}.")
    lines.append("")

    lines += ["---", "", "## Findings", ""]
    if not all_findings:
        lines += ["No findings.", ""]
    for i, f in enumerate(all_findings, 1):
        lines.append(_finding_block(f, i))

    # --- Inventory
    users = results.get("enumeration", {}).get("users", [])
    if users or plugins or themes:
        lines += ["---", "", "## Inventory", ""]
    if users:
        lines += [f"**Users:** {len(users)} (via {', '.join(results['enumeration'].get('user_vectors', [])) or 'n/a'})", ""]
        for u in users:
            lines.append(f"- {_cell(u.get('slug'))} (ID: {u.get('id') or '?'})")
        lines.append("")

    if plugins:
        lines += [f"**Plugins:** {len(plugins)}", "",
                  "| Plugin | Installed | Version source | Latest | Known vulns |", "|---|---|---|---|---|"]
        for slug, d in plugins.items():
            vulns      = d.get("vulnerabilities", [])
            unverified = sum(1 for v in vulns if v.get("status") != "verified")
            vtxt       = str(len(vulns)) + (f" ({unverified} unverified)" if unverified else "")
            lines.append(f"| {_cell(slug)} | {d.get('version') or 'unknown'} | {_cell(d.get('version_source') or '-')} "
                         f"| {d.get('latest_version') or '-'} | {vtxt} |")
        lines.append("")

    if themes:
        lines += [f"**Themes:** {len(themes)}", ""]
        for slug, d in themes.items():
            lines.append(f"- {_cell(slug)} (v{d.get('version') or 'unknown'}"
                         + (f", latest {d['latest_version']}" if d.get("latest_version") else "") + ")")
        lines.append("")

    lines += [
        "---", "",
        "*Report generated by LOTR. CVE data and CVSS scores come from the WPScan Vulnerability Database; "
        "patch status comes from api.wordpress.org.*",
        "*All other severity ratings use a Critical/High/Medium/Low/Info tier system. "
        "Automated findings should be verified before inclusion in a client deliverable.*",
        "*This report contains security-sensitive information about the target. Handle and store it accordingly.*",
    ]

    safe_path = write_private(outfile, "\n".join(lines))
    print(f"[+] Markdown report written to {safe_path}")
