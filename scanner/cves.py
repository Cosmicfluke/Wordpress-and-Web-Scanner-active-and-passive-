# Turns WPScan vulnerability records into ordinary findings, so known CVEs
# are sorted, counted and reported with everything else instead of living
# in a separate appendix that the severity totals ignored.

from utils.severity import finding, severity_from_cvss, MEDIUM, FIRM, TENTATIVE


def to_findings(kind, name, version, vulns, version_confidence="high"):
    """kind: 'WordPress core' | 'Plugin' | 'Theme'."""
    out = []
    for v in vulns:
        cves     = ", ".join(v.get("cve") or []) or "no CVE assigned"
        cvss     = v.get("cvss")
        severity = severity_from_cvss(cvss)
        unrated  = severity is None
        verified = v.get("status") == "verified"

        if verified and version_confidence == "high":
            confidence = FIRM
        else:
            confidence = TENTATIVE

        if verified:
            applies = f"Installed version {version} is in the affected range."
        else:
            applies = ("The installed version could not be determined, so this advisory MAY apply. "
                       "Confirm the installed version before reporting it.")

        fixed = f"Update {name} to {v['fixed_in']} or later." if v.get("fixed_in") \
            else f"No fixed version is listed. Consider removing or replacing {name}."

        out.append(finding(
            title       = f"{kind} Vulnerability: {v.get('title', 'Unknown')}",
            # No CVSS from the database: we don't invent one. Medium is a placeholder, see description.
            severity    = severity or MEDIUM,
            confidence  = confidence,
            description = (
                f"{name} {version or '(version unknown)'} matches a WPScan advisory ({cves}). {applies}"
                + (" Severity is a placeholder: WPScan returned no CVSS score for this entry, rate it from the advisory." if unrated else "")
            ),
            impact      = f"See the advisory for details ({v.get('vuln_type') or 'type not specified'}).",
            remediation = fixed,
            evidence    = (
                f"{cves}" + (f" | CVSS {cvss}" if cvss else "") +
                (f" | fixed in {v['fixed_in']}" if v.get("fixed_in") else " | no fix listed") +
                ("\n" + "\n".join((v.get("url") or [])[:3]) if v.get("url") else "")
            ),
        ))
    return out
