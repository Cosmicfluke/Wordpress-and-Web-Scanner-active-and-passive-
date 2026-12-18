# Severity tiers used across all modules.
# We don't generate synthetic CVSS scores — CVE-backed findings use
# official scores from WPScan DB, everything else uses these tiers.
#
# Every finding also carries a confidence level, because severity alone
# doesn't tell the reader how much to trust the result:
#
#   Confirmed  the scanner observed the vulnerable behaviour directly
#   Firm       strong evidence, a specific signature matched
#   Tentative  heuristic, needs manual verification before it goes in a report

CRITICAL = "Critical"
HIGH     = "High"
MEDIUM   = "Medium"
LOW      = "Low"
INFO     = "Info"

CONFIRMED = "Confirmed"
FIRM      = "Firm"
TENTATIVE = "Tentative"

SEVERITY_ORDER   = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}
CONFIDENCE_ORDER = {CONFIRMED: 0, FIRM: 1, TENTATIVE: 2}

SEVERITY_COLORS = {
    CRITICAL : "\033[91m",
    HIGH     : "\033[31m",
    MEDIUM   : "\033[33m",
    LOW      : "\033[34m",
    INFO     : "\033[36m",
}

RESET = "\033[0m"


def badge(severity):
    color = SEVERITY_COLORS.get(severity, "")
    return f"{color}[{severity.upper()}]{RESET}"


def finding(title, severity, description, impact, remediation, evidence=None,
            confidence=FIRM, url=None):
    return {
        "title"       : title,
        "severity"    : severity,
        "confidence"  : confidence,
        "description" : description,
        "impact"      : impact,
        "remediation" : remediation,
        "evidence"    : evidence or "",
        "url"         : url or "",
    }


def severity_from_cvss(score):
    """Map an official CVSS base score onto the tier names. None when there is no score."""
    try:
        score = float(score)
    except (TypeError, ValueError):
        return None
    if score >= 9.0:
        return CRITICAL
    if score >= 7.0:
        return HIGH
    if score >= 4.0:
        return MEDIUM
    return LOW
