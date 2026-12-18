# Shared by the terminal summary, JSON export and Markdown report, so all
# three always agree on what the findings are.

from utils.severity import SEVERITY_ORDER, CONFIDENCE_ORDER


def collect_findings(results):
    """
    Every finding from every module, de-duplicated and sorted by severity
    then confidence.

    Any results key ending in "_findings" is picked up automatically. The
    old hard-coded list of keys had to be edited in two files whenever a
    module was added, and CVE matches were never in it, so the headline
    numbers left out known-vulnerable plugins entirely.
    """
    seen, out = set(), []
    for key, value in results.items():
        if not key.endswith("_findings") or not isinstance(value, list):
            continue
        for f in value:
            if not isinstance(f, dict) or "title" not in f:
                continue
            fingerprint = (f.get("title"), f.get("url"), f.get("evidence"))
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            out.append(f)

    return sorted(out, key=lambda f: (
        SEVERITY_ORDER.get(f.get("severity", "Info"), 99),
        CONFIDENCE_ORDER.get(f.get("confidence", "Firm"), 99),
        f.get("title", ""),
    ))


def highest_severity(findings):
    if not findings:
        return None
    return min((f.get("severity", "Info") for f in findings), key=lambda s: SEVERITY_ORDER.get(s, 99))
