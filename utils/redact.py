# Evidence redaction.
#
# Scan reports get emailed, attached to tickets and pasted into client
# deliverables. Evidence should prove that personal data or a secret was
# exposed without the report itself becoming a second copy of that data.
# Masking is on by default, --no-redact turns it off.

import re

ENABLED = True

_EMAIL = re.compile(r"([A-Za-z0-9._%+\-])([A-Za-z0-9._%+\-]*)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")


def email(value):
    if not ENABLED or not value:
        return value
    return _EMAIL.sub(lambda m: f"{m.group(1)}***@{m.group(3)}", value)


def secret(value, keep=4):
    """Show enough of a token/password to identify it, never the whole thing."""
    if not ENABLED or value is None:
        return value
    value = str(value)
    if len(value) <= keep:
        return value[:1] + "*" * (len(value) - 1)
    return value[:keep] + "*" * min(len(value) - keep, 12) + f" ({len(value)} chars)"


def text(value):
    """Mask e-mail addresses in a free-text evidence snippet."""
    return email(value)
