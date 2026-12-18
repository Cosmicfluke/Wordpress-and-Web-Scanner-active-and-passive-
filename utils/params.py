# Query-string helpers shared by the fuzzing modules.

from urllib.parse import urlparse, urlunparse, parse_qsl, quote


def get_param(url, name, default=""):
    for k, v in parse_qsl(urlparse(url).query, keep_blank_values=True):
        if k == name:
            return v
    return default


def set_param(url, name, value, raw=False):
    """
    Return url with one query parameter replaced.

    raw=False  the value is percent-encoded in full, so characters like
               & # + and spaces arrive as part of the value instead of
               splitting the query string.
    raw=True   the value is inserted exactly as given. Use this for payloads
               that already carry their own encoding (..%2F, %252F, %00),
               together with http.get(..., raw_url=True).
    """
    parsed = urlparse(url)
    pairs  = parse_qsl(parsed.query, keep_blank_values=True)
    out, replaced = [], False

    for k, v in pairs:
        if k == name and not replaced:
            v_enc    = value if raw else quote(str(value), safe="")
            replaced = True
        else:
            v_enc = quote(v, safe="")
        out.append(f"{quote(k, safe='[]')}={v_enc}")

    if not replaced:
        v_enc = value if raw else quote(str(value), safe="")
        out.append(f"{quote(name, safe='[]')}={v_enc}")

    return urlunparse(parsed._replace(query="&".join(out), fragment=""))
