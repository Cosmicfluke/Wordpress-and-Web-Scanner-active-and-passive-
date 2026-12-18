# Local mock targets for testing the scanner without touching a real site.
#
#   VulnerableWP   a WordPress-shaped site with one deliberately planted
#                  instance of each issue the scanner claims to detect.
#   CleanSoft404   a WordPress-shaped site with nothing wrong with it, that
#                  answers HTTP 200 with the same page for EVERY path (the
#                  behaviour that causes false positives in path probing).
#
# Run standalone:  python tests/mock_sites.py   (vulnerable on :8801, clean on :8802)

import base64
import html
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"

WP_HOME = """<!DOCTYPE html><html><head><title>Mock WP</title>
<meta name="generator" content="WordPress 6.4.3" />
<link rel='stylesheet' href='/wp-includes/css/dist/block-library/style.min.css?ver=6.4.3' />
<link rel='stylesheet' href='/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.8.1' />
<script src='/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.8.1'></script>
<script src='/wp-content/plugins/core-versioned/app.js?ver=6.4.3'></script>
<link rel='stylesheet' href='/wp-content/themes/mock-child/style.css?ver=6.4.3' />
</head><body class="home">
<a href="/search?q=hello">search</a> <a href="/safe?q=hello">safe</a>
<a href="/item?id=5">item</a> <a href="/slow?id=5">slow</a>
<a href="/page.php?file=about.txt">about</a> <a href="/ping?host=localhost">ping</a>
<a href="/go?url=/welcome">go</a> <a href="/canon?next=/welcome">canon</a>
<a href="/account/order?id=1001">my order</a>
<a href="/wp-login.php?action=logout&_wpnonce=abc">Log out</a>
<form method="get" action="/"><input type="text" name="s" value=""><input type="submit" value="Go"></form>
<form method="post" action="/upload-handler" enctype="multipart/form-data">
<input type="file" name="userfile"><input type="hidden" name="kind" value="avatar"><input type="submit"></form>
</body></html>"""

LOGIN_FORM = """<html><head><title>Log In</title></head><body class="login">
{error}<form name="loginform" action="/wp-login.php" method="post">
<input type="text" name="log" id="user_login"><input type="password" name="pwd" id="user_pass">
<input type="submit" name="wp-submit" id="wp-submit" value="Log In"></form></body></html>"""


def _jwt(payload, alg="HS256"):
    enc = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': alg, 'typ': 'JWT'})}.{enc(payload)}.c2lnbmF0dXJlLW5vdC1jaGVja2Vk"


SAMPLE_JWT = _jwt({"sub": "alice", "role": "user"})


class _Base(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    wbufsize = 65536   # send headers and body in one packet (avoids 40ms delayed-ACK stalls)
    uploads = {}

    def log_message(self, *a):
        pass

    def send(self, status=200, body="", ctype="text/html; charset=utf-8", headers=None):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_PUT(self):
        self.do_POST()

    def do_PATCH(self):
        self.do_POST()


class VulnerableWP(_Base):

    def do_GET(self):
        u      = urlparse(self.path)
        path   = u.path
        raw_q  = u.query
        q      = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        cookie = self.headers.get("Cookie", "")
        origin = self.headers.get("Origin")

        if path == "/" and "author" in q:
            if q["author"] == "1":
                return self.send(301, "", headers=[("Location", "/author/admin/")])
            return self.send(404, "not found")

        if path == "/" and "s" in q:
            return self.send(200, f"<html><body>Results for {html.escape(q['s'], quote=True)}</body></html>")

        if path == "/":
            hdrs = [("Set-Cookie", "wp_secure_pref=1; Path=/"),
                    ("Set-Cookie", "PHPSESSID=abc123; Path=/"),
                    ("Server", "Apache/2.4.41 (Ubuntu)"),
                    ("Link", '</wp-json/>; rel="https://api.w.org/"')]
            if origin:
                hdrs += [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
            return self.send(200, WP_HOME, headers=hdrs)

        # --- WordPress surface
        if path == "/feed/":
            return self.send(200, "<rss><channel><generator>https://wordpress.org/?v=6.4.3</generator>"
                                  "<item><dc:creator><![CDATA[Site Admin]]></dc:creator></item></channel></rss>",
                             "application/rss+xml")
        if path == "/wp-json/":
            return self.send(200, json.dumps({"name": "Mock", "namespaces": ["wp/v2", "oembed/1.0", "wc/v3"]}), "application/json")
        if path == "/wp-json/wp/v2/users":
            return self.send(200, json.dumps([{"id": 1, "name": "Site Admin", "slug": "admin"},
                                              {"id": 2, "name": "Ed", "slug": "editor"}]), "application/json")
        if path == "/wp-json/wp/v2/comments":
            return self.send(200, json.dumps([{"id": 9, "author_name": "Bob", "author_email": "bob.tester@example.org"}]), "application/json")
        if path == "/wp-json/wp/v2/posts" and q.get("status") == "draft":
            return self.send(200, json.dumps([{"id": 77, "status": "draft", "title": {"rendered": "Secret"}}]), "application/json")
        if path == "/wp-json/wp/v2/media":
            return self.send(200, json.dumps([{"id": 3, "status": "inherit", "source_url": "/x.jpg"}]), "application/json")
        if path.startswith("/wp-json/"):
            return self.send(401, json.dumps({"code": "rest_forbidden"}), "application/json")
        if path == "/wp-login.php":
            return self.send(200, LOGIN_FORM.format(error=""))
        if path == "/wp-cron.php":
            return self.send(200, "")
        if path == "/wp-content/plugins/contact-form-7/readme.txt":
            return self.send(200, "=== Contact Form 7 ===\nStable tag: 5.8.1\nRequires at least: 6.2\n", "text/plain")
        if path == "/wp-content/plugins/core-versioned/readme.txt":
            return self.send(200, "=== Core Versioned ===\nStable tag: trunk\n\n== Changelog ==\n\n= 2.3.0 =\n* fix\n", "text/plain")
        if path == "/wp-content/plugins/woocommerce/readme.txt":
            return self.send(200, "=== WooCommerce ===\nStable tag: 8.2.0\n", "text/plain")
        if path == "/wp-content/themes/mock-child/style.css":
            return self.send(200, "/*\nTheme Name: Mock Child\nTemplate: mock-parent\nVersion: 1.0.2\n*/", "text/css")
        if path == "/wp-content/themes/mock-parent/style.css":
            return self.send(200, "/*\nTheme Name: Mock Parent\nVersion: 3.1\n*/", "text/css")

        # --- exposed files
        if path == "/wp-config.php.bak":
            return self.send(200, "<?php\ndefine('DB_NAME', 'wp');\ndefine('DB_PASSWORD', 'hunter2');\n", "text/plain")
        if path == "/.git/config":
            return self.send(200, "[core]\n\trepositoryformatversion = 0\n", "text/plain")
        if path == "/.git/HEAD":
            return self.send(200, "ref: refs/heads/main\n", "text/plain")
        if path == "/backup.zip":
            return self.send(200, b"PK\x03\x04" + b"\x00" * 500, "application/zip")
        if path == "/wp-content/uploads/":
            return self.send(200, "<html><head><title>Index of /wp-content/uploads</title></head><body><h1>Index of /wp-content/uploads</h1></body></html>")
        if path == "/wp-content/debug.log":
            return self.send(200, "[12-Dec-2026 01:02:03 UTC] PHP Warning:  Undefined variable $x in /var/www/html/wp-content/plugins/a/a.php on line 3\n", "text/plain")
        if path == "/wp-includes/rss-functions.php":
            return self.send(500, "<b>Fatal error</b>:  Uncaught Error: Call to undefined function _deprecated_file() in <b>/var/www/html/wp-includes/rss-functions.php</b> on line <b>8</b>")

        # --- injection targets
        if path == "/search":
            return self.send(200, f"<html><body><p>You searched for: {q.get('q', '')}</p></body></html>")
        if path == "/safe":
            return self.send(200, f"<html><body><p>You searched for: {html.escape(q.get('q', ''), quote=True)}</p></body></html>")
        if path == "/item":
            v = q.get("id", "")
            if "'" in v or '"' in v:
                return self.send(200, "<html><body>WordPress database error: [You have an error in your SQL syntax; check the manual near ''' at line 1]</body></html>")
            return self.send(200, f"<html><body>Item {html.escape(v)}</body></html>")
        if path == "/slow":
            m = re.search(r"SLEEP\((\d+)\)", q.get("id", ""))
            if m:
                time.sleep(int(m.group(1)))
            return self.send(200, "<html><body>Item</body></html>")
        if path == "/page.php":
            # Decodes the query once, like a real server. Double-encoded payloads do not traverse.
            m = re.search(r"(?:^|&)file=([^&]*)", raw_q)
            v = unquote(m.group(1)) if m else ""
            if "../" in v and v.rstrip("\x00.jpg").endswith("etc/passwd"):
                return self.send(200, PASSWD, "text/plain")
            return self.send(200, "<html><body>About us. Our sysadmin's favourite shell is /bin/bash.</body></html>")
        if path == "/ping":
            v = q.get("host", "")
            if "echo LOTR$((1300+37))" in v:
                return self.send(200, "<pre>PING localhost\nLOTR1337\n</pre>")
            return self.send(200, f"<pre>PING {html.escape(v)}</pre>")
        if path == "/go":
            return self.send(302, "", headers=[("Location", q.get("url", "/"))])
        if path == "/canon":
            # A canonicalising redirect that carries the query along. NOT an open redirect.
            return self.send(301, "", headers=[("Location", f"http://{self.headers.get('Host')}/canon/?{raw_q}")])
        if path == "/canon/":
            return self.send(200, "<html><body>canonical page</body></html>")

        if self.path.startswith("/static/") and "etc/passwd" in unquote(self.path) and ".." in unquote(self.path):
            # Only reachable if the client sends the dot-segments un-normalised.
            return self.send(200, PASSWD, "text/plain")

        # --- access control targets
        if path == "/account/order":
            if "session=" not in cookie:
                return self.send(200, LOGIN_FORM.format(error=""))
            oid = q.get("id", "")
            orders = {"1001": "Alice Example, 1 Test Street, card ending 4242",
                      "1002": "Bob Sample, 9 Mock Road, card ending 1881"}
            if oid in orders:   # BUG (planted): never checks which session owns the order
                return self.send(200, f"<html><body><h1>Order {oid}</h1><p>{orders[oid]}</p>" + "<p>line item</p>" * 20 + "</body></html>")
            return self.send(404, "no such order")
        if path == "/me":
            m = re.search(r"auth=([A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]*)", cookie)
            if m:
                try:   # BUG (planted): payload is trusted without verifying the signature
                    part = m.group(1).split(".")[1]
                    who  = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))["sub"]
                    return self.send(200, f"<html><body><h1>Profile</h1><p>Signed in as {who}</p>" + "<p>private data row</p>" * 30 + "</body></html>")
                except Exception:
                    pass
            return self.send(200, "<html><body><h1>Welcome</h1><p>Please sign in to see your profile.</p></body></html>")
        if path.startswith("/uploads/") and path in self.uploads:
            if path.endswith(".php"):   # simulate PHP executing the stub
                return self.send(200, "LOTR-UPLOAD-PROBE-OK")
            return self.send(200, self.uploads[path], "application/octet-stream")

        return self.send(404, "<html><head><title>Page not found</title></head><body>404</body></html>")

    def do_POST(self):
        u    = urlparse(self.path)
        body = self.body()
        text = body.decode("utf-8", "replace")
        q    = {k: v[0] for k, v in parse_qs(text, keep_blank_values=True).items()}

        if u.path == "/xmlrpc.php":
            if "system.listMethods" in text:
                return self.send(200, "<?xml version='1.0'?><methodResponse><params><param><value><array><data>"
                                      "<value><string>pingback.ping</string></value><value><string>system.multicall</string></value>"
                                      "</data></array></value></param></params></methodResponse>", "text/xml")
            if "system.multicall" in text:
                fault = ("<value><struct><member><name>faultCode</name><value><int>403</int></value></member>"
                         "<member><name>faultString</name><value><string>Incorrect username or password.</string></value></member></struct></value>")
                n = text.count("wp.getUsersBlogs")
                return self.send(200, f"<?xml version='1.0'?><methodResponse><params><param><value><array><data>{fault * n}</data></array></value></param></params></methodResponse>", "text/xml")
            return self.send(200, "<methodResponse><fault><value><struct><member><name>faultCode</name><value><int>-32601</int></value></member></struct></value></fault></methodResponse>", "text/xml")

        if u.path == "/wp-login.php" and "action=lostpassword" in u.query:
            return self.send(200, LOGIN_FORM.format(error="<div id='login_error'><strong>Error:</strong> There is no account with that username or email address.</div>"))
        if u.path == "/wp-login.php":
            user, pwd = q.get("log", ""), q.get("pwd", "")
            if user == "admin" and pwd == "admin":
                return self.send(302, "", headers=[("Location", "/wp-admin/"),
                                                   ("Set-Cookie", "wordpress_logged_in_abc=admin%7C123; path=/; HttpOnly")])
            if user not in ("admin", "editor"):
                return self.send(200, LOGIN_FORM.format(error=f"<div id='login_error'>The username <strong>{html.escape(user)}</strong> is not registered on this site.</div>"))
            return self.send(200, LOGIN_FORM.format(error="<div id='login_error'>The password you entered is incorrect.</div>"))

        if u.path == "/upload-handler":
            m = re.search(rb'name="userfile"; filename="([^"]*)"', body)
            if not m:
                return self.send(400, json.dumps({"error": "no file"}), "application/json")
            name = m.group(1).decode("utf-8", "replace").split("\x00")[0]   # BUG (planted): no extension check
            self.uploads[f"/uploads/{name}"] = body
            return self.send(200, json.dumps({"success": True, "url": f"/uploads/{name}"}), "application/json")

        return self.send(404, "not found")


CLEAN_PAGE = """<!DOCTYPE html><html><head><title>Acme Widgets</title>
<link rel='stylesheet' href='/wp-content/themes/acme/style.css?ver=1.4' />
<script type="application/ld+json">{{"@type":"Organization","name":"Acme","url":"https://acme.example/","file":"logo.png","path":"/"}}</script>
</head><body>
<nav><a href="/home/about-us">About</a> <a href="/home/team/index.php">Team</a> <a href="/opt/newsletter">Newsletter</a></nav>
<h1>Acme Widgets</h1>
<p>We are admin-free since 1 January. true story: our superuser left. Level 9999 widgets in stock.</p>
<p>Tutorial: on Linux your shell is /bin/bash or /bin/sh, and system accounts use /usr/sbin/nologin.</p>
<p>Fun fact: "Division by zero" is our CEO's favourite band. Warning: may contain nuts.</p>
<p>mu-plugins are great. You asked for: {path}</p>
<form method="post" action="/contact" enctype="multipart/form-data"><input type="file" name="attachment"><input type="submit"></form>
</body></html>"""


class CleanSoft404(_Base):
    """Nothing is wrong with this site. Every path, every method: HTTP 200, same page."""

    def _page(self):
        u = urlparse(self.path)
        return self.send(200, CLEAN_PAGE.format(path=html.escape(u.path, quote=True)),
                         headers=[("Strict-Transport-Security", "max-age=31536000"),
                                  ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
                                  ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                                  ("Permissions-Policy", "camera=()"), ("Server", "nginx")])

    def do_GET(self):
        self._page()

    def do_POST(self):
        self.body()
        self._page()

    do_HEAD = do_GET

    def do_OPTIONS(self):
        self._page()


def serve(handler, port=0):
    """Start a mock site on 127.0.0.1 in a background thread. Returns (server, base_url)."""
    handler.uploads = {}
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


if __name__ == "__main__":
    _, a = serve(VulnerableWP, 8801)
    _, b = serve(CleanSoft404, 8802)
    print(f"vulnerable: {a}\nclean (soft-404): {b}\nCtrl-C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
