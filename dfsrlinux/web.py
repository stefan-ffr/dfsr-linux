"""dfsr-web: manage DFS namespaces and DFS replication in the browser.

Everybody works with an own account of the domain: the password gets a Kerberos
ticket and is forgotten, and Active Directory decides what is allowed. This
server has no rights of its own and runs as an ordinary user.

    [web]                           ; /etc/dfsr-linux/web.conf
    port = 8447
    allow = Domain Admins           ; groups, separated by commas
"""

import argparse
import base64
import configparser
import contextlib
import hashlib
import hmac
import http.server
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import unicodedata
from urllib.parse import urlsplit

from .nsadmin import printable
from .status import PATH as STATUS
from .webworker import READING

PATH = "/etc/dfsr-linux/web.conf"
STATE = "/var/lib/dfsr-web"
FILES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
TYPES = {"index.html": "text/html; charset=utf-8",
         "app.js": "text/javascript; charset=utf-8",
         "text.js": "text/javascript; charset=utf-8",
         "style.css": "text/css; charset=utf-8",
         "icon.svg": "image/svg+xml"}
IDLE, LIFETIME = 30 * 60, 9 * 3600  # of a session; a ticket lasts ten hours
SESSIONS = 20
CONNECTIONS = 100
MOST = 64 * 1024  # bytes of a request
FAILURES, FAILURE_TIME = 5, 15 * 60  # before AD would lock the account
PATIENCE = 120  # seconds for an answer
COOKIE = "__Host-dfsr"
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; "
    "style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; "
    "form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin", "Cache-Control": "no-store"}

log = logging.getLogger("dfsr-web")


class ConfigError(Exception):
    pass


def read_config(path):
    parser = configparser.ConfigParser(interpolation=None, delimiters=("=",),
                                       inline_comment_prefixes=(";",))
    try:
        with open(path, encoding="utf-8") as f:
            parser.read_file(f)
        section = parser["web"] if parser.has_section("web") else {}
    except (OSError, UnicodeDecodeError, configparser.Error) as e:
        raise ConfigError(str(e)) from e
    unknown = set(section) - {"listen", "port", "allow", "certificate", "key", "dc",
                              "proxy"}
    if unknown or set(parser.sections()) - {"web"}:
        raise ConfigError("unknown setting: %s" % ", ".join(
            sorted(unknown | set(parser.sections()) - {"web"})))
    port = section.get("port", "8447")
    if not port.isdecimal() or not 0 <= int(port) < 65536:
        raise ConfigError("port: %r is no port" % port)
    names = {k: [n.strip() for n in section.get(k, default).split(",") if n.strip()]
             for k, default in (("allow", "Domain Admins"), ("dc", ""))}
    if not names["allow"]:
        raise ConfigError("allow: nobody could log in")
    if bool(section.get("certificate")) != bool(section.get("key")):
        raise ConfigError("certificate and key belong together")
    proxy = section.get("proxy", "no").lower()
    if proxy not in ("yes", "no"):
        raise ConfigError("proxy: yes or no")
    return {"listen": section.get("listen", "::"), "port": int(port), **names,
            "proxy": proxy == "yes",
            "certificate": section.get("certificate"), "key": section.get("key")}


def own_certificate(directory):
    """A certificate for the start. Browsers warn about it."""
    certificate, key = (os.path.join(directory, n) for n in ("cert.pem", "key.pem"))
    if not os.path.exists(certificate):
        name = socket.getfqdn()
        old = os.umask(0o077)
        try:
            subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
                 "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1095",
                 "-subj", "/CN=%s" % name[:64], "-addext",
                 "subjectAltName=DNS:%s,DNS:%s" % (name, name.split(".")[0]),
                 "-keyout", key, "-out", certificate + ".new"],
                check=True, capture_output=True)
            os.replace(certificate + ".new", certificate)
        finally:
            os.umask(old)
    return certificate, key


def _fingerprint(path):
    """As browsers show it, to compare it once."""
    with open(path, encoding="ascii", errors="replace") as f:
        first = f.read().partition("-----BEGIN CERTIFICATE-----")[2]
    content = base64.b64decode(first.partition("-----END")[0])
    return ":".join("%02X" % b for b in hashlib.sha256(content).digest())


class Session:
    def __init__(self, process, user):
        self.token = secrets.token_urlsafe(32)
        self.process, self.user = process, user
        self.lock = threading.Lock()  # one request after the other
        self.began = self.used = time.monotonic()

    def expired(self):
        now = time.monotonic()
        return (now - self.used > IDLE or now - self.began > LIFETIME
                or self.process.poll() is not None)

    def end(self):
        with contextlib.suppress(OSError):
            self.process.stdin.close()
        try:
            self.process.wait(5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()

    def ask(self, message):
        return ask(self.process, message)


def ask(process, message):
    """None: it has ended, or there was no answer in time."""
    timer = threading.Timer(PATIENCE, process.kill)
    timer.start()
    try:
        process.stdin.write(json.dumps(message).encode() + b"\n")
        process.stdin.flush()
        line = process.stdout.readline()
        return json.loads(line) if line else None
    except (OSError, ValueError):
        return None
    finally:
        timer.cancel()


class Failures:
    """Wrong passwords of the last minutes, for each account and address."""

    def __init__(self):
        self._lock, self._times = threading.Lock(), {}

    def begin(self, limits):
        """limits: {key: number}. Count an attempt before its result is known, so
        that parallel ones do not help. Return False if there were too many."""
        now = time.monotonic()
        with self._lock:
            for key, times in list(self._times.items()):
                left = [t for t in times if now - t < FAILURE_TIME]
                if left:
                    self._times[key] = left
                else:
                    del self._times[key]
            if any(len(self._times.get(k, ())) >= most
                   for k, most in limits.items()):
                return False
            for key in limits:
                self._times.setdefault(key, []).append(now)
            return True

    def undo(self, limits):
        """This attempt was not a wrong password."""
        with self._lock:
            for key in limits:
                if self._times.get(key):
                    self._times[key].pop()

    def forget(self, key):
        """The right password is known."""
        with self._lock:
            self._times.pop(key, None)


# Letters without a decomposition that are sorted like others
STROKES = str.maketrans("\u00f8\u0111\u00f0\u0142\u0127\u0167\u0131\u0180\u0268\u01b6",
                        "oddlhtibiz")


def _ip(address):
    ip = ipaddress.ip_address(address.partition("%")[0])
    return getattr(ip, "ipv4_mapped", None) or ip


def limits(user, address):
    """AD takes names with and without accents for the same account."""
    name = user.strip().rpartition("\\")[2].partition("@")[0]
    name = "".join(c for c in unicodedata.normalize("NFKD", name)
                   if unicodedata.category(c)[0] != "M").casefold()
    name = name.translate(STROKES)
    found = {("account", name[:100]): FAILURES}
    ip = _ip(address)
    network = ipaddress.ip_network((ip, 64 if ip.version == 6 else 32), False)
    found["address", str(network)] = 4 * FAILURES
    return found


def usual(user):
    """No characters that AD ignores: with them, one account has many names."""
    return user.isprintable() and not any(
        unicodedata.category(c) in ("Mn", "Me") or c in "\u115f\u1160\u3164\uffa0"
        for c in unicodedata.normalize("NFC", user))


class Application:
    def __init__(self, allowed, dc=None, status=STATUS, worker=None):
        self.allowed, self.dc, self.status_path = allowed, dc or None, status
        self._worker = worker or [sys.executable, *(["-I"] if sys.flags.isolated
                                                    else []), "-c",
                                  "import sys; sys.path[:0] = [%r]; "
                                  "from dfsrlinux.webworker import main; "
                                  "sys.exit(main())"
                                  % os.path.dirname(os.path.dirname(FILES))]
        self._lock, self._sessions = threading.Lock(), {}
        self._starting = threading.BoundedSemaphore(4)
        self.failures = Failures()

    # --- sessions --------------------------------------------------------

    def find(self, token):
        with self._lock:
            found = next((s for s in self._sessions.values() if hmac.compare_digest(
                s.token.encode(), token.encode())), None)
        if found and found.expired():
            self.drop(found)
            return None
        return found

    def drop(self, session):
        with self._lock:
            self._sessions.pop(session.token, None)
        session.end()

    def clean(self):
        with self._lock:
            old = [s for s in self._sessions.values() if s.expired()]
        for session in old:
            self.drop(session)

    def login(self, user, password, address):
        """(Session or None, answer)"""
        self.clean()
        counted = limits(user, address)
        with self._lock:
            if len(self._sessions) >= SESSIONS:
                return None, {"error": "full"}
        if not self._starting.acquire(timeout=10):
            return None, {"error": "full"}
        try:
            if not self.failures.begin(counted):
                return None, {"error": "wait"}
            process = subprocess.Popen(
                self._worker, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            found = ask(process, {"user": user, "password": password,
                                  "allowed": self.allowed, "dc": self.dc})
        finally:
            self._starting.release()
        session = Session(process, "")
        if not found or "error" in found:
            session.end()
            found = found or {"error": "internal", "text": ""}
            log.warning("login of %s from %s: %s", printable(user)[:100], address,
                        found.get("text") or found["error"])
            if found["error"] != "login":  # the password was not the problem
                self.failures.undo(counted)
            return None, {"error": found["error"]} if found["error"] == "login" \
                else found
        self.failures.undo(counted)
        self.failures.forget(next(iter(counted)))
        session.user = found["result"]["user"]
        log.info("login of %s from %s", session.user, address)
        with self._lock:
            self._sessions[session.token] = session
        return session, found

    # --- requests --------------------------------------------------------

    def call(self, session, command, arguments):
        if command == "status":
            return {"result": self.status()}
        with session.lock:
            session.used = time.monotonic()
            found = session.ask({"command": command, "arguments": arguments})
        if found is None:
            self.drop(session)
            return {"error": "session"}
        if command not in READING:
            log.info("%s: %s %s: %s", session.user, command,
                     printable(json.dumps(arguments, ensure_ascii=False)),
                     found.get("text") or found.get("error") or "ok")
        return found

    def status(self):
        """What dfsr-sync on this server does, or None."""
        try:
            with open(self.status_path, encoding="utf-8") as f:
                found = json.load(f)
            # Clocks of browsers may be wrong.
            return {**found, "age": max(0, int(time.time()) - found["written"])}
        except (OSError, ValueError, KeyError, TypeError):
            return None


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "dfsr-web", ""
    timeout = 30

    def setup(self):
        # Here and not in the main thread, where one client could block all.
        self.request.settimeout(self.timeout)
        if isinstance(self.request, ssl.SSLSocket):
            self.request.do_handshake()
        super().setup()

    def log_message(self, text, *args):
        log.debug("%s " + text, self.client_address[0], *args)

    def _send(self, status, content, kind="application/json", headers=()):
        if not isinstance(content, bytes):
            content = json.dumps(content).encode()
        self.send_response(status)
        for name, value in (*HEADERS.items(), *headers):
            self.send_header(name, value)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(content)

    def _refuse(self):
        """What follows may be a body, and must not pass for another request."""
        self.close_connection = True
        self._send(400, {"error": "request"}, headers=[("Connection", "close")])

    def do_GET(self):
        if "Content-Length" in self.headers or "Transfer-Encoding" in self.headers:
            return self._refuse()
        name = urlsplit(self.path).path.lstrip("/") or "index.html"
        if name not in TYPES:
            return self._send(404, {"error": "request"})
        with open(os.path.join(FILES, name), "rb") as f:
            self._send(200, f.read(), TYPES[name])

    do_HEAD = do_GET

    def _client(self):
        """The proxy on this host is the only one that can tell another address."""
        address = self.client_address[0]
        if self.server.proxy and _ip(address).is_loopback:
            # Earlier entries and earlier lines come from the client.
            last = ",".join(self.headers.get_all("X-Forwarded-For", []))
            with contextlib.suppress(ValueError):
                return str(_ip(last.rpartition(",")[2].strip()))
        return address

    def _token(self):
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE:
                return value
        return ""

    def do_POST(self):
        # Only the page itself can set this header and this type.
        origin = urlsplit(self.headers.get("Origin", ""))
        lengths = self.headers.get_all("Content-Length", [])
        length = lengths[0] if len(lengths) == 1 else ""
        if (origin.scheme != "https" or not origin.netloc
                or origin.netloc.lower() != self.headers.get("Host", "").lower()
                or self.headers.get_content_type() != "application/json"
                or self.headers.get("X-Requested-With") != "dfsr-web"
                or "Transfer-Encoding" in self.headers
                or not re.fullmatch("[0-9]{1,9}", length) or int(length) > MOST):
            return self._refuse()
        try:
            body = json.loads(self.rfile.read(int(length)))
            if not isinstance(body, dict):
                raise ValueError
        except (ValueError, RecursionError):
            return self._refuse()
        application = self.server.application
        if self.path == "/api/login":
            user, password = body.get("user"), body.get("password")
            if not (isinstance(user, str) and isinstance(password, str)
                    and user.strip() and usual(user) and password
                    and len(user) < 300
                    and len(password) < 1000):
                return self._send(401, {"error": "login"})
            session, found = application.login(user, password, self._client())
            return self._send(200 if session else 401, found, headers=[
                ("Set-Cookie", self._cookie(session.token))] if session else ())
        session = application.find(self._token())
        if not session:
            return self._send(401, {"error": "session"})
        if self.path == "/api/logout":
            application.drop(session)
            return self._send(200, {}, headers=[
                ("Set-Cookie", self._cookie("") + "; Max-Age=0")])
        if self.path != "/api/call" or not isinstance(body.get("command"), str) \
                or not isinstance(body.get("arguments", {}), dict):
            return self._send(400, {"error": "request"})
        found = application.call(session, body["command"],
                                 body.get("arguments", {}))
        self._send(401 if found.get("error") == "session" else 200, found)

    @staticmethod
    def _cookie(value):
        return "%s=%s; Path=/; Secure; HttpOnly; SameSite=Strict" % (COOKIE, value)


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, listen, port, application, context=None, proxy=False):
        self.application, self._context = application, context
        self.proxy = proxy
        self._free = threading.BoundedSemaphore(CONNECTIONS)
        self.address_family = (socket.AF_INET6 if ":" in listen
                               else socket.AF_INET)
        super().__init__((listen, port), Handler)

    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            # "::" stands for IPv4, too
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        # Not HTTPServer.server_bind(), which waits for DNS.
        http.server.socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def process_request(self, request, address):
        if not self._free.acquire(blocking=False):
            return self.shutdown_request(request)
        super().process_request(request, address)

    def process_request_thread(self, request, address):
        try:
            if self._context:
                request = self._context.wrap_socket(
                    request, server_side=True, do_handshake_on_connect=False)
            super().process_request_thread(request, address)
        finally:
            self._free.release()

    def handle_error(self, request, address):
        error = sys.exc_info()[1]
        if isinstance(error, OSError):  # also TLS and timeouts
            log.debug("%s: %s", address[0], error)
        else:
            log.exception("error in a request from %s", address[0])


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="dfsr-web", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config", default=PATH, help="default: %(default)s")
    p.add_argument("--state", default=STATE, help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    logging.basicConfig(format="%(levelname)s %(name)s: %(message)s",
                        level=logging.INFO)
    try:
        config = read_config(args.config)
        certificate, key = (config["certificate"], config["key"]) \
            if config["certificate"] else own_certificate(args.state)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate, key)
        fingerprint = _fingerprint(certificate)
        server = Server(config["listen"], config["port"],
                        Application(config["allow"], config["dc"]), context,
                        config["proxy"])
    except (ConfigError, OSError, ValueError, subprocess.CalledProcessError) as e:
        log.error("%s", e)
        return 1
    log.info("https://%s:%d/, SHA-256 fingerprint of the certificate: %s",
             socket.getfqdn(), server.server_port, fingerprint)

    def clean():
        while True:
            time.sleep(60)
            server.application.clean()
    threading.Thread(target=clean, daemon=True).start()
    server.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
