import contextlib
import http.client
import json
import os
import re
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from dfsrlinux import status, web, webworker

# Instead of webworker.py: knows one password and returns what it was asked.
WORKER = [sys.executable, "-c", """
import json, sys
def send(m): print(json.dumps(m), flush=True)
first = json.loads(sys.stdin.readline())
if first["password"] == "broken": sys.exit(1)
if first["password"] != "right":
    send({"error": "login", "text": "secret detail"}); sys.exit(1)
send({"result": {"user": first["user"], "domain": "example.test", "dc": "dc1"}})
for line in sys.stdin:
    request = json.loads(line)
    if request["command"] == "die": sys.exit(1)
    send({"result": request, "done": []})
"""]


class Base(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.status = os.path.join(directory.name, "status.json")
        self.application = web.Application(["Domain Admins"], status=self.status,
                                           worker=WORKER)
        self.server = web.Server("::1", 0, self.application)
        thread = threading.Thread(target=self.server.serve_forever, args=(.01,))
        thread.start()
        self.addCleanup(self._end, thread)
        log = mock.patch.object(web, "log")
        self.log = log.start()
        self.addCleanup(log.stop)

    def _end(self, thread):
        self.server.shutdown()
        self.server.server_close()
        thread.join()
        for session in list(self.application._sessions.values()):
            self.application.drop(session)

    def request(self, method, path, body=None, cookie=None, **headers):
        """(status, headers, content)"""
        connection = http.client.HTTPConnection("::1", self.server.server_port)
        with contextlib.closing(connection):
            sent = {"Host": "web.test:1", "Origin": "https://web.test:1",
                    "Content-Type": "application/json",
                    "X-Requested-With": "dfsr-web"} if method == "POST" else {}
            sent.update({k.replace("_", "-"): v for k, v in headers.items()})
            if cookie:
                sent["Cookie"] = "other=1; " + cookie
            connection.request(method, path, body, {
                k: v for k, v in sent.items() if v is not None})
            answer = connection.getresponse()
            return answer.status, answer.headers, answer.read()

    def post(self, path, body, **more):
        code, headers, content = self.request("POST", path, json.dumps(body), **more)
        return code, headers, json.loads(content)

    def login(self, user="admin", password="right"):
        code, headers, found = self.post("/api/login", {
            "user": user, "password": password})
        return code, found, (headers["Set-Cookie"] or "").partition(";")[0]


class Web(Base):
    def test_files(self):
        for name in ["", *web.TYPES]:
            code, headers, content = self.request("GET", "/" + name)
            self.assertEqual(code, 200)
            self.assertTrue(content)
            self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
            self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        for path in ("/web.py", "/../web.py", "/%2e%2e/web.py", "//etc/passwd",
                     "/api/call", "/static/"):
            self.assertEqual(self.request("GET", path)[0], 404, path)

    def test_session(self):
        code, found, cookie = self.login()
        self.assertEqual((code, found["result"]["user"]), (200, "admin"))
        code, _, found = self.post("/api/call", {"command": "groups"}, cookie=cookie)
        self.assertEqual((code, found["result"]),
                         (200, {"command": "groups", "arguments": {}}))
        self.assertEqual(self.post("/api/logout", {}, cookie=cookie)[0], 200)
        self.assertEqual(self.post("/api/call", {"command": "groups"},
                                   cookie=cookie)[2], {"error": "session"})

    def test_cookie_is_protected(self):
        _, headers, _ = self.post("/api/login", {"user": "a", "password": "right"})
        for word in ("__Host-", "Secure", "HttpOnly", "SameSite=Strict", "Path=/"):
            self.assertIn(word, headers["Set-Cookie"])

    def test_without_session(self):
        for cookie in (None, web.COOKIE + "=", web.COOKIE + "=ä".encode().decode("latin-1")):
            for path in ("/api/call", "/api/logout", "/api/other"):
                self.assertEqual(self.post(path, {"command": "status"},
                                           cookie=cookie)[0], 401)

    def test_other_pages_cannot_send_requests(self):
        _, _, cookie = self.login()
        for headers in ({"Origin": None}, {"Origin": "https://evil.test"},
                        {"Origin": "http://web.test:1"}, {"Origin": "null"},
                        {"Content_Type": "text/plain"}, {"X_Requested_With": None}):
            code, _, found = self.post("/api/call", {"command": "groups"},
                                       cookie=cookie, **headers)
            self.assertEqual((code, found), (400, {"error": "request"}), headers)

    def test_hidden_second_request(self):
        """A proxy and this server must agree on where a request ends."""
        import socket

        second = b"GET /icon.svg HTTP/1.1\r\nHost: x\r\n\r\n"
        post = (b"POST /api/login HTTP/1.1\r\nHost: x\r\nOrigin: https://x\r\n"
                b"Content-Type: application/json\r\nX-Requested-With: dfsr-web\r\n")
        size = b"Content-Length: %d\r\n" % len(second)
        for first in (b"GET / HTTP/1.1\r\nHost: x\r\n" + size,
                      b"HEAD / HTTP/1.1\r\nHost: x\r\n" + size,
                      b"GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n",
                      post + b"Content-Length: 0\r\n" + size,
                      post + size + b"Transfer-Encoding: chunked\r\n"):
            with socket.create_connection(("::1", self.server.server_port), 5) as s:
                s.sendall(first + b"\r\n" + second)
                found = b""
                with contextlib.suppress(ConnectionResetError):
                    while data := s.recv(65536):
                        found += data
            self.assertEqual(found.count(b"HTTP/1.1 "), 1, first)
            self.assertIn(b" 400 ", found)

    def test_invalid_requests(self):
        _, _, cookie = self.login()
        for body in ("", "{", "[]", "1", '{"command": 1}', "[" * 50000,
                     '{"command": "x", "arguments": []}', "\xff",
                     '{"a": "%s"}' % ("x" * web.MOST)):
            try:
                code = self.request("POST", "/api/call", body.encode("latin-1"),
                                    cookie=cookie)[0]
            except (BrokenPipeError, ConnectionResetError):
                continue  # refused before everything was sent
            self.assertEqual(code, 400, body[:40])
        for body in ({}, {"user": "a"}, {"user": "a", "password": 1},
                     {"user": " ", "password": "right"},
                     *({"user": "ad%smin" % c, "password": "right"}
                       for c in "\u200b\ufe0f\u034f\u115f")):
            self.assertEqual(self.post("/api/login", body)[0], 401)

    def test_wrong_password_says_nothing_more(self):
        code, found, cookie = self.login(password="wrong")
        self.assertEqual((code, found, cookie), (401, {"error": "login"}, ""))
        self.assertNotIn("wrong", str(self.log.mock_calls))

    def test_too_many_attempts(self):
        for name in ("admin", "LAB\\Admin", "admin@lab.test", "ADMIN", " admin "):
            self.assertEqual(self.login(name, "wrong")[1]["error"], "login")
        self.assertEqual(self.login()[1]["error"], "wait")
        self.assertEqual(self.login("other")[0], 200)
        with mock.patch.object(web, "FAILURE_TIME", 0):
            self.assertEqual(self.login()[0], 200)

    def test_success_forgets_earlier_attempts(self):
        for _ in range(3):
            for _ in range(web.FAILURES - 1):
                self.login(password="wrong")
            self.assertEqual(self.login()[0], 200)

    def test_limits_cannot_be_avoided(self):
        name = ("account", "admin")
        for user in "admin", "ADMIN ", "X\\Ädmin", "\uff41dmin@other.test", \
                "a\u0111m\u0268n":
            self.assertEqual(next(iter(web.limits(user, "::1").items())),
                             (name, web.FAILURES))
        for first, second in (("2001:db8::1", "2001:db8::2:3:4:5"),
                              ("192.0.2.1", "::ffff:192.0.2.1")):
            self.assertEqual(web.limits("a", first), web.limits("a", second))
            self.assertEqual(len(web.limits("a", first)), 2)
        # An error for another reason does not reset the count.
        for _ in range(web.FAILURES - 1):
            self.login(password="wrong")
        self.login(password="broken")
        self.login(password="wrong")
        self.assertEqual(self.login()[1]["error"], "wait")

    def test_address_from_a_proxy(self):
        def attempt(user, address):
            return self.post("/api/login", {"user": user, "password": "wrong"},
                             X_Forwarded_For=address)[2]["error"]
        for proxy, expected in (False, "wait"), (True, "login"):
            self.server.proxy = proxy
            for i in range(4 * web.FAILURES):
                attempt("user%s%d" % (proxy, i), "192.0.2.9, 192.0.2.1")
            self.assertEqual(attempt("other", "192.0.2.1, 192.0.2.2"), expected)
        self.assertEqual(attempt("other", "192.0.2.1"), "wait")

    def test_which_address_a_proxy_tells(self):
        import email.message

        headers = email.message.Message()
        for value in "192.0.2.1", "192.0.2.2, 192.0.2.3":
            headers["X-Forwarded-For"] = value
        for peer, expected in (("::1", "192.0.2.3"), ("::ffff:127.0.0.1", "192.0.2.3"),
                               ("192.0.2.9", "192.0.2.9")):
            handler = mock.Mock(client_address=(peer, 1), headers=headers)
            handler.server.proxy = True
            self.assertEqual(web.Handler._client(handler), expected)

    def test_parallel_attempts(self):
        failures = web.Failures()
        self.assertEqual([failures.begin({"a": 2}) for _ in range(3)],
                         [True, True, False])

    def test_end_of_a_session_process(self):
        self.assertEqual(self.login(password="broken")[1]["error"], "internal")
        _, _, cookie = self.login()
        code, _, found = self.post("/api/call", {"command": "die"}, cookie=cookie)
        self.assertEqual((code, found), (401, {"error": "session"}))

    def test_sessions_expire(self):
        for name in ("IDLE", "LIFETIME"):
            _, _, cookie = self.login()
            process = next(iter(self.application._sessions.values())).process
            with mock.patch.object(web, name, -1):
                self.assertEqual(self.post("/api/call", {"command": "status"},
                                           cookie=cookie)[0], 401)
            self.assertIsNotNone(process.poll())

    def test_status_does_not_keep_a_session(self):
        _, _, cookie = self.login()
        session = next(iter(self.application._sessions.values()))
        before = session.used
        self.assertIsNone(self.post("/api/call", {"command": "status"},
                                    cookie=cookie)[2]["result"])
        writer = status.Status(self.status, "linux1")
        writer.partner("RG/data", "fs1", "error", error="x")
        writer.write()
        found = self.post("/api/call", {"command": "status"}, cookie=cookie)[2]
        self.assertEqual(found["result"]["folders"]["RG/data"]["partners"]["fs1"]
                         ["state"], "error")
        self.assertLess(found["result"]["age"], 5)
        self.assertEqual(session.used, before)

    def test_changes_are_logged(self):
        _, _, cookie = self.login()
        self.post("/api/call", {"command": "groups"}, cookie=cookie)
        self.assertNotIn("groups", str(self.log.info.mock_calls))
        self.post("/api/call", {"command": "remove-group",
                                "arguments": {"group": "a\nb"}}, cookie=cookie)
        text = self.log.info.mock_calls[-1].args
        self.assertEqual(text[1:3], ("admin", "remove-group"))
        self.assertNotIn("\n", text[3])

    def test_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            certificate, key = web.own_certificate(directory)
            self.assertEqual(os.stat(key).st_mode & 0o77, 0)
            self.assertRegex(web._fingerprint(certificate), "^([0-9A-F]{2}:){31}..$")
            before = os.stat(certificate).st_mtime_ns
            web.own_certificate(directory)
            self.assertEqual(os.stat(certificate).st_mtime_ns, before)


class Config(unittest.TestCase):
    def read(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".conf") as f:
            f.write(text)
            f.flush()
            return web.read_config(f.name)

    def test_defaults(self):
        found = self.read("[web]\n")
        self.assertEqual((found["listen"], found["port"], found["allow"]),
                         ("::", 8447, ["Domain Admins"]))

    def test_example(self):
        web.read_config("etc/web.conf.example")

    def test_mistakes(self):
        for text in ("port = 1", "[web]\nport = x", "[web]\nport = 70000",
                     "[web]\nallow = ,", "[web]\nalow = x", "[other]\n",
                     "[web]\ncertificate = /x"):
            with self.assertRaises(web.ConfigError, msg=text):
                self.read(text)


class Texts(unittest.TestCase):
    """The page does not use what is not there, in both languages."""

    def test_complete(self):
        with open(os.path.join(web.FILES, "text.js"), encoding="utf-8") as f:
            text = f.read()
        with open(os.path.join(web.FILES, "app.js"), encoding="utf-8") as f:
            page = f.read()
        with open(webworker.__file__, encoding="utf-8") as f:
            worker = f.read()
        found = re.findall(r'^  "?([\w.-]+)"?: \["', text, re.M)
        self.assertEqual(len(found), len(set(found)))
        for key in re.findall(r'\bt\("([^"]+)"[,)]', page):
            self.assertIn(key, found)
        for code in re.findall(r'Rejected\("(\w+)"', worker):
            self.assertIn("error." + code, found)

    def test_every_command_is_known(self):
        with open(os.path.join(web.FILES, "app.js"), encoding="utf-8") as f:
            page = f.read()
        used = {c for c in webworker.COMMANDS if '"%s"' % c in page}
        self.assertEqual(used, set(webworker.COMMANDS))


class Worker(unittest.TestCase):
    def test_principal(self):
        for name in ("admin", "LAB\\admin", "admin@Lab.Test", " admin "):
            self.assertEqual(webworker.principal(name, "lab.test"),
                             ("admin", "admin@LAB.TEST"))
        for name in ("", "a b", "a@other.test", "a/b", "a@b@lab.test", "a\0"):
            with self.assertRaises(webworker.Rejected, msg=name):
                webworker.principal(name, "lab.test")

    def test_errors_become_answers(self):
        def fail(error):
            raise error
        answer = webworker.answer(fail, webworker.Rejected("exists", "x"))
        self.assertEqual(answer, {"error": "exists", "text": "x"})
        with mock.patch.object(sys, "stderr"):
            answer = webworker.answer(fail, ZeroDivisionError("private"))
        self.assertEqual(answer["error"], "internal")
        self.assertNotIn("private", answer["text"])


if __name__ == "__main__":
    unittest.main()
