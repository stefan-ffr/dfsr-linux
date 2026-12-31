import socket
import struct
import threading
import unittest
from unittest import mock
from uuid import uuid4

from dfsrlinux import dcerpc, frstrans, rpcserver, server, spnego
from tests.fakes import Volume


class Context:
    """Kerberos context that needs two tokens and counts signatures."""

    complete = False

    def __init__(self):
        self.calls = []

    def step(self, token):
        self.calls.append(token)
        self.complete = len(self.calls) == 2
        return None if self.complete else b"AP-REP"

    def verify_signature(self, message, mic):
        self.calls.append((message, mic))

    def get_signature(self, message):
        return b"own"


class Spnego(unittest.TestCase):
    MECHANISMS = spnego._wrap(0x30, b"".join(spnego.KERBEROS[::-1]))

    def init(self, mechanisms=None):
        fields = (spnego._wrap(0xA0, mechanisms or self.MECHANISMS)
                  + spnego._wrap(0xA2, spnego._wrap(4, b"r" * 300)))
        return spnego._wrap(0x60, spnego.SPNEGO + spnego._wrap(
            0xA0, spnego._wrap(0x30, fields)))

    def test_mic_after_the_last_token_is_verified(self):
        context = Context()
        acceptor = spnego.Acceptor(context)
        answer = acceptor.step(self.init())
        self.assertEqual(spnego.parse_response(answer), (b"AP-REP", b""))
        answer = acceptor.step(spnego.build_response(
            1, token=b"AP-REP2", mic=b"mic"))
        self.assertEqual(context.calls, [b"r" * 300, b"AP-REP2",
                                         (self.MECHANISMS, b"mic")])
        self.assertEqual(spnego.parse_response(answer), (b"", b"own"))

    def test_invalid_tokens(self):
        ntlm = spnego._wrap(0x30, bytes.fromhex("060a2b06010401823702020a"))
        good = self.init()
        for token in [b"", b"\x60", good[:-1], good + b"x", self.init(ntlm),
                      b"\x60\x84\xff\xff\xff\xff", b"r" * 40]:
            with self.assertRaises(spnego.SpnegoError):
                spnego.Acceptor(Context()).step(token)


def trailer(*commands):
    out = rpcserver.VT_MAGIC
    for i, (command, value) in enumerate(commands, 1):
        out += struct.pack("<HH", command | (i == len(commands)) * 0x4000,
                           len(value)) + value
    return out


class VerificationTrailer(unittest.TestCase):
    INTERFACE = (uuid4(), 1)

    def test_split(self):
        self.assertEqual(rpcserver.split_trailer(b"abcd" + trailer((2, b"x" * 40))),
                         (b"abcd", {2: b"x" * 40}))
        for plain in [b"", b"abc", b"x" * 200, rpcserver.VT_MAGIC,
                      trailer((2, b"x" * 40)) + b"more"]:
            self.assertEqual(rpcserver.split_trailer(plain), (plain, {}))

    def test_wrong_context_is_refused(self):
        class Echo:
            def handle(self, call):
                call.reply(call.stub)

        s = rpcserver.Server(self.INTERFACE, Echo(), "127.0.0.1")
        self.addCleanup(s.close)
        good = dcerpc.syntax(self.INTERFACE) + dcerpc.syntax(dcerpc.NDR32)
        with dcerpc.Connection("127.0.0.1", s.port, self.INTERFACE,
                               timeout=5) as conn:
            self.assertEqual(conn.request(0, b"abcd" + trailer((2, good))), b"abcd")
            for bad in [(2, b"\0" * 40), (3, b"\0" * 16), (0x8009, b"")]:
                with self.assertRaises(dcerpc.RpcFault):
                    conn.request(0, b"abcd" + trailer(bad))


class Limits(unittest.TestCase):
    INTERFACE = (uuid4(), 1)

    def serve(self):
        class Echo:
            def handle(self, call):
                call.reply(call.stub)

        s = rpcserver.Server(self.INTERFACE, Echo(), "127.0.0.1")
        self.addCleanup(s.close)
        return s

    def test_incomplete_requests(self):
        with dcerpc.Connection("127.0.0.1", self.serve().port, self.INTERFACE,
                               timeout=5) as conn:
            for i in range(rpcserver.MAX_PARTIAL + 1):
                conn._sock.sendall(dcerpc.build_pdu(
                    dcerpc.REQUEST, dcerpc.FIRST, 100 + i,
                    struct.pack("<IHH", 0, 0, 0)))
            self.assertEqual(conn._sock.recv(1), b"")

    def test_silent_client_is_dropped(self):
        with mock.patch.object(rpcserver, "LOGIN_TIMEOUT", 0.2):
            with socket.create_connection(("127.0.0.1", self.serve().port),
                                          timeout=5) as sock:
                self.assertEqual(sock.recv(1), b"")

    def test_connections_per_address(self):
        with mock.patch.object(rpcserver, "MAX_PER_ADDRESS", 1):
            port = self.serve().port
            with dcerpc.Connection("127.0.0.1", port, self.INTERFACE, timeout=5):
                with self.assertRaises(dcerpc.RpcError):
                    dcerpc.Connection("127.0.0.1", port, self.INTERFACE, timeout=5)

    def test_network(self):
        self.assertEqual(rpcserver._network("fd00::1"),
                         rpcserver._network("fd00::ffff:2"))
        self.assertNotEqual(rpcserver._network("fd00:0:0:1::1"),
                            rpcserver._network("fd00::1"))
        self.assertEqual(rpcserver._network("fe80::1%eth0"),
                         rpcserver._network("fe80::2%eth0"))
        self.assertNotEqual(rpcserver._network("fe80::1%eth0"),
                            rpcserver._network("fe80::1%eth1"))
        for address in ["192.0.2.1", "::ffff:192.0.2.1"]:
            self.assertIsNone(rpcserver._network(address))

    def test_principals(self):
        s = self.serve()
        s._allowed = lambda principal: principal != "stranger"
        new = [mock.Mock(principal=None) for _ in range(3)]
        s._connections.update(new)
        with mock.patch.object(rpcserver, "MAX_PER_PRINCIPAL", 1):
            self.assertFalse(s.admit_principal(new[0], "stranger"))
            self.assertTrue(s.admit_principal(new[0], "a"))
            self.assertFalse(s.admit_principal(new[1], "A"))
            self.assertTrue(s.admit_principal(new[2], "b"))

    def test_errors_do_not_end_the_server(self):
        port = self.serve().port
        with mock.patch.object(rpcserver, "_Connection", side_effect=OSError(24)):
            with self.assertRaises(dcerpc.RpcError):
                dcerpc.Connection("127.0.0.1", port, self.INTERFACE, timeout=5)
        with dcerpc.Connection("127.0.0.1", port, self.INTERFACE,
                               timeout=5) as conn:
            self.assertEqual(conn.request(0, b"abcd"), b"abcd")

    def test_anonymous_connections_are_limited(self):
        with mock.patch.object(rpcserver, "MAX_ANONYMOUS", 1):
            port = self.serve().port
            with dcerpc.Connection("127.0.0.1", port, self.INTERFACE, timeout=5):
                with self.assertRaises(dcerpc.RpcError):
                    dcerpc.Connection("127.0.0.1", port, self.INTERFACE, timeout=5)

    def test_client_that_does_not_read(self):
        with mock.patch.object(rpcserver, "SEND_TIMEOUT", 0.3):
            with dcerpc.Connection("127.0.0.1", self.serve().port,
                                   self.INTERFACE, timeout=5) as conn:
                pdu = dcerpc.build_pdu(dcerpc.REQUEST, 3, 9, struct.pack(
                    "<IHH", 4000, 0, 0) + b"x" * 4000)
                with self.assertRaises(OSError):
                    for _ in range(20000):
                        conn._sock.sendall(pdu)


class Source:
    """Volume as the server sees a folder."""

    def __init__(self, volume):
        self.volume, self.callbacks = volume, []

    @property
    def generation(self):
        return self.volume.version

    def version_vector(self):
        return self.volume.version_vector(None, None)[1]

    def subscribe(self, callback):
        self.callbacks.append(callback)

    def updates(self, vector, kind, limit):
        return server.page(self.volume.files.values(), vector, kind, limit)

    def open(self, uid):
        if not self.volume.files[uid].present:
            return self.volume.files[uid], None
        return self.volume.download(None, self.volume.files[uid])


class FrsServer(unittest.TestCase):
    def setUp(self):
        self.group, self.conn, folder = uuid4(), uuid4(), uuid4()
        self.volume = Volume(folder)
        self.source = Source(self.volume)
        # without a keytab clients have no name
        self.handler = server.Handler({self.conn: (self.group, "")},
                                      {folder: (self.group, self.source)})
        self.server = rpcserver.Server(frstrans.INTERFACE, self.handler,
                                       "127.0.0.1")
        self.addCleanup(self.server.close)

    def connect(self, session=True):
        client = frstrans.FrsTransport(dcerpc.Connection(
            "127.0.0.1", self.server.port, frstrans.INTERFACE, timeout=5))
        self.addCleanup(client.__exit__)
        if session:
            client.establish_connection(self.group, self.conn)
            client.establish_session(self.conn, self.volume.folder)
        return client

    def test_fetch_everything(self):
        for i in range(300):
            self.volume.add("file %d" % i, b"%d" % i * 5000)
        for uid in list(self.volume.files)[1:40]:
            self.volume.delete(uid)
        client = self.connect()
        _, vector = client.version_vector(self.conn, self.volume.folder)
        for size in (7, 256):
            found = {u.uid: u for u in client.updates(
                self.conn, self.volume.folder, vector, size)}
            self.assertEqual(found, self.volume.files)
        for uid in list(found)[-3:]:
            current, chunks = client.download(self.conn, found[uid])
            self.assertEqual(current, found[uid])
            self.assertEqual(b"".join(chunks), self.volume.content[uid])

    def test_deleted_file_is_answered_like_windows_does(self):
        uid = self.volume.add("file", b"x")
        self.volume.delete(uid)
        update = self.volume.files[uid]
        current, context, data, end = self.connect().initialize_file_transfer(
            self.conn, update._replace(present=1, gvsn_version=0, name="?"))
        self.assertEqual((current, data, end), (update, b"", False))
        self.assertEqual(context, frstrans.NO_CONTEXT)

    def test_large_file(self):
        uid = self.volume.add("large", bytes(range(256)) * 4000)
        client = self.connect()
        _, chunks = client.download(self.conn, self.volume.files[uid])
        self.assertEqual(b"".join(chunks), self.volume.content[uid])
        self.assertFalse(self.handler._sessions[self.conn].transfers)

    def test_change_notification(self):
        client = self.connect()
        generation, _ = client.version_vector(self.conn, self.volume.folder)
        done = threading.Event()

        def wait():
            client.wait_for_change(self.conn, self.volume.folder, generation)
            done.set()

        thread = threading.Thread(target=wait, daemon=True)
        thread.start()
        self.assertFalse(done.wait(0.3))
        self.volume.add("new", b"x")
        self.source.callbacks[0]()
        self.assertTrue(done.wait(5))

    def refused(self, status, function, *args):
        with self.assertRaises(frstrans.FrsError) as caught:
            function(*args)
        self.assertEqual(caught.exception.code, status)

    def test_refusals(self):
        client = self.connect(session=False)
        folder = self.volume.folder
        uid = self.volume.add("file", b"x")
        self.refused(0x2342, client.check_connectivity, uuid4(), self.conn)
        self.refused(0x2342, client.establish_connection, self.group, uuid4())
        self.refused(0x235A, client.establish_connection, self.group, self.conn,
                     0x00060000)
        self.refused(0x2342, client.establish_session, self.conn, folder)
        client.establish_connection(self.group, self.conn)
        self.refused(0x2344, client.establish_session, self.conn, uuid4())
        self.refused(0x2344, client.request_updates, self.conn, folder, [])
        self.refused(0x2344, client.download, self.conn, self.volume.files[uid])
        client.establish_session(self.conn, folder)
        self.refused(0x2363, client.download, self.conn,
                     self.volume.files[uid]._replace(uid_version=999))
        self.refused(87, client.raw_get_file_data, b"\0" * 4 + b"x" * 16)

    def test_folder_of_another_group_is_refused(self):
        self.handler._folders[self.volume.folder] = uuid4(), self.source
        client = self.connect(session=False)
        client.establish_connection(self.group, self.conn)
        self.refused(0x2344, client.establish_session, self.conn,
                     self.volume.folder)

    def test_unfetched_answers_are_limited(self):
        client = self.connect()
        for _ in range(server.MAX_ANSWERS):
            client.request_version_vector(1, self.conn, self.volume.folder)
        self.refused(1450, client.request_version_vector, 1, self.conn,
                     self.volume.folder)

    def test_is_partner(self):
        handler = server.Handler({uuid4(): (uuid4(), "FS1$@EXAMPLE.TEST")}, {})
        self.assertTrue(handler.is_partner("fs1$@EXAMPLE.TEST"))
        self.assertFalse(handler.is_partner("fs2$@EXAMPLE.TEST"))

    def test_other_principal_is_refused(self):
        self.handler._sessions[self.conn].principal = "other$@example.test"
        self.refused(0x2342, self.connect(False).establish_connection,
                     self.group, self.conn)


if __name__ == "__main__":
    unittest.main()
