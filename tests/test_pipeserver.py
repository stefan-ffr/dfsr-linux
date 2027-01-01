import os
import socket
import struct
import tempfile
import unittest
import uuid

from dfsrlinux import pipeserver
from dfsrlinux.ndr import NdrError
from dfsrlinux.namespaces import Target, build_target_xml, parse_target_xml

INTERFACE = (uuid.UUID(int=7), 1)
NDR32 = (uuid.UUID("8a885d04-1ceb-11c9-9fe8-08002b104860"), 2)


class Echo:
    def handle(self, call):
        call.reply(call.peer.account.encode() + call.stub)


def syntax(identifier):
    return identifier[0].bytes_le + struct.pack("<I", identifier[1])


def pdu(kind, body, call_id=1):
    return struct.pack("<BBBB4sHHI", 5, 0, kind, 3, b"\x10\0\0\0",
                       16 + len(body), 0, call_id) + body


class Pipe(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = os.path.join(folder.name, "netdfs")
        self.addCleanup(setattr, pipeserver, "parse_hello",
                        pipeserver.parse_hello)
        pipeserver.parse_hello = self.hello
        self.server = pipeserver.PipeServer(self.path, INTERFACE, Echo())
        self.addCleanup(self.server.close)

    def hello(self, data):
        if data != b"NPAM":
            raise NdrError("not from smbd")
        return pipeserver.Identity("LAB\\x", frozenset())

    def connect(self, hello=b"NPAM"):
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.settimeout(10)
        sock.connect(self.path)
        sock.sendall(struct.pack(">I", len(hello)) + hello)
        return sock

    def message(self, sock):
        size = struct.unpack("<H", sock.recv(2, socket.MSG_WAITALL))[0]
        return sock.recv(size, socket.MSG_WAITALL)

    def test_call(self):
        sock = self.connect()
        self.assertEqual(sock.recv(36, socket.MSG_WAITALL), bytes.fromhex(
            "00000020 4e50414d 08000000 08000000 0200ff05 00000000"
            "0010000000000000 00000000"))
        sock = pipeserver.Messages(sock)
        sock.sendall(pdu(11, struct.pack("<HHIB3xHBx", 4280, 4280, 0, 1, 0, 1)
                         + syntax(INTERFACE) + syntax(NDR32)))
        ack = self.message(sock._sock)
        self.assertEqual(ack[2], 12)
        self.assertIn(b"\\PIPE\\netdfs\0", ack)
        sock.sendall(pdu(0, struct.pack("<IHH", 4, 0, 0) + b"ping", 2))
        self.assertTrue(self.message(sock._sock).endswith(b"LAB\\xping"))

    def test_others_are_turned_away(self):
        with self.assertLogs("dfs-pipe"):
            self.assertEqual(self.connect(b"XXXX").recv(1), b"")

    def test_only_root_may_connect_and_replacement_is_noticed(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)
        self.assertTrue(self.server.in_place())
        os.unlink(self.path)
        self.assertFalse(self.server.in_place())


class TargetList(unittest.TestCase):
    def test_as_windows_writes_it(self):
        targets = [Target("\\\\fs1.lab.test\\data", True, "globalHigh", 0),
                   Target("\\\\fs2\\a&b-ü", False, "siteCostNormal", 31)]
        data = build_target_xml(targets)
        self.assertEqual(parse_target_xml(data), targets)
        text = data.decode("utf-16")
        self.assertTrue(text.startswith(
            '<?xml version="1.0" encoding="utf-16"?>\r\n<targets '))
        self.assertIn('targetCount="2" totalStringLengthInBytes="%d"'
                      % sum(2 * len(t.path) + 2 for t in targets), text)


if __name__ == "__main__":
    unittest.main()
