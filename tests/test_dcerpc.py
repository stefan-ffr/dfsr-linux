import socket
import struct
import threading
import unittest
from uuid import uuid4

from dfsrlinux import dcerpc
from tests.fakes import RpcServer


class Echo:
    def request(self, opnum, data):
        if opnum == 9:
            raise dcerpc.RpcFault(0x1C010002)
        return data * opnum


class Rpc(unittest.TestCase):
    def setUp(self):
        self.interface = (uuid4(), 1)

    def test_calls_and_fragmented_response(self):
        server = RpcServer(self.interface, Echo(), fragment=64)
        self.addCleanup(server.close)
        with dcerpc.Connection("127.0.0.1", server.port, self.interface,
                               timeout=5) as conn:
            self.assertEqual(conn.request(1, b"abc"), b"abc")
            self.assertEqual(conn.request(50, b"0123456789"), b"0123456789" * 50)
            with self.assertRaises(dcerpc.RpcFault):
                conn.request(9, b"")
            with self.assertRaises(dcerpc.RpcError):
                conn.request(1, b"x" * 6000)

    def test_unknown_interface(self):
        server = RpcServer(self.interface, Echo())
        self.addCleanup(server.close)
        with self.assertRaises(dcerpc.RpcError):
            dcerpc.Connection("127.0.0.1", server.port, (uuid4(), 1), timeout=5)

    def test_tower(self):
        tower = dcerpc.build_tower(self.interface, 49152)
        self.assertEqual(len(tower), 75)
        self.assertEqual(dcerpc.tower_port(tower), 49152)

    def test_garbage_from_peer(self):
        good = dcerpc.build_pdu(dcerpc.BIND_ACK, 3, 1, b"")
        for answer in (b"", b"HTTP/1.1 400 Bad Request\r\n\r\n", good,
                       good[:8] + struct.pack("<H", 3) + good[10:],
                       good[:10] + b"\xff\xff" + good[12:]):
            with self.subTest(answer), socket.create_server(
                    ("127.0.0.1", 0)) as listener:
                def serve():
                    conn, _ = listener.accept()
                    with conn:
                        conn.recv(4096)
                        conn.sendall(answer)
                thread = threading.Thread(target=serve)
                thread.start()
                with self.assertRaises(dcerpc.RpcError):
                    dcerpc.Connection("127.0.0.1", listener.getsockname()[1],
                                      self.interface, timeout=5)
                thread.join()


if __name__ == "__main__":
    unittest.main()
