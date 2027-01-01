import importlib.util
import os
import socket
import struct
import tempfile
import threading
import unittest
from unittest import mock

from dfsrlinux import dcerpc, pipeserver, rpchost


def pdu(kind, body, call=1, flags=3, auth=0):
    return struct.pack("<BBBB4sHHI", 5, 0, kind, flags, b"\x10\0\0\0",
                       16 + len(body), auth, call) + body


def request(opnum, call=1):
    return pdu(0, struct.pack("<IHH", 0, 0, opnum), call)


def response(stub, call=1, flags=3, auth=0):
    return pdu(2, struct.pack("<IHBB", len(stub), 0, 0, 0) + stub, call,
               flags, auth)


class Corrector(unittest.TestCase):
    def setUp(self):
        self.corrector = rpchost.Corrector(lambda: {"d$": "D:\\"})
        patch = mock.patch.object(
            rpchost, "correct", lambda opnum, question, stub, drives:
            stub.upper() * 2)
        patch.start()
        self.addCleanup(patch.stop)

    def test_only_answers_about_shares_change(self):
        self.corrector.request(request(15, 1))
        self.corrector.request(request(21, 2))
        other = response(b"other", 2)
        self.assertEqual(self.corrector.response(other), [other])
        new, = self.corrector.response(response(b"abcd", 1))
        self.assertEqual(new, response(b"ABCDABCD", 1))
        again = response(b"abcd", 1)
        self.assertEqual(self.corrector.response(again), [again])

    def test_fragments(self):
        self.corrector.response(pdu(12, struct.pack("<HHI", 1048, 1048, 0)))
        self.corrector.request(request(15))
        self.assertEqual(
            self.corrector.response(response(b"a" * 1024, flags=1)), [])
        parts = self.corrector.response(response(b"b" * 6, flags=2))
        self.assertEqual([p[3] for p in parts], [1, 0, 2])
        self.assertTrue(all(len(p) <= 1048 for p in parts))
        self.assertTrue(all(struct.unpack_from("<H", p, 8)[0] == len(p)
                            for p in parts))
        self.assertEqual(b"".join(p[24:] for p in parts),
                         (b"A" * 1024 + b"B" * 6) * 2)

    def test_signed_and_failed_answers_stay(self):
        for last in response(b"x" * 24, auth=8), pdu(3, bytes(16)):
            self.corrector.request(request(15))
            first = response(b"abcd", flags=1)
            self.assertEqual(self.corrector.response(first), [])
            self.assertEqual(self.corrector.response(last), [first, last])

    def test_unknown_content_stays(self):
        self.corrector.request(request(16))
        answer = response(b"abcd")
        with mock.patch.object(rpchost, "correct", side_effect=ValueError), \
                self.assertLogs("dfs-rpc"):
            self.assertEqual(self.corrector.response(answer), [answer])


class Stream(unittest.TestCase):
    def test_cut(self):
        one, two = request(1), request(2)
        stream = rpchost.Stream()
        self.assertEqual(list(stream.add(one[:5])), [])
        self.assertEqual(list(stream.add(one[5:] + two)), [one, two])
        with self.assertRaises(dcerpc.RpcError):
            list(stream.add(bytes(16)))


class Relay(unittest.TestCase):
    def test_everything_passes(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        target = os.path.join(folder.name, "samba")
        samba = socket.socket(socket.AF_UNIX)
        self.addCleanup(samba.close)
        samba.bind(target)
        samba.listen()

        def serve():
            sock, _ = samba.accept()
            with sock:
                hello = pipeserver.receive_hello(sock)
                sock.sendall(struct.pack(">I", 2) + hello[:2])
                messages = pipeserver.Messages(sock)
                messages.sendall(response(messages.recv(9999)))

        threading.Thread(target=serve, daemon=True).start()
        path = os.path.join(folder.name, "srvsvc")
        relay = rpchost.Relay(path, target, dict)
        self.addCleanup(relay.close)
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.settimeout(10)
        sock.connect(path)
        sock.sendall(struct.pack(">I", 4) + b"NPAM")
        self.assertEqual(pipeserver.receive_hello(sock), b"NP")
        messages = pipeserver.Messages(sock)
        messages.sendall(request(21))
        self.assertEqual(messages.recv(9999), response(request(21)))
        self.assertEqual(sock.recv(1), b"")  # Samba has closed


@unittest.skipUnless(importlib.util.find_spec("samba"), "needs python3-samba")
class Correct(unittest.TestCase):
    def test_share_list(self):
        from samba.dcerpc import srvsvc
        from samba.ndr import ndr_pack_out, ndr_unpack_out

        def share(name, path):
            info = srvsvc.NetShareInfo502()
            info.name, info.path, info.comment = name, path, ""
            info.sd_buf = type(info.sd_buf)()
            return info

        call = srvsvc.NetShareEnumAll()
        ctr = srvsvc.NetShareCtr502()
        ctr.array = [share("data", "C:\\srv"), share("D$", "C:\\srv")]
        ctr.count = 2
        info = srvsvc.NetShareInfoCtr()
        info.level, info.ctr = 502, ctr
        call.out_info_ctr, call.out_totalentries = info, 2
        call.out_resume_handle = 0
        stub = ndr_pack_out(call)
        self.assertEqual(rpchost.correct(15, b"", stub, {}), stub)
        new = srvsvc.NetShareEnumAll()
        ndr_unpack_out(new, rpchost.correct(15, b"", stub, {"d$": "D:\\"}))
        self.assertEqual(
            [(s.name, s.type, s.path) for s in new.out_info_ctr.ctr.array],
            [("data", 0, "C:\\srv"), ("D$", 0x80000000, "D:\\")])

    def test_share_for_a_new_namespace(self):
        from samba.dcerpc import srvsvc
        from samba.ndr import ndr_pack_in, ndr_pack_out, ndr_unpack_out

        call = srvsvc.NetShareGetInfo()
        call.in_server_unc, call.in_share_name = "\\\\host", "Public"
        call.in_level = 1005
        question = ndr_pack_in(call)
        self.assertEqual(rpchost.read_question(question), ("Public", 1005))
        call.out_info = srvsvc.NetShareInfo1005()
        call.out_info.dfs_flags = 0x103
        stub = ndr_pack_out(call)
        for exists, flags in (True, 0x103), (False, 0x100):
            new = srvsvc.NetShareGetInfo()
            new.in_level = 1005
            ndr_unpack_out(new, rpchost.correct(
                16, question, stub, {}, lambda name: exists))
            self.assertEqual(new.out_info.dfs_flags, flags)

    def test_drive_shares(self):
        with tempfile.TemporaryDirectory() as folder:
            conf, smb = folder + "/dfsr.conf", folder + "/smb.conf"
            with open(smb, "w") as f:
                f.write("[global]\n")
                for name, path, yes in (("D$", folder, "yes"),
                                        ("E$", folder, "no"),
                                        ("F$", "/", "yes"),
                                        ("data", folder, "yes")):
                    f.write("[%s]\npath = %s\nadministrative share = %s\n"
                            % (name, path, yes))
            self.assertEqual(rpchost.drive_shares(conf, smb), {})
            with open(conf, "w") as f:
                f.write("[global]\nbase directory = %s\n" % folder)
            self.assertEqual(rpchost.drive_shares(conf, smb), {"d$": "D:\\"})


if __name__ == "__main__":
    unittest.main()
