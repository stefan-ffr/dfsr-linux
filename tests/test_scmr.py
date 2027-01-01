import struct
import types
import unittest

from dfsrlinux import ndr, scmr
from dfsrlinux.dcerpc import RpcFault
from dfsrlinux.pipeserver import Identity

ADMIN = Identity("LAB\\admin", frozenset([scmr.ADMINISTRATORS]))
USER = Identity("LAB\\user", frozenset(["S-1-5-11"]))


def handle(number):
    return bytes(19) + bytes([number])


def text(value):
    w = ndr.Writer().u32(len(value) + 1).string(value)
    return w.align(4).data()


def u32(*values):
    return struct.pack("<%dI" % len(values), *values)


class Services(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.state = "ActiveState=active\nUnitFileState=enabled\nMainPID=42\n"
        self.handler = scmr.Handler(self.run_systemctl)

    def run_systemctl(self, *arguments):
        if arguments[0] == "show":
            return self.state
        self.calls.append(arguments)
        return ""

    def call(self, opnum, stub, peer=ADMIN):
        """(answer without status, status)"""
        answers = []
        self.handler.handle(types.SimpleNamespace(
            opnum=opnum, stub=stub, peer=peer, reply=answers.append))
        return answers[0][:-4], struct.unpack("<I", answers[0][-4:])[0]

    def test_open(self):
        self.assertEqual(self.call(15, u32(0, 0, 1)), (handle(1), 0))
        self.assertEqual(self.call(16, handle(1) + text("dfsr") + u32(4)),
                         (handle(2), 0))
        self.assertEqual(self.call(16, handle(1) + text("nothing") + u32(4)),
                         (handle(0), scmr.NO_SUCH_SERVICE))
        self.assertEqual(self.call(0, handle(2)), (handle(0), 0))

    def test_only_administrators(self):
        with self.assertLogs("dfs-services"):
            self.assertEqual(self.call(15, u32(0, 0, 1), USER),
                             (handle(0), scmr.ACCESS_DENIED))
        # A handle alone is worth nothing
        for opnum, rest in (1, u32(1)), (6, b""), (19, u32(0, 0)), (
                11, u32(0xFFFFFFFF, 2, 0xFFFFFFFF) + bytes(32)):
            self.assertEqual(self.call(opnum, handle(2) + rest, USER)[1],
                             scmr.INVALID_HANDLE)
        self.assertEqual(self.calls, [])

    def test_names_like_windows(self):
        """Recorded from Windows Server 2022"""
        title = ("10000000000000001000000044004600530020005200650070006c0069"
                 "0063006100740069006f006e0000000f000000")
        for opnum, name, size, answer, status in (
                (20, "dfsr", 2, "1000000000000000010000000000"
                 "00000f000000", 122),
                (20, "dfsr", 15, "100000000000000001000000000000000f000000",
                 122),
                (20, "dfsr", 16, title, 0),
                (20, "nix", 100, "6500000000000000010000000000000064000000",
                 1060),
                (21, "DFS Replication", 256, "0500000000000000050000004400"
                 "46005300520000000000" "04000000", 0)):
            self.assertEqual(
                self.call(opnum, handle(1) + text(name) + u32(size)),
                (bytes.fromhex(answer), status), (opnum, name, size))

    def test_state(self):
        answer, status = self.call(6, handle(2))
        self.assertEqual((answer, status),
                         (u32(0x10, scmr.RUNNING, 1, 0, 0, 0, 0), 0))
        self.state = "ActiveState=failed\n"
        self.assertEqual(self.call(6, handle(2))[0][4:12],
                         u32(scmr.STOPPED, 0))

    def test_list(self):
        answer, status = self.call(42, handle(1) + u32(0, 0x30, 3, 0, 0, 0))
        self.assertEqual(status, scmr.MORE_DATA)
        size = struct.unpack_from("<I", answer, 4)[0]
        answer, status = self.call(42, handle(1)
                                   + u32(0, 0x30, 3, size, 0, 0))
        self.assertEqual((status, answer[-12:]), (0, u32(0, 2, 0)))
        data = answer[4:4 + size]
        names = []
        for i in range(2):
            for place in struct.unpack_from("<II", data, 44 * i):
                end = place
                while data[end:end + 2] != b"\0\0":
                    end += 2
                names.append(data[place:end].decode("utf-16-le"))
                # the client needs 56 bytes for each entry
                self.assertGreaterEqual(place, 44 * 2)
        self.assertEqual(names, ["DFSR", "DFS Replication",
                                 "Dfs", "DFS Namespace"])

    def test_start_and_stop(self):
        with self.assertLogs("dfs-services"):
            self.assertEqual(self.call(1, handle(2) + u32(1))[1], 0)
        self.assertEqual(self.call(19, handle(2) + u32(0, 0))[1],
                         scmr.ALREADY_RUNNING)
        self.state = ""
        self.assertEqual(self.call(1, handle(2) + u32(1))[1], scmr.NOT_ACTIVE)
        with self.assertLogs("dfs-services"):
            self.assertEqual(self.call(19, handle(3) + u32(0, 0))[1], 0)
        self.assertEqual(self.calls, [
            ("stop", "--no-block", "dfsr-sync.service"),
            ("start", "--no-block", "dfsnd.service")])

    def test_only_the_start_type_can_be_changed(self):
        keep = 0xFFFFFFFF
        with self.assertLogs("dfs-services"):
            for start in 2, 3:
                self.assertEqual(self.call(
                    11, handle(2) + u32(keep, start, keep) + bytes(32)),
                    (bytes(4), 0))
        self.assertEqual(self.calls, [("enable", "dfsr-sync.service"),
                                      ("disable", "dfsr-sync.service")])
        self.assertEqual(self.call(
            11, handle(2) + u32(keep, keep, keep, 0x20000) + text("/bin/sh")
            + bytes(28))[1], scmr.INVALID_PARAMETER)
        self.assertEqual(self.call(37, handle(2) + u32(3, 3, 1, 0))[1], 0)

    def test_nonsense(self):
        with self.assertRaises(RpcFault):
            self.call(12, b"")
        with self.assertRaises(ndr.NdrError):
            self.call(40, handle(2) + u32(0, 1 << 30))


if __name__ == "__main__":
    unittest.main()
