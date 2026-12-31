"""Wire formats of the file transfer."""

import random
import struct
import unittest
from uuid import UUID, uuid4

from dfsrlinux import frstrans, marshal, ndr, xpress
from dfsrlinux.frstrans import Interval
from tests.fakes import frsx, marshaled


def table(lengths):
    raw = bytearray(256)
    for symbol, length in lengths.items():
        raw[symbol // 2] |= length << 4 * (symbol % 2)
    return bytes(raw)


# The second example of [MS-XCA] 3.2
ABC = (table({0x61: 3, 0x62: 3, 0x63: 2, 256: 2, 256 + 0x1f: 2})
       + bytes.fromhex("a8dc0000ff2601"))


class Xpress(unittest.TestCase):
    def test_published_example(self):
        for function in (xpress.decompress, xpress.decompress_fast):
            self.assertEqual(function(ABC, 300), b"abc" * 100)

    @unittest.skipUnless(xpress._samba, "Samba is not installed")
    def test_against_samba(self):
        rng = random.Random(1)
        for size in (1, 100, 8192, 70000):
            for variety in (2, 30, 256):
                data = bytes(rng.randrange(variety) for _ in range(size))
                data = (data + data[:size // 2])[:size]
                packed = xpress._samba.huffman_compress(data)
                self.assertEqual(xpress.decompress(packed, size), data)

    def test_damage_is_detected(self):
        for data in (ABC[:200], ABC[:-3], b"\0" * 300, b"\xff" * 300):
            with self.subTest(data[-3:]), self.assertRaises(
                    xpress.CompressionError):
                xpress.decompress(data, 300)

    def test_container(self):
        content = bytes(range(256)) * 100
        packed = frsx(content)
        for size in (1, 5000, len(packed)):
            chunks = [packed[i:i + size] for i in range(0, len(packed), size)]
            self.assertEqual(b"".join(xpress.expand(chunks)), content)
        for bad in (b"", b"FRS", packed[:-1], b"FRSY" + packed[4:],
                    packed + b"x"):
            with self.assertRaises(xpress.CompressionError):
                list(xpress.expand([bad]))


class Marshal(unittest.TestCase):
    class Sink:
        def __init__(self):
            self.calls = []

        def __getattr__(self, name):
            return lambda *args: self.calls.append((name, *args))

    def test_every_truncation_is_detected(self):
        data, digest = marshaled(content=b"content", security=b"sd",
                                 streams=[(":s:$DATA", b"stream")])
        sink = self.Sink()
        self.assertEqual(marshal.parse([data], sink), digest)
        self.assertEqual([c[0] for c in sink.calls],
                         ["metadata", "security", "stream", "data", "stream",
                          "data"])
        for size in range(1, len(data)):
            try:
                partial = marshal.parse([data[:size]], self.Sink())
            except marshal.MarshalError:
                continue
            # A cut between two parts is only visible in the hash.
            self.assertNotEqual(partial, digest)


class Conn:
    def __init__(self, *answers):
        self.answers, self.sent = list(answers), []

    def request(self, opnum, data):
        self.sent.append((opnum, data))
        return self.answers.pop(0)


def update(**kw):
    values = dict(
        present=1, name_conflict=0, attributes=0x20, fence=1, clock=2,
        created=3, folder=uuid4(), hash=b"h" * 20, similarity=b"s" * 16,
        uid_db=uuid4(), uid_version=2 ** 63 + 1, gvsn_db=uuid4(),
        gvsn_version=11, parent_db=uuid4(), parent_version=12, name="grüsse",
        flags=0)
    return frstrans.Update(**{**values, **kw})


def updates_answer(credits, updates, status, cursor):
    w = ndr.Writer().u32(credits).u32(0).u32(len(updates))
    for u in updates:
        u.write(w)
    w.u32(len(updates)).u16(status).guid(cursor[0]).u64(cursor[1]).u32(0)
    return w.data()


class Calls(unittest.TestCase):
    def test_update_layout(self):
        w = ndr.Writer()
        update(name="ab").write(w)
        data = w.data()
        # 3 DWORD, 3 FILETIME, GUID, 20 + 16 bytes, 3 * (GUID + 8), string, DWORD
        self.assertEqual(data.index(b"h" * 20), 52)
        self.assertEqual(data[88 + 16:88 + 24], struct.pack("<Q", 2 ** 63 + 1))
        self.assertEqual(data[160:174], struct.pack("<II", 0, 3)
                         + "ab\0".encode("utf-16-le"))
        self.assertEqual(len(data), 180)

    def test_paging_state_machine(self):
        """[MS-FRS2] 3.3.4.6.1: ALL -> TOMBSTONES -> LIVE."""
        db = UUID(int=5)
        dead, alive = update(present=0), update()
        more, done = frstrans.UPDATE_MORE, frstrans.UPDATE_DONE
        conn = Conn(updates_answer(2, [dead], more, (db, 5)),
                    updates_answer(2, [], done, (db, 9)),
                    updates_answer(2, [alive], more, (db, 7)),
                    updates_answer(2, [], done, (db, 9)))
        vector = [Interval(db, 0, 9)]
        found = list(frstrans.FrsTransport(conn).updates(
            uuid4(), uuid4(), vector, credits=2))
        self.assertEqual(found, [dead, alive])
        kinds = [struct.unpack_from("<H", d, 40)[0] for _, d in conn.sent]
        lows = [struct.unpack_from("<Q", d, 56 + 16)[0] for _, d in conn.sent]
        self.assertEqual((kinds, lows), ([0, 1, 2, 2], [0, 5, 0, 7]))

    def test_partner_without_progress(self):
        db = UUID(int=5)
        conn = Conn(updates_answer(2, [], frstrans.UPDATE_MORE, (db, 0)))
        with self.assertRaises(ndr.NdrError):
            list(frstrans.FrsTransport(conn).updates(
                uuid4(), uuid4(), [Interval(db, 0, 9)], credits=2))

    def test_cursor_order_is_bytewise_on_the_wire_format(self):
        low = UUID("ff000000-0000-0000-0000-000000000000")   # 00 00 00 ff
        high = UUID("00000001-0000-0000-0000-000000000000")  # 01 00 00 00
        vector = [Interval(low, 0, 5), Interval(high, 0, 5)]
        self.assertEqual(frstrans.remaining(vector, high, 2),
                         [Interval(high, 2, 5)])

    def test_download(self):
        u = update()
        context = b"\0" * 4 + b"c" * 16

        def buffer(w, data, end):
            return (w.u32(frstrans.MAX_BUFFER).u32(0).u32(len(data)).bytes(data)
                    .u32(len(data)).u32(end).u32(0).data())

        w = ndr.Writer()
        u.write(w)
        w.u16(0).align(4).bytes(context).u32(1)
        # FRS_RDC_FILEINFO with one FILTERMAX level
        w.u32(1).u64(10).u64(10).u16(1).u16(1).u8(1).u16(0)
        w.u16(1).u16(1).u16(1024).u16(48)
        conn = Conn(buffer(w, b"abc", 0),
                    buffer(ndr.Writer().bytes(context), b"de", 1),
                    context + b"\0" * 4)
        current, chunks = frstrans.FrsTransport(conn).download(uuid4(), u)
        self.assertEqual((current, b"".join(chunks)), (u, b"abcde"))
        self.assertEqual([op for op, _ in conn.sent], [13, 8, 12])


if __name__ == "__main__":
    unittest.main()
