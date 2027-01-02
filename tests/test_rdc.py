import io
import random
import struct
import unittest
from unittest import mock

from dfsrlinux import rdc, xpress


def defined(data, window, horizon):
    """The chunks as Windows makes them, byte by byte."""
    table, shift = rdc._table().tolist(), rdc._shift(window)
    last, hashes = 0, []
    for i, byte in enumerate(data):
        x = last ^ table[byte] ^ table[data[i - window] if i >= window else 0]
        last = (x << shift | x >> (32 - shift)) & 0xffffffff
        hashes.append(last)
    cuts = [0] if data else []
    for i in range(1, len(data)):
        near = hashes[max(0, i - horizon + 1):i] + hashes[i + 1:i + horizon]
        if (horizon < i <= len(data) - horizon and max(near) < hashes[i]
                or i - cuts[-1] == rdc.LONGEST):
            cuts.append(i)
    return cuts


@unittest.skipUnless(rdc.available(), "numpy is missing")
class Rdc(unittest.TestCase):
    def cut(self, data, window=48, horizon=128):
        chunks = list(rdc.chunks(io.BytesIO(data).read, window, horizon))
        self.assertEqual(b"".join(data[c.offset:c.offset + c.size]
                                  for c in chunks), data)
        return chunks

    def test_table(self):  # [MS-RDC] 3.1.3
        table = rdc._table()
        self.assertEqual([hex(table[i]) for i in (0, 1, 72, 255)],
                         ["0x5e3f7c48", "0x796a0d2b", "0x3d519a77", "0x111313fc"])

    def test_hash(self):  # [MS-RDC] 4.2
        hashes = rdc._Hashes(4)
        self.assertEqual(
            [hex(h) for h in (*hashes.update(b"\x48"), *hashes.update(b"\x65"))],
            ["0x6ee63f63", "0x9698c3b2"])

    def test_definition(self):
        chance = random.Random(1)
        for _ in range(20):
            kinds = chance.choice((1, 2, 256))
            data = bytes(chance.randrange(kinds)
                         for _ in range(chance.choice((0, 1, 100, 3000, 70000))))
            window, horizon = chance.choice((2, 31, 48, 96)), chance.choice((128, 512))
            with mock.patch.object(rdc, "BLOCK", chance.choice((999, 5000, 1 << 20))):
                self.assertEqual([c.offset for c in self.cut(data, window, horizon)],
                                 defined(data, window, horizon))

    def test_same_bytes(self):
        self.assertEqual([c.size for c in self.cut(bytes(3 * rdc.LONGEST + 5))],
                         [rdc.LONGEST] * 3 + [5])

    def test_an_insertion_changes_little(self):
        data = random.Random(2).randbytes(300000)
        before = {c.hash for c in self.cut(data)}
        after = self.cut(data[:150000] + b"new" + data[150000:])
        self.assertLess(len([c for c in after if c.hash not in before]), 4)

    def test_signature_file(self):
        chunks = self.cut(random.Random(3).randbytes(50000))
        data = b"".join(rdc.signatures(chunks))
        self.assertEqual(len(data), 24 + 18 * len(chunks))
        self.assertEqual(list(rdc.parse(data)), chunks)
        for bad in (b"", data[:-1], b"x" + data[1:], data[:-2] + bytes(2)):
            with self.assertRaises(ValueError):
                list(rdc.parse(bad))

    def test_similarity(self):
        # The signatures and the result of the example in [MS-RDC] 4.5 and 4.6
        self.assertEqual(rdc.similarity(map(bytes.fromhex, (
            "1d6406ded92381dc22cc36b8899b9fdd", "919c5d8510ff6387340a61f87b4a3956",
            "b4485ec7719b17df2543a2f711ce6eff", "3e752ed7d8f7d7c17fee487b2491a3e0",
            "1ac5c13f71f575ea8f332465baba2cb0", "a74b42809f62ed2aa022592b2bbf222c",
            ))).hex(" "), "2a 38 3a 37 09 0b 3b 01 3e 26 27 29 2a 01 14 39")


class Needs(unittest.TestCase):
    def block(self, content, *fragments):
        return (struct.pack("<I", len(fragments))
                + b"".join(struct.pack("<II", *f) for f in fragments)
                + b"XBLO" + struct.pack("<II", len(content), len(content)) + content)

    def test_blocks(self):
        self.assertEqual(xpress.expand_needs(b""), b"")
        self.assertEqual(xpress.expand_needs(
            b"FRDC" + self.block(b"0123456789", (2, 3), (9, 1))
            + self.block(b"all")), b"2349all")

    def test_invalid(self):
        good = b"FRDC" + self.block(b"0123456789", (2, 3))
        for bad in (b"FRSX" + good[4:], good[:-1], good[:10], good + b"x",
                    b"FRDC" + self.block(b"0123", (2, 3)),
                    b"FRDC" + self.block(b"0123", (2, 0)),
                    b"FRDC" + struct.pack("<I", 1 << 31)):
            with self.assertRaises(xpress.CompressionError):
                xpress.expand_needs(bad)


if __name__ == "__main__":
    unittest.main()
