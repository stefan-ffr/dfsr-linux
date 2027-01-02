"""Remote Differential Compression ([MS-RDC]): which parts of a file are known?

Both sides cut their files at places that depend only on the content nearby
(FilterMax), and compare the hashes of the pieces. MD4 is not secure, so the
result has to be checked with another hash.

Python is too slow for this byte by byte, so numpy does it.
"""

import collections
import ctypes
import struct

try:
    import numpy
    # hashlib does not offer it any more
    _md4 = ctypes.CDLL("libcrypto.so.3").MD4
except (ImportError, OSError, AttributeError):  # files are sent completely then
    numpy = _md4 = None

HEADER = struct.pack("<IIIIQ", 24, 0x00010001, 0x00010001, 0, 1)
LONGEST = 65535              # bytes in a chunk
BLOCK = 1 << 20              # at least this much is looked at in one go
SIGNATURE = struct.Struct("<16sH")

Chunk = collections.namedtuple("Chunk", "offset size hash")


def available():
    return numpy is not None


def md4(data):
    result = ctypes.create_string_buffer(16)
    _md4(data, ctypes.c_size_t(len(data)), result)
    return result.raw


def _table():
    table, last = b"", bytes(16)
    for _ in range(64):
        last = md4(last)
        table += last
    return numpy.frombuffer(table, "<u4").astype(numpy.uint32)


def _shift(window):
    shift, i = 1, 32
    while i > 0 and window % i:
        shift *= 2
        i //= 2
    return shift % 32


def _rotated(values, amounts):
    """To the right."""
    return (values >> amounts) | (values << ((32 - amounts) & 31))


class _Hashes:
    """The H3 hash of the last window bytes at each position."""

    def __init__(self, window):
        self._window, self._shift = window, _shift(window)
        self._table = _table()
        self._before = bytes(window)
        self._sum = numpy.zeros(1, numpy.uint32)
        self._position = 0

    def update(self, data):
        # Without the rotation this is a running XOR, and numpy can do that.
        both = numpy.frombuffer(self._before + data, numpy.uint8)
        changes = self._table[both[self._window:]] ^ self._table[
            both[:len(data)]]
        turns = ((numpy.arange(self._position, self._position + len(data))
                  * self._shift) & 31).astype(numpy.uint32)
        changes = _rotated(changes, turns)
        changes[0] ^= self._sum[0]
        sums = numpy.bitwise_xor.accumulate(changes)
        self._sum = sums[-1:].copy()
        self._before = (self._before + data)[-self._window:]
        self._position += len(data)
        return _rotated(sums, (32 - ((turns + self._shift) & 31)) & 31)


def _maxima(hashes, first, last, horizon):
    """Positions in first..last-1 that are greater than all others less than
    horizon away. All of these others have to be in hashes.

    According to [MS-RDC] 3.1.5.1.2 the one exactly horizon away counts as well,
    and there can be cuts close to the end. Windows Server 2022 differs."""
    found = []
    for start in range(first, last, horizon):  # at most one in each part
        part = hashes[start:min(start + horizon, last)]
        place = start + int(part.argmax())
        top = hashes[place]
        before = hashes[max(0, place - horizon + 1):place]
        after = hashes[place + 1:place + horizon]
        if ((not before.size or before.max() < top)
                and (not after.size or after.max() < top)):
            found.append(place)
    return found


def chunks(read, window, horizon):
    """Cut a file into pieces. read(size) returns b"" at the end."""
    hashes = _Hashes(window)
    data, known = b"", numpy.zeros(0, numpy.uint32)
    base = 0       # position of data[0] and known[0]
    start = 0      # of the current chunk
    checked = horizon + 1  # positions before this one are decided
    end = False

    def cut(until):
        """The pieces until the next maximum."""
        nonlocal start
        while start < until:
            size = min(until - start, LONGEST)
            piece = data[start - base:start - base + size]
            yield Chunk(start, size, md4(piece))
            start += size

    while not end:
        more = bytearray()
        while len(more) < BLOCK:
            piece = read(BLOCK - len(more))
            if not piece:
                end = True
                break
            more += piece
        if more:
            data += bytes(more)
            known = numpy.concatenate((known, hashes.update(bytes(more))))
        last = base + len(data) - horizon + 1
        if checked < last:
            for place in _maxima(known, checked - base, last - base, horizon):
                yield from cut(base + place)
            checked = last
        if end:
            yield from cut(base + len(data))
        else:
            while checked - start > LONGEST:  # no maximum in there
                yield from cut(start + LONGEST)
            gone = min(start, checked - horizon) - base
            if gone > 0:
                data, known = data[gone:], known[gone:]
                base += gone


def signatures(chunks):
    """The signature file, in pieces."""
    yield HEADER
    for chunk in chunks:
        yield SIGNATURE.pack(chunk.hash, chunk.size)


def parse(data):
    """The chunks that a signature file describes."""
    if data[:24] != HEADER or (len(data) - 24) % SIGNATURE.size:
        raise ValueError("not a signature file")
    offset = 0
    for digest, size in SIGNATURE.iter_unpack(data[24:]):
        if not size:
            raise ValueError("empty chunk")
        yield Chunk(offset, size, digest)
        offset += size


def similarity(hashes):
    least = [b"\xff" * 16] * 16
    for digest in hashes:
        for i in range(16):
            least[i] = min(least[i], md4(digest + bytes((i + 1,))))
    return bytes(x[7] & 0x3f for x in least)
