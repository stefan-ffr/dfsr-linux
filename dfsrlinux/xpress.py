"""LZ77+Huffman decompression ([MS-XCA] 2.2) and the FRSX container
([MS-FRS2] 3.2.4.1.14.2)."""

import struct

try:
    from samba import compression as _samba
except ImportError:
    _samba = None

BLOCK_SIZE = 8192
_TABLE_BITS = 15


class CompressionError(ValueError):
    pass


def _decoding_table(data):
    """512 code lengths of 4 bits each -> table indexed by the next 15 bits."""
    lengths = []
    for byte in data[:256]:
        lengths += (byte & 15, byte >> 4)
    table = []
    for length in range(1, _TABLE_BITS + 1):
        for symbol, size in enumerate(lengths):
            if size == length:
                table += [(symbol, length)] * (1 << (_TABLE_BITS - length))
    if len(table) != 1 << _TABLE_BITS:
        raise CompressionError("invalid Huffman table")
    return table


def decompress(data, size):
    """Return exactly size bytes. One table covers 64 KiB of output."""
    out = bytearray()
    pos = 0
    try:
        while len(out) < size:
            if len(data) - pos < 260:
                raise CompressionError("compressed data too short")
            table = _decoding_table(data[pos:pos + 256])
            pos = _chunk(data, pos + 256, table, out,
                         min(size, len(out) + 65536))
    except (IndexError, struct.error) as e:
        raise CompressionError("compressed data too short") from e
    if len(out) != size:
        raise CompressionError("wrong uncompressed size")
    return bytes(out)


def _chunk(data, pos, table, out, end):
    # `bits` holds the next 32 bits, `extra` how many of them exceed 16.
    high, low = struct.unpack_from("<HH", data, pos)
    bits, extra = high << 16 | low, 16
    pos += 4

    def skip(count):
        nonlocal bits, extra, pos
        bits = bits << count & 0xFFFFFFFF
        extra -= count
        if extra < 0:
            # The encoder may omit the words behind the last symbol.
            word = data[pos:pos + 2]
            if len(word) == 2:
                bits |= (word[0] | word[1] << 8) << -extra
            pos += 2
            extra += 16

    while len(out) < end:
        if pos > len(data) + 4:
            raise CompressionError("compressed data too short")
        symbol, length = table[bits >> 32 - _TABLE_BITS]
        skip(length)
        if symbol < 256:
            out.append(symbol)
            continue
        symbol -= 256
        length, offset_bits = symbol & 15, symbol >> 4
        if length == 15:
            length = data[pos]
            pos += 1
            if length == 255:
                (length,) = struct.unpack_from("<H", data, pos)
                pos += 2
                if length == 0:
                    (length,) = struct.unpack_from("<I", data, pos)
                    pos += 4
                if length < 15:
                    raise CompressionError("invalid match length")
                length -= 15
            length += 15
        length += 3
        offset = (1 << offset_bits) + (bits >> 32 - offset_bits)
        skip(offset_bits)
        start = len(out) - offset
        if start < 0 or len(out) + length > end:
            raise CompressionError("match outside of the block")
        if offset >= length:
            out += out[start:start + length]
        else:
            out += (bytes(out[start:]) * (length // offset + 1))[:length]
    return pos


def decompress_fast(data, size):
    """Same result as decompress(), but with Samba's C code if installed."""
    if _samba is None:
        return decompress(data, size)
    try:
        out = _samba.huffman_decompress(data, size)
    except _samba.CompressionError as e:
        raise CompressionError(str(e)) from e
    if len(out) != size:
        raise CompressionError("wrong uncompressed size")
    return out


def compress(chunks):
    """Generator: raw bytes -> a file transfer, the reverse of expand()."""
    yield b"FRSX"
    buffer = bytearray()

    def block(data):
        packed = data
        if _samba is not None and len(data) > 512:
            packed = _samba.huffman_compress(data)
            if len(packed) >= len(data):
                packed = data  # equal sizes mean "not compressed"
        return b"XBLO" + struct.pack("<II", len(packed), len(data)) + packed

    for chunk in chunks:
        buffer += chunk
        while len(buffer) >= BLOCK_SIZE:
            yield block(bytes(buffer[:BLOCK_SIZE]))
            del buffer[:BLOCK_SIZE]
    if buffer:
        yield block(bytes(buffer))


def expand(chunks):
    """Generator: raw bytes of a file transfer -> uncompressed blocks."""
    buffer = bytearray()
    started = False
    for chunk in chunks:
        buffer += chunk
        if not started and len(buffer) >= 4:
            if buffer[:4] != b"FRSX":
                raise CompressionError("FRSX signature missing")
            del buffer[:4]
            started = True
        while started and len(buffer) >= 12:
            signature, packed, size = struct.unpack_from("<4sII", buffer)
            if signature != b"XBLO" or not packed <= size <= BLOCK_SIZE:
                raise CompressionError("invalid XPRESS block header")
            if len(buffer) < 12 + packed:
                break
            block = bytes(buffer[12:12 + packed])
            del buffer[:12 + packed]
            yield block if packed == size else decompress_fast(block, size)
    if buffer or not started:
        raise CompressionError("transfer ends inside a block")


def _block(data, offset):
    """Return (content, offset behind it) of one XPRESS block."""
    signature, packed, size = struct.unpack_from("<4sII", data, offset)
    offset += 12
    if (signature != b"XBLO" or not 0 < packed <= size <= BLOCK_SIZE
            or len(data) < offset + packed):
        raise CompressionError("invalid XPRESS block")
    content = data[offset:offset + packed]
    return (content if packed == size else decompress_fast(content, size),
            offset + packed)


def expand_needs(data):
    """The content of one answer of RdcGetFileData ([MS-FRS2] 3.2.4.1.12)."""
    if not data:
        return b""
    if data[:4] != b"FRDC":
        raise CompressionError("FRDC signature missing")
    out, offset = [], 4
    try:
        while offset < len(data):
            count, = struct.unpack_from("<I", data, offset)
            offset += 4
            if count > 128:
                raise CompressionError("too many fragments")
            parts = [struct.unpack_from("<II", data, offset + 8 * i)
                     for i in range(count)]
            content, offset = _block(data, offset + 8 * count)
            for start, size in parts or [(0, len(content))]:
                if not size or start + size > len(content):
                    raise CompressionError("fragment outside of the block")
                out.append(content[start:start + size])
    except struct.error as e:
        raise CompressionError("answer too short") from e
    return b"".join(out)
