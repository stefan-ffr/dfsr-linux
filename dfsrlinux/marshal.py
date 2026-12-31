"""The marshaled file format of DFS-R ([MS-FRS2] 3.2.4.1.14.1) with the
[MS-BKUP] backup stream inside it.

parse() reads the stream piece by piece and reports to a sink object:
    metadata(Metadata), compression(format), reparse(bytes), security(bytes),
    stream(name, attributes, size), sparse(offset), data(bytes)
name is None for the file's main content.
"""

import collections
import hashlib
import struct

META_DATA, COMPRESSION, REPARSE, FLAT, SECURITY = 1, 2, 3, 4, 6
END_OF_STREAM = 1
MAX_HEADER_BLOCK = 1024 * 1024

BACKUP_DATA, BACKUP_EA, BACKUP_ALTERNATE_DATA, BACKUP_OBJECT_ID = 1, 2, 4, 7
BACKUP_SPARSE_BLOCK = 9

Metadata = collections.namedtuple(
    "Metadata", "created accessed written changed attributes sd_control size")


class MarshalError(ValueError):
    pass


class _Source:
    def __init__(self, chunks):
        self._chunks = iter(chunks)
        self._buffer = b""

    def some(self, limit):
        """Up to limit bytes, b'' at the end."""
        while not self._buffer:
            try:
                self._buffer = next(self._chunks)
            except StopIteration:
                return b""
        result, self._buffer = self._buffer[:limit], self._buffer[limit:]
        return result

    def exactly(self, count, at_end=False):
        parts = []
        missing = count
        while missing:
            part = self.some(missing)
            if not part:
                if at_end and missing == count:
                    return b""
                raise MarshalError("file data ends too early")
            parts.append(part)
            missing -= len(part)
        return b"".join(parts)


def _metadata(data):
    if len(data) != 72:
        raise MarshalError("metadata has %d bytes" % len(data))
    version, *times, attributes, control, size = struct.unpack(
        "<I4x4QI4xH6xQ8x", data)
    if version != 3:
        raise MarshalError("unknown marshaler version %d" % version)
    return Metadata(*times, attributes, control, size)


def parse(chunks, sink):
    """Return the SHA-1 hash as DFS-R defines it for this file."""
    source = _Source(chunks)
    digest = hashlib.sha1()
    collected = b""
    while True:
        header = source.exactly(12, at_end=True)
        if not header:
            break  # directories and reparse points may have no flat data
        kind, size, flags = struct.unpack("<III", header)
        if kind == FLAT:
            if size:
                raise MarshalError("flat data with a block size")
            _backup(source, sink, digest)
            break
        if size > MAX_HEADER_BLOCK or len(collected) > MAX_HEADER_BLOCK:
            raise MarshalError("header block too large")
        block = source.exactly(size)
        if kind == SECURITY:
            digest.update(block)
        collected += block
        if not flags & END_OF_STREAM:
            continue
        if kind == META_DATA:
            sink.metadata(_metadata(collected))
        elif kind == COMPRESSION:
            sink.compression(collected)
        elif kind == REPARSE:
            sink.reparse(collected)
        elif kind == SECURITY:
            sink.security(collected)
        else:
            raise MarshalError("unknown stream type %d" % kind)
        collected = b""
    if collected:
        raise MarshalError("file data ends too early")
    return digest.digest()


def _backup(source, sink, digest):
    def read(count, at_end=False):
        data = source.exactly(count, at_end)
        digest.update(data)
        return data

    while True:
        header = read(20, at_end=True)
        if not header:
            return
        kind, attributes, size, name_size = struct.unpack("<IIQI", header)
        if name_size > 65536 or name_size % 2:
            raise MarshalError("invalid stream name")
        name = read(name_size).decode("utf-16-le", "surrogatepass")
        if kind == BACKUP_SPARSE_BLOCK:
            if size < 8:
                raise MarshalError("invalid sparse block")
            sink.sparse(struct.unpack("<Q", read(8))[0])
            size -= 8
        elif kind == BACKUP_DATA:
            sink.stream(None, attributes, size)
        elif kind == BACKUP_ALTERNATE_DATA:
            sink.stream(name, attributes, size)
        elif kind not in (BACKUP_EA, BACKUP_OBJECT_ID):
            raise MarshalError("unknown backup stream %d" % kind)
        wanted = kind not in (BACKUP_EA, BACKUP_OBJECT_ID)
        while size:
            data = source.some(min(size, 1 << 20))
            if not data:
                raise MarshalError("file data ends too early")
            digest.update(data)
            if wanted:
                sink.data(data)
            size -= len(data)


def build(meta, descriptor, streams, digest):
    """Generator, the reverse of parse(); updates the SHA-1 object digest.

    streams: iterable of (name, size, chunks), name None for the main content.
    """
    data = struct.pack("<I4x4QI4xH6xQ8x", 3, meta.created, meta.accessed,
                       meta.written, meta.changed, meta.attributes,
                       meta.sd_control, meta.size)
    yield struct.pack("<III", META_DATA, len(data), END_OF_STREAM) + data
    if descriptor:
        digest.update(descriptor)
        yield (struct.pack("<III", SECURITY, len(descriptor), END_OF_STREAM)
               + descriptor)
    started = False
    for name, size, chunks in streams:
        if not started:
            yield struct.pack("<III", FLAT, 0, 0)
            started = True
        raw = (name or "").encode("utf-16-le", "surrogatepass")
        head = struct.pack("<IIQI", BACKUP_DATA if name is None
                           else BACKUP_ALTERNATE_DATA, 0, size, len(raw)) + raw
        digest.update(head)
        yield head
        for chunk in chunks:
            size -= len(chunk)
            digest.update(chunk)
            yield chunk
        if size:
            raise MarshalError("file changed while it was read")
