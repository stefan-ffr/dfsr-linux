"""Builders for DFS metadata and an in-memory RPC server."""

import hashlib
import struct
import uuid

from dfsrlinux import frstrans, rpcserver


def ustr(text):
    raw = text.encode("utf-16-le")
    return struct.pack("<H", len(raw)) + raw


def sized(data):
    return struct.pack("<I", len(data)) + data


def pkt_target(server, share, state=2, stamp=0x01D0000000000000):
    return sized(struct.pack("<QII", stamp, state, 2) + ustr(server) + ustr(share))


def pkt_element(prefix, targets, kind=1, state=1):
    guid = uuid.uuid5(uuid.NAMESPACE_DNS, prefix)
    name = "\\domainroot" + ("" if kind & 0x80 else "\\%s" % guid)
    target_list = struct.pack("<I", len(targets)) + b"".join(targets)
    blob = (guid.bytes_le + ustr(prefix) + ustr(prefix)
            + struct.pack("<II", kind, state) + ustr("a comment")
            + struct.pack("<QQQI", 1, 2, 3, 3)
            + sized(target_list) + sized(b"\0" * 4) + struct.pack("<I", 300))
    return ustr(name) + sized(blob)


def pkt(*elements):
    site = ustr("\\siteroot") + sized(b"\1" * 20)
    return struct.pack("<II", 0, len(elements) + 1) + b"".join(elements) + site


def target_xml(*targets, encoding="utf-16"):
    """targets: (path, state, priorityClass, rank)"""
    body = "".join(
        '<target state="%s" priorityClass="%s" priorityRank="%d">%s</target>'
        % (state, cls, rank, path) for path, state, cls, rank in targets)
    return ('<?xml version="1.0" encoding="%s"?>'
            '<targets majorVersion="2" minorVersion="0" targetCount="%d" '
            'totalStringLengthInBytes="2" '
            'xmlns="http://schemas.microsoft.com/dfs/2007/03">%s</targets>'
            % (encoding, len(targets), body)).encode(encoding)


class FrsServer:
    """Implements the documented checks for one connection and folder."""

    def __init__(self, group, connection, folder, version=0x00050004):
        self.group, self.connection, self.folder = group, connection, folder
        self.version = version
        self.established = False

    def request(self, opnum, data):
        ids = [uuid.UUID(bytes_le=data[i:i + 16]) for i in (0, 16)]
        if opnum == 0:
            assert len(data) == 32
            return struct.pack(
                "<I", 0 if ids == [self.group, self.connection] else 0x2342)
        if opnum == 1:
            assert len(data) == 40
            version, flags = struct.unpack("<II", data[32:])
            assert flags == 0
            if ids != [self.group, self.connection]:
                return struct.pack("<III", 0, 0, 0x2342)
            if version >> 16 != self.version >> 16:
                return struct.pack("<III", 0, 0, 0x235A)
            self.established = True
            return struct.pack("<III", self.version, 1, 0)
        if opnum == 2:
            assert len(data) == 32
            ok = self.established and ids == [self.connection, self.folder]
            return struct.pack("<I", 0 if ok else 0x2342)
        raise AssertionError("unexpected opnum %d" % opnum)


class RpcServer(rpcserver.Server):
    """The real server with a handler that has request(opnum, data)."""

    def __init__(self, interface, handler, address="127.0.0.1", port=0,
                 keytab=None, fragment=4000):
        self.peers, self._last = [], None
        self._request = handler.request
        super().__init__(interface, self, address, port, keytab, fragment)

    def handle(self, call):
        if call._connection is not self._last:
            self._last = call._connection
            self.peers.append(call.peer)
        call.reply(self._request(call.opnum, call.stub))


def marshaled(meta_size=0, content=None, attributes=0x20, security=b"",
              streams=(), created=130000000000000000):
    """Return (marshaled file, SHA-1 as DFS-R computes it)."""
    meta = struct.pack("<I4x4QI4xH6xQ8x", 3, *[created] * 4, attributes, 0x8004,
                       meta_size or len(content or b""))
    flat = b""
    if content is not None:
        flat += struct.pack("<IIQI", 1, 0, len(content), 0) + content
    for name, data in streams:
        raw = name.encode("utf-16-le")
        flat += struct.pack("<IIQI", 4, 0, len(data), len(raw)) + raw + data
    out = struct.pack("<III", 1, len(meta), 1) + meta
    if security:
        out += struct.pack("<III", 6, len(security), 1) + security
    if flat:
        out += struct.pack("<III", 4, 0, 0) + flat
    return out, hashlib.sha1(security + flat).digest()


def frsx(data):
    out = b"FRSX"
    for i in range(0, len(data), 8192):
        part = data[i:i + 8192]
        out += b"XBLO" + struct.pack("<II", len(part), len(part)) + part
    return out


class Volume:
    """A replicated folder on a simulated Windows partner."""

    def __init__(self, folder):
        self.folder, self.db, self.version = folder, uuid.uuid4(), 9
        self.files, self.content, self.downloads = {}, {}, 0
        self.root = (folder, 1)
        self._put(self.root, self.root, "root", 0x10, None)

    def _put(self, uid, parent, name, attributes, content, present=1, **kw):
        self.version += 1
        data, digest = marshaled(content=content, attributes=attributes, **kw)
        self.content[uid] = frsx(data)
        self.files[uid] = frstrans.Update(
            present, 0, attributes, 0, self.version, 130000000000000000,
            self.folder, digest, b"\0" * 16, *uid, self.db, self.version,
            *parent, name, 0)
        return uid

    def add(self, name, content=None, parent=None, **kw):
        """content None creates a directory."""
        uid = (self.db, self.version + 1)
        attributes = kw.pop("attributes", 0x10 if content is None else 0x20)
        return self._put(uid, parent or self.root, name, attributes, content, **kw)

    def change(self, uid, **fields):
        self.version += 1
        self.files[uid] = self.files[uid]._replace(
            clock=self.version, gvsn_version=self.version, **fields)

    def write(self, uid, content):
        old = self.files[uid]
        self._put(uid, old.parent, old.name, old.attributes, content)

    def delete(self, uid):
        self.change(uid, present=0)

    def version_vector(self, connection, folder):
        return self.version, [frstrans.Interval(self.db, 9, self.version)]

    def updates(self, connection, folder, vector):
        for u in sorted(self.files.values(),
                        key=lambda u: (u.present, u.gvsn_version)):
            if any(low < u.gvsn_version <= high for _, low, high in vector):
                yield u

    def download(self, connection, update):
        self.downloads += 1
        current = self.files[update.uid]

        def chunks():
            data = self.content[update.uid]
            for i in range(0, len(data), 1000):
                yield data[i:i + 1000]
        return current, chunks()
