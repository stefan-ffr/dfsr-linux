"""Builders for DFS metadata and an in-memory RPC server."""

import hashlib
import socket
import struct
import threading
import uuid

from dfsrlinux import dcerpc, frstrans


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


class RpcServer:
    """Small DCE/RPC server. With a keytab it requires Kerberos privacy."""

    def __init__(self, interface, handler, address="127.0.0.1", port=0,
                 keytab=None, fragment=4000):
        self.interface, self.handler = interface, handler
        self.keytab, self.fragment = keytab, fragment
        self.peers = []
        self.sock = socket.create_server((address, port))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self.sock.shutdown(socket.SHUT_RDWR)  # wakes accept()
        self.sock.close()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                try:
                    self._serve(conn)
                except (dcerpc.RpcError, OSError):
                    pass  # client is gone or was refused

    def _serve(self, conn):
        security = None
        while True:
            pdu = dcerpc.receive_pdu(conn)
            if pdu.kind == dcerpc.BIND:
                security = self._bind(conn, pdu)
            elif pdu.kind == dcerpc.AUTH3:
                security.step(pdu.token)
                security.check_established()
                self.peers.append(security.peer)
            else:
                self._request(conn, pdu, security)

    def _bind(self, conn, pdu):
        ok = pdu.raw[32:52] == dcerpc.syntax(self.interface)
        body = (struct.pack("<HHIH2xB3x", 5840, 5840, 1, 0, 1)
                + struct.pack("<HH", 0 if ok else 2, 0 if ok else 1)
                + dcerpc.syntax(dcerpc.NDR32))
        security, token, flags = None, b"", 3
        if self.keytab:
            dcerpc.check_trailer(pdu)
            security = dcerpc.KerberosSecurity.server(self.keytab)
            token = security.step(pdu.token)
            security.sign_header = bool(pdu.flags & dcerpc.HEADER_SIGN)
            flags |= pdu.flags & dcerpc.HEADER_SIGN
            body += dcerpc.security_trailer() + token
        conn.sendall(dcerpc.build_pdu(dcerpc.BIND_ACK, flags, pdu.call_id, body,
                                      len(token)))
        return security

    def _request(self, conn, pdu, security):
        opnum = struct.unpack_from("<H", pdu.raw, 22)[0]
        stub = dcerpc.open_pdu(security, pdu,
                               40 if pdu.flags & dcerpc.OBJECT else 24)
        try:
            data = self.handler.request(opnum, stub)
        except dcerpc.RpcFault as e:
            conn.sendall(dcerpc.build_pdu(
                dcerpc.FAULT, 3, pdu.call_id,
                struct.pack("<IHBxII", 0, 0, 0, e.status, 0)))
            return
        parts = [data[i:i + self.fragment]
                 for i in range(0, len(data), self.fragment)] or [b""]
        for i, part in enumerate(parts):
            flags = (i == 0) | (i == len(parts) - 1) << 1
            conn.sendall(dcerpc.seal_pdu(
                security, dcerpc.RESPONSE, flags, pdu.call_id,
                struct.pack("<IHBx", len(data), 0, 0), part))


class EndpointMapper:
    def __init__(self, interface, port):
        self.interface, self.port = interface, port

    def request(self, opnum, data):
        assert opnum == 3
        size = struct.unpack_from("<I", data, 28)[0]
        if data[32:32 + size] != dcerpc.build_tower(self.interface):
            return b"\0" * 24 + struct.pack("<IIII", 4, 0, 0, 0x16C9A0D6)
        tower = dcerpc.build_tower(self.interface, self.port)
        return (b"\0" * 20 + struct.pack("<IIIII", 1, 4, 0, 1, 3)
                + struct.pack("<II", len(tower), len(tower))
                + dcerpc.pad(tower, 4) + struct.pack("<I", 0))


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
