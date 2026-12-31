"""Builders for DFS metadata and an in-memory RPC server."""

import socket
import struct
import threading
import uuid

from dfsrlinux import dcerpc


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
