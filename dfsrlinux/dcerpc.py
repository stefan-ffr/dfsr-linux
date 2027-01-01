"""Minimal DCE/RPC over TCP with Kerberos packet privacy ([MS-RPCE], [C706]).

Why not Samba's Python client: its generic ClientConnection crashes with a NULL
pointer as soon as authentication is used (pyrpc.c passes an interface table
without "authservices", still so in Samba 4.22 and master), and it offers
neither pipes nor a server side, both of which DFS-R needs.

Limits so far: little-endian peers, NDR32, one outstanding call, requests that
fit into a single fragment.
"""

import socket
import struct
import threading
from uuid import UUID

from . import spnego

NDR32 = (UUID("8a885d04-1ceb-11c9-9fe8-08002b104860"), 2)
EPMAPPER = (UUID("e1af8308-5d1f-11c9-91a4-08002b14a0fa"), 3)
EPMAPPER_PORT = 135

REQUEST, RESPONSE, FAULT, BIND, BIND_ACK, BIND_NAK, AUTH3 = 0, 2, 3, 11, 12, 13, 16
FIRST, LAST, HEADER_SIGN, OBJECT = 0x01, 0x02, 0x04, 0x80

AUTH_SPNEGO, AUTH_KRB5 = 9, 16
AUTH_PRIVACY = 6
AUTH_CONTEXT = 1

MAX_FRAGMENT = 5840
MAX_RESPONSE = 64 * 1024 * 1024

FAULTS = {
    0x00000005: "access denied",
    0x000006F7: "bad stub data",
    0x1C010002: "operation number out of range",
    0x1C010003: "unknown interface",
    0x1C00001A: "context mismatch",
}


class RpcError(RuntimeError):
    pass


class RpcFault(RpcError):
    def __init__(self, status):
        super().__init__("RPC fault 0x%08x (%s)"
                         % (status, FAULTS.get(status, "unknown")))
        self.status = status


def pad(data, alignment):
    return data + b"\0" * (-len(data) % alignment)


def syntax(identifier):
    uuid, version = identifier
    return uuid.bytes_le + struct.pack("<I", version)


# --- PDU framing -------------------------------------------------------------

def build_pdu(kind, flags, call_id, body, auth_length=0):
    return struct.pack("<BBBB4sHHI", 5, 0, kind, flags, b"\x10\0\0\0",
                       16 + len(body), auth_length, call_id) + body


def _receive(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise RpcError("connection closed by peer")
        data += part
    return data


class Pdu:
    def __init__(self, raw):
        self.raw = raw
        (_, _, self.kind, self.flags, _, _, self.auth_length,
         self.call_id) = struct.unpack_from("<BBBB4sHHI", raw)
        if self.auth_length and self.auth_length + 24 > len(raw):
            raise RpcError("invalid authentication length")

    def field(self, form, offset):
        try:
            return struct.unpack_from(form, self.raw, offset)[0]
        except struct.error as e:
            raise RpcError("message from peer is too short") from e

    @property
    def token(self):
        return self.raw[len(self.raw) - self.auth_length:]

    @property
    def trailer(self):
        """(type, level, padding, context id) of the security trailer."""
        kind, level, padding, _, context = struct.unpack_from(
            "<BBBBI", self.raw, len(self.raw) - self.auth_length - 8)
        return kind, level, padding, context


def receive_pdu(sock):
    head = _receive(sock, 16)
    if head[0] != 5 or head[4] != 0x10:
        raise RpcError("peer does not speak little-endian DCE/RPC 5")
    size = struct.unpack_from("<H", head, 8)[0]
    if size < 16:
        raise RpcError("invalid fragment length")
    return Pdu(head + _receive(sock, size - 16))


# --- Kerberos ----------------------------------------------------------------

class KerberosSecurity:
    """GSSAPI context, usable for the client and the server role.

    Only a mutually authenticated context with confidentiality is accepted.
    """

    def __init__(self, context):
        self._ctx = self._stepper = context
        self.sign_header = False
        self.auth_type = AUTH_KRB5
        self.auth_context = AUTH_CONTEXT

    @classmethod
    def client(cls, principal, ccache):
        import gssapi
        flags = gssapi.RequirementFlag
        return cls(gssapi.SecurityContext(
            name=gssapi.Name(principal, gssapi.NameType.kerberos_principal),
            creds=gssapi.Credentials(usage="initiate", store={"ccache": ccache}),
            mech=gssapi.MechType.kerberos, usage="initiate",
            flags=(flags.dce_style | flags.mutual_authentication
                   | flags.confidentiality | flags.integrity
                   | flags.replay_detection | flags.out_of_sequence_detection)))

    @classmethod
    def server(cls, keytab, auth_type=AUTH_KRB5):
        import gssapi
        self = cls(gssapi.SecurityContext(
            creds=gssapi.Credentials(usage="accept", store={"keytab": keytab},
                                     mechs=[gssapi.MechType.kerberos]),
            usage="accept"))
        self.auth_type = auth_type
        if auth_type == AUTH_SPNEGO:
            self._stepper = spnego.Acceptor(self._ctx)
        return self

    def step(self, token=None):
        import gssapi
        try:
            return self._stepper.step(token) or b""
        except (gssapi.exceptions.GSSError, spnego.SpnegoError) as e:
            raise RpcError("Kerberos: %s" % e) from e

    def check_established(self):
        import gssapi
        flags = gssapi.RequirementFlag
        needed = flags.mutual_authentication | flags.confidentiality
        if not self._ctx.complete or self._ctx.actual_flags & needed != needed:
            raise RpcError("Kerberos: no mutually authenticated, "
                           "encrypted context")

    @property
    def complete(self):
        return self._ctx.complete

    @property
    def peer(self):
        return str(self._ctx.initiator_name)

    def _buffers(self, token, head, data, trailer):
        from gssapi.raw import IOV, IOVBufferType as T
        parts = [(T.sign_only, head), (T.data, data), (T.sign_only, trailer)]
        if not self.sign_header:
            parts = parts[1:2]
        return IOV(token, *parts, std_layout=False), len(parts) - 1 or 1

    def token_length(self, size):
        from gssapi.raw import IOVBufferType, wrap_iov_length
        iov, _ = self._buffers(IOVBufferType.header, b"\0" * 24, b"\0" * size,
                               b"\0" * 8)
        wrap_iov_length(self._ctx, iov, confidential=True, qop=None)
        return len(iov[0].value)

    def seal(self, head, data, trailer):
        """Return (encrypted data, token)."""
        from gssapi.raw import IOVBufferType, wrap_iov
        iov, index = self._buffers(IOVBufferType.header, head, data, trailer)
        if not wrap_iov(self._ctx, iov, confidential=True, qop=None):
            raise RpcError("Kerberos: data was not encrypted")
        return iov[index].value, iov[0].value

    def unseal(self, head, data, trailer, token):
        import gssapi
        from gssapi.raw import IOVBufferType, unwrap_iov
        iov, index = self._buffers((IOVBufferType.header, False, token), head,
                                   data, trailer)
        try:
            result = unwrap_iov(self._ctx, iov)
        except gssapi.exceptions.GSSError as e:
            raise RpcError("Kerberos: %s" % e) from e
        if not result.encrypted:
            raise RpcError("Kerberos: peer sent unencrypted data")
        return iov[index].value


def security_trailer(security, padding=0):
    return struct.pack("<BBBBI", security.auth_type, AUTH_PRIVACY, padding, 0,
                       security.auth_context)


def check_trailer(security, pdu):
    kind, level, padding, context = pdu.trailer
    if (kind, level, context) != (security.auth_type, AUTH_PRIVACY,
                                  security.auth_context):
        raise RpcError("peer changed the authentication type or level")
    return padding


def seal_pdu(security, kind, flags, call_id, fixed, stub):
    """Build a request or response; fixed is the part before the stub."""
    if security is None:
        return build_pdu(kind, flags, call_id, fixed + stub)
    data = pad(stub, 16)
    trailer = security_trailer(security, len(data) - len(stub))
    size = security.token_length(len(data))
    pdu = build_pdu(kind, flags, call_id, fixed + data + trailer + b"\0" * size,
                    size)
    head = pdu[:16 + len(fixed)]
    sealed, token = security.seal(head, data, trailer)
    if len(sealed) != len(data) or len(token) != size:
        raise RpcError("Kerberos: unexpected token size")
    return head + sealed + trailer + token


def open_pdu(security, pdu, offset):
    """Return the verified, decrypted stub starting at offset."""
    if security is None:
        return pdu.raw[offset:]
    end = len(pdu.raw) - pdu.auth_length - 8
    if not pdu.auth_length or end < offset:
        raise RpcError("peer sent an unprotected message")
    padding = check_trailer(security, pdu)
    data = security.unseal(pdu.raw[:offset], pdu.raw[offset:end],
                           pdu.raw[end:end + 8], pdu.token)
    if padding > len(data):
        raise RpcError("invalid padding length")
    return data[:len(data) - padding]


# --- client ------------------------------------------------------------------

class Connection:
    """One bound interface. security=None means no authentication at all and is
    meant for the endpoint mapper only."""

    def __init__(self, host, port, interface, security=None, object_uuid=None,
                 timeout=30):
        self._security = security
        self._object = object_uuid
        self._call_id = 1
        self._lock = threading.Lock()  # one request at a time
        self._max_send = MAX_FRAGMENT
        try:
            self._sock = socket.create_connection((host, port), timeout)
        except OSError as e:
            raise RpcError("%s port %d: %s" % (host, port, e)) from e
        self._timeout = timeout
        self._sock.settimeout(timeout)
        # Waiting for changes can take hours; notice a dead peer anyway.
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
        try:
            self._bind(interface)
        except BaseException:
            self.close()
            raise

    def close(self):
        self._sock.close()

    def set_timeout(self, seconds=0):
        """0 restores the initial value, None waits forever."""
        self._sock.settimeout(self._timeout if seconds == 0 else seconds)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    @property
    def sign_header(self):
        return bool(self._security and self._security.sign_header)

    def _exchange(self, data):
        try:
            self._sock.sendall(data)
            return self._next(self._call_id)
        except OSError as e:
            raise RpcError("connection: %s" % e) from e

    def _next(self, call_id):
        try:
            pdu = receive_pdu(self._sock)
        except OSError as e:
            raise RpcError("connection: %s" % e) from e
        if pdu.call_id != call_id:
            raise RpcError("response to a different call")
        return pdu

    def _bind(self, interface):
        body = (struct.pack("<HHIB3xHBx", MAX_FRAGMENT, MAX_FRAGMENT, 0, 1, 0, 1)
                + syntax(interface) + syntax(NDR32))
        flags, token = FIRST | LAST, b""
        if self._security:
            token = self._security.step()
            body = pad(body, 4) + security_trailer(self._security) + token
            flags |= HEADER_SIGN
        ack = self._exchange(build_pdu(BIND, flags, self._call_id, body,
                                       len(token)))
        if ack.kind == BIND_NAK:
            raise RpcError("bind rejected, reason %d" % ack.field("<H", 16))
        if ack.kind == FAULT:
            raise RpcFault(ack.field("<I", 24))
        if ack.kind != BIND_ACK:
            raise RpcError("unexpected answer to bind (type %d)" % ack.kind)
        self._max_send = min(self._max_send,
                             ack.field("<H", 18))
        # secondary address, aligned to 4, then the result list
        offset = 26 + ack.field("<H", 24)
        offset += -offset % 4
        result = ack.field("<H", offset + 4)
        reason = ack.field("<H", offset + 6)
        if result:
            raise RpcError("interface refused (result %d, reason %d)"
                           % (result, reason))
        if self._security:
            if not ack.auth_length:
                raise RpcError("peer did not authenticate")
            check_trailer(self._security, ack)
            token = self._security.step(ack.token)
            self._security.check_established()
            self._security.sign_header = bool(ack.flags & HEADER_SIGN)
            if token:
                body = b"\0" * 4 + security_trailer(self._security) + token
                self._sock.sendall(build_pdu(AUTH3, FIRST | LAST, self._call_id,
                                             body, len(token)))

    def request(self, opnum, stub):
        with self._lock:
            return self._request(opnum, stub)

    def _request(self, opnum, stub):
        self._call_id += 1
        flags = FIRST | LAST
        fixed = struct.pack("<IHH", len(stub), 0, opnum)
        if self._object:
            flags |= OBJECT
            fixed += self._object.bytes_le
        data = seal_pdu(self._security, REQUEST, flags, self._call_id, fixed,
                        stub)
        if len(data) > self._max_send:
            raise RpcError("request needs fragmentation, not implemented")
        pdu = self._exchange(data)
        result = b""
        while True:
            if pdu.kind == FAULT:
                raise RpcFault(pdu.field("<I", 24))
            if pdu.kind != RESPONSE:
                raise RpcError("unexpected PDU type %d" % pdu.kind)
            result += open_pdu(self._security, pdu, 24)
            if len(result) > MAX_RESPONSE:
                raise RpcError("response too large")
            if pdu.flags & LAST:
                return result
            pdu = self._next(self._call_id)


# --- endpoint mapper ---------------------------------------------------------

def build_tower(interface, port=0, address=b"\0" * 4):
    """[C706] appendix L: interface, NDR, connection-oriented RPC, TCP, IP."""
    def floor(left, right):
        return (struct.pack("<H", len(left)) + left
                + struct.pack("<H", len(right)) + right)

    def syntax_floor(identifier):
        uuid, version = identifier
        return floor(b"\x0d" + uuid.bytes_le + struct.pack("<H", version & 0xffff),
                     struct.pack("<H", version >> 16))

    return (struct.pack("<H", 5) + syntax_floor(interface) + syntax_floor(NDR32)
            + floor(b"\x0b", b"\0\0") + floor(b"\x07", struct.pack(">H", port))
            + floor(b"\x09", address))


def tower_port(tower):
    offset = 2
    for _ in range(struct.unpack_from("<H", tower)[0]):
        sides = []
        for _ in range(2):
            (size,) = struct.unpack_from("<H", tower, offset)
            sides.append(tower[offset + 2:offset + 2 + size])
            offset += 2 + size
        if sides[0] == b"\x07" and len(sides[1]) == 2:
            return struct.unpack(">H", sides[1])[0]
    return None


class NotRegistered(RpcError):
    """The endpoint mapper answered, but does not know the interface."""


def resolve_port(host, interface, object_uuid=None, timeout=30,
                 port=EPMAPPER_PORT):
    """ept_map: ask the endpoint mapper for the interface's TCP port."""
    tower = build_tower(interface)
    stub = (struct.pack("<I", 1) + (object_uuid or UUID(int=0)).bytes_le
            + struct.pack("<III", 2, len(tower), len(tower)) + pad(tower, 4)
            + b"\0" * 20 + struct.pack("<I", 4))
    with Connection(host, port, EPMAPPER, timeout=timeout) as conn:
        data = conn.request(3, stub)
    try:
        (status,) = struct.unpack_from("<I", data, len(data) - 4)
        (count,) = struct.unpack_from("<I", data, 20)
        if status == 0x16C9A0D6 or (status == 0 and count == 0):
            raise NotRegistered("DFS-R is not registered at the endpoint mapper of "
                                "%s (service not running?)" % host)
        if status:
            raise RpcError("endpoint mapper: status 0x%08x" % status)
        offset = 36 + 4 * count
        for _ in range(count):
            (size,) = struct.unpack_from("<I", data, offset + 4)
            found = tower_port(data[offset + 8:offset + 8 + size])
            if found:
                return found
            offset += 8 + size + (-size % 4)
    except struct.error as e:
        raise RpcError("endpoint mapper: malformed answer") from e
    raise RpcError("endpoint mapper: no TCP endpoint")
