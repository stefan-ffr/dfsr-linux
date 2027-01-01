"""DCE/RPC server side over TCP ([C706] chapter 12, [MS-RPCE]).

One thread reads each TCP connection. A handler gets Call objects and answers
them at once or later from any thread, which AsyncPoll needs.
"""

import ipaddress
import itertools
import logging
import socket
import struct
import threading
import time

from . import dcerpc
from .dcerpc import (AUTH3, BIND, BIND_ACK, BIND_NAK, FAULT, FIRST, HEADER_SIGN,
                     LAST, MAX_FRAGMENT, NDR32, OBJECT, REQUEST, RESPONSE)

ALTER_CONTEXT, ALTER_CONTEXT_RESP, CANCEL, ORPHANED = 14, 15, 18, 19
CONC_MPX = 0x10
ACCEPTED, REJECTED, NEGOTIATE_ACK = 0, 2, 3
FAULT_OP_RANGE, FAULT_UNKNOWN_IF, FAULT_CANCEL = 0x1C010002, 0x1C010003, 0x1C00000D
FAULT_ACCESS_DENIED, FAULT_BAD_STUB = 0x5, 0x6F7
# "Bind time feature negotiation" ([MS-RPCE] 3.3.1.5.3) hides in a syntax UUID.
FEATURES = bytes.fromhex("2c1cb76c12984045")
MAX_REQUEST = 4 * 1024 * 1024
MAX_PARTIAL = 16                # incomplete requests per connection
# Windows opens a connection for every call that runs at the same time, more than
# 32 while it catches up, and starts all over if one of them is refused.
MAX_CONNECTIONS = 1000
MAX_PER_PRINCIPAL = 300         # authenticated
MAX_ANONYMOUS = 200             # not authenticated (yet)
MAX_PER_ADDRESS = 100           # of these from one address
MAX_PER_NETWORK = 150           # of these from one IPv6 /64
IDLE_TIMEOUT = 24 * 3600        # waiting for changes can take long
LOGIN_TIMEOUT = 30              # whole life of an unauthenticated connection
SEND_TIMEOUT = 10

log = logging.getLogger("dfsr-rpc")
_groups = itertools.count(0x5000)

# Verification trailer ([MS-RPCE] 2.2.2.13): Windows repeats parts of the
# unprotected headers after the parameters of the first request.
VT_MAGIC = bytes.fromhex("8ae3137102f43671")
VT_BITMASK, VT_PCONTEXT, VT_HEADER2 = 1, 2, 3
VT_END, VT_MUST_PROCESS = 0x4000, 0x8000
VT_MAX = 8 + 8 + 44 + 20


def split_trailer(stub):
    """Return (parameters, {command: value} of the verification trailer)."""
    end = len(stub)
    for start in range(end & ~3, max(-1, end - VT_MAX - 1), -4):
        if stub[start:start + 8] != VT_MAGIC:
            continue
        commands, offset, last = {}, start + 8, False
        while not last and offset + 4 <= end:
            command, size = struct.unpack_from("<HH", stub, offset)
            commands[command & ~VT_END] = stub[offset + 4:offset + 4 + size]
            offset += 4 + size
            last = bool(command & VT_END)
        if last and offset == end:  # otherwise it is ordinary data
            return stub[:start], commands
    return stub, {}


class Call:
    """One request. Exactly one of reply() and fault() counts."""

    def __init__(self, connection, pdu, opnum, stub):
        self.opnum, self.stub = opnum, stub
        self._connection = connection
        self._call_id = pdu.call_id
        self._context = pdu.field("<H", 20)
        self._done = False
        self._lock = threading.Lock()

    @property
    def peer(self):
        """Kerberos principal of the client, None without authentication."""
        return self._connection.peer

    def _finish(self):
        with self._lock:
            done, self._done = self._done, True
            return not done

    def reply(self, data):
        """Return False if the client is gone."""
        if not self._finish():
            return False
        return self._connection.send_response(self._call_id, self._context, data)

    def fault(self, status):
        if not self._finish():
            return False
        return self._connection.send_fault(self._call_id, self._context, status)


class _Connection:
    def __init__(self, server, sock, address):
        self.address, self.network = address, _network(address)
        self.principal = None
        self._server, self._sock = server, sock
        # Same socket with its own timeout: nobody waits for a slow reader.
        self._out = sock.dup()
        self._out.settimeout(SEND_TIMEOUT)
        self._security = None
        self._ready = server.keytab is None
        self._send_lock = threading.Lock()
        self._contexts = set()
        self._partial = {}
        self._pending = {}
        self._max_send = MAX_FRAGMENT

    @property
    def peer(self):
        return self._security.peer if self._security and self._ready else None

    @property
    def authenticated(self):
        return self._security is not None and self._ready

    def close(self):
        self._out.close()

    def serve(self):
        while True:
            pdu = dcerpc.receive_pdu(self._sock)
            if pdu.kind in (BIND, ALTER_CONTEXT):
                self._bind(pdu)
            elif pdu.kind == AUTH3:
                self._authenticate(pdu)
            elif pdu.kind == REQUEST:
                self._request(pdu)
            elif pdu.kind in (CANCEL, ORPHANED):
                self._partial.pop(pdu.call_id, None)
                call = self._pending.pop(pdu.call_id, None)
                if call and pdu.kind == CANCEL:
                    call.fault(FAULT_CANCEL)
            else:
                raise dcerpc.RpcError("unexpected PDU type %d" % pdu.kind)

    def _send(self, data):
        try:
            self._out.sendall(data)
            return True
        except OSError:
            # After an incomplete PDU the connection is of no use.
            _shutdown(self._sock)
            return False

    # --- bind and authentication ---

    def _results(self, pdu):
        """Answer to every offered presentation context."""
        results = []
        offset = 28
        for _ in range(pdu.field("<B", 24)):
            context, count = pdu.field("<H", offset), pdu.field("<B", offset + 2)
            abstract = pdu.raw[offset + 4:offset + 24]
            offset += 24
            transfers = [pdu.raw[offset + 20 * i:offset + 20 * i + 20]
                         for i in range(count)]
            offset += 20 * count
            if abstract != dcerpc.syntax(self._server.interface):
                results.append((REJECTED, 1, b"\0" * 20))
            elif dcerpc.syntax(NDR32) in transfers:
                self._contexts.add(context)
                results.append((ACCEPTED, 0, dcerpc.syntax(NDR32)))
            elif any(t[:8] == FEATURES for t in transfers):
                results.append((NEGOTIATE_ACK, 0, b"\0" * 20))
            else:
                results.append((REJECTED, 2, b"\0" * 20))
        return results

    def _bind(self, pdu):
        results = self._results(pdu)
        if pdu.kind == BIND:
            self._max_send = max(1432, min(MAX_FRAGMENT, pdu.field("<H", 18)))
        address = self._server.own_address if pdu.kind == BIND else b""
        body = struct.pack("<HHIH", MAX_FRAGMENT, MAX_FRAGMENT,
                           pdu.field("<I", 20) or next(_groups) & 0x7FFFFFFF,
                           len(address)) + address
        body = dcerpc.pad(body, 4) + struct.pack("<B3x", len(results))
        for result, reason, transfer in results:
            body += struct.pack("<HH", result, reason) + transfer
        flags, token = FIRST | LAST | pdu.flags & CONC_MPX, b""
        if self._server.keytab and not self._ready:
            token = self._step(pdu)
            if token is None:
                self._send(dcerpc.build_pdu(BIND_NAK, FIRST | LAST, pdu.call_id,
                                            struct.pack("<HBBB", 8, 1, 5, 0)))
                raise dcerpc.RpcError("client did not authenticate")
            flags |= pdu.flags & HEADER_SIGN
            if token:
                body += dcerpc.security_trailer(self._security) + token
        kind = BIND_ACK if pdu.kind == BIND else ALTER_CONTEXT_RESP
        self._send(dcerpc.build_pdu(kind, flags, pdu.call_id, body, len(token)))

    def _step(self, pdu):
        """Process a token. Return the answer, or None without a token."""
        if not pdu.auth_length:
            return None
        kind, level, _, context = pdu.trailer
        if self._security is None:
            if (kind not in (dcerpc.AUTH_KRB5, dcerpc.AUTH_SPNEGO)
                    or level != dcerpc.AUTH_PRIVACY):
                log.warning("refused authentication type %d, level %d",
                            kind, level)
                return None
            self._security = dcerpc.KerberosSecurity.server(self._server.keytab,
                                                            kind)
            self._security.auth_context = context
            self._security.sign_header = bool(pdu.flags & HEADER_SIGN)
        dcerpc.check_trailer(self._security, pdu)
        token = self._security.step(pdu.token)
        if self._security.complete:
            self._security.check_established()
            if not self._server.admit_principal(self, self._security.peer):
                raise dcerpc.RpcError("refused %s" % self._security.peer)
            self._ready = True
            log.info("authenticated %s", self.peer)
        return token

    def _authenticate(self, pdu):
        if self._ready or self._security is None or not pdu.auth_length:
            raise dcerpc.RpcError("unexpected authentication")
        self._step(pdu)
        if not self._ready:
            raise dcerpc.RpcError("authentication is not complete")

    # --- requests ---

    def _request(self, pdu):
        context, opnum = pdu.field("<H", 20), pdu.field("<H", 22)
        if not self._ready:
            self.send_fault(pdu.call_id, context, FAULT_ACCESS_DENIED)
            raise dcerpc.RpcError("request without authentication")
        stub = dcerpc.open_pdu(self._security, pdu,
                               40 if pdu.flags & OBJECT else 24)
        if pdu.flags & FIRST:
            self._partial[pdu.call_id] = bytearray()
            if len(self._partial) > MAX_PARTIAL:
                raise dcerpc.RpcError("too many incomplete requests")
        if pdu.call_id not in self._partial:
            raise dcerpc.RpcError("fragment without a beginning")
        self._partial[pdu.call_id] += stub
        if sum(map(len, self._partial.values())) > MAX_REQUEST:
            raise dcerpc.RpcError("request too large")
        if not pdu.flags & LAST:
            return
        stub, trailer = split_trailer(bytes(self._partial.pop(pdu.call_id)))
        call = Call(self, pdu, opnum, stub)
        if context not in self._contexts:
            call.fault(FAULT_UNKNOWN_IF)
            return
        if not self._verify(pdu, trailer):
            log.warning("verification trailer does not match the request")
            call.fault(FAULT_ACCESS_DENIED)
            return
        self._pending[pdu.call_id] = call
        try:
            self._server.handler.handle(call)
        except dcerpc.RpcFault as e:
            call.fault(e.status)
        except ValueError as e:
            log.warning("invalid request %d: %s", opnum, e)
            call.fault(FAULT_BAD_STUB)

    def _verify(self, pdu, trailer):
        for command, value in trailer.items():
            kind = command & ~VT_MUST_PROCESS
            if kind == VT_BITMASK:
                # bit 0: the client supports header signing
                valid = len(value) == 4 and not (
                    value[0] & 1 and self._security
                    and not self._security.sign_header)
            elif kind == VT_PCONTEXT:
                valid = value == (dcerpc.syntax(self._server.interface)
                                  + dcerpc.syntax(NDR32))
            elif kind == VT_HEADER2:
                valid = (len(value) == 16 and value[0] == REQUEST
                         and value[4:8] == pdu.raw[4:8]
                         and value[8:12] == pdu.raw[12:16]
                         and value[12:16] == pdu.raw[20:24])
            else:
                valid = not command & VT_MUST_PROCESS
            if not valid:
                return False
        return True

    def send_response(self, call_id, context, data):
        self._pending.pop(call_id, None)
        # header, trailer and the largest Kerberos token leave this much room
        size = max(16, (min(self._max_send, self._server.fragment) - 132) & ~15)
        with self._send_lock:
            for start in range(0, len(data) or 1, size):
                part = data[start:start + size]
                flags = ((start == 0) * FIRST
                         | (start + size >= len(data)) * LAST)
                if not self._send(dcerpc.seal_pdu(
                        self._security, RESPONSE, flags, call_id,
                        struct.pack("<IHBx", len(data) - start, context, 0),
                        part)):
                    return False
        return True

    def send_fault(self, call_id, context, status):
        self._pending.pop(call_id, None)
        with self._send_lock:
            return self._send(dcerpc.build_pdu(
                FAULT, FIRST | LAST, call_id,
                struct.pack("<IHBxII", 0, context, 0, status, 0)))


def _network(address):
    """The IPv6 /64 and its scope, in which one host can use any number of
    addresses. None for IPv4."""
    address, _, scope = address.partition("%")
    address = ipaddress.ip_address(address)
    if address.version == 4 or address.ipv4_mapped:
        return None
    return ipaddress.ip_network((address, 64), strict=False), scope


def _shutdown(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass  # already closed


class Server:
    """Listens on one port for one interface. keytab=None means that clients
    are not authenticated, which is meant for the endpoint mapper only.
    allowed(principal) decides who may stay connected, default: everybody."""

    def __init__(self, interface, handler, address="::", port=0, keytab=None,
                 fragment=MAX_FRAGMENT, allowed=None):
        self._allowed = allowed
        self.interface, self.handler = interface, handler
        self.keytab, self.fragment = keytab, fragment
        self._closed = False
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        self._sock = socket.create_server(
            (address, port), family=family,
            dualstack_ipv6=address == "::" and socket.has_dualstack_ipv6())
        self.port = self._sock.getsockname()[1]
        self.own_address = b"%d\0" % self.port
        self._lock = threading.Lock()
        self._connections = set()
        threading.Thread(target=self._accept, daemon=True).start()

    def close(self):
        self._closed = True
        self._sock.shutdown(socket.SHUT_RDWR)  # wakes accept()
        self._sock.close()

    def _accept(self):
        while True:
            try:
                sock, address = self._sock.accept()
            except OSError as e:
                if self._closed:
                    return
                log.warning("cannot accept connections: %s", e)
                time.sleep(1)  # for example too many open files
                continue
            connection = None
            try:
                connection = _Connection(self, sock, address[0])
                if self._admit(connection):
                    threading.Thread(target=self._serve, daemon=True,
                                     args=(sock, connection)).start()
                    continue
                log.warning("too many connections, refused %s", address[0])
            except (OSError, RuntimeError) as e:
                log.warning("%s: %s", address[0], e)
            self._drop(sock, connection)

    def _admit(self, new):
        with self._lock:
            anonymous = [c for c in self._connections if not c.authenticated]
            if (len(self._connections) >= MAX_CONNECTIONS
                    or len(anonymous) >= MAX_ANONYMOUS
                    or sum(c.address == new.address
                           for c in anonymous) >= MAX_PER_ADDRESS
                    or new.network and sum(c.network == new.network
                                           for c in anonymous)
                    >= MAX_PER_NETWORK):
                return False
            self._connections.add(new)
            return True

    def admit_principal(self, connection, principal):
        """Called when the client has proven who it is."""
        principal = principal.lower()  # AD ignores case
        if self._allowed and not self._allowed(principal):
            return False
        with self._lock:
            connection.principal = principal
            return sum(c.principal == principal
                       for c in self._connections) <= MAX_PER_PRINCIPAL

    def _drop(self, sock, connection):
        with self._lock:
            self._connections.discard(connection)
        if connection:
            connection.close()
        sock.close()

    def _serve(self, sock, connection):
        def expire():
            if not connection.authenticated:
                _shutdown(sock)

        timer = threading.Timer(LOGIN_TIMEOUT, expire)
        timer.daemon = True
        try:
            sock.settimeout(IDLE_TIMEOUT)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 60)
            timer.start()
            connection.serve()
        except (dcerpc.RpcError, OSError) as e:
            log.info("%s: %s", connection.address, e)
        except Exception:
            log.exception("%s: connection dropped", connection.address)
        finally:
            timer.cancel()
            self._drop(sock, connection)


class EndpointMapper:
    """Handler that answers ept_map for the given {interface: port}."""

    def __init__(self, ports):
        self._ports = ports

    def handle(self, call):
        if call.opnum != 3:
            raise dcerpc.RpcFault(FAULT_OP_RANGE)
        try:
            data = call.stub
            offset = 4 + 16 * bool(struct.unpack_from("<I", data)[0])
            if not struct.unpack_from("<I", data, offset)[0]:
                raise ValueError("no tower")
            size = struct.unpack_from("<I", data, offset + 8)[0]
            tower = data[offset + 12:offset + 12 + size]
            offset += 12 + size + (-size % 4)
            maximum = struct.unpack_from("<I", data, offset + 20)[0]
        except struct.error as e:
            raise ValueError("ept_map: request too short") from e
        found = b""
        for interface, port in self._ports.items():
            # floor 1 is the interface with its major version
            if tower[2:25] == dcerpc.build_tower(interface)[2:25]:
                found = dcerpc.build_tower(interface, port)
        if not found or not maximum:
            call.reply(b"\0" * 24 + struct.pack("<IIII", maximum, 0, 0,
                                                0x16C9A0D6))
            return
        call.reply(b"\0" * 20 + struct.pack("<IIIII", 1, maximum, 0, 1, 3)
                   + struct.pack("<II", len(found), len(found))
                   + dcerpc.pad(found, 4) + struct.pack("<I", 0))
