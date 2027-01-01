"""RPC over named pipes, next to Samba.

smbd hands each connection to a pipe over to a Unix socket, together with what
it knows about the client: Samba's "named pipe auth" protocol, which is internal
and not documented. Here only its level 8 (Samba 4.22) is understood, and
anything unexpected ends the connection.
"""

import logging
import os
import socket
import stat
import struct
import threading
from collections import namedtuple

from . import dcerpc, ndr, rpcserver

ADMINISTRATORS = "S-1-5-32-544"
MAGIC, LEVEL = b"NPAM", 8
MAX_HELLO = 1 << 20
IDLE_TIMEOUT = 600
MESSAGE_MODE, DEVICE_STATE, ALLOCATION = 2, 0x5FF, 4096

log = logging.getLogger("dfs-pipe")
Identity = namedtuple("Identity", "account sids")


def _skip_string(reader):
    """[string, charset(UTF8)] char *"""
    size, offset, count = reader.u32(), reader.u32(), reader.u32()
    if offset or count > size or count > 4096:
        raise ndr.NdrError("invalid array bounds")
    reader.bytes(count)


def parse_hello(data):
    """The Identity of the client. smbd has authenticated it."""
    from samba.dcerpc import auth
    from samba.ndr import ndr_unpack

    reader = ndr.Reader(data)
    if reader.bytes(4) != MAGIC:
        raise ndr.NdrError("not from smbd")
    levels = reader.u32(), reader.u32()
    if levels != (LEVEL, LEVEL):
        raise ndr.NdrError("this version of Samba is not supported (level %d)"
                           % levels[0])
    reader.u32()  # transport
    strings = 0
    for _ in ("client", "server"):
        strings += bool(reader.u32()) + bool(reader.u32())  # name, address
        reader.u16()  # port
        reader.align(4)
    if not reader.u32():
        raise ndr.NdrError("no information about the user")
    for _ in range(strings):
        reader.align(4)
        _skip_string(reader)
    reader.align(4)
    info = ndr_unpack(auth.session_info_transport, reader.rest()).session_info
    return Identity("%s\\%s" % (info.info.domain_name, info.info.account_name),
                    frozenset(str(s) for s in info.security_token.sids))


def receive_hello(sock):
    """The first message in either direction, without its length."""
    size = struct.unpack(">I", _exactly(sock, 4))[0]
    if size > MAX_HELLO:
        raise ndr.NdrError("message too long")
    return _exactly(sock, size)


def answer(status=0):
    body = MAGIC + struct.pack("<IIHHIQI", LEVEL, LEVEL, MESSAGE_MODE,
                               DEVICE_STATE, 0, ALLOCATION, status)
    return struct.pack(">I", len(body)) + body


class Messages:
    """A socket on which every message begins with its length."""

    def __init__(self, sock):
        self._sock = sock
        self._left = b""

    def recv(self, size):
        if not self._left:
            head = _exactly(self._sock, 2)
            self._left = _exactly(self._sock, struct.unpack("<H", head)[0])
        part, self._left = self._left[:size], self._left[size:]
        return part

    def sendall(self, data):
        self._sock.sendall(struct.pack("<H", len(data)) + data)

    def dup(self):
        return Messages(self._sock.dup())

    def settimeout(self, seconds):
        self._sock.settimeout(seconds)

    def shutdown(self, how):
        self._sock.shutdown(how)

    def close(self):
        self._sock.close()


def _exactly(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError("connection closed by smbd")
        data += part
    return data


class _Connection(rpcserver._Connection):
    def __init__(self, server, sock, identity):
        super().__init__(server, sock, "::1")
        self._identity = identity

    @property
    def peer(self):
        return self._identity


class PipeServer:
    """Serves one interface on the pipe of this name. handler gets Calls whose
    peer is an Identity."""

    keytab = None  # the client is known already
    fragment = dcerpc.MAX_FRAGMENT
    connections = 64  # at the same time

    def __init__(self, path, interface, handler):
        self.interface, self.handler = interface, handler
        self.own_address = b"\\PIPE\\%s\0" % os.path.basename(path).encode()
        self._path, self._closed = path, False
        self._free = threading.BoundedSemaphore(self.connections)
        try:
            if stat.S_ISSOCK(os.lstat(path).st_mode):
                os.unlink(path)  # left over
        except FileNotFoundError:
            pass
        self._sock = socket.socket(socket.AF_UNIX)
        old = os.umask(0o177)
        try:
            self._sock.bind(path)
        finally:
            os.umask(old)
        self._sock.listen(16)
        self._inode = os.stat(path).st_ino
        threading.Thread(target=self._accept, daemon=True).start()

    def in_place(self):
        """False if somebody, like Samba, has replaced the socket."""
        try:
            return os.stat(self._path).st_ino == self._inode
        except FileNotFoundError:
            return False

    def close(self):
        self._closed = True
        self._sock.shutdown(socket.SHUT_RDWR)
        self._sock.close()

    def _accept(self):
        while not self._closed:
            try:
                sock, _ = self._sock.accept()
            except OSError as e:
                if not self._closed:
                    log.error("%s: %s", self._path, e)
                return
            if self._free.acquire(blocking=False):
                threading.Thread(target=self._serve, args=(sock,),
                                 daemon=True).start()
            else:
                log.warning("too many connections")
                sock.close()

    def _serve(self, sock):
        try:
            sock.settimeout(IDLE_TIMEOUT)
            self._talk(sock)
        except ConnectionError:
            pass  # the client is done
        except (OSError, RuntimeError, ValueError, struct.error) as e:
            log.warning("%s: %s", self._path, e)
        finally:
            sock.close()
            self._free.release()

    def _talk(self, sock):
        identity = parse_hello(receive_hello(sock))
        sock.sendall(answer())
        connection = _Connection(self, Messages(sock), identity)
        try:
            connection.serve()
        finally:
            connection.close()
