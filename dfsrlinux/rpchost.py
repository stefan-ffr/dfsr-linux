"""Runs Samba's RPC servers and corrects what they say about drive shares.

The Windows tools for DFS-R accept a path like D:\\Data on a server only if it
has the administrative share D$: of the type "special", for the path D:\\.
Samba reports such a share as an ordinary one for C:\\srv\\dfsr. And DFS
Management does not create a namespace on a share that is one already, which
Samba says of every share with "msdfs root = yes". So the pipe srvsvc goes
through here. Everything else passes unchanged. The pipe svcctl is served here,
see scmr.py.
"""

import configparser
import json
import logging
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

from . import dcerpc, ndr, pipeserver, scmr

PIPES = "/run/samba/ncalrpc/np"
SRVSVC = os.path.join(PIPES, "srvsvc")
SVCCTL = os.path.join(PIPES, "svcctl")
SAMBA = SRVSVC + ".samba"  # where Samba's own socket is moved to
START_TIMEOUT = 60
HEADER = 16
REQUEST, RESPONSE, FAULT, BIND_ACK, ALTER_ACK = 0, 2, 3, 12, 15
FIRST, LAST, OBJECT = 1, 2, 0x80
SHARE_ENUM, SHARE_GET_INFO, SHARE_ENUM_STICKY = 15, 16, 36
CORRECTED = SHARE_ENUM, SHARE_GET_INFO, SHARE_ENUM_STICKY
SPECIAL = 0x80000000
DFS_FLAGS, IN_DFS, DFS_ROOT = 1005, 1, 2
NAMESPACES = "/var/lib/dfsnd/maps.json"  # written by dfsnd
MAX_PENDING = 256

log = logging.getLogger("dfs-rpc")


def drive_shares(config="/etc/dfsr-linux/dfsr-linux.conf", smb_conf=None):
    """{name in lower case: path} of the shares that stand for a drive: named
    like D$, administrative, and exactly the base directory."""
    from .config import load_smb_conf

    parser = configparser.ConfigParser(interpolation=None)
    parser.read(config)
    base = parser.get("global", "base directory", fallback=None)
    if not base:
        return {}
    lp = load_smb_conf(smb_conf)
    return {share.lower(): share[0].upper() + ":\\" for share in lp.services()
            if re.fullmatch(r"[A-Za-z]\$", share)
            and lp.get("administrative share", share)
            and os.path.realpath(lp.get("path", share))
            == os.path.realpath(base)}


def is_namespace(share, smb_conf=None, maps=NAMESPACES):
    """Does dfsnd publish a namespace on this share?"""
    from .config import load_smb_conf

    path = load_smb_conf(smb_conf).get("path", share)
    try:
        with open(maps, encoding="utf-8") as f:
            return path in [root for _, root in json.load(f)]
    except FileNotFoundError:
        return False


def read_question(stub):
    """(name of the share, level) from the request of NetrShareGetInfo"""
    reader = ndr.Reader(stub)
    reader.unique_string(1024)
    reader.align(4)
    name = reader.conformant_string(1024)
    return name, reader.u32()


def correct(opnum, question, stub, drives, namespace=is_namespace):
    """The answer of srvsvc as Windows would give it."""
    from samba.dcerpc import srvsvc
    from samba.ndr import ndr_pack_out, ndr_unpack_out

    call = {SHARE_ENUM: srvsvc.NetShareEnumAll,
            SHARE_GET_INFO: srvsvc.NetShareGetInfo,
            SHARE_ENUM_STICKY: srvsvc.NetShareEnum}[opnum]()
    if opnum == SHARE_GET_INFO:
        name, call.in_level = read_question(question)
    ndr_unpack_out(call, stub)
    if opnum == SHARE_GET_INFO:
        if call.in_level == DFS_FLAGS:
            info = call.out_info
            if not (info and info.dfs_flags & DFS_ROOT) or namespace(name):
                return stub
            info.dfs_flags &= ~(IN_DFS | DFS_ROOT)
            return ndr_pack_out(call)
        shares = [call.out_info]
    else:
        shares = getattr(call.out_info_ctr.ctr, "array", None) or []
    changed = False
    for share in shares:
        path = drives.get((getattr(share, "name", None) or "").lower())
        if path and hasattr(share, "type"):
            share.type |= SPECIAL
            if getattr(share, "path", None) is not None:
                share.path = path
            changed = True
    return ndr_pack_out(call) if changed else stub


class Stream:
    """Cuts a stream of messages into PDUs."""

    def __init__(self):
        self._data = b""

    def add(self, data):
        self._data += data
        while len(self._data) >= HEADER:
            size = struct.unpack_from("<H", self._data, 8)[0]
            if size < HEADER or self._data[:1] != b"\5":
                raise dcerpc.RpcError("not a DCE/RPC message")
            if len(self._data) < size:
                return
            pdu, self._data = self._data[:size], self._data[size:]
            yield pdu


class Corrector:
    """Follows the calls of one connection."""

    def __init__(self, drives):
        self._drives = drives
        self._calls, self._parts = {}, {}
        self._fragment = dcerpc.MAX_FRAGMENT

    def request(self, pdu):
        kind, flags = pdu[2], pdu[3]
        if kind == REQUEST and flags & FIRST and len(pdu) >= HEADER + 8:
            opnum = struct.unpack_from("<H", pdu, 22)[0]
            if opnum in CORRECTED and len(self._calls) < MAX_PENDING:
                # only the first fragment, which is enough for the name
                self._calls[pdu[12:16]] = opnum, pdu[HEADER + 8:]

    def response(self, pdu):
        """The PDUs to pass on instead of this one."""
        kind, call = pdu[2], pdu[12:16]
        if kind in (BIND_ACK, ALTER_ACK) and len(pdu) >= HEADER + 2:
            self._fragment = max(
                1024, struct.unpack_from("<H", pdu, HEADER)[0])
        if kind == FAULT:
            self._calls.pop(call, None)
            return self._parts.pop(call, []) + [pdu]
        if kind != RESPONSE or call not in self._calls:
            return [pdu]
        if pdu[10:12] != b"\0\0" or len(pdu) < HEADER + 8:
            # signed or sealed: nothing can be changed
            self._calls.pop(call)
            return self._parts.pop(call, []) + [pdu]
        parts = self._parts.setdefault(call, [])
        parts.append(pdu)
        if not pdu[3] & LAST:
            return []
        del self._parts[call]
        return self._correct(*self._calls.pop(call), parts)

    def _correct(self, opnum, question, parts):
        stub = b"".join(part[HEADER + 8:] for part in parts)
        try:
            new = correct(opnum, question, stub, self._drives())
        except Exception as e:  # whatever it is, the client can have the answer
            log.warning("cannot correct an answer about shares: %r", e)
            return parts
        if new == stub:
            return parts
        head, size = parts[0], (self._fragment - HEADER - 8) & ~7
        return [head[:3]
                + bytes([(start == 0) * FIRST
                         | (start + size >= len(new)) * LAST])
                + head[4:8]
                + struct.pack("<HH", HEADER + 8 + len(new[start:start + size]),
                              0)
                + head[12:16]
                + struct.pack("<I", len(new) - start) + head[20:24]
                + new[start:start + size]
                for start in range(0, len(new), size)]


class Relay(pipeserver.PipeServer):
    connections = 256

    def __init__(self, path, target, drives=drive_shares):
        self._target, self._drives = target, drives
        super().__init__(path, None, None)

    def _talk(self, client):
        with socket.socket(socket.AF_UNIX) as samba:
            samba.settimeout(pipeserver.IDLE_TIMEOUT)
            samba.connect(self._target)
            for source, sink in ((client, samba), (samba, client)):
                hello = pipeserver.receive_hello(source)
                sink.sendall(struct.pack(">I", len(hello)) + hello)
            for sock in client, samba:
                sock.settimeout(None)  # Samba decides how long
            corrector = Corrector(self._drives)
            back = threading.Thread(target=self._answers, daemon=True,
                                    args=(samba, client, corrector))
            back.start()
            try:
                stream = Stream()
                for message in _messages(client):
                    for pdu in stream.add(message):
                        corrector.request(pdu)
                    pipeserver.Messages(samba).sendall(message)
            finally:
                _end(samba)
                _end(client)
                back.join()

    def _answers(self, samba, client, corrector):
        stream = Stream()
        try:
            for message in _messages(samba):
                for pdu in stream.add(message):
                    for part in corrector.response(pdu):
                        pipeserver.Messages(client).sendall(part)
        except (OSError, RuntimeError, struct.error) as e:
            if not isinstance(e, ConnectionError):
                log.warning("%s: %s", self._path, e)
        finally:
            _end(samba)
            _end(client)


def _messages(sock):
    messages = pipeserver.Messages(sock)
    while True:
        yield messages.recv(1 << 16)


def _end(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _remove(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


def main():
    """rpchost COMMAND...: the command line of samba-dcerpcd"""
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
    for path in SRVSVC, SVCCTL, SAMBA:  # left over
        _remove(path)
    child = subprocess.Popen(sys.argv[1:])
    signal.signal(signal.SIGTERM, lambda *_: child.terminate())
    end = time.monotonic() + START_TIMEOUT
    while child.poll() is None and time.monotonic() < end:
        if os.path.exists(SRVSVC) and os.path.exists(SVCCTL):
            # A socket can still be reached after it was renamed
            os.rename(SRVSVC, SAMBA)
            Relay(SRVSVC, SAMBA)
            pipeserver.PipeServer(SVCCTL, scmr.INTERFACE, scmr.Handler())
            log.info("serving the pipes srvsvc and svcctl")
            break
        time.sleep(0.05)
    else:
        if child.poll() is None:
            log.error("Samba does not serve the pipes srvsvc and svcctl")
            child.terminate()
            child.wait()
            return 1
    status = child.wait()
    return 0 if status in (0, -signal.SIGTERM) else 1


if __name__ == "__main__":
    sys.exit(main())
