"""The services of this package, as Windows sees them ([MS-SCMR]).

DFS Management asks a server for the state of the services DFSR and Dfs before
it uses it, and may start them. Samba's own answers on the pipe svcctl are not
usable for Windows, see docs/samba-findings.md. Only these two services are
shown, and only to local administrators.
"""

import logging
import struct
import subprocess
import uuid
from collections import namedtuple

from . import ndr
from .dcerpc import RpcFault
from .nsadmin import printable
from .rpcserver import FAULT_OP_RANGE

INTERFACE = (uuid.UUID("367abb81-9844-35f1-ad32-98f038001003"), 2)
ADMINISTRATORS = "S-1-5-32-544"

OK, ACCESS_DENIED, INVALID_HANDLE, INVALID_PARAMETER = 0, 5, 6, 87
INSUFFICIENT_BUFFER, INVALID_LEVEL, MORE_DATA = 122, 124, 234
INVALID_CONTROL, NO_SUCH_SERVICE, ALREADY_RUNNING = 1052, 1060, 1056
NOT_ACTIVE, SERVICE_FAILED = 1062, 1053

STOPPED, START_PENDING, STOP_PENDING, RUNNING = 1, 2, 3, 4
STATES = {"active": RUNNING, "reloading": RUNNING, "activating": START_PENDING,
          "deactivating": STOP_PENDING}
OWN_PROCESS, ACCEPT_STOP = 0x10, 1
AUTOMATIC, MANUAL, DISABLED, NO_CHANGE = 2, 3, 4, 0xFFFFFFFF
STOP, INTERROGATE = 1, 4
ACTIVE, INACTIVE = 1, 2
MAX_NAME, MAX_BUFFER, MAX_CONFIG = 257, 256 * 1024, 8192
DESCRIPTOR = ("O:SYG:SYD:(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
              "(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)"
              "(A;;CCLCSWRPWPDTLOCRRC;;;SY)")

log = logging.getLogger("dfs-services")
Service = namedtuple("Service", "name title unit description")
SERVICES = [
    Service("DFSR", "DFS Replication", "dfsr-sync.service",
            "Replicates folders with other servers."),
    Service("Dfs", "DFS Namespace", "dfsnd.service",
            "Publishes the folders of DFS namespaces."),
]
MANAGER = object()


def systemctl(*arguments):
    """Output of systemctl, None if it has failed."""
    try:
        return subprocess.run(
            ("systemctl",) + arguments, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20,
            check=True, text=True).stdout
    except (OSError, subprocess.SubprocessError) as e:
        log.error("systemctl %s: %s", " ".join(arguments), e)
        return None


def _text(value):
    return value.encode("utf-16-le") + b"\0\0"


class Handler:
    def __init__(self, run=systemctl):
        self._run = run
        self._operations = {
            0: self._close, 1: self._control, 4: self._security,
            6: self._query_status, 11: self._change, 13: self._dependents,
            14: self._enum, 15: self._open_manager, 16: self._open_service,
            17: self._query_config, 19: self._start, 20: self._name,
            21: self._name, 37: self._change2, 39: self._query_config2,
            40: self._query_status_ex, 42: self._enum}

    def handle(self, call):
        operation = self._operations.get(call.opnum)
        if not operation:
            # Windows tries newer operations first (64)
            log.debug("operation %d is not supported", call.opnum)
            raise RpcFault(FAULT_OP_RANGE)
        writer = ndr.Writer()
        writer.u32(operation(call, ndr.Reader(call.stub), writer))
        call.reply(writer.data())

    # --- handles: who uses one is checked every time ----------------------

    def _handle(self, call, reader):
        """A Service, MANAGER or None"""
        reader.u32()
        number = reader.guid().int
        if ADMINISTRATORS not in call.peer.sids:
            return None
        if number == 1:
            return MANAGER
        return (SERVICES[number - 2] if 2 <= number < 2 + len(SERVICES)
                else None)

    def _service(self, call, reader):
        found = self._handle(call, reader)
        return None if found is MANAGER else found

    @staticmethod
    def _write_handle(writer, number):
        writer.u32(0).guid(uuid.UUID(int=number))

    def _close(self, call, reader, writer):
        found = self._handle(call, reader)
        self._write_handle(writer, 0)
        return OK if found else INVALID_HANDLE

    def _open_manager(self, call, reader, writer):
        if ADMINISTRATORS not in call.peer.sids:
            log.warning("%s is no local administrator",
                        printable(call.peer.account))
            self._write_handle(writer, 0)
            return ACCESS_DENIED
        self._write_handle(writer, 1)
        return OK

    def _open_service(self, call, reader, writer):
        manager = self._handle(call, reader)
        name = reader.conformant_string(MAX_NAME).lower()
        status, number = NO_SUCH_SERVICE, 0
        if manager is not MANAGER:
            status = INVALID_HANDLE
        for i, service in enumerate(SERVICES):
            if status != INVALID_HANDLE and service.name.lower() == name:
                status, number = OK, i + 2
        self._write_handle(writer, number)
        return status

    # --- state ------------------------------------------------------------

    def _properties(self, service):
        text = self._run("show", "-p", "ActiveState,UnitFileState,MainPID",
                         service.unit) or ""
        return dict(line.split("=", 1) for line in text.splitlines()
                    if "=" in line)

    def _status(self, service):
        """SERVICE_STATUS_PROCESS; its beginning is SERVICE_STATUS"""
        found = self._properties(service)
        state = STATES.get(found.get("ActiveState"), STOPPED)
        pid = int(found.get("MainPID") or 0)
        return struct.pack(
            "<9I", OWN_PROCESS, state, ACCEPT_STOP if state == RUNNING else 0,
            0, 0, 0, 0, pid, 0)

    def _query_status(self, call, reader, writer):
        service = self._service(call, reader)
        writer.bytes(self._status(service)[:28] if service else bytes(28))
        return OK if service else INVALID_HANDLE

    @staticmethod
    def _buffer(writer, size, data, *more):
        """[out, size_is(size)] LPBYTE and what follows. True if data fits."""
        fits = len(data) <= size
        writer.u32(size).bytes((data if fits else b"").ljust(size, b"\0"))
        for value in more:
            writer.u32(value)
        return fits

    @staticmethod
    def _size(reader, limit=MAX_BUFFER):
        size = reader.u32()
        if size > limit:
            raise ndr.NdrError("buffer too large")
        return size

    def _query_status_ex(self, call, reader, writer):
        service = self._service(call, reader)
        level = reader.u16()
        reader.align(4)
        size = self._size(reader, MAX_CONFIG)
        data = self._status(service) if service and not level else b""
        fits = self._buffer(writer, size, data, len(data))
        return (INVALID_HANDLE if not service else INVALID_LEVEL if level
                else OK if fits else INSUFFICIENT_BUFFER)

    def _enum(self, call, reader, writer):
        manager = self._handle(call, reader)
        extended = call.opnum == 42
        level = reader.u16() if extended else 0
        reader.align(4)
        kinds, states, size = reader.u32(), reader.u32(), self._size(reader)
        resume = reader.u32()
        status, entries = OK, []
        if manager is not MANAGER:
            status = INVALID_HANDLE
        elif level:
            status = INVALID_LEVEL
        elif kinds & OWN_PROCESS:
            for service in SERVICES:
                state = self._status(service)
                stopped = struct.unpack_from("<I", state, 4)[0] == STOPPED
                if states & (INACTIVE if stopped else ACTIVE):
                    entries.append((service, state if extended else state[:28]))
        # The client turns the entries into larger ones in place, so what they
        # point to has to be at the end.
        needed = sum(8 + len(state) + len(_text(s.name)) + len(_text(s.title))
                     + 16 for s, state in entries)
        if needed > size:
            status, entries = MORE_DATA, []
        head, strings, end = b"", b"", size
        for service, state in entries:
            places = []
            for text in _text(service.title), _text(service.name):
                end -= len(text)
                strings = text + strings
                places.insert(0, end)
            head += struct.pack("<II", *places) + state
        if strings:
            strings = strings.rjust(size - len(head), b"\0")
        self._buffer(writer, size, head + strings,
                     needed if status == MORE_DATA else 0, len(entries))
        writer.u32(resume)
        if resume:
            writer.u32(0)  # nothing is left for the next call
        return status

    def _dependents(self, call, reader, writer):
        service = self._service(call, reader)
        reader.u32()
        self._buffer(writer, self._size(reader), b"", 0, 0)
        return OK if service else INVALID_HANDLE

    # --- configuration ----------------------------------------------------

    def _query_config(self, call, reader, writer):
        service = self._service(call, reader)
        size = self._size(reader, MAX_CONFIG)
        texts = []
        if service:
            enabled = self._properties(service).get("UnitFileState")
            start = {"enabled": AUTOMATIC, "masked": DISABLED}.get(enabled,
                                                                   MANUAL)
            texts = ["systemctl start " + service.unit, "", "", "LocalSystem",
                     service.title]
        # what the client needs in its own memory, pointers of 8 bytes
        needed = 64 + sum(len(_text(t)) + 8 for t in texts)
        status = (INVALID_HANDLE if not service
                  else INSUFFICIENT_BUFFER if needed > size else OK)
        if status:
            writer.bytes(bytes(36)).u32(needed)
            return status
        writer.u32(OWN_PROCESS).u32(start).u32(1)
        writer.u32(0x20000).u32(0x20004).u32(0)
        writer.u32(0x20008).u32(0x2000C).u32(0x20010)
        for text in texts:
            writer.u32(len(text) + 1).string(text)
        writer.u32(needed)
        return OK

    def _query_config2(self, call, reader, writer):
        service = self._service(call, reader)
        level, size = reader.u32(), self._size(reader, MAX_CONFIG)
        data = b""
        if service:
            data = {1: struct.pack("<I", 4) + _text(service.description),
                    2: bytes(20),  # no actions after a failure
                    3: bytes(4),  # not delayed
                    4: bytes(4), 5: bytes(4)}.get(level, b"")
        fits = self._buffer(writer, size, data, len(data))
        return (INVALID_HANDLE if not service else INVALID_LEVEL if not data
                else OK if fits else INSUFFICIENT_BUFFER)

    def _security(self, call, reader, writer):
        from samba.dcerpc import security
        from samba.ndr import ndr_pack

        found = self._handle(call, reader)
        parts, size = reader.u32(), self._size(reader)
        data = b""
        if found:
            descriptor = security.descriptor.from_sddl(
                DESCRIPTOR, security.dom_sid("S-1-5-21-0-0-0"))
            if not parts & security.SECINFO_OWNER:
                descriptor.owner_sid = None
            if not parts & security.SECINFO_GROUP:
                descriptor.group_sid = None
            if not parts & security.SECINFO_DACL:
                descriptor.dacl = None
            data = ndr_pack(descriptor)
        fits = self._buffer(writer, size, data, len(data))
        return (INVALID_HANDLE if not found
                else OK if fits else INSUFFICIENT_BUFFER)

    def _name(self, call, reader, writer):
        """From name to title (20) or from title to name (21)"""
        manager = self._handle(call, reader)
        asked, size = reader.conformant_string(MAX_NAME).lower(), reader.u32()
        status, answer = NO_SUCH_SERVICE, ""
        if manager is not MANAGER:
            status = INVALID_HANDLE
        else:
            for service in SERVICES:
                pair = service.name, service.title
                if call.opnum == 21:
                    pair = pair[::-1]
                if pair[0].lower() == asked:
                    status, answer = OK, pair[1]
        # Without an answer the size stays as it is
        length = len(answer) if status == OK else size
        if status == OK and length >= size:
            status, answer = INSUFFICIENT_BUFFER, ""
        # The size belongs to the length that follows, even without the text
        writer.u32(length + 1).string(answer)
        writer.u32(length)
        return status

    # --- changes ----------------------------------------------------------

    def _do(self, call, service, *arguments):
        log.warning("%s: %s %s", printable(call.peer.account), arguments[0],
                    service.unit)
        done = self._run(*arguments, service.unit) is not None
        return OK if done else SERVICE_FAILED

    def _start(self, call, reader, writer):
        service = self._service(call, reader)
        if not service:
            return INVALID_HANDLE
        if STATES.get(self._properties(service).get("ActiveState")) == RUNNING:
            return ALREADY_RUNNING
        return self._do(call, service, "start", "--no-block")

    def _control(self, call, reader, writer):
        service, control = self._service(call, reader), reader.u32()
        status = INVALID_HANDLE
        if service:
            running = STATES.get(
                self._properties(service).get("ActiveState")) == RUNNING
            if control not in (STOP, INTERROGATE):
                status = INVALID_CONTROL
            elif not running:
                status = NOT_ACTIVE
            elif control == STOP:
                status = self._do(call, service, "stop", "--no-block")
            else:
                status = OK
        writer.bytes(self._status(service)[:28] if service else bytes(28))
        return status

    def _change(self, call, reader, writer):
        """Only the start type can be changed."""
        service = self._service(call, reader)
        kind, start, severity = reader.u32(), reader.u32(), reader.u32()
        # path, group, tag, dependencies, account, password, title
        others = reader.rest()[:12] != bytes(12)
        writer.u32(0)  # no tag
        if not service:
            return INVALID_HANDLE
        if others or kind not in (NO_CHANGE, OWN_PROCESS):
            return INVALID_PARAMETER
        if start == NO_CHANGE:
            return OK
        if start == AUTOMATIC:
            return self._do(call, service, "enable")
        if start == MANUAL:
            return self._do(call, service, "disable")
        return INVALID_PARAMETER  # masking would also hinder the administrator

    def _change2(self, call, reader, writer):
        """Set-Service asks for what is the case already: no delayed start."""
        service = self._service(call, reader)
        reader.u32(), reader.u32()  # level, twice
        value = reader.u32() and reader.u32()
        return (INVALID_HANDLE if not service
                else INVALID_PARAMETER if value else OK)
