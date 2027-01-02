"""Client side of the FrsTransport RPC interface ([MS-FRS2] 3.2.4.1).

Opening a connection, asking for changes, and downloading files without RDC.
"""

import collections
import itertools
import socket
import struct
from uuid import UUID

from . import dcerpc, ndr

INTERFACE = (UUID("897e2e5f-93f3-4376-9c9c-fd2277495c27"), 1)
# [MS-FRS2] 2.1, DFSR_ENDPOINT_GUID: object UUID for the endpoint mapper.
ENDPOINT_GUID = UUID("5bc1ed07-f5f5-485f-9dfd-6fd0acf9a23c")
# Windows Server 2008 used this fixed port on domain controllers.
DC_PORT = 5722

OP_CHECK_CONNECTIVITY = 0
OP_ESTABLISH_CONNECTION = 1
OP_ESTABLISH_SESSION = 2
OP_REQUEST_UPDATES = 3
OP_REQUEST_VERSION_VECTOR = 4
OP_ASYNC_POLL = 5
OP_RAW_GET_FILE_DATA = 8
OP_RDC_GET_SIGNATURES = 9
OP_RDC_PUSH_SOURCE_NEEDS = 10
OP_RDC_GET_FILE_DATA = 11
OP_RDC_CLOSE = 12
OP_INITIALIZE_FILE_TRANSFER = 13

UPDATE_ALL, UPDATE_TOMBSTONES, UPDATE_LIVE = 0, 1, 2
UPDATE_DONE, UPDATE_MORE = 2, 3
REQUEST_NORMAL_SYNC = 0
CHANGE_NOTIFY, CHANGE_ALL = 0, 2
SERVER_DEFAULT, STAGING_REQUIRED, RESTAGING_REQUIRED = 0, 1, 2

MAX_CREDITS = 256
MAX_BUFFER = 262144
MAX_NEED = 65536       # bytes in a need, or of signatures in one answer
MAX_NEEDS = 20         # that wait at the server
RDC_FILTERMAX = 1
NAME_LENGTH = 261
NO_CONTEXT = b"\0" * 20

# [MS-FRS2] 2.2.1.1.1 and appendix B <3>
PROTOCOL_VERSIONS = {
    0x00050000: "Windows Server 2003 R2",
    0x00050002: "Windows Server 2008 / 2008 R2",
    0x00050003: "Windows Server 2012",
    0x00050004: "Windows Server 2012 R2 or later",
}
DEFAULT_PROTOCOL_VERSION = 0x00050002

TRANSPORT_SUPPORTS_RDC_SIMILARITY = 0x1

ERRORS = {
    0x00000005: "ERROR_ACCESS_DENIED",
    0x00002342: "FRS_ERROR_CONNECTION_INVALID",
    0x00002344: "FRS_ERROR_CONTENTSET_NOT_FOUND",
    0x0000234B: "FRS_ERROR_RDC_GENERIC",
    0x00002358: "FRS_ERROR_XPRESS_INVALID_DATA",
    0x0000235A: "FRS_ERROR_INCOMPATIBLE_VERSION",
    0x00002375: "FRS_ERROR_CONTENTSET_READ_ONLY",
}


def error_name(code):
    return "0x%08x (%s)" % (code, ERRORS.get(code, "not documented in MS-FRS2"))


class FrsError(Exception):
    """The server answered, but with a non-zero return value."""

    def __init__(self, call, code):
        super().__init__("%s failed: %s" % (call, error_name(code)))
        self.call = call
        self.code = code


# Versions low+1 to high of one database.
Interval = collections.namedtuple("Interval", "db low high")

_UPDATE_FIELDS = (
    ("present", "u32"), ("name_conflict", "u32"), ("attributes", "u32"),
    ("fence", "filetime"), ("clock", "filetime"), ("created", "filetime"),
    ("folder", "guid"), ("hash", 20), ("similarity", 16),
    ("uid_db", "guid"), ("uid_version", "u64"),
    ("gvsn_db", "guid"), ("gvsn_version", "u64"),
    ("parent_db", "guid"), ("parent_version", "u64"),
    ("name", "name"), ("flags", "u32"))


class Update(collections.namedtuple("Update", [f for f, _ in _UPDATE_FIELDS])):
    """FRS_UPDATE: the metadata of one file or directory."""
    __slots__ = ()

    @property
    def uid(self):
        return self.uid_db, self.uid_version

    @property
    def parent(self):
        return self.parent_db, self.parent_version

    @property
    def is_directory(self):
        return bool(self.attributes & 0x10)

    @classmethod
    def read(cls, reader):
        reader.align(8)
        values = []
        for _, kind in _UPDATE_FIELDS:
            if kind == "name":
                values.append(reader.string(NAME_LENGTH))
            elif isinstance(kind, int):
                values.append(reader.bytes(kind))
            else:
                values.append(getattr(reader, kind)())
        return cls(*values)

    def write(self, writer):
        writer.align(8)
        for value, (_, kind) in zip(self, _UPDATE_FIELDS):
            if kind == "name":
                writer.string(value)
            elif isinstance(kind, int):
                writer.bytes(value)
            else:
                getattr(writer, kind)(value)


def remaining(vector, db, version):
    """Remove everything up to and including the cursor (db, version).

    [MS-FRS2] 3.3.4.6.1: GUIDs are ordered bytewise, versions as numbers.
    """
    result = []
    for entry in vector:
        if entry.db.bytes_le < db.bytes_le:
            continue
        if entry.db == db:
            entry = entry._replace(low=max(entry.low, version))
        if entry.low < entry.high:
            result.append(entry)
    return result


def _guids(*guids):
    return b"".join(UUID(str(g)).bytes_le for g in guids)


def _dwords(call, data, count):
    if len(data) != 4 * count:
        raise ValueError("%s: expected %d response bytes, got %d"
                         % (call, 4 * count, len(data)))
    return struct.unpack("<%dI" % count, data)


def connect(host, ccache, principal=None, timeout=30, port=None):
    """Connect to a partner with Kerberos and packet privacy.

    [MS-FRS2] 2.1 also permits NTLM. It is deliberately not offered.
    """
    security = dcerpc.KerberosSecurity.client(principal or "host/" + host, ccache)
    if port is None:
        try:
            port = dcerpc.resolve_port(host, INTERFACE, ENDPOINT_GUID, timeout)
        except dcerpc.NotRegistered as e:
            # Samba owns the endpoint mapper of its domain controllers and does
            # not accept registrations.
            port = DC_PORT
            try:  # a firewall may drop this silently
                socket.create_connection((host, port), 5).close()
            except OSError:
                raise e from None
    return FrsTransport(dcerpc.Connection(host, port, INTERFACE, security,
                                          ENDPOINT_GUID, timeout))


class FrsTransport:
    """Wraps anything that has request(opnum, data) -> bytes."""

    def __init__(self, conn):
        self._conn = conn
        self._sequences = itertools.count(1)
        self._waiting = set()                # numbers of unanswered notify()
        self._changes = collections.deque()  # answers that came early

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._conn.close()

    @property
    def sign_header(self):
        return self._conn.sign_header

    def check_connectivity(self, replica_set, connection):
        data = self._conn.request(OP_CHECK_CONNECTIVITY,
                                  _guids(replica_set, connection))
        (status,) = _dwords("CheckConnectivity", data, 1)
        if status:
            raise FrsError("CheckConnectivity", status)

    def establish_connection(self, replica_set, connection,
                             version=DEFAULT_PROTOCOL_VERSION, flags=0):
        """Return (upstream version, upstream flags)."""
        data = self._conn.request(
            OP_ESTABLISH_CONNECTION,
            _guids(replica_set, connection) + struct.pack("<II", version, flags))
        up_version, up_flags, status = _dwords("EstablishConnection", data, 3)
        if status:
            raise FrsError("EstablishConnection", status)
        return up_version, up_flags

    def establish_session(self, connection, content_set):
        data = self._conn.request(OP_ESTABLISH_SESSION,
                                  _guids(connection, content_set))
        (status,) = _dwords("EstablishSession", data, 1)
        if status:
            raise FrsError("EstablishSession", status)

    def _call(self, name, opnum, writer):
        """Return a reader; every function ends with its return value."""
        data = self._conn.request(opnum, writer.data())
        if len(data) < 4:
            raise ndr.NdrError("%s: answer too short" % name)
        (status,) = struct.unpack("<I", data[-4:])
        if status:
            raise FrsError(name, status)
        return ndr.Reader(data[:-4])

    def request_version_vector(self, sequence, connection, folder,
                               change=CHANGE_ALL, generation=0):
        self._call("RequestVersionVector", OP_REQUEST_VERSION_VECTOR,
                   ndr.Writer().u32(sequence).guid(connection).guid(folder)
                   .u16(REQUEST_NORMAL_SYNC).u16(change).u64(generation)
                   ).finish()

    def async_poll(self, connection):
        """Wait for the answer to a version vector request.

        Return (sequence number, generation, [Interval]).
        """
        r = self._call("AsyncPoll", OP_ASYNC_POLL, ndr.Writer().guid(connection))
        sequence, status = r.u32(), r.u32()
        generation = r.u64()
        count, vector_pointer = r.u32(), r.u32()
        epoque_count, epoque_pointer = r.u32(), r.u32()
        vector = []
        if vector_pointer:
            if r.u32() != count:
                raise ndr.NdrError("invalid array bounds")
            for _ in range(count):
                r.align(8)
                vector.append(Interval(r.guid(), r.u64(), r.u64()))
        if epoque_pointer:
            if r.u32() != epoque_count:
                raise ndr.NdrError("invalid array bounds")
            r.bytes(48 * epoque_count)
        r.align(4)
        r.finish()
        if status:
            raise FrsError("version vector", status)
        return sequence, generation, vector

    def version_vector(self, connection, folder):
        """The partner's complete version vector: (generation, [Interval])."""
        # The server keeps the answer until AsyncPoll fetches it ([MS-FRS2]
        # 3.2.4.1.5), so no second outstanding call is needed.
        sequence = next(self._sequences)
        self.request_version_vector(sequence, connection, folder)
        while True:
            answer, generation, vector = self.async_poll(connection)
            if answer == sequence:
                return generation, vector
            self._changes.append(self._answered(answer))  # another folder

    def notify(self, connection, folder, generation):
        """Ask for a message when the partner's version vector is newer.
        Return the number that next_change() will give."""
        sequence = next(self._sequences)
        self.request_version_vector(sequence, connection, folder,
                                    CHANGE_NOTIFY, generation)
        self._waiting.add(sequence)
        return sequence

    def _answered(self, sequence):
        """Every request has one answer; this also bounds _changes."""
        if sequence not in self._waiting:
            raise ndr.NdrError("answer to a request that is not waiting")
        self._waiting.remove(sequence)
        return sequence

    def next_change(self, connection, timeout=None):
        """Block until one of the notify() requests is answered."""
        if self._changes:
            return self._changes.popleft()
        self._conn.set_timeout(timeout)
        try:
            return self._answered(self.async_poll(connection)[0])
        finally:
            self._conn.set_timeout()

    def wait_for_change(self, connection, folder, generation):
        """Block until the partner's version vector is newer."""
        self.notify(connection, folder, generation)
        self.next_change(connection)

    def request_updates(self, connection, folder, vector, kind=UPDATE_ALL,
                        credits=MAX_CREDITS, want_hash=True):
        """Return ([Update], status, cursor)."""
        w = (ndr.Writer().guid(connection).guid(folder).u32(credits)
             .u32(int(want_hash)).u16(kind).u32(len(vector)).u32(len(vector)))
        for entry in vector:
            w.align(8).guid(entry.db).u64(entry.low).u64(entry.high)
        r = self._call("RequestUpdates", OP_REQUEST_UPDATES, w)
        if r.u32() != credits:
            raise ndr.NdrError("invalid array bounds")
        updates = [Update.read(r) for _ in range(r.varying(credits))]
        count, status, cursor = r.u32(), r.u16(), (r.guid(), r.u64())
        r.finish()
        if count != len(updates) or status not in (UPDATE_DONE, UPDATE_MORE):
            raise ndr.NdrError("contradictory answer")
        return updates, status, cursor

    def updates(self, connection, folder, vector, credits=MAX_CREDITS,
                want_hash=True):
        """Generator over all updates in vector ([MS-FRS2] 3.3.4.6.1)."""
        kind, left = UPDATE_ALL, vector
        while True:
            found, status, cursor = self.request_updates(
                connection, folder, left, kind, credits, want_hash)
            yield from found
            if status == UPDATE_MORE:
                shorter = remaining(left, *cursor)
                if shorter == left:
                    raise ndr.NdrError("partner makes no progress")
                left = shorter
                if kind == UPDATE_ALL:
                    kind = UPDATE_TOMBSTONES
            elif kind == UPDATE_TOMBSTONES:
                kind, left = UPDATE_LIVE, vector
            else:
                return

    def initialize_file_transfer(self, connection, update,
                                 staging=SERVER_DEFAULT, size=MAX_BUFFER):
        """Return (current Update, context, first data, end of file)."""
        current, context, _, data, end = self._initialize(
            connection, update, False, staging, size)
        return current, context, data, end

    def initialize_rdc(self, connection, update, size=MAX_BUFFER):
        """Return (current Update, context, [(window, horizon)] of each level of
        signatures, first data, end of file). Without levels it is a transfer of
        the whole file."""
        return self._initialize(connection, update, True, SERVER_DEFAULT, size)

    def _initialize(self, connection, update, rdc, staging, size):
        w = ndr.Writer().guid(connection)
        update.write(w)
        w.u32(rdc).u16(staging).u32(size)
        r = self._call("InitializeFileTransferAsync",
                       OP_INITIALIZE_FILE_TRANSFER, w)
        current = Update.read(r)
        r.u16()  # staging policy
        r.align(4)
        context = r.bytes(20)
        levels = self._rdc_info(r) if r.u32() else []
        data, end = self._buffer(r, size)
        return current, context, levels, data, end

    @staticmethod
    def _rdc_info(r):
        count = r.u32()
        r.u64(), r.u64(), r.u16(), r.u16()
        if r.u8() != count or count > 8:
            raise ndr.NdrError("invalid RDC levels")
        r.u16()
        levels = []
        for _ in range(count):
            r.u16()
            algorithm = r.u16()
            if algorithm == 0:
                r.u16(), r.bytes(64)
            elif algorithm in (RDC_FILTERMAX, 2):
                horizon, window = r.u16(), r.u16()
            else:
                raise ndr.NdrError("unknown RDC algorithm")
            if algorithm == RDC_FILTERMAX:
                if not (128 <= horizon <= 16384 and 2 <= window <= 96):
                    raise ndr.NdrError("invalid RDC parameters")
                levels.append((window, horizon))
        return levels if len(levels) == count else []

    def rdc_signatures(self, context, level, offset, size=MAX_NEED):
        """A part of the signature file of this level; the first one is 1."""
        r = self._call("RdcGetSignatures", OP_RDC_GET_SIGNATURES,
                       ndr.Writer().bytes(context).u8(level).u64(offset).u32(size))
        return self._sized(r, size)

    def rdc_push_needs(self, context, needs):
        """needs: [(offset, size)] in the uncompressed transfer."""
        w = ndr.Writer().bytes(context).u32(len(needs)).align(8)
        for offset, size in needs:
            w.u64(offset).u64(size)
        self._call("RdcPushSourceNeeds", OP_RDC_PUSH_SOURCE_NEEDS,
                   w.u32(len(needs)))

    def rdc_get_data(self, context, size=MAX_BUFFER):
        """Compressed, see xpress.expand_needs()."""
        return self._sized(self._call(
            "RdcGetFileData", OP_RDC_GET_FILE_DATA,
            ndr.Writer().bytes(context).u32(size)), size)

    @staticmethod
    def _sized(r, size):
        if r.u32() != size:
            raise ndr.NdrError("invalid array bounds")
        data = r.bytes(r.varying(size))
        count = r.u32()
        r.finish()
        if count != len(data):
            raise ndr.NdrError("contradictory answer")
        return data

    @staticmethod
    def _buffer(r, size):
        if r.u32() != size:
            raise ndr.NdrError("invalid array bounds")
        data = r.bytes(r.varying(size))
        count, end = r.u32(), r.u32()
        r.finish()
        if count != len(data):
            raise ndr.NdrError("contradictory answer")
        return data, bool(end)

    def raw_get_file_data(self, context, size=MAX_BUFFER):
        r = self._call("RawGetFileData", OP_RAW_GET_FILE_DATA,
                       ndr.Writer().bytes(context).u32(size))
        r.bytes(20)
        return self._buffer(r, size)

    def rdc_close(self, context):
        self._call("RdcClose", OP_RDC_CLOSE, ndr.Writer().bytes(context))

    def download(self, connection, update):
        """Return (current Update, generator of compressed data)."""
        current, context, data, end = self.initialize_file_transfer(
            connection, update)
        return current, self._download(context, data, end)

    def _download(self, context, data, end):
        try:
            yield data
            while not end and context != NO_CONTEXT:
                data, end = self.raw_get_file_data(context)
                if not data and not end:
                    raise ndr.NdrError("partner makes no progress")
                yield data
            if not end:
                raise ndr.NdrError("partner did not send the whole file")
        finally:
            if context != NO_CONTEXT:
                self.rdc_close(context)
