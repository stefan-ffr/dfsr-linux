"""Server side of FrsTransport ([MS-FRS2] 3.2): partners fetch from us.

Handler answers the calls. What is in a replicated folder comes from an object
with this interface:

    generation                         counter, grows with every change
    version_vector()                   [Interval]
    subscribe(callback)                callback() after generation has grown
    updates(vector, kind, limit)       ([Update], status, cursor)
    open(uid)                          (Update, iterator over the FRSX stream),
                                       (Update, None) for a deleted object,
                                       KeyError for an unknown one
"""

import collections
import logging
import secrets
import threading
from uuid import UUID

from . import dcerpc, frstrans, ndr
from .rpcserver import FAULT_OP_RANGE

ERROR_FILE_NOT_FOUND = 2
ERROR_SHARING_VIOLATION = 32
ERROR_INVALID_PARAMETER = 87
ERROR_OPERATION_ABORTED = 995
CONNECTION_INVALID, CONTENTSET_NOT_FOUND = 0x2342, 0x2344
CONTENTSET_READ_ONLY = 0x2375
INCOMPATIBLE_VERSION = 0x235A
ERROR_NO_SYSTEM_RESOURCES = 1450
OBJECT_NOT_FOUND = 0x2363  # not documented, Windows sends it for unknown UIDs
MAX_TRANSFERS = 32  # open files per connection
MAX_ANSWERS = 64    # version vectors that nobody fetched

log = logging.getLogger("dfsr-server")


class Busy(Exception):
    """The file is being changed; the partner should try again."""


class Refused(Exception):
    def __init__(self, status):
        super().__init__(frstrans.error_name(status))
        self.status = status


class _Session:
    """State of one connection object (a partner that fetches from us)."""

    def __init__(self, group, connection, principal):
        self.group, self.connection = group, connection
        self.principal = principal
        self.lock = threading.RLock()
        self.reset()

    def reset(self):
        self.established = False
        self.folders = set()
        self.poll = None
        self.answers = collections.deque()  # waiting for AsyncPoll
        self.waiting = {}                   # folder: (sequence, generation)
        self.transfers = collections.OrderedDict()


class Handler:
    """partners: {connection guid: (group guid, Kerberos principal)}
    folders: {folder guid: (group guid, source)}
    unknown() is called when somebody asks who is no partner or for another
    connection: perhaps the configuration has changed."""

    def __init__(self, partners, folders, version=0x00050000,
                 unknown=lambda: None):
        self._unknown = unknown
        self.version = version
        self._folders = folders
        self._sessions = {
            connection: _Session(group, connection, principal.lower())
            for connection, (group, principal) in partners.items()}
        self._calls = {
            frstrans.OP_CHECK_CONNECTIVITY: self._check_connectivity,
            frstrans.OP_ESTABLISH_CONNECTION: self._establish_connection,
            frstrans.OP_ESTABLISH_SESSION: self._establish_session,
            frstrans.OP_REQUEST_UPDATES: self._request_updates,
            frstrans.OP_REQUEST_VERSION_VECTOR: self._request_version_vector,
            frstrans.OP_RAW_GET_FILE_DATA: self._raw_get_file_data,
            frstrans.OP_RDC_CLOSE: self._rdc_close,
            frstrans.OP_INITIALIZE_FILE_TRANSFER: self._initialize_transfer,
        }
        for guid, (_, source) in folders.items():
            source.subscribe(lambda guid=guid: self._changed(guid))

    def is_partner(self, principal):
        """For rpcserver.Server(allowed=...)."""
        known = any(session.principal == principal.lower()
                    for session in self._sessions.values())
        if not known:
            self._unknown()
        return known

    def handle(self, call):
        if call.opnum == frstrans.OP_ASYNC_POLL:
            self._async_poll(call)
            return
        function = self._calls.get(call.opnum)
        if function is None:
            log.warning("call %d is not implemented", call.opnum)
            raise dcerpc.RpcFault(FAULT_OP_RANGE)
        reader = ndr.Reader(call.stub)
        try:
            data = function(call, reader)
        except Refused as e:
            log.warning("refused %s from %s: %s",
                        function.__name__.strip("_"), call.peer, e)
            data = self._failure(call.opnum, call.stub, e.status)
        call.reply(data)

    @staticmethod
    def _failure(opnum, stub, status):
        """All output parameters have to be present even after an error."""
        w = ndr.Writer()
        if opnum == frstrans.OP_ESTABLISH_CONNECTION:
            w.u32(0).u32(0)
        elif opnum == frstrans.OP_REQUEST_UPDATES:
            credits = int.from_bytes(stub[32:36], "little")
            (w.u32(credits).u32(0).u32(0).u32(0).u16(frstrans.UPDATE_DONE)
             .guid(UUID(int=0)).u64(0))
        elif opnum == frstrans.OP_RAW_GET_FILE_DATA:
            size = int.from_bytes(stub[20:24], "little")
            w.bytes(stub[:20]).u32(size).u32(0).u32(0).u32(0).u32(0)
        elif opnum == frstrans.OP_RDC_CLOSE:
            w.bytes(stub[:20])
        elif opnum == frstrans.OP_INITIALIZE_FILE_TRANSFER:
            r = ndr.Reader(stub)
            r.guid()
            frstrans.Update.read(r).write(w)
            r.u32(), r.u16()
            w.u16(0).align(4).bytes(frstrans.NO_CONTEXT).u32(0)
            w.u32(r.u32()).u32(0).u32(0).u32(0).u32(0)
        return w.u32(status).data()

    # --- checks ---

    def _session(self, call, connection, established=True):
        session = self._sessions.get(connection)
        if session is None or (call.peer or "").lower() != session.principal:
            raise Refused(CONNECTION_INVALID)
        if established and not session.established:
            raise Refused(CONNECTION_INVALID)
        return session

    def _folder(self, session, guid):
        if guid not in session.folders:
            raise Refused(CONTENTSET_NOT_FOUND)
        return self._folders[guid][1]

    # --- connection ---

    def _check_connectivity(self, call, r):
        group, connection = r.guid(), r.guid()
        r.finish()
        if self._session(call, connection, False).group != group:
            raise Refused(CONNECTION_INVALID)
        return ndr.Writer().u32(0).data()

    def _establish_connection(self, call, r):
        group, connection, version, _ = r.guid(), r.guid(), r.u32(), r.u32()
        r.finish()
        if connection not in self._sessions:
            self._unknown()
        session = self._session(call, connection, False)
        if session.group != group:
            raise Refused(CONNECTION_INVALID)
        if version >> 16 != self.version >> 16:
            raise Refused(INCOMPATIBLE_VERSION)
        with session.lock:
            old = session.poll
            session.reset()
            session.established = True
        if old:
            old.reply(self._poll_answer(0, ERROR_OPERATION_ABORTED, 0, []))
        log.info("%s connected, version 0x%08x", call.peer, version)
        return ndr.Writer().u32(self.version).u32(0).u32(0).data()

    def _establish_session(self, call, r):
        connection, folder = r.guid(), r.guid()
        r.finish()
        session = self._session(call, connection)
        if self._folders.get(folder, (None,))[0] != session.group:
            raise Refused(CONTENTSET_NOT_FOUND)
        if getattr(self._folders[folder][1], "read_only", False):
            raise Refused(CONTENTSET_READ_ONLY)
        with session.lock:
            session.folders.add(folder)
            session.waiting.pop(folder, None)
        log.info("%s opened folder %s", call.peer, folder)
        return ndr.Writer().u32(0).data()

    # --- version vector and notification ---

    def _request_version_vector(self, call, r):
        sequence, connection, folder = r.u32(), r.guid(), r.guid()
        kind, change, generation = r.u16(), r.u16(), r.u64()
        r.finish()
        session = self._session(call, connection)
        source = self._folder(session, folder)
        if (kind > 2 or change not in (frstrans.CHANGE_NOTIFY,
                                       frstrans.CHANGE_ALL)
                or kind and (generation or change != frstrans.CHANGE_ALL)):
            raise Refused(ERROR_INVALID_PARAMETER)
        log.debug("version vector request %d, type %d, change %d, generation %d",
                  sequence, kind, change, generation)
        if len(session.answers) >= MAX_ANSWERS:
            raise Refused(ERROR_NO_SYSTEM_RESOURCES)
        # The generation is read first: a change in between is reported again.
        current = source.generation
        if change == frstrans.CHANGE_ALL:
            self._answer(session, (sequence, 0, current, source.version_vector()))
        else:
            with session.lock:
                session.waiting[folder] = sequence, generation
            self._changed(folder)
        return ndr.Writer().u32(0).data()

    def _changed(self, folder):
        generation = self._folders[folder][1].generation
        for session in self._sessions.values():
            with session.lock:
                sequence, known = session.waiting.get(folder, (0, generation))
                if generation <= known:
                    continue
                del session.waiting[folder]
            self._answer(session, (sequence, 0, generation, []))

    def _async_poll(self, call):
        r = ndr.Reader(call.stub)
        connection = r.guid()
        r.finish()
        try:
            session = self._session(call, connection)
        except Refused as e:
            call.reply(self._poll_answer(0, 0, 0, [], e.status))
            return
        with session.lock:
            old, session.poll = session.poll, call
        if old:
            old.reply(self._poll_answer(0, ERROR_OPERATION_ABORTED, 0, []))
        self._answer(session)

    def _answer(self, session, answer=None):
        if answer:
            with session.lock:
                session.answers.append(answer)
        while True:
            with session.lock:
                if not session.poll or not session.answers:
                    return
                poll, session.poll = session.poll, None
                answer = session.answers.popleft()
            # Not under the lock: sending can block.
            if not poll.reply(self._poll_answer(*answer)):
                with session.lock:
                    session.answers.appendleft(answer)

    @staticmethod
    def _poll_answer(sequence, status, generation, vector, result=0):
        w = ndr.Writer().u32(sequence).u32(status).u64(generation)
        w.u32(len(vector)).u32(0x20000 if vector else 0).u32(0).u32(0)
        if vector:
            w.u32(len(vector))
            for entry in vector:
                w.align(8).guid(entry.db).u64(entry.low).u64(entry.high)
        return w.u32(result).data()

    # --- updates ---

    def _request_updates(self, call, r):
        connection, folder, credits = r.guid(), r.guid(), r.u32()
        r.u32()  # hash requested: ours are always known
        kind, count = r.u16(), r.u32()
        if (r.u32() != count or kind > 2
                or not 0 < credits <= frstrans.MAX_CREDITS):
            raise ndr.NdrError("invalid RequestUpdates")
        vector = []
        for _ in range(count):
            r.align(8)
            vector.append(frstrans.Interval(r.guid(), r.u64(), r.u64()))
        r.finish()
        source = self._folder(self._session(call, connection), folder)
        updates, status, cursor = source.updates(vector, kind, credits)
        w = ndr.Writer().u32(credits).u32(0).u32(len(updates))
        for update in updates:
            update.write(w)
        w.align(4)
        w.u32(len(updates)).u16(status).guid(cursor[0]).u64(cursor[1])
        return w.u32(0).data()

    # --- file transfer ---

    def _initialize_transfer(self, call, r):
        connection = r.guid()
        update = frstrans.Update.read(r)
        r.u32()  # RDC is never offered
        r.u16()
        size = r.u32()
        r.finish()
        session = self._session(call, connection)
        source = self._folder(session, update.folder)
        if size > frstrans.MAX_BUFFER:
            raise ndr.NdrError("buffer too large")
        try:
            current, chunks = source.open(update.uid)
        except Busy as e:
            log.info("%s", e)
            raise Refused(ERROR_SHARING_VIOLATION) from e
        except KeyError as e:
            raise Refused(OBJECT_NOT_FOUND) from e
        except (OSError, ValueError, RuntimeError) as e:
            log.warning("cannot send %s: %s", update.name, e)
            raise Refused(ERROR_FILE_NOT_FOUND) from e
        context = b"\0" * 4 + secrets.token_bytes(16)
        if chunks is None:
            # Like Windows: success, no data, but not the end of a file either.
            data, end = b"", False
        else:
            transfer = _Transfer(chunks)
            data, end = self._read(transfer, size)
        if end or chunks is None:
            context = frstrans.NO_CONTEXT
        else:
            with session.lock:
                session.transfers[context] = transfer
                while len(session.transfers) > MAX_TRANSFERS:
                    session.transfers.popitem(last=False)[1].close()
        w = ndr.Writer()
        current.write(w)
        w.u16(frstrans.STAGING_REQUIRED).align(4).bytes(context).u32(0x20000)
        # FRS_RDC_FILEINFO without signature levels
        w.u32(0).u64(0).u64(0).u16(1).u16(1).u8(0).u16(0)
        return self._buffer(w, size, data, end)

    @staticmethod
    def _read(transfer, size):
        try:
            return transfer.read(size)
        except (OSError, ValueError) as e:
            transfer.close()
            log.warning("transfer aborted: %s", e)
            raise Refused(ERROR_FILE_NOT_FOUND) from e

    @staticmethod
    def _buffer(w, size, data, end):
        w.align(4).u32(size).u32(0).u32(len(data)).bytes(data)
        return w.u32(len(data)).u32(int(end)).u32(0).data()

    def _transfer(self, call, context):
        for session in self._sessions.values():
            transfer = session.transfers.get(context)
            if transfer and (call.peer or "").lower() == session.principal:
                return session, transfer
        raise Refused(ERROR_INVALID_PARAMETER)

    def _raw_get_file_data(self, call, r):
        context, size = r.bytes(20), r.u32()
        r.finish()
        if size > frstrans.MAX_BUFFER:
            raise ndr.NdrError("buffer too large")
        _, transfer = self._transfer(call, context)
        data, end = self._read(transfer, size)
        return self._buffer(ndr.Writer().bytes(context), size, data, end)

    def _rdc_close(self, call, r):
        context = r.bytes(20)
        r.finish()
        if context != frstrans.NO_CONTEXT:
            session, transfer = self._transfer(call, context)
            with session.lock:
                session.transfers.pop(context, None)
            transfer.close()
        return ndr.Writer().bytes(frstrans.NO_CONTEXT).u32(0).data()


class _Transfer:
    def __init__(self, chunks):
        self._chunks = chunks
        self._buffer = b""
        self._end = False
        self._lock = threading.Lock()

    def close(self):
        with self._lock:
            self._chunks.close()

    def read(self, size):
        """Return (data, end of file)."""
        with self._lock:
            parts, length = [self._buffer], len(self._buffer)
            while not self._end and length <= size:
                part = next(self._chunks, None)
                if part is None:
                    self._end = True
                else:
                    parts.append(part)
                    length += len(part)
            data = b"".join(parts)
            self._buffer = data[size:]
            return data[:size], self._end and not self._buffer


KINDS = {frstrans.UPDATE_TOMBSTONES: (0,),  # which values of Update.present
         frstrans.UPDATE_LIVE: (1,)}


def answer(found, limit):
    """What a RequestUpdates call returns: ([Update], status, cursor). found has
    more than limit entries if there are more, ordered by version."""
    part = found[:limit]
    cursor = (part[-1].gvsn_db, part[-1].gvsn_version) if part else (UUID(int=0), 0)
    status = (frstrans.UPDATE_MORE if len(part) < len(found)
              else frstrans.UPDATE_DONE)
    return part, status, cursor


def page(updates, vector, kind, limit):
    """answer() from a collection of all updates.

    [MS-FRS2] 3.3.4.6.1: after an incomplete answer to UPDATE_ALL the client
    asks for the tombstones after the cursor, then for all live files.
    """
    wanted = {entry.db: [] for entry in vector}
    for entry in vector:
        wanted[entry.db].append(entry)
    present = KINDS.get(kind, (0, 1))
    return answer(sorted(
        (u for u in updates if u.present in present
         and any(e.low < u.gvsn_version <= e.high
                 for e in wanted.get(u.gvsn_db, ()))),
        key=lambda u: (u.gvsn_db.bytes_le, u.gvsn_version)), limit)
