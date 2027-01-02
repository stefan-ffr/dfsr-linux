"""Bring a directory to the state of a partner's replicated folder.

Local changes are only noticed if scanner.py runs as well; otherwise they are
overwritten. Files that are not known are never deleted. If one is in the way,
or if a local change loses against the partner's, it is kept in
<root>/.dfsr-staging/foreign, where the oldest are deleted when they need too
much space. What was there before the first complete copy from a partner is kept
in .dfsr-staging/preexisting instead and never deleted.

Crash safety: an object that has to move or disappear is first renamed to
<staging>/<uid>. If such an entry exists, it is the object, whatever the
database says. The new location is recorded before the final rename, so an
object is always at its recorded place or in staging. The version vector is
stored only after everything succeeded, so an interrupted run is repeated and
skips what is already in place.
"""

import collections
import concurrent.futures
import contextlib
import ctypes
import errno
import functools
import logging
import os
import queue
import secrets
import shutil
import sqlite3
import stat
import threading
import time
from uuid import UUID, uuid4

from . import frstrans, marshal, ndr, xpress
from .filestore import (REPARSE_POINT, ObjectWriter, Unsupported, listing,
                        metadata_digest, to_filetime)
from .filters import Filter

STAGING = ".dfsr-staging"
FOREIGN = "foreign"
LAST_TIME = 2 ** 64 - 1
FENCE = 3  # what Windows uses for ordinary changes
PREEXISTING = "preexisting"
CLEAN_ERRORS = OSError, RecursionError  # users may have made very deep trees
KEEP = 3600      # seconds in which nothing is deleted from FOREIGN
GONE, PRESENT, SKIPPED = 0, 1, 2
MAX_DEPTH = 400
MANY = 16        # files that are worth further connections
NEWS_INTERVAL = 10  # seconds between looks for newer changes in a long run
IN_USE = 32  # ERROR_SHARING_VIOLATION: somebody writes to it
INCOMPLETE = ""  # order of an object that has to be fetched again
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

SETTLE_INTERVAL = 5  # seconds until something new is durable, see _settle()
PORTION = 1000  # objects that are announced at the same time, see State
_libc = ctypes.CDLL(None, use_errno=True)

log = logging.getLogger("dfsr-receive")
# raw: the FRS_UPDATE. seen: fingerprint of the file as it was replicated.
Record = collections.namedtuple(
    "Record", "parent name directory state gvsn order raw seen")
COLUMNS = "parent, name, directory, state, gvsn, ord, raw, seen"
FIRST_VERSION = 9  # lower ones are reserved
Result = collections.namedtuple("Result", "stored removed skipped failed")


class ReceiveError(Exception):
    pass


class Vanished(ReceiveError):
    """The partner has deleted the object since it made its list."""

    def __init__(self, update):
        super().__init__("deleted by the partner in the meantime")
        self.update = update


class TooDeep(ReceiveError, Unsupported):
    pass


def _space(name, parent):
    """Bytes on disk of a directory with everything below."""
    total = 0
    for _, _, files, fd in os.fwalk(name, dir_fd=parent):
        total += os.fstat(fd).st_blocks * 512
        for file in files:
            total += os.stat(file, dir_fd=fd, follow_symlinks=False).st_blocks * 512
    return total


def subtract(vector, known):
    """The intervals of vector that known does not cover."""
    have = collections.defaultdict(list)
    for entry in known:
        have[entry.db].append(entry)
    result = []
    for db, low, high in vector:
        for entry in sorted(have[db], key=lambda e: e.low):
            if entry.high <= low or entry.low >= high:
                continue
            if entry.low > low:
                result.append(frstrans.Interval(db, low, entry.low))
            low = max(low, entry.high)
        if low < high:
            result.append(frstrans.Interval(db, low, high))
    return result


def order(update):
    """Total order of updates to one UID ([MS-FRS2] 3.3.4.6.2), as a string."""
    return "%016x%d%016x%016x%s%016x%s%016x" % (
        update.fence, update.is_directory, update.created, update.clock,
        update.uid_db.bytes_le.hex(), update.uid_version,
        update.gvsn_db.bytes_le.hex(), update.gvsn_version)


def is_sign(update):
    """Not a file, but a sign of life of a member or the news that it is gone.

    [MS-FRS2] 3.3.4.6.2, "version vector tombstones". Windows sends one when the
    service starts and every 15 days, and forgets members that were quiet for 60
    days."""
    return update.uid_version == 2


def sign_uid(folder, db):
    return UUID(int=folder.int ^ db.int), 2


def key(uid):
    return "%s-%d" % uid


_uuid = functools.lru_cache(1000)(UUID)  # there are few, but used very often


def split_key(text):
    db, version = text.rsplit("-", 1)
    return _uuid(db), int(version)


def union(first, second):
    """All versions that at least one of the vectors contains."""
    result = []
    for db, low, high in sorted([*first, *second],
                                key=lambda e: (e.db.bytes_le, e.low)):
        if result and result[-1].db == db and low <= result[-1].high:
            result[-1] = result[-1]._replace(high=max(high, result[-1].high))
        else:
            result.append(frstrans.Interval(db, low, high))
    return result


def covers(vector, db, version):
    return any(e.db == db and e.low < version <= e.high for e in vector)


def clean(name):
    """Skipped names may be invalid UTF-16, which SQLite cannot store."""
    if name.isascii():
        return name
    return name.encode("utf-8", "replace").decode("utf-8")


def fold(name):
    """Windows ignores case when it compares names."""
    return clean(name).upper()


def pack(update):
    writer = ndr.Writer()
    update.write(writer)
    return writer.data()


def unpack(raw):
    return frstrans.Update.read(ndr.Reader(raw))


def fingerprint(fd):
    """Tells whether a file has changed since: "inode size mtime ctime digest".
    Size and times of a directory follow from its entries and are left out."""
    info = os.fstat(fd)
    size, written = info.st_size, info.st_mtime_ns
    if stat.S_ISDIR(info.st_mode):
        size = written = 0
    return "%d %d %d %d %s" % (info.st_ino, size, written, info.st_ctime_ns,
                               metadata_digest(fd))


def same(first, second):
    """Compare fingerprints. The ctime alone says nothing."""
    if not first or not second:
        return False
    first, second = first.split(), second.split()
    del first[3], second[3]
    return first == second


def _version(update):
    return update.gvsn_db, update.gvsn_version


def _position(update):
    """The columns origin, number, present."""
    return (update.gvsn_db.bytes_le.hex(), "%016x" % update.gvsn_version,
            int(bool(update.present)))


def running_system():
    """Changes with every start of the machine or the container."""
    with open("/proc/sys/kernel/random/boot_id") as f:
        boot = f.read().strip()
    with open("/proc/1/stat", "rb") as f:
        return "%s %d" % (boot, int(f.read().rpartition(b")")[2].split()[19]))


def sync_file_system(fd):
    if _libc.syncfs(fd):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


class State:
    """What is in the directory, and which versions are known."""

    def __init__(self, path):
        self.path = path
        self.settle_first = lambda: None  # set by Receiver
        # Receiver.lock serializes access from different threads.
        self.touched = None  # for the scanner: directories with changed records
        self._db = sqlite3.connect(path, isolation_level=None,
                                   check_same_thread=False)
        self._db.executescript("""
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            CREATE TABLE IF NOT EXISTS objects (
                uid TEXT PRIMARY KEY, parent TEXT, name TEXT, directory INT,
                state INT, gvsn TEXT, ord TEXT, raw BLOB, seen TEXT,
                folded TEXT);
            CREATE TABLE IF NOT EXISTS vector (db TEXT, low TEXT, high TEXT);
            CREATE TABLE IF NOT EXISTS times (
                uid TEXT PRIMARY KEY, accessed INT, written INT);
            CREATE TABLE IF NOT EXISTS info (name TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE IF NOT EXISTS arriving (uid TEXT PRIMARY KEY, raw BLOB);
        """)
        if self._info("format") == "1":
            # Without the vector everything is listed and filled in again.
            self._db.executescript("""
                BEGIN IMMEDIATE;
                ALTER TABLE objects ADD COLUMN raw BLOB;
                ALTER TABLE objects ADD COLUMN seen TEXT;
                ALTER TABLE objects ADD COLUMN folded TEXT;
                DELETE FROM vector;
                UPDATE info SET value = '2' WHERE name = 'format';
                COMMIT;
            """)
        columns = {row[1] for row in self._db.execute("PRAGMA table_info(objects)")}
        if "origin" not in columns:
            self._db.execute("BEGIN IMMEDIATE")
            for column in ("origin TEXT", "number TEXT", "present INT"):
                self._db.execute("ALTER TABLE objects ADD COLUMN " + column)
            for uid, raw in self._db.execute(
                    "SELECT uid, raw FROM objects WHERE raw IS NOT NULL").fetchall():
                self._db.execute(
                    "UPDATE objects SET origin = ?, number = ?, present = ? "
                    "WHERE uid = ?", (*_position(unpack(raw)), uid))
            self._db.execute("COMMIT")
        self._db.execute("CREATE INDEX IF NOT EXISTS names "
                         "ON objects (parent, folded)")
        self._db.execute("CREATE INDEX IF NOT EXISTS versions "
                         "ON objects (origin, present, number)")

    def close(self):
        self._db.close()

    def bind(self, folder, root):
        """Refuse to use the state with another folder or directory."""
        wanted = {"folder": str(folder), "root": root, "format": "2"}
        have = dict(self._db.execute("SELECT name, value FROM info"))
        if not have:
            self._db.executemany("INSERT INTO info VALUES (?, ?)",
                                 wanted.items())
        elif any(have.get(name) != wanted[name] for name in wanted):
            raise ReceiveError("the state file belongs to folder %s in %s"
                               % (have.get("folder"), have.get("root")))

        if self._info("db") is None:
            # Every state file is a database of its own: after the loss of a
            # state no version number is used twice.
            self._db.execute("INSERT INTO info VALUES ('db', ?)", (str(uuid4()),))
            self._db.execute("INSERT INTO info VALUES ('version', ?)",
                             (str(FIRST_VERSION),))

    def _info(self, name):
        row = self._db.execute("SELECT value FROM info WHERE name = ?",
                               (name,)).fetchone()
        return row and row[0]

    @property
    def db(self):
        """GUID of the versions that originate here."""
        return UUID(self._info("db"))

    @property
    def version(self):
        """The last version used here."""
        return int(self._info("version"))

    def everything(self):
        """The version vector including the versions that originate here."""
        if self.version == FIRST_VERSION:
            return self.vector
        return union(self.vector, [frstrans.Interval(
            self.db, FIRST_VERSION, self.version)])

    @property
    def synchronized(self):
        """Whether one complete run has succeeded."""
        return bool(self.everything())

    def get(self, uid):
        row = self._db.execute("SELECT %s FROM objects WHERE uid = ?" % COLUMNS,
                               (key(uid),)).fetchone()
        if row is None:
            return None
        return Record(split_key(row[0]), *row[1:])

    def objects(self, state=None):
        """[(uid, Record)]"""
        rows = self._db.execute(
            "SELECT uid, %s FROM objects WHERE state = ? OR ? IS NULL" % COLUMNS,
            (state, state))
        return [(split_key(uid), Record(split_key(parent), *rest))
                for uid, parent, *rest in rows]

    def versions(self, vector, present, limit):
        """At most limit updates inside of the vector, ordered by version."""
        found = []
        for db, low, high in union(vector, []):
            if len(found) == limit:
                break
            # One query per value lets SQLite use the index for the order, too.
            some = [raw for value in present for raw in self._db.execute(
                "SELECT raw, number FROM objects WHERE origin = ? AND present = ? "
                "AND number > ? AND number <= ? "
                "AND (state != ? OR uid LIKE '%-2') "  # see is_sign()
                "ORDER BY number LIMIT ?",
                (db.bytes_le.hex(), value, "%016x" % low, "%016x" % high,
                 SKIPPED, limit - len(found)))]
            some.sort(key=lambda row: row[1])
            found += [unpack(raw) for raw, _ in some[:limit - len(found)]]
        return found

    def named(self, parent, name):
        """Present objects with this name: [(uid, Record)]"""
        rows = self._db.execute(
            "SELECT uid, %s FROM objects WHERE parent = ? AND folded = ? "
            "AND state = ?" % COLUMNS, (key(parent), fold(name), PRESENT))
        return [(split_key(uid), Record(split_key(above), *rest))
                for uid, above, *rest in rows]

    def content(self, parent):
        """Everything that should be in this directory: [(uid, Record)]"""
        rows = self._db.execute("SELECT uid, %s FROM objects WHERE parent = ? "
                                "AND state = ?" % COLUMNS, (key(parent), PRESENT))
        return [(split_key(uid), Record(split_key(above), *rest))
                for uid, above, *rest in rows]

    def children(self, parent):
        rows = self._db.execute("SELECT uid FROM objects WHERE parent = ? "
                                "AND state = ?", (key(parent), PRESENT))
        return [split_key(uid) for uid, in rows]

    def see(self, uid, seen):
        self._db.execute("UPDATE objects SET seen = ? WHERE uid = ?",
                         (seen, key(uid)))

    def installed(self, update, seen, durable):
        """Store that the object is in its place, in one step.

        Without durable a power failure can undo it, as if the program had
        been killed just before. The next durable change makes it permanent.
        """
        with contextlib.nullcontext() if durable else self._not_durable():
            self._db.execute("BEGIN IMMEDIATE")
            try:
                self.put(update, PRESENT)
                self.see(update.uid, seen)
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def announce(self, updates):
        """These new objects are going to be stored, not durable until settle()."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._remember("running", running_system())
            self._db.executemany("INSERT OR REPLACE INTO arriving VALUES (?, ?)",
                                 [(key(u.uid), pack(u)) for u in updates])
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def settle(self, uids=None):
        """These are on disk now, or all of them."""
        self._db.execute("BEGIN IMMEDIATE")
        if uids is None:
            self._db.execute("DELETE FROM arriving")
        else:
            self._db.executemany("DELETE FROM arriving WHERE uid = ?",
                                 [(key(uid),) for uid in uids])
        self._db.execute("COMMIT")

    def recover(self):
        """After a power failure, objects that were arriving can be missing or
        incomplete, and the state may not know them. Mark them as incomplete, or
        the scanner would report the deletion, or a damaged file as a new one.
        Return how many, or None if the system has been running all the time."""
        rows = self._db.execute("SELECT raw FROM arriving").fetchall()
        if not rows or self._info("running") == running_system():
            return None
        count = 0
        self._db.execute("BEGIN IMMEDIATE")
        try:
            for raw, in rows:
                update = unpack(raw)
                record = self.get(update.uid)
                if record is None or (
                        record.state == PRESENT and record.gvsn
                        == key((update.gvsn_db, update.gvsn_version))):
                    if record is None:
                        self.put(update, PRESENT)
                    self._db.execute("UPDATE objects SET ord = ? WHERE uid = ?",
                                     (INCOMPLETE, key(update.uid)))
                    count += 1
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")
        return count

    @contextlib.contextmanager
    def _not_durable(self):
        self._db.execute("PRAGMA synchronous = NORMAL")
        try:
            yield
        finally:
            self._db.execute("PRAGMA synchronous = FULL")

    def commit(self, changes, version, incomplete=None):
        """Store local changes, [(Update, state, seen)], in one step.

        The versions that are replaced go into the vector at once, although the
        run that has brought them may not be complete: a partner keeps an object
        if it is deleted by somebody who does not know its last version."""
        # With a version of our own, recover() would not recognize an object that
        # a power failure has damaged, and partners would receive the damage.
        self.settle_first()
        vector, replaced = self.vector, []
        for update, _, _ in changes:
            old = self.get(update.uid)
            if old and old.state == PRESENT and old.order != INCOMPLETE:
                db, number = split_key(old.gvsn)
                if db != self.db and not covers(vector, db, number):
                    replaced.append((str(db), str(number - 1), str(number)))
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.executemany("INSERT INTO vector VALUES (?, ?, ?)", replaced)
            for update, state, seen in changes:
                self.put(update, state)
                self.see(update.uid, seen)
            if incomplete:
                self._db.execute("UPDATE objects SET ord = ? WHERE uid = ?",
                                 (INCOMPLETE, key(incomplete)))
            self._db.execute("UPDATE info SET value = ? WHERE name = 'version'",
                             (str(version),))
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def put(self, update, state):
        if self.touched is not None:
            old = self.get(update.uid)
            if old and old.state == PRESENT:
                self.touched.add(old.parent)
                if old.directory and state != PRESENT:
                    self.touched.add(update.uid)
            if state == PRESENT:
                self.touched.add(update.parent)
        self._db.execute(
            "INSERT OR REPLACE INTO objects (uid, parent, name, directory, "
            "state, gvsn, ord, raw, folded, origin, number, present) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (key(update.uid), key(update.parent), clean(update.name),
             update.is_directory, state,
             key((update.gvsn_db, update.gvsn_version)), order(update),
             pack(update), fold(update.name), *_position(update)))

    def skip(self, uids, filter=None):
        """Forget that these objects are stored here. Nobody is told."""
        self._touch_all()
        self._db.execute("BEGIN IMMEDIATE")
        try:
            if filter is not None:
                self._db.execute("DELETE FROM info WHERE name LIKE 'listed %'")
                self._remember("filter", filter)
            self._db.executemany(
                "UPDATE objects SET state = ?, seen = NULL WHERE uid = ?",
                [(SKIPPED, key(uid)) for uid in uids])
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def _remember(self, name, value):
        self._db.execute("INSERT OR REPLACE INTO info VALUES (?, ?)",
                         (name, value))

    @property
    def filter(self):
        """The filters that were used last, as a string, or None."""
        return self._info("filter")

    def listed(self, connection):
        """Has this partner listed everything since the filters have changed?"""
        return self._info("listed %s" % connection) is not None

    def set_listed(self, connection):
        if not self.listed(connection):
            self._remember("listed %s" % connection, "")

    def unset_listed(self, connection="%"):
        """This partner has to list everything again. Default: all of them."""
        self._db.execute("DELETE FROM info WHERE name LIKE ?",
                         ("listed %s" % connection,))

    def skipped(self, parent):
        """The last known versions of what was not stored in this directory."""
        return [unpack(raw) for raw, in self._db.execute(
            "SELECT raw FROM objects WHERE parent = ? AND state = ? "
            "AND raw IS NOT NULL", (key(parent), SKIPPED))]

    @property
    def mode(self):
        """"new": read-only since a moment ago, "ro": read-only, "back": not any
        more, but local changes from that time have to be reverted once."""
        return self._info("mode")

    @mode.setter
    def mode(self, mode):
        self._remember("mode", mode)

    @property
    def former(self):
        """GUID of the versions from here before it became read-only. Partners
        may not know all of them."""
        found = self._info("former")
        return UUID(found) if found else None

    def become_read_only(self):
        """Versions from before are treated like those of another server."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            if self.version != FIRST_VERSION:
                self._remember("former", str(self.db))
                self._remember("db", str(uuid4()))
                self._remember("version", str(FIRST_VERSION))
                self.unset_listed()
            self.mode = "new"
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def unknown_former(self, vector):
        """Objects with versions from before that are not in vector."""
        former = self.former
        return [(uid, record) for uid, record in self.objects()
                if record.state != SKIPPED and split_key(record.gvsn)[0] == former
                and not covers(vector, *split_key(record.gvsn))] if former else []

    def spoil(self, uids):
        """These have to be fetched again."""
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.executemany("UPDATE objects SET ord = ? WHERE uid = ?",
                                 [(INCOMPLETE, key(uid)) for uid in uids])
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def spoiled(self):
        return [unpack(raw) for raw, in self._db.execute(
            "SELECT raw FROM objects WHERE ord = ? AND state = ? "
            "AND raw IS NOT NULL", (INCOMPLETE, PRESENT))]

    def _touch_all(self):
        if self.touched is not None:
            self.touched.add(None)

    def forget_former(self, uids):
        self._touch_all()
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.executemany("DELETE FROM objects WHERE uid = ?",
                                 [(key(uid),) for uid in uids])
            self._db.execute("DELETE FROM info WHERE name = 'former'")
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def expire(self, before):
        """Forget what was deleted before this FILETIME; return how many. Who was
        away for longer does not learn about it any more, as on Windows. Signs of
        life stay, and directories that somebody has put something into."""
        old = [(uid,) for uid, raw in self._db.execute(
            "SELECT uid, raw FROM objects AS o WHERE state = ? AND ord != ? "
            "AND raw IS NOT NULL AND uid NOT LIKE '%-2' AND NOT EXISTS "
            "(SELECT 1 FROM objects WHERE parent = o.uid AND state != ?)",
            (GONE, INCOMPLETE, GONE)) if unpack(raw).clock < before]
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.executemany("DELETE FROM objects WHERE uid = ?", old)
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")
        return len(old)

    def put_gone(self, update):
        """If a power failure undoes this, the scanner finds the deletion."""
        with self._not_durable():
            self.put(update, GONE)

    def put_times(self, uid, times):
        """The change that records the directory itself makes it permanent."""
        with self._not_durable():
            self._db.execute("INSERT OR REPLACE INTO times VALUES (?, ?, ?)",
                             (key(uid), *times))

    def times(self):
        """Directory times that still have to be set: [(uid, times)]."""
        return [(split_key(uid), times) for uid, *times in
                self._db.execute("SELECT * FROM times")]

    def clear_times(self):
        self._db.execute("DELETE FROM times")

    @property
    def vector(self):
        return [frstrans.Interval(UUID(db), int(low), int(high)) for
                db, low, high in self._db.execute("SELECT * FROM vector")]

    @vector.setter
    def vector(self, entries):
        self._db.execute("BEGIN IMMEDIATE")
        self._db.execute("DELETE FROM vector")
        self._db.executemany("INSERT INTO vector VALUES (?, ?, ?)", [
            (str(e.db), str(e.low), str(e.high)) for e in entries])
        self._db.execute("COMMIT")


class Turns:
    """A lock that is given in the order in which it was asked for."""

    def __init__(self):
        self._queue = collections.deque()
        self._changed = threading.Condition()

    def __enter__(self):
        me = object()
        with self._changed:
            self._queue.append(me)
            self._changed.wait_for(lambda: self._queue[0] is me)

    def __exit__(self, *_):
        with self._changed:
            self._queue.popleft()
            self._changed.notify_all()

    @property
    def wanted(self):
        return len(self._queue) > 1


class Receiver:
    def __init__(self, root, state, folder, acls=None, root_fd=None):
        """root_fd: root, already opened. It belongs to the caller."""
        self.root = os.path.realpath(root)
        self.state = state
        self.root_uid = (folder, 1)
        self.acls = acls
        self.lock = threading.RLock()  # for everything that changes something
        self._receiving = Turns()  # one partner after the other
        self._runs = 0             # partners that are not finished yet
        self.filter = Filter()
        self.read_only = False         # see set_read_only()
        self.changed = lambda: None    # called when partners have to look again
        self._partner = None           # version vector of the partner
        self._connection = None        # with this partner
        self._unsynced = set()         # directories with new names
        self._coming = []              # new objects, the next one is the last
        self._announced = {}           # {uid: version} of some, see State.announce()
        self._pending = set()          # those that are here, see _settle()
        self._settle_at = 0            # time
        state.bind(folder, self.root)
        # Users may be able to rename things in root, so both directories are
        # opened once and never looked up by path again.
        self._root_fd = (os.open(self.root, DIRECTORY_FLAGS) if root_fd is None
                         else os.dup(root_fd))
        if state.synchronized and not self._exists(STAGING, self._root_fd):
            # Otherwise a missing mount would look like deleted files.
            os.close(self._root_fd)
            raise ReceiveError("%s is not the directory the state file belongs "
                               "to: %s is missing" % (root, STAGING))
        self._staging_fd = self._private_directory(STAGING, self._root_fd)
        for name in listing(self._staging_fd):
            if name.endswith(".new"):
                self._discard(name)
        count = state.recover()
        if count:
            log.warning("after a power failure, %d objects are fetched again",
                        count)
        self._settle()
        state.settle_first = lambda: self._pending and self._settle()

    def close(self):
        os.close(self._staging_fd)
        os.close(self._root_fd)

    @staticmethod
    def _private_directory(name, parent):
        """Open or create a directory that only we can use."""
        with contextlib.suppress(FileExistsError):
            os.mkdir(name, 0o700, dir_fd=parent)
        fd = os.open(name, DIRECTORY_FLAGS, dir_fd=parent)
        if os.fstat(fd).st_uid != os.geteuid():
            os.close(fd)
            raise ReceiveError("%s is not ours" % name)
        os.fchmod(fd, 0o700)
        return fd

    def _discard(self, name):
        """Delete a file or an empty directory in staging."""
        info = os.stat(name, dir_fd=self._staging_fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            os.rmdir(name, dir_fd=self._staging_fd)
        else:
            os.unlink(name, dir_fd=self._staging_fd)

    def set_filter(self, filter):
        """Call it before anything else."""
        self.filter = filter
        if self.state.filter != str(filter):
            found = {self.root_uid: False}
            records = dict(self.state.objects(PRESENT))

            def hidden(uid):
                way = []
                while uid not in found:
                    record = records.get(uid)
                    way.append(uid)
                    found[uid] = (record is not None and
                                  filter(record.name, record.directory))
                    if found[uid] or record is None:
                        break
                    uid = record.parent
                found.update(dict.fromkeys(way, found[uid]))
                return found[uid]

            skipped = [uid for uid in records if hidden(uid)]
            self.state.skip(skipped, str(filter))
            if skipped:
                log.warning("%d objects match the new filter and are not "
                            "replicated any more", len(skipped))
        for uid in self.staged():
            record = self.state.get(uid)
            if record and record.state == SKIPPED:
                self._keep_foreign(key(uid), self._staging_fd)

    def _is_filtered(self, uid):
        """Is this directory missing here because of a filter? Others are only
        missing until their parents arrive."""
        seen = set()
        while uid != self.root_uid and uid not in seen:
            seen.add(uid)
            record = self.state.get(uid)
            if record is None or record.state != SKIPPED:
                return False
            if self.filter(record.name, record.directory):
                return True
            uid = record.parent
        return False

    def set_read_only(self, read_only):
        """Call it before anything else. A read-only folder is a copy: what
        happens here is reverted (readonly.py). As on Windows, every change of
        this setting begins with that, so local changes that nobody has heard of
        are lost; files end up in .dfsr-staging/preexisting."""
        mode = self.state.mode
        if read_only and mode not in ("new", "ro"):
            self.state.become_read_only()
        elif not read_only and mode in ("new", "ro"):
            self.state.mode = "back"
        self.read_only = self.state.mode in ("new", "ro", "back")

    def _begin_former(self, vector):
        """Let a partner replace versions that only we know."""
        unknown = self.state.unknown_former(vector)
        if unknown:
            log.warning("read-only: %d local changes that the partner does not "
                        "know are reverted", len(unknown))
            self.state.unset_listed()
            self.state.spoil(uid for uid, _ in unknown)

    def _end_former(self, vector):
        """The partner had nothing in place of these."""
        left = [(uid, record) for uid, record in self.state.unknown_former(vector)
                if record.order == INCOMPLETE]
        for uid, record in left:
            if record.state == PRESENT and not record.directory:
                self._move_away(uid, record)
                if self._staged(uid):
                    self._keep_foreign(key(uid), self._staging_fd)
        for uid, record in left:
            if record.state == PRESENT and record.directory:
                self._move_away(uid, record)
                self._remove(uid)
        self.state.forget_former(uid for uid, _ in left)

    def repair(self, updates, download):
        """Fetch known versions again, for readonly.py."""
        with self._receiving, self.lock:
            self._partner = None
            result = self.apply(updates, download)
            self._sync_directories()
        return result

    def _hide(self, uid):
        """A partner has given a filtered name to an object that is here."""
        self._move_away(uid, self.state.get(uid))
        found = [uid]
        for above in found:
            found += self.state.children(above)
        for one in found:
            if self._staged(one):
                self._keep_foreign(key(one), self._staging_fd)
        self.state.skip(found)

    # --- where is an object? ---

    def staged(self):
        """UIDs that wait in the staging directory, after an interruption."""
        found = set()
        for name in listing(self._staging_fd):
            with contextlib.suppress(ValueError):
                found.add(split_key(name))
        return found

    def _staged(self, uid):
        return self._exists(key(uid), self._staging_fd)

    def _directory_fd(self, uid, depth=0, state=None):
        """Open a known directory without following symbolic links."""
        if depth > MAX_DEPTH:
            raise TooDeep("directories are nested too deeply")
        if uid == self.root_uid:
            return os.open(".", DIRECTORY_FLAGS, dir_fd=self._root_fd)
        if self._staged(uid):
            return os.open(key(uid), DIRECTORY_FLAGS, dir_fd=self._staging_fd)
        record = (state or self.state).get(uid)
        if record is None or record.state != PRESENT or not record.directory:
            raise ReceiveError("unknown parent directory")
        parent = self._directory_fd(record.parent, depth + 1, state)
        try:
            return os.open(record.name, DIRECTORY_FLAGS, dir_fd=parent)
        finally:
            os.close(parent)

    @staticmethod
    def _exists(name, parent):
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
            return True
        except FileNotFoundError:
            return False

    @staticmethod
    def _is_kind(name, parent, directory):
        """Is there an object of this kind? Somebody could have replaced a file
        by a directory of the same name."""
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return (stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode)

    # --- steps ---

    def _move_away(self, uid, record):
        """Put a known object into the staging directory, if it still exists."""
        if self._staged(uid):
            return
        try:
            parent = self._directory_fd(record.parent)
        except (ReceiveError, FileNotFoundError, NotADirectoryError):
            return
        try:
            if self._is_kind(record.name, parent, record.directory):
                os.rename(record.name, key(uid), src_dir_fd=parent,
                          dst_dir_fd=self._staging_fd)
        finally:
            os.close(parent)

    def _open(self, uid, record, state=None):
        """Open a known object at its recorded place for reading."""
        parent = self._directory_fd(record.parent, state=state)
        try:
            # O_NONBLOCK: somebody could have put a FIFO there
            return os.open(record.name, os.O_RDONLY | os.O_NOFOLLOW
                           | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
        finally:
            os.close(parent)

    def _look(self, update):
        """The fingerprint of an object that was just installed, or None."""
        if update.uid == self.root_uid:
            return None
        try:
            fd = self._open(update.uid, update)
        except (OSError, ReceiveError) as e:
            log.debug("%s: %s", update.name, e)
            return None  # the next scan looks at it
        try:
            seen = fingerprint(fd)
        except OSError:
            return None
        finally:
            os.close(fd)
        written = self._written
        if (written and not update.is_directory
                and [int(n) for n in seen.split()[:3]] != written):
            return None  # already changed again
        return seen

    def _lost(self, record, name, parent):
        """Does the partner not know what is stored locally?"""
        db, version = split_key(record.gvsn)
        if db == self.state.db and not covers(self._partner or (), db, version):
            return True
        if not record.seen or record.directory:
            return False
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                         | os.O_CLOEXEC, dir_fd=parent)
        except OSError:
            return False
        try:
            return not same(fingerprint(fd), record.seen)
        finally:
            os.close(fd)

    def _conflicts(self):
        """Name and descriptor of the directory for what has to give way."""
        # Not state.synchronized: that is also true after a local search.
        kind = (FOREIGN if self.state.vector and self.state.mode != "new"
                else PREEXISTING)
        return kind, self._private_directory(kind, self._staging_fd)

    def _keep_copy(self, name, parent):
        """Like _keep_foreign, but the file also stays where it is."""
        kind, foreign = self._conflicts()
        try:
            number = secrets.token_hex(8)
            place = self._private_directory(number, foreign)
            try:
                os.link(name, name, src_dir_fd=parent, dst_dir_fd=place,
                        follow_symlinks=False)
            finally:
                os.close(place)
        finally:
            os.close(foreign)
        log.warning("conflict: %s was replaced, the local version is in %s/%s/%s",
                    name, STAGING, kind, number)

    def _keep_foreign(self, name, parent):
        kind, foreign = self._conflicts()
        try:
            # A directory of its own: a prefix could make the name too long.
            number = secrets.token_hex(8)
            place = self._private_directory(number, foreign)
            try:
                os.rename(name, name, src_dir_fd=parent, dst_dir_fd=place)
            finally:
                os.close(place)
        finally:
            os.close(foreign)
        log.warning("%s was not ours, moved to %s/%s/%s", name, STAGING,
                    kind, number)

    def clean_foreign(self, limit):
        """Delete the oldest entries until the others need at most limit bytes.
        Return how many. Needs no lock: new entries are never touched."""
        if not self._exists(FOREIGN, self._staging_fd):
            return 0
        foreign = self._private_directory(FOREIGN, self._staging_fd)
        try:
            entries = []
            for name in listing(foreign):
                try:
                    # Moving the object into its directory has set this time.
                    changed = os.stat(name, dir_fd=foreign,
                                      follow_symlinks=False).st_mtime
                    entries.append((changed, name, _space(name, foreign)))
                except CLEAN_ERRORS as e:
                    log.warning("cannot measure %s/%s: %s", FOREIGN, name, e)
            total, count = sum(e[2] for e in entries), 0
            for changed, name, space in sorted(entries):
                if total <= limit or changed > time.time() - KEEP:
                    break
                try:
                    shutil.rmtree(name, dir_fd=foreign)
                except CLEAN_ERRORS as e:
                    log.warning("cannot delete %s/%s: %s", FOREIGN, name, e)
                    continue
                total -= space
                count += 1
            return count
        finally:
            os.close(foreign)

    def _check_name(self, name):
        if name in ("", ".", "..", STAGING) or "/" in name or "\0" in name:
            raise Unsupported("invalid name")
        try:
            if len(name.encode("utf-8")) > 255:  # strict, unlike os.fsencode
                raise Unsupported("name longer than 255 bytes")
        except UnicodeEncodeError as e:
            raise Unsupported("name is not valid Unicode") from e

    def _fetch(self, downloads, update, name, dir_fd, durable=True):
        """Write the object and return its identity. Uses a free download."""
        download = downloads.get()
        try:
            return self._receive(download, update, name, dir_fd, durable)
        finally:
            downloads.put(download)

    def _receive(self, download, update, name, dir_fd, durable):
        # The partner does not know a version that _break_cycle() has made.
        update = self._offered.get(update.uid, update)
        current, chunks = download(update)
        writer = None
        try:
            if current.uid != update.uid:
                raise ReceiveError("partner sent another object")
            if not current.present:
                if order(current) <= order(update):
                    raise ReceiveError("partner sent an older version")
                raise Vanished(current)
            writer = ObjectWriter(name, update.is_directory, self.acls, dir_fd)
            digest = marshal.parse(xpress.expand(chunks), writer)
            if any(current.hash) and digest != current.hash:
                # Not an error: Windows keeps the hash of the sender when a file
                # is only renamed, although it stores permissions differently.
                # The connection protects the data, parse() its completeness.
                log.warning("%s: hash differs from the announced one", update.name)
            writer.finish(durable)
            if update.is_directory:
                self.state.put_times(update.uid, writer.times)
            return writer.identity
        finally:
            chunks.close()
            if writer:
                writer.close()

    def _ahead(self, updates, downloads):
        """Generator: (update, None or the Future of its file in staging).

        Several files are received at the same time, but the caller installs
        them one by one, the first complete one first. Only files: directories
        are needed at their place. Ends early after self._stop.
        """
        workers = downloads.qsize()
        if workers < 2:
            for update in updates:
                if self._stop:
                    return
                yield update, None
            return

        def start(update):
            if update.is_directory or update.attributes & REPARSE_POINT:
                return update, None
            return update, pool.submit(self._fetch, downloads, update,
                                       key(update.uid) + ".new", self._staging_fd,
                                       self.state.get(update.uid) is not None)

        def finish(update, future):
            if future and not future.cancel():
                concurrent.futures.wait([future])
                if self._exists(key(update.uid) + ".new", self._staging_fd):
                    self._discard(key(update.uid) + ".new")  # was not needed

        def first():
            """Move the next one that is complete to the front."""
            if all(f and not f.done() for _, f in waiting):
                self._wait([f for _, f in waiting])
            for item in waiting:
                if not item[1] or item[1].done():
                    waiting.remove(item)
                    waiting.appendleft(item)
                    return item

        pool = concurrent.futures.ThreadPoolExecutor(workers)
        waiting = collections.deque()
        try:
            for update in updates:
                if self._stop:
                    break
                waiting.append(start(update))
                if len(waiting) > 2 * workers:
                    yield first()
                    finish(*waiting.popleft())
            while waiting:
                yield first()
                finish(*waiting.popleft())
        finally:
            for _, future in waiting:
                if future:
                    future.cancel()
            while waiting:
                finish(*waiting.popleft())
            pool.shutdown()

    def _store(self, downloads, update, fetched=None):
        """Return whether the state already has the new version."""
        if update.attributes & REPARSE_POINT:
            raise Unsupported("reparse point")
        if update.uid == self.root_uid:
            self._fetch(downloads, update, ".", self._root_fd)
            return False
        self._check_name(update.name)
        staging = self._staging_fd
        staged = key(update.uid)
        new = staged + ".new"
        old = self.state.get(update.uid)
        if self._pending and (update.uid in self._pending
                              or old and update.parent in self._pending):
            self._settle()
        parent = self._directory_fd(update.parent)
        try:
            in_place = (old is not None and old.state == PRESENT
                        and (old.parent, old.name) == (update.parent, update.name)
                        and not self._staged(update.uid)
                        and self._is_kind(update.name, parent,
                                          update.is_directory))
            if in_place and update.is_directory:
                self._written = self._fetch(downloads, update, update.name, parent)
                return False
            if update.is_directory and self._staged(update.uid):
                self._written = self._fetch(downloads, update, staged, staging)
            else:
                if update.is_directory:
                    os.mkdir(new, 0o700, dir_fd=staging)
                self._written = (fetched.result() if fetched else
                                 self._fetch(downloads, update, new, staging,
                                             durable=old is not None))
                if in_place:
                    if self._lost(old, name=update.name, parent=parent):
                        self._keep_copy(update.name, parent)
                    os.rename(new, update.name, src_dir_fd=staging,
                              dst_dir_fd=parent)
                    os.fsync(parent)
                    return False
                os.rename(new, staged, src_dir_fd=staging, dst_dir_fd=staging)
            if old is None and self._announced.get(update.uid) != _version(update):
                self._announce(update)
            if self._exists(update.name, parent):
                self._keep_foreign(update.name, parent)
            # The state must not survive a power failure without the object,
            # or the scanner would report it as deleted.
            if old is None:
                if not self._pending:
                    self._settle_at = time.monotonic() + self._settle_interval
                self._pending.add(update.uid)
                self.state.installed(update, None, durable=False)
            else:
                os.fsync(staging)
                self.state.put(update, PRESENT)
            os.rename(staged, update.name, src_dir_fd=staging, dst_dir_fd=parent)
            # If a power failure undoes this, the object is found in staging and
            # fetched again, until _synchronize() stores the version vector.
            self._unsynced.add(update.parent)
            return True
        finally:
            os.close(parent)
            if self._exists(new, staging):
                self._discard(new)

    def _put_back(self, complete):
        """Put objects in staging back that no partner tells about any more,
        for example because it has a filter for the new name. If the run was not
        complete, this is only an attempt: a partner may be waiting for them."""
        for uid in self.staged():
            record = self.state.get(uid)
            if record is None or record.state != PRESENT:
                continue
            if (not self._returns_to_place(uid, record) and complete
                    and not self._rescue(uid, record)):
                self._hide(uid)

    def _rescue(self, uid, record):
        """The directory above is deleted, but this is not, or its name is used
        again before a partner has heard of this version. Return whether it has
        got another place now, as a new version."""
        parent = record.parent
        while parent != self.root_uid:
            above = self.state.get(parent)
            if above is None or above.state == SKIPPED or self._staged(parent):
                return False
            if above.state == PRESENT:
                break
            parent = above.parent
        if not record.raw or self.read_only:
            return False
        if parent == record.parent and not self._is_unknown(record):
            return False  # its name is used again, and the partner agrees
        update, name = unpack(record.raw), record.name
        while not self._is_free(parent, name, update, {}):
            name = "%s (%s)" % (record.name[:50], secrets.token_hex(4))
        version = self.state.version + 1
        self.state.commit([(self.mint(
            update, version, name=name, parent_db=parent[0],
            parent_version=parent[1]), PRESENT, None)], version,
            incomplete=uid if record.order == INCOMPLETE else None)
        log.warning("%s could not stay in its place, it is now %s",
                    record.name, name)
        return self._returns_to_place(uid, self.state.get(uid))

    def put_back(self, uid):
        return self._returns_to_place(uid, self.state.get(uid))

    def _returns_to_place(self, uid, record):
        """Put a staged object where the state says that it is, if possible."""
        try:
            parent = self._directory_fd(record.parent)
        except (OSError, ReceiveError):
            return False
        try:
            if self._exists(record.name, parent):
                return False
            os.rename(key(uid), record.name, src_dir_fd=self._staging_fd,
                      dst_dir_fd=parent)
        except OSError:
            return False
        finally:
            os.close(parent)
        self._unsynced.add(record.parent)
        log.info("put back %s", record.name)
        return True

    def _remove(self, uid):
        """Delete a staged object. Unknown content of a directory is kept."""
        try:
            fd = os.open(key(uid), DIRECTORY_FLAGS, dir_fd=self._staging_fd)
        except FileNotFoundError:
            return
        except OSError as e:
            if e.errno not in (errno.ENOTDIR, errno.ELOOP):
                raise
        else:
            try:
                for name in listing(fd):
                    self._keep_foreign(name, fd)
            finally:
                os.close(fd)
        self._discard(key(uid))

    def _dispose(self, uid, record):
        """Remove a staged object, but keep changes nobody else has."""
        if (record and record.state == PRESENT and not record.directory
                and self._staged(uid)
                and self._lost(record, key(uid), self._staging_fd)):
            self._keep_foreign(key(uid), self._staging_fd)
        else:
            self._remove(uid)

    def _announce(self, update):
        batch = [update]
        while self._coming and len(batch) < PORTION:
            coming = self._coming.pop()
            if coming.uid != update.uid and coming.uid not in self._announced:
                batch.append(coming)
        self.state.announce(batch)
        self._announced.update((u.uid, _version(u)) for u in batch)

    def _settle(self):
        """Make everything durable that was received for the first time. Doing
        this for many objects at once is a lot faster than for each of them.
        Until then the state remembers them, see State.recover()."""
        started = time.monotonic()
        sync_file_system(self._root_fd)
        self.state.settle(self._pending if self._announced else None)
        for uid in self._pending:
            self._announced.pop(uid, None)
        self._pending.clear()
        self._unsynced.clear()
        self._settle_interval = max(SETTLE_INTERVAL,
                                    5 * (time.monotonic() - started))

    def _sync_directories(self):
        if self._pending:
            self._settle()
        while self._unsynced:
            uid = next(iter(self._unsynced))
            with contextlib.suppress(ReceiveError, FileNotFoundError,
                                     NotADirectoryError):  # deleted since
                fd = self._directory_fd(uid)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            self._unsynced.remove(uid)

    def _waits_for(self, update, live, known):
        """The closest directory above update that is in live, or None.

        known: results for directories, {} at first. They are valid until live
        or the state changes."""
        if update.uid == self.root_uid:
            return None
        way, uid = [], update.parent
        while uid not in known:
            way.append(uid)
            known[uid] = None  # an end for cycles that are only in the state
            if uid in live:
                known[uid] = uid
                break
            record = self.state.get(uid)
            if uid == self.root_uid or not record or record.state != PRESENT:
                break
            uid = record.parent
        found = known[uid]
        known.update(dict.fromkeys(way, found))
        return found

    def _keep_unknown(self, latest, dead, records):
        """What a partner has deleted without knowing its last version stays, as
        a new version, together with the directories above. Windows calls this
        reanimation."""
        if self._partner is None or self.read_only:
            return
        keep = []
        for uid, update in dead.items():
            record = records[uid]
            if (record is None or record.state != PRESENT or uid == self.root_uid
                    or self._staged(uid)):
                continue
            if self._is_unknown(record) or self._is_changed(uid, record):
                keep.append(uid)
            elif record.directory:
                below = [uid]
                for directory in below:
                    for child in self.state.children(directory):
                        if child in latest or child in below:
                            continue
                        found = self.state.get(child)
                        if self._is_unknown(found):
                            keep.append(child)
                        elif found.directory:
                            below.append(child)
        revived = {}
        for uid in keep:
            way, seen = [], set()
            while uid != self.root_uid and uid not in revived:
                record = self.state.get(uid) if uid not in seen else None
                seen.add(uid)
                if (record is None or record.state != PRESENT or not record.raw
                        or uid in dead and dead[uid].name_conflict):
                    break  # gone for good
                if uid in dead:
                    way.append((uid, record))
                uid = record.parent
            else:
                revived.update(way)
        if not revived:
            return
        version, changes = self.state.version, []
        for uid, record in revived.items():
            version += 1
            old, deleted = unpack(record.raw), dead.pop(uid)
            del latest[uid]
            changes.append((self.mint(
                old._replace(clock=max(old.clock, deleted.clock)), version,
                created=max(old.created, deleted.created),
                fence=max(old.fence, deleted.fence)), PRESENT, record.seen))
            log.info("%s was deleted elsewhere, but has changed here", record.name)
        self.state.commit(changes, version)

    def _restore_parents(self, latest, live):
        """Something new has come for a directory that is deleted here. So the
        directory comes back from the partner, as a new version. Windows calls
        this a reanimation race."""
        if self.read_only:
            return
        found = {}
        for update in list(live.values()):
            way, seen, uid = [], set(), update.parent
            while uid != self.root_uid and uid not in latest and uid not in found:
                record = self.state.get(uid) if uid not in seen else None
                seen.add(uid)
                if record is None or record.state == SKIPPED or not record.raw:
                    way = []
                    break
                if record.state == GONE:
                    old = unpack(record.raw)
                    if old.name_conflict or not old.is_directory:
                        way = []
                        break
                    way.append((uid, old))
                uid = record.parent
            found.update(way)
        if not found:
            return
        version = self.state.version
        for uid, old in found.items():
            version += 1
            live[uid] = self.mint(old, version, present=1)
            log.info("%s is needed again", old.name)
        self.state.commit([], version)

    def _is_restored(self, update, record):
        """Is this from _restore_parents()? If it cannot be stored, nobody may
        hear of the new version: it stays deleted."""
        return (update.gvsn_db == self.state.db
                and record is not None and record.state == GONE)

    def _is_unknown(self, record):
        """Has the partner never heard of this version?"""
        return (record.order != INCOMPLETE
                and not covers(self._partner, *split_key(record.gvsn)))

    def _is_changed(self, uid, record):
        """Is there something that the next search will find?"""
        try:
            fd = self._open(uid, record)
        except (OSError, ReceiveError):
            return False
        try:
            if not record.directory:
                return bool(record.seen) and not same(fingerprint(fd), record.seen)
            if not stat.S_ISDIR(os.fstat(fd).st_mode):
                return False
            names = {self.state.get(c).name for c in self.state.children(uid)}
            for entry in set(listing(fd)) - names:
                info = os.stat(entry, dir_fd=fd, follow_symlinks=False)
                directory = stat.S_ISDIR(info.st_mode)
                if ((directory or stat.S_ISREG(info.st_mode))
                        and not self.filter(entry, directory)):
                    return True
            return False
        except OSError:
            return False
        finally:
            os.close(fd)

    def _with_parents(self, uids, live):
        """uids and the directories in live they are waiting for."""
        found, known = set(), {}
        for uid in uids:
            while uid in live and uid not in found:
                found.add(uid)
                uid = self._waits_for(live[uid], live, known)
        return found

    def apply(self, updates, download, more=None, interrupt=None, urgent=()):
        """download(update) returns (current update, compressed chunks).

        more() is called if there is much to do and returns further functions
        like download, which are used at the same time.

        interrupt() is called from time to time. If it returns True, the run
        ends early and self.rest is what has to be given to the next one.
        urgent: uids that come first.
        """
        started = time.monotonic()
        self._stop, self.rest = False, []
        before = self.state.version
        latest = {}
        for update in updates:
            old = latest.get(update.uid)
            if old is None or order(update) > order(old):
                latest[update.uid] = update
        # There can be very many, so ask only once. Nothing is stored for those
        # that stay in latest until their names are cleared.
        records = {uid: self.state.get(uid) for uid in latest}
        for uid, update in list(latest.items()):
            record = records[uid]
            if is_sign(update):
                del latest[uid]
                if record is None or record.order < order(update):
                    self.state.put(update, SKIPPED)
                if (not update.present and uid
                        == sign_uid(self.root_uid[0], self.state.db)):
                    self.give_sign()
                continue
            if (record and record.raw and update.present
                    and record.order != INCOMPLETE  # see _begin_former()
                    and unpack(record.raw).name_conflict):
                del latest[uid]  # has lost its name for good
                continue
            if (update.present and uid != self.root_uid
                    and self.filter(update.name, update.is_directory)):
                del latest[uid]
                if record and record.order >= order(update):
                    continue
                if record and record.state == PRESENT:
                    self._hide(uid)
                self.state.put(update, SKIPPED)
                continue
            if record and self._buried_elsewhere(record, update):
                if (record.state == PRESENT and not self._staged(uid)
                        and uid != self.root_uid
                        and (record.parent, record.name)
                        != (update.parent, clean(update.name))):
                    # Renamed here in the meantime, so the conflict is over.
                    # The scanner finds it as a new object.
                    log.info("%s becomes a new object", record.name)
                    self.state.put(update, GONE)
                    del latest[uid]
                continue
            if record and record.order >= order(update):
                staged = self._staged(uid)
                if (not record.raw and record.state == PRESENT
                        and uid != self.root_uid
                        and (record.parent, record.name)
                        != (update.parent, clean(update.name))):
                    continue  # never trust a place that _store() did not check
                if (record.order == order(update) and not record.raw
                        and not staged):  # from a state file of format 1
                    if record.state == PRESENT:
                        self._written = None
                        self.state.installed(update, self._look(update), True)
                    else:
                        self.state.put(update, record.state)
                if staged and (record.state == PRESENT and record.raw
                               and record.order > order(update)):
                    # Ours is newer. The partner may be waiting for it, too.
                    staged = not self._returns_to_place(uid, record)
                if record.state == GONE or (record.state == PRESENT
                                            and not staged):
                    del latest[uid]
        live = {u: x for u, x in latest.items() if x.present}
        dead = {u: x for u, x in latest.items() if not x.present}

        self._keep_unknown(latest, dead, records)
        self._restore_parents(latest, live)

        self.returned = set()  # directories that were missing until now
        self._offered = {}

        self._losers = self._losing_directories(live, dead)

        # Clear all names first, so swapped or reused names do not collide.
        for uid, update in latest.items():
            if uid in self._losers:
                continue
            record = records[uid]
            if record and record.state == PRESENT and uid != self.root_uid and (
                    uid in dead
                    or (record.parent, record.name) != (update.parent, update.name)):
                self._move_away(uid, record)

        new = {uid for uid, record in records.items() if record is None}
        downloads = queue.SimpleQueue()
        downloads.put(download)
        if more and len(live) >= MANY:
            for function in more():
                downloads.put(function)
        stored = skipped = removed = 0
        failed = []
        urgent = self._with_parents(urgent, live)
        # Beginning again is not free, so do not do it too often.
        pause = NEWS_INTERVAL and max(NEWS_INTERVAL, 5 * (time.monotonic() - started))
        look = time.monotonic() + pause
        while live and not self._stop:  # parents before children
            known = {}
            ready = [x for x in live.values()
                     if self._waits_for(x, live, known) is None]
            if not ready:
                ready = [self._break_cycle(live, dead)]
            first = [x for x in ready if x.uid in urgent]
            if urgent and not first:
                urgent = ()
                look = time.monotonic() + pause  # the others get some time, too
            ready = first or ready
            # Changes of what users have here already before new objects, and
            # the latest first: a large copy may have begun long ago.
            ready.sort(key=lambda x: (x.uid in new, -x.clock))
            self._coming = [x for x in reversed(ready) if x.uid in new]
            with contextlib.closing(self._ahead(ready, downloads)) as ahead:
                for update, fetched in ahead:
                    del live[update.uid]
                    self._pause()
                    if (interrupt and not self._stop
                            and time.monotonic() > look):
                        self._stop = interrupt()
                        look = time.monotonic() + pause
                    if self._outdated(update):
                        log.info("%s is newer here", update.name)
                        continue
                    self._written = None
                    hidden = self._is_hidden(update)
                    if hidden and not self.returned:
                        # First, in case that this run does not end well.
                        self.state.unset_listed(self._connection)
                    try:
                        self._require_parent(update)
                        if self._name_conflict(update):
                            removed += 1
                            continue
                        recorded = self._store(downloads, update, fetched)
                    except Vanished as e:
                        old = self.state.get(update.uid)
                        if update.is_directory and old and old.state == PRESENT:
                            # Its entries have to go first; the next list has them.
                            log.error("failed %s: %s", update.name, e)
                            failed.append(update.uid)
                            continue
                        if (old and old.state == PRESENT
                                and not self._staged(update.uid)):
                            self._move_away(update.uid, old)
                        self._dispose(update.uid, old)
                        if not self._is_restored(update, old):
                            self.state.put(e.update, GONE)
                        log.info("removed %s", update.name)
                        removed += 1
                    except Unsupported as e:
                        old = self.state.get(update.uid)
                        if self._is_restored(update, old):
                            log.info("%s stays deleted: %s", update.name, e)
                            continue
                        if old and old.state == PRESENT:
                            if (update.is_directory
                                    and self._is_filtered(update.parent)):
                                self._hide(update.uid)
                                self.state.put(update, SKIPPED)
                                skipped += 1
                                continue
                            if update.is_directory:
                                log.error("failed %s: %s", update.name, e)
                                failed.append(update.uid)
                                continue
                            self._move_away(update.uid, old)
                        self._dispose(update.uid, old)
                        log.warning("skipped %s: %s", update.name, e)
                        self.state.put(update, SKIPPED)
                        skipped += 1
                    except (OSError, ValueError, ReceiveError,
                            frstrans.FrsError) as e:
                        if getattr(e, "code", None) == IN_USE:
                            log.info("%s is in use at the partner, trying again "
                                     "later", update.name)
                        else:
                            log.error("failed %s: %s", update.name, e)
                        failed.append(update.uid)
                    else:
                        log.info("stored %s", update.name)
                        if hidden:
                            self.returned.add(update.uid)
                        record = records.get(update.uid)
                        if (record and record.state == SKIPPED
                                and update.gvsn_db == self.state.db
                                and record.gvsn == key((update.gvsn_db,
                                                        update.gvsn_version))):
                            # Nobody was told about our version while a filter
                            # matched, and nobody would ask for it any more.
                            version = self.state.version + 1
                            update = self.mint(update, version)
                            self.state.commit([(update, PRESENT, None)], version)
                            recorded = False
                        self.state.installed(
                            update, self._look(update), durable=not recorded)
                        if self._pending and time.monotonic() > self._settle_at:
                            self._settle()
                        stored += 1
        if live and self._stop:
            # The times of directories and what was deleted have to wait, too.
            self.rest = [*live.values(), *dead.values()]
            if self.state.version != before:
                self.changed()
            return Result(stored, removed, skipped, len(failed))
        # They are out of sight already. The losers must not wait for another run,
        # which would not recognize them.
        for uid in sorted(dead, key=lambda x: x not in self._losers):
            if not self._stop:
                self._pause()
                if interrupt and time.monotonic() > look:
                    self._stop = interrupt()
                    look = time.monotonic() + pause
            if self._stop and uid not in self._losers:
                self.rest.append(dead[uid])
                continue
            update = dead[uid]
            if self._outdated(update):
                continue
            record = self.state.get(uid)
            if uid in self._losers and record.state == PRESENT:
                if failed:
                    continue  # the winner may be missing, so try again
                if (record.parent, record.name) != (update.parent,
                                                    clean(update.name)):
                    log.info("%s becomes a new object", record.name)
                    self.state.put(update, GONE)
                    continue
                self._move_away(uid, record)
            if self._staged(uid):
                record = self.state.get(uid)
                try:
                    if (record and not record.directory
                            and self._buried_elsewhere(record, update)):
                        # The partner knows the version but not the content.
                        self._keep_foreign(key(uid), self._staging_fd)
                    else:
                        self._dispose(uid, record)
                except OSError as e:
                    log.error("failed to remove %s: %s", update.name, e)
                    failed.append(uid)
                    continue
                log.info("removed %s", update.name)
                removed += 1
            self.state.put_gone(update)
        if self.rest:
            if self.state.version != before:
                self.changed()
            return Result(stored, removed, skipped, len(failed))
        # Filling a directory changed its times.
        for uid, times in self.state.times():
            record = self.state.get(uid)
            if uid != self.root_uid and (record is None
                                         or record.state != PRESENT):
                continue
            try:
                fd = self._directory_fd(uid)
            except (OSError, ReceiveError) as e:
                log.warning("times of %s not set: %s", key(uid), e)
                continue
            try:
                os.utime(fd, ns=tuple(times))
            finally:
                os.close(fd)
        self.state.clear_times()
        if self.state.version != before:
            self.changed()
        return Result(stored, removed, skipped, len(failed))

    # --- conflicts ([MS-FRS2] 3.3.4.6.2) ---

    def mint(self, update, version, **fields):
        """A local change of update."""
        return update._replace(
            clock=max(to_filetime(time.time_ns()),
                      min(update.clock + 1, LAST_TIME)),
            gvsn_db=self.state.db, gvsn_version=version, **fields)

    def give_sign(self):
        """Tell everybody that this member is still there, see is_sign()."""
        version = self.state.version + 1
        folder = self.root_uid[0]
        uid, clock = sign_uid(folder, self.state.db), 0
        old = self.state.get(uid)
        if old:
            old = unpack(old.raw)
            # The clock comes from a partner; it must still fit into 64 bits.
            clock = min(old.clock + (not old.present), LAST_TIME)
        self.state.commit([(frstrans.Update(
            1, 0, 0, FENCE, clock, 0, folder, bytes(20), bytes(16), *uid,
            self.state.db, version, UUID(int=0), 0, "VersionVectorTombstone", 0),
            SKIPPED, None)], version)

    def _bury(self, update):
        """Tell everybody that update has lost its name."""
        version = self.state.version + 1
        self.state.commit([(self.mint(update, version, present=0,
                                      name_conflict=1), GONE, None)], version)

    def _name_conflict(self, update):
        """Return True if update loses its name to another object."""
        if update.uid == self.root_uid:
            return False
        for uid, record in self.state.named(update.parent, update.name):
            if uid == update.uid or self._staged(uid) or not record.raw:
                continue
            try:
                parent = self._directory_fd(record.parent)
            except (OSError, ReceiveError):
                continue
            try:
                if not self._is_kind(record.name, parent, record.directory):
                    continue  # gone, or replaced by something unknown
                if (record.order == INCOMPLETE and self.state.former
                        and split_key(record.gvsn)[0] == self.state.former):
                    self._move_away(uid, record)  # see _begin_former()
                    continue
                other = unpack(record.raw)
                if self.read_only:
                    # Partners do not keep two objects with one name. Something
                    # here is outdated, or they have not settled it yet.
                    if order(other) > order(update):
                        raise ReceiveError("another object has this name")
                    self._move_away(uid, record)
                    self.state.spoil([uid])
                    continue
                log.warning("conflict: two objects are named %s", update.name)
                if order(other) > order(update) and uid not in self._losers:
                    if self._staged(update.uid):
                        self._keep_foreign(key(update.uid), self._staging_fd)
                    self._bury(update)
                    return True
                if other.is_directory and update.is_directory:
                    self._merge(uid, other, update, record.name, parent)
                else:
                    self._keep_foreign(record.name, parent)
                    self._bury(other)
            finally:
                os.close(parent)
        return False

    def _break_cycle(self, live, dead):
        """Two sides have moved directories into each other. Return the update
        to store: one of them stays where it was, as a new version."""
        known, seen, uid = {}, [], next(iter(live))
        while uid not in seen:
            seen.append(uid)
            uid = self._waits_for(live[uid], live, known)
        cycle = [live[u] for u in seen[seen.index(uid):]]
        for update in cycle:
            record = self.state.get(update.uid)
            if (record and record.state == PRESENT
                    and self._is_safe(record.parent, live, dead)
                    and self._is_free(record.parent, record.name, update, live)):
                parent, name = record.parent, record.name
                break
        else:
            update, parent = cycle[0], self.root_uid
            name = first = clean(update.name)
            try:
                self._check_name(name)
            except Unsupported:
                name = first = "directory"
            while not self._is_free(parent, name, update, live):
                name = "%s (%s)" % (first[:50], secrets.token_hex(4))
        log.warning("conflict: %s was moved into a directory below itself, "
                    "it becomes %s", update.name, name)
        if self._is_hidden(update):
            self.state.unset_listed(self._connection)
            self.returned.add(update.uid)
        version = self.state.version + 1
        kept = self.mint(update, version, name=name, parent_db=parent[0],
                         parent_version=parent[1])
        record = self.state.get(update.uid)
        if record:
            self._move_away(update.uid, record)
        if not self._staged(update.uid):
            # Otherwise the scanner would think that it was deleted.
            os.mkdir(key(update.uid), 0o700, dir_fd=self._staging_fd)
        os.fsync(self._staging_fd)  # as in _store()
        # Its permissions may be older than this version.
        self.state.commit([(kept, PRESENT, None)], version,
                          incomplete=update.uid)
        self._offered[update.uid] = update
        live[update.uid] = kept
        return kept

    def _is_safe(self, uid, live, dead):
        """Is this directory in its place, and does it stay there?"""
        for _ in range(MAX_DEPTH):
            if uid == self.root_uid:
                return True
            record = self.state.get(uid)
            if (uid in live or uid in dead or not record
                    or record.state != PRESENT or self._staged(uid)):
                return False
            uid = record.parent
        return False

    def _is_free(self, parent, name, update, live):
        place = parent, fold(name)
        if (any(uid != update.uid for uid, _ in self.state.named(parent, name))
                or any((x.parent, fold(x.name)) == place for x in live.values()
                       if x.uid != update.uid)):
            return False
        try:
            fd = self._directory_fd(parent)
        except (OSError, ReceiveError):
            return False
        try:
            return not self._exists(name, fd)
        finally:
            os.close(fd)

    def _losing_directories(self, live, dead):
        """Directories here that have lost their name to one in live.

        They must not be cleared away: _merge() gives their entries, which the
        partner could not store, to the winner when it is created."""
        winners = {(u.parent, fold(u.name)) for u in live.values()
                   if u.is_directory}
        losers = set()
        for uid, update in dead.items():
            record = self.state.get(uid)
            if (update.name_conflict and record and record.state == PRESENT
                    and record.directory and record.raw
                    and not self._staged(uid)
                    and (record.parent, record.name) == (update.parent,
                                                         clean(update.name))
                    and (record.parent, fold(record.name)) in winners):
                losers.add(uid)
        return losers

    def _merge(self, uid, loser, winner, name, parent):
        """The directory becomes the winner, its entries stay."""
        if self._staged(winner.uid):  # both exist here
            self._keep_foreign(key(winner.uid), self._staging_fd)
        if name != winner.name:
            os.rename(name, winner.name, src_dir_fd=parent, dst_dir_fd=parent)
        version = self.state.version
        changes = [(winner, PRESENT, None)]
        for child in self.state.children(uid):
            record = self.state.get(child)
            version += 1
            changes.append((self.mint(
                unpack(record.raw), version, parent_db=winner.uid_db,
                parent_version=winner.uid_version), PRESENT, record.seen))
        version += 1
        changes.append((self.mint(loser, version, present=0, name_conflict=1),
                        GONE, None))
        # Its permissions are still those of the loser.
        self.state.commit(changes, version, incomplete=winner.uid)

    def _is_hidden(self, update):
        """Have entries of this directory been skipped because it was missing?"""
        if not update.is_directory:
            return False
        record = self.state.get(update.uid)
        return record is not None and record.state != PRESENT

    def skipped_in(self, directories):
        """What the partner has and was skipped because of these directories.

        Nobody lists it again, because it is not new. Asking for everything
        would help as well, but Windows needs 16 ms for every object."""
        found, elsewhere = [], False
        directories = list(directories)
        for uid in directories:
            for update in self.state.skipped(uid):
                if update.is_directory and update.uid not in directories:
                    directories.append(update.uid)
                if covers(self._partner, update.gvsn_db, update.gvsn_version):
                    found.append(update)
                else:
                    elsewhere = True
        if elsewhere:
            self.state.unset_listed()
        return found

    def _require_parent(self, update):
        if update.uid == self.root_uid or update.parent == self.root_uid:
            return
        parent = self.state.get(update.parent)
        if parent and parent.state == SKIPPED:
            raise Unsupported("parent directory was skipped")
        if parent and parent.state == GONE:
            # Whoever created it moves or deletes it when it learns about that.
            raise Unsupported("parent directory was deleted")

    def synchronize(self, transport, connection, more=None):
        """One complete run. Return (Result, generation). more: see apply()."""
        return _Run(self, transport, connection, more).run()

    def _wait(self, futures):
        self.lock.release()
        try:
            concurrent.futures.wait(
                futures, return_when=concurrent.futures.FIRST_COMPLETED)
        finally:
            self.lock.acquire()

    def _pause(self):
        """Let the scanner work between two objects.

        It finds the same as after an interruption at this point.
        """
        self.lock.release()
        try:
            time.sleep(0.001)  # locks are not fair
        finally:
            self.lock.acquire()

    @staticmethod
    def _buried_elsewhere(record, update):
        """Has an object that is newer here lost its name for good?

        [MS-FRS2] 3.3.4.6.2: nothing present supersedes such an update.
        """
        return (not update.present and update.name_conflict
                and record.raw and unpack(record.raw).present
                and record.order >= order(update))

    def _outdated(self, update):
        """Has the object been changed locally during a pause?"""
        record = self.state.get(update.uid)
        # What was skipped is not here, so nothing is newer than the update.
        return (record is not None and record.state != SKIPPED
                and not self._buried_elsewhere(record, update)
                and split_key(record.gvsn)[0] == self.state.db
                and record.order > order(update)
                and not self._staged(update.uid))


class _Run:
    """One complete run with one partner.

    Changes that the partner gets in the meantime come first, and other partners
    have their turn. A run is then continued as after an interruption.
    """

    def __init__(self, receiver, transport, connection, more):
        self._receiver, self._transport = receiver, transport
        self._connection, self._more = connection, more
        self._further = None
        self._folder = receiver.root_uid[0]
        self._fresh = []

    def _connect(self):
        """The further connections, made once for the whole run."""
        if self._further is None:
            self._further = self._more()
        return self._further

    def _updates(self, vector):
        return self._transport.updates(self._connection, self._folder, vector)

    def _look(self):
        """Call it without the lock. What is new goes to self._fresh."""
        before = self._vector
        self._generation, vector = self._transport.version_vector(
            self._connection, self._folder)
        self._vector = union(before, vector)
        new = subtract(vector, before)
        if new:
            self._fresh += self._updates(new)

    def _interrupt(self):
        """Is there something more urgent than the rest of this run?"""
        receiver = self._receiver
        receiver.lock.release()
        try:
            self._look()
        finally:
            receiver.lock.acquire()
        return bool(self._fresh) or receiver._receiving.wanted

    def run(self):
        receiver = self._receiver
        self._generation, self._vector = self._transport.version_vector(
            self._connection, self._folder)
        with receiver._receiving, receiver.lock:
            # A partner that has nothing yet must not empty this server.
            if receiver.state.former and self._vector:
                receiver._begin_former(self._vector)
            wanted = (subtract(self._vector, receiver.state.everything())
                      if receiver.state.listed(self._connection)
                      else self._vector)
        if not wanted:
            return Result(0, 0, 0, 0), self._generation
        with receiver.lock:
            receiver._runs += 1
        try:
            return self._complete(wanted), self._generation
        finally:
            with receiver.lock:
                receiver._runs -= 1

    def _complete(self, wanted):
        receiver = self._receiver
        result, returned = self._apply(self._updates(wanted))
        for _ in range(10):
            with receiver._receiving, receiver.lock:
                receiver._partner = self._vector
                updates = receiver.skipped_in(returned)
            if not updates:
                break
            again, returned = self._apply(updates)
            result = Result(result.stored + again.stored,
                            result.removed + again.removed,
                            again.skipped, result.failed + again.failed)
        if result.failed:
            with receiver._receiving, receiver.lock:
                if receiver._runs == 1:
                    receiver._put_back(complete=False)
                receiver._sync_directories()
        else:
            with receiver._receiving, receiver.lock:
                if receiver._runs == 1:
                    receiver._put_back(complete=True)
                if receiver.state.former:
                    receiver._end_former(self._vector)
                receiver._sync_directories()
                if receiver._announced and receiver._runs == 1:
                    receiver.state.settle()  # the rest was not needed
                    receiver._announced.clear()
                receiver.state.vector = union(receiver.state.vector,
                                              self._vector)
                receiver.state.set_listed(self._connection)
                receiver.changed()
        return result

    def _apply(self, rest):
        receiver, transport = self._receiver, self._transport
        total, returned, urgent = Result(0, 0, 0, 0), set(), set()
        while True:
            with receiver._receiving, receiver.lock:
                receiver._partner = self._vector
                receiver._connection = self._connection
                result = receiver.apply(
                    rest, lambda update: transport.download(self._connection,
                                                            update),
                    self._more and self._connect, self._interrupt, urgent)
                returned |= receiver.returned
                rest = receiver.rest
            total = Result(*map(sum, zip(total, result)))
            fresh, self._fresh = self._fresh, []
            if not rest and not fresh:
                return total, returned
            urgent = ({u.uid for u in fresh}
                      | urgent & {u.uid for u in rest})
            rest += fresh
            log.info("%d objects are left, %d new changes come first",
                     len(rest), len(fresh))
