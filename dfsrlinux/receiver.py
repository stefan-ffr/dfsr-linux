"""Bring a directory to the state of a partner's replicated folder.

One direction only: the directory belongs to the receiver, local changes to
replicated files are overwritten. Files it does not know are never deleted;
if one is in the way, it is moved to <root>/.dfsr-staging/foreign.

Crash safety: an object that has to move or disappear is first renamed to
<staging>/<uid>. If such an entry exists, it is the object, whatever the
database says. The new location is recorded before the final rename, so an
object is always at its recorded place or in staging. The version vector is stored only after everything succeeded, so
an interrupted run is repeated and skips what is already in place.
"""

import collections
import contextlib
import errno
import logging
import os
import secrets
import sqlite3
import stat
from uuid import UUID

from . import frstrans, marshal, xpress
from .filestore import REPARSE_POINT, ObjectWriter, Unsupported

STAGING = ".dfsr-staging"
FOREIGN = "foreign"
GONE, PRESENT, SKIPPED = 0, 1, 2
MAX_DEPTH = 1000
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC

log = logging.getLogger("dfsr-receive")
Record = collections.namedtuple("Record", "parent name directory state gvsn order")
Result = collections.namedtuple("Result", "stored removed skipped failed")


class ReceiveError(Exception):
    pass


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


def key(uid):
    return "%s-%d" % uid


def split_key(text):
    db, version = text.rsplit("-", 1)
    return UUID(db), int(version)


class State:
    """What is in the directory, and which versions are known."""

    def __init__(self, path):
        self._db = sqlite3.connect(path, isolation_level=None)
        self._db.executescript("""
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            CREATE TABLE IF NOT EXISTS objects (
                uid TEXT PRIMARY KEY, parent TEXT, name TEXT, directory INT,
                state INT, gvsn TEXT, ord TEXT);
            CREATE TABLE IF NOT EXISTS vector (db TEXT, low TEXT, high TEXT);
            CREATE TABLE IF NOT EXISTS times (
                uid TEXT PRIMARY KEY, accessed INT, written INT);
            CREATE TABLE IF NOT EXISTS info (name TEXT PRIMARY KEY, value TEXT);
        """)

    def close(self):
        self._db.close()

    def bind(self, folder, root):
        """Refuse to use the state with another folder or directory."""
        wanted = {"folder": str(folder), "root": root, "format": "1"}
        have = dict(self._db.execute("SELECT name, value FROM info"))
        if not have:
            self._db.executemany("INSERT INTO info VALUES (?, ?)",
                                 wanted.items())
        elif have != wanted:
            raise ReceiveError("the state file belongs to folder %s in %s"
                               % (have.get("folder"), have.get("root")))

    def get(self, uid):
        row = self._db.execute(
            "SELECT parent, name, directory, state, gvsn, ord FROM objects "
            "WHERE uid = ?", (key(uid),)).fetchone()
        if row is None:
            return None
        return Record(split_key(row[0]), *row[1:])

    def put(self, update, state):
        # Skipped names may be invalid UTF-16, which SQLite cannot store.
        name = update.name.encode("utf-8", "replace").decode("utf-8")
        self._db.execute(
            "INSERT OR REPLACE INTO objects VALUES (?, ?, ?, ?, ?, ?, ?)",
            (key(update.uid), key(update.parent), name,
             update.is_directory, state,
             key((update.gvsn_db, update.gvsn_version)), order(update)))

    def put_times(self, uid, times):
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


class Receiver:
    def __init__(self, root, state, folder, acls=None):
        self.root = os.path.realpath(root)
        self.state = state
        self.root_uid = (folder, 1)
        self.acls = acls
        state.bind(folder, self.root)
        # Users may be able to rename things in root, so both directories are
        # opened once and never looked up by path again.
        self._root_fd = os.open(self.root, DIRECTORY_FLAGS)
        self._staging_fd = self._private_directory(STAGING, self._root_fd)
        for name in os.listdir(self._staging_fd):
            if name.endswith(".new"):
                self._discard(name)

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

    # --- where is an object? ---

    def _staged(self, uid):
        return self._exists(key(uid), self._staging_fd)

    def _directory_fd(self, uid, depth=0):
        """Open a known directory without following symbolic links."""
        if depth > MAX_DEPTH:
            raise ReceiveError("directory cycle")
        if uid == self.root_uid:
            return os.open(".", DIRECTORY_FLAGS, dir_fd=self._root_fd)
        if self._staged(uid):
            return os.open(key(uid), DIRECTORY_FLAGS, dir_fd=self._staging_fd)
        record = self.state.get(uid)
        if record is None or record.state != PRESENT or not record.directory:
            raise ReceiveError("unknown parent directory")
        parent = self._directory_fd(record.parent, depth + 1)
        try:
            return os.open(record.name, DIRECTORY_FLAGS, dir_fd=parent)
        finally:
            os.close(parent)

    def _exists(self, name, parent):
        try:
            os.stat(name, dir_fd=parent, follow_symlinks=False)
            return True
        except FileNotFoundError:
            return False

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
            if self._exists(record.name, parent):
                os.rename(record.name, key(uid), src_dir_fd=parent,
                          dst_dir_fd=self._staging_fd)
        finally:
            os.close(parent)

    def _keep_foreign(self, name, parent):
        foreign = self._private_directory(FOREIGN, self._staging_fd)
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
                    FOREIGN, number)

    def _check_name(self, name):
        if name in ("", ".", "..", STAGING) or "/" in name or "\0" in name:
            raise Unsupported("invalid name")
        try:
            if len(name.encode("utf-8")) > 255:  # strict, unlike os.fsencode
                raise Unsupported("name longer than 255 bytes")
        except UnicodeEncodeError as e:
            raise Unsupported("name is not valid Unicode") from e

    def _fetch(self, download, update, name, dir_fd):
        """Write the object and verify its hash."""
        current, chunks = download(update)
        writer = None
        try:
            if current.uid != update.uid or not current.present:
                raise ReceiveError("partner sent another object")
            writer = ObjectWriter(name, update.is_directory, self.acls, dir_fd)
            digest = marshal.parse(xpress.expand(chunks), writer)
            if any(current.hash) and digest != current.hash:
                raise ReceiveError("wrong hash")
            writer.finish()
            if update.is_directory:
                self.state.put_times(update.uid, writer.times)
        finally:
            chunks.close()
            if writer:
                writer.close()
        return current

    def _store(self, download, update):
        if update.attributes & REPARSE_POINT:
            raise Unsupported("reparse point")
        if update.uid == self.root_uid:
            self._fetch(download, update, ".", self._root_fd)
            return
        self._check_name(update.name)
        staging = self._staging_fd
        staged = key(update.uid)
        new = staged + ".new"
        old = self.state.get(update.uid)
        parent = self._directory_fd(update.parent)
        try:
            in_place = (old is not None and old.state == PRESENT
                        and (old.parent, old.name) == (update.parent, update.name)
                        and not self._staged(update.uid)
                        and self._exists(update.name, parent))
            if in_place and update.is_directory:
                self._fetch(download, update, update.name, parent)
                return
            if update.is_directory and self._staged(update.uid):
                self._fetch(download, update, staged, staging)
            else:
                if update.is_directory:
                    os.mkdir(new, 0o700, dir_fd=staging)
                self._fetch(download, update, new, staging)
                if in_place:
                    os.rename(new, update.name, src_dir_fd=staging,
                              dst_dir_fd=parent)
                    os.fsync(parent)
                    return
                os.rename(new, staged, src_dir_fd=staging, dst_dir_fd=staging)
            if self._exists(update.name, parent):
                self._keep_foreign(update.name, parent)
            self.state.put(update, PRESENT)
            os.rename(staged, update.name, src_dir_fd=staging, dst_dir_fd=parent)
            os.fsync(parent)
        finally:
            os.close(parent)
            if self._exists(new, staging):
                self._discard(new)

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
                for name in os.listdir(fd):
                    self._keep_foreign(name, fd)
            finally:
                os.close(fd)
        self._discard(key(uid))

    def apply(self, updates, download):
        """download(update) returns (current update, compressed chunks)."""
        latest = {}
        for update in updates:
            old = latest.get(update.uid)
            if old is None or order(update) > order(old):
                latest[update.uid] = update
        for uid, update in list(latest.items()):
            record = self.state.get(uid)
            if record and record.order >= order(update):
                staged = self._staged(uid)
                if record.state == GONE or (record.state == PRESENT
                                            and not staged):
                    del latest[uid]
        live = {u: x for u, x in latest.items() if x.present}
        dead = {u: x for u, x in latest.items() if not x.present}

        self.incomplete = False
        self._skipped_before = {
            uid for uid in latest
            if getattr(self.state.get(uid), "state", None) == SKIPPED}

        # Clear all names first, so swapped or reused names do not collide.
        for uid, update in latest.items():
            record = self.state.get(uid)
            if record and record.state == PRESENT and uid != self.root_uid and (
                    uid in dead
                    or (record.parent, record.name) != (update.parent, update.name)):
                self._move_away(uid, record)

        stored = skipped = 0
        failed = []
        while live:  # parents before children
            ready = [x for x in live.values()
                     if x.uid == self.root_uid or x.parent not in live]
            if not ready:
                failed += live
                log.error("%d objects form a directory cycle", len(live))
                break
            for update in ready:
                del live[update.uid]
                try:
                    self._require_parent(update)
                    self._store(download, update)
                except Unsupported as e:
                    old = self.state.get(update.uid)
                    if old and old.state == PRESENT:
                        if update.is_directory:
                            log.error("failed %s: %s", update.name, e)
                            failed.append(update.uid)
                            continue
                        self._move_away(update.uid, old)
                    self._remove(update.uid)
                    log.warning("skipped %s: %s", update.name, e)
                    self.state.put(update, SKIPPED)
                    skipped += 1
                except (OSError, ValueError, ReceiveError,
                        frstrans.FrsError) as e:
                    log.error("failed %s: %s", update.name, e)
                    failed.append(update.uid)
                else:
                    log.info("stored %s", update.name)
                    if self._was_skipped(update):
                        self.incomplete = True
                    self.state.put(update, PRESENT)
                    stored += 1
        removed = 0
        for uid, update in dead.items():
            if self._staged(uid):
                try:
                    self._remove(uid)
                except OSError as e:
                    log.error("failed to remove %s: %s", update.name, e)
                    failed.append(uid)
                    continue
                log.info("removed %s", update.name)
                removed += 1
            self.state.put(update, GONE)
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
        return Result(stored, removed, skipped, len(failed))

    def _was_skipped(self, update):
        return update.is_directory and update.uid in self._skipped_before

    def _require_parent(self, update):
        if update.uid == self.root_uid or update.parent == self.root_uid:
            return
        parent = self.state.get(update.parent)
        if parent and parent.state == SKIPPED:
            raise Unsupported("parent directory was skipped")

    def synchronize(self, transport, connection):
        """One complete run. Return (Result, generation)."""
        folder = self.root_uid[0]
        generation, vector = transport.version_vector(connection, folder)
        wanted = subtract(vector, self.state.vector)
        if not wanted:
            return Result(0, 0, 0, 0), generation
        result = self.apply(
            transport.updates(connection, folder, wanted),
            lambda update: transport.download(connection, update))
        if self.incomplete:
            # Children of a directory that was skipped until now are not new,
            # so the partner has to list everything once more.
            again = self.apply(
                transport.updates(connection, folder, vector),
                lambda update: transport.download(connection, update))
            result = Result(result.stored + again.stored,
                            result.removed + again.removed,
                            again.skipped, result.failed + again.failed)
        if not result.failed:
            self.state.vector = vector
        return result, generation
