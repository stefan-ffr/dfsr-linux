"""Find local changes in a replicated folder and give them versions.

A file is recognized by its inode, so a rename stays a rename. A program that
saves by writing a new file and renaming it over the old one changes the
content of the old object.
"""

import logging
import os
import re
import stat
import time

from . import frstrans
from .filestore import ObjectReader, listing
from .receiver import (DIRECTORY_FLAGS, FENCE, GONE, INCOMPLETE, PRESENT, STAGING,
                       ReceiveError, fingerprint, fold, same, unpack)
from .watcher import Watcher

MAX_DEPTH = 200            # one open directory per level
PORTION = 5                # seconds of reading before the results are published
SETTLE = 2 * 10 ** 9       # leave files alone that were written just now (ns)
READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
INVALID = re.compile(r'[<>:"/\\|?*\x00-\x1f]')

log = logging.getLogger("dfsr-scan")


class _Entry:
    __slots__ = ("parent", "name", "info", "uid", "watch")

    def __init__(self, parent, name, info):
        self.parent, self.name, self.info = parent, name, info
        self.uid = self.watch = None

    @property
    def directory(self):
        return stat.S_ISDIR(self.info.st_mode)


class Later(Exception):
    """Enough was read for now."""


class Unclear(Exception):
    """A look at everything is necessary."""


class Changed(Exception):
    """The file is being written at the moment."""


def valid_name(name):
    """Can this name exist on Windows?"""
    try:
        size = (2 * len(name) if name.isascii()
                else len(name.encode("utf-16-le")))
    except UnicodeEncodeError:
        return False
    return size <= 510 and not INVALID.search(name) and name[-1] not in " ."


class Scanner:
    def __init__(self, receiver):
        self._receiver = receiver
        self._state = receiver.state
        self._warned = set()
        self._deadline = None
        self._watcher = None
        self._waiting = set()  # changed directories in the staging directory
        self.more = False     # call scan() again at once
        self.failed = False   # something could not be read, try again later

    def watch(self):
        """Let scan(partly=True) look only at what has changed since."""
        self._watcher, self._state.touched = Watcher(), set()
        return self._watcher

    def wait(self, timeout):
        """Until there is something for scan(partly=True), or for the timeout."""
        return bool(self._state.touched or self._watcher.wait(timeout))

    @property
    def watching(self):
        return self._watcher is not None

    def unwatch(self):
        if self._watcher:
            self._watcher.close()
            self._watcher = self._state.touched = None

    def _warn(self, name, reason):
        if (name, reason) not in self._warned:
            self._warned.add((name, reason))
            log.warning("not replicated: %s: %s", name, reason)

    # --- what is there ---

    def _list(self, fd, parent, device, entries, blocked, depth=0, partly=False):
        """Collect everything below fd. blocked: directories whose content
        could not be read; nothing in there counts as deleted. partly: without
        the content of directories that are being watched."""
        if self._watcher:
            watch = self._watcher.add(fd)
            if parent is not None:
                parent.watch = watch
            elif watch is not None:
                self._watcher.name(watch, self._receiver.root_uid)
        names = {}
        for name in sorted(listing(fd)):
            if parent is None and name == STAGING:
                continue
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue  # any other error: the whole directory is blocked
            if self._receiver.filter(name, stat.S_ISDIR(info.st_mode)):
                continue
            if not stat.S_ISREG(info.st_mode) and not stat.S_ISDIR(info.st_mode):
                self._warn(name, "neither a file nor a directory")
            elif info.st_dev != device:
                self._warn(name, "on another file system")
            elif not valid_name(name):
                self._warn(name, "name is not valid on Windows")
            elif fold(name) in names:
                self._warn(name, "differs from %s only in case"
                           % names[fold(name)])
            else:
                names[fold(name)] = name
                entry = _Entry(parent, name, info)
                entries.append(entry)
                if not entry.directory or partly and self._is_watched(info.st_ino):
                    continue
                if depth >= MAX_DEPTH:
                    self._warn(name, "nested too deeply")
                    blocked.append(entry)
                    continue
                try:
                    below = os.open(name, DIRECTORY_FLAGS, dir_fd=fd)
                    try:
                        self._list(below, entry, device, entries, blocked,
                                   depth + 1, partly)
                    finally:
                        os.close(below)
                except OSError as e:
                    log.warning("%s: %s", name, e)
                    blocked.append(entry)

    def _is_watched(self, inode):
        """A directory that was here all the time; it has not just come back."""
        uid = self._watcher.uid(inode)
        record = self._state.get(uid) if uid else None
        return bool(record and record.state == PRESENT and record.seen
                    and int(record.seen.split()[0]) == inode)

    def _open(self, entry):
        """Open an entry without following symbolic links."""
        if entry.parent is None:
            parent = os.dup(self._receiver._root_fd)
        else:
            parent = self._open(entry.parent)
        try:
            fd = os.open(entry.name, READ_FLAGS, dir_fd=parent)
        finally:
            os.close(parent)
        info = os.fstat(fd)
        if (info.st_ino, info.st_dev) != (entry.info.st_ino, entry.info.st_dev):
            os.close(fd)
            raise Changed()
        return fd

    # --- which objects are these ---

    def _identify(self, entries, known):
        """Set entry.uid for everything known. Parents come first."""
        inodes = {e.info.st_ino for e in entries}
        by_inode, by_name = {}, {}
        for uid, record in known.items():
            if record.seen:
                by_inode[int(record.seen.split()[0])] = uid
            by_name[record.parent, fold(record.name)] = uid
        left = dict(known)

        def claim(entry, uid):
            record = left.get(uid)
            if record is None or bool(record.directory) != entry.directory:
                return False
            del left[uid]
            entry.uid = uid
            return True

        root = self._receiver.root_uid
        # Unmoved objects first, otherwise a hard link could take their place.
        for entry in entries:
            parent = entry.parent.uid if entry.parent else root
            uid = by_name.get((parent, fold(entry.name)))
            if uid and by_inode.get(entry.info.st_ino) == uid:
                claim(entry, uid)
        for entry in entries:
            if entry.uid:
                continue
            if claim(entry, by_inode.get(entry.info.st_ino)):
                continue
            parent = entry.parent.uid if entry.parent else root
            uid = by_name.get((parent, fold(entry.name)))
            if uid in left:
                seen = left[uid].seen
                if not seen or int(seen.split()[0]) not in inodes:
                    claim(entry, uid)
        return left

    # --- what has changed ---

    def _examine(self, entry, record):
        """Return (fields that changed, fingerprint), ({}, None) if none did."""
        fields = {}
        info = entry.info
        parent = entry.parent.uid if entry.parent else self._receiver.root_uid
        if record is None or (record.parent, record.name) != (parent, entry.name):
            fields = {"name": entry.name, "parent_db": parent[0],
                      "parent_version": parent[1]}
        if record and record.seen:
            inode, size, written, changed = map(int, record.seen.split()[:4])
            if (changed == info.st_ctime_ns and inode == info.st_ino and
                    (entry.directory
                     or (size, written) == (info.st_size, info.st_mtime_ns))):
                return fields, record.seen
        if not (record and record.seen):
            self._check_time(entry)
        fd = self._open(entry)
        try:
            seen = fingerprint(fd)
            if record and same(seen, record.seen):
                return fields, seen
            if (not entry.directory
                    and abs(time.time_ns() - info.st_mtime_ns) < SETTLE):
                raise Changed()
            if record and record.seen:
                self._check_time(entry)
            reader = ObjectReader(fd, self._receiver.acls)
            for _ in reader.chunks():
                pass
            if fingerprint(fd) != seen:
                raise Changed()
        finally:
            os.close(fd)
        old = unpack(record.raw) if record else None
        if (old is None or old.hash != reader.hash
                or old.attributes != reader.attributes):
            fields.update(hash=reader.hash, attributes=reader.attributes,
                          similarity=b"\0" * 16)
            if old is None:
                fields["created"] = reader.created
        return fields, seen

    def _check_time(self, entry):
        # At least one file each time. The entries of a directory need it.
        if (not entry.directory and self._read
                and time.monotonic() > self._deadline):
            raise Later()
        self._read += not entry.directory

    def scan(self, partly=False):
        """Return the number of new versions. If there is much to read, it is
        done in portions, and self.more is set. partly: only where something has
        happened, see watch()."""
        with self._receiver.lock:
            try:
                count = self._scan(partly)
            except BaseException:
                if self._watcher:
                    self._watcher.again()
                raise
        if count:
            self._receiver.changed()
        return count

    def _check_root(self):
        """Otherwise everything would count as deleted, or changes would go to a
        directory that nobody sees."""
        receiver = self._receiver
        if not os.path.samestat(os.stat(receiver.root),
                                os.fstat(receiver._root_fd)):
            raise ReceiveError("%s was replaced" % receiver.root)

    def _compare(self):
        """Return (entries, blocked, known, staged, missing). known: {uid:
        Record} of all objects that should be here, missing: a part of it."""
        receiver, state = self._receiver, self._state
        self._check_root()
        entries, blocked = [], []
        self._list(receiver._root_fd, None, os.fstat(receiver._root_fd).st_dev,
                   entries, blocked)
        known = {}
        for uid, record in state.objects(PRESENT):
            if uid != receiver.root_uid and record.raw:
                known[uid] = record
        # After an interruption objects can wait in the staging directory. They
        # are not deleted, and the receiver takes care of them. It may need the
        # result of this scan for that, so do not wait for it.
        staged = receiver.staged()
        missing = self._identify(entries, {
            uid: record for uid, record in known.items()
            if uid not in staged and not self._below(uid, staged, known)})
        return entries, blocked, known, staged, missing

    def _compare_some(self, dirty):
        """The same for the content of these directories. What has moved is in
        one of them, because both ends of a move are noticed."""
        receiver, state = self._receiver, self._state
        root = receiver.root_uid
        staged, self._waiting = receiver.staged(), set()
        entries, blocked, known, places, gone = [], [], {}, {root: None}, set()
        device = os.fstat(receiver._root_fd).st_dev

        def load(directory):
            """All known objects in there, once."""
            if directory in loaded:
                return
            loaded.add(directory)
            for uid, record in state.content(directory):
                if uid != root and record.raw:
                    known[uid] = record
                    if record.seen:
                        by_inode[int(record.seen.split()[0])] = uid
        loaded, by_inode = set(), {}

        def place(uid, depth=0):
            """An entry for a known directory, or FileNotFoundError."""
            if uid not in places:
                record = state.get(uid)
                if (record is None or record.state != PRESENT
                        or not record.directory or depth > MAX_DEPTH):
                    raise Unclear("unknown directory")
                above = place(record.parent, depth + 1)
                fd = (self._open(above) if above
                      else os.dup(receiver._root_fd))
                try:
                    info = os.stat(record.name, dir_fd=fd, follow_symlinks=False)
                finally:
                    os.close(fd)
                if record.seen and int(record.seen.split()[0]) != info.st_ino:
                    raise FileNotFoundError(record.name)
                entry = _Entry(above, record.name, info)
                entry.uid = uid
                places[uid] = entry
            return places[uid]

        for uid in dirty:
            record = state.get(uid)
            if staged and self._is_staged(uid, staged):
                self._waiting.add(uid)  # comes back soon, see _compare()
                continue
            load(uid)
            if uid != root and (record is None or record.state != PRESENT):
                continue  # deleted by a partner in the meantime
            try:
                entry = place(uid)
                if entry and self._watcher.uid(entry.info.st_ino) != uid:
                    raise FileNotFoundError(entry.name)  # a new one, see parent
                fd = self._open(entry) if entry else os.dup(receiver._root_fd)
            except (FileNotFoundError, NotADirectoryError):
                gone.add(uid)
                continue
            try:
                self._list(fd, entry, device, entries, blocked, partly=True)
            finally:
                os.close(fd)
        if self._watcher.full:
            raise Unclear("too many directories")
        # Directories that are new or not watched yet were listed as well. They
        # can be known, for example if they were just received.
        here = set()     # the same object, wherever it is now
        directories = [e for e in entries if e.directory]
        count = -1
        while count < len(loaded):
            count = len(loaded)
            for entry in directories:
                inode = entry.info.st_ino
                entry.uid = (self._watcher.uid(inode) if entry.watch is None
                             else None) or by_inode.get(inode)
                if entry.uid:
                    here.add(entry.uid)
                    if entry.watch is not None:
                        load(entry.uid)
            for entry in directories:
                parent = entry.parent.uid if entry.parent else root
                if entry.uid is None and parent:  # replaced, or from a partner
                    for uid, record in state.named(parent, entry.name):
                        if record.directory and uid != root and uid not in here:
                            load(uid)
                            entry.uid = uid
        for entry in entries:
            entry.uid = None
        # With a directory, its content is missing, unless it has moved.
        queue = [uid for uid in known if uid not in here]
        for uid in queue:
            if known[uid].directory and uid not in loaded:
                before = set(known)
                load(uid)
                queue += [u for u in known.keys() - before if u not in here]
        missing = self._identify(entries, {
            uid: record for uid, record in known.items()
            if uid not in staged and not self._below(uid, staged, known)})
        if not gone <= missing.keys():
            raise Unclear("a directory has moved")
        return entries, blocked, known, staged, missing

    def _is_staged(self, uid, staged):
        for _ in range(MAX_DEPTH):
            if uid in staged:
                return True
            record = self._state.get(uid)
            if record is None or uid == self._receiver.root_uid:
                return False
            uid = record.parent
        return False

    def _name_watches(self, entries, everything):
        """Tell the watcher which directories it has been watching."""
        for entry in entries:
            if entry.watch is not None:
                self._watcher.name(entry.watch, entry.uid)
        if everything:
            root = self._watcher.add(self._receiver._root_fd)
            self._watcher.keep({root, *(e.watch for e in entries)})

    def _look_again(self, unsettled):
        """unsettled: entries and updates."""
        again = set()
        for x in unsettled:
            above = x.parent
            if isinstance(x, _Entry):
                while above is not None and above.uid is None:
                    above = above.parent
                above = above.uid if above else self._receiver.root_uid
            old = self._state.get(x.uid) if x.uid else None
            for uid in (above, old.parent if old else above):  # it can have moved
                record = self._state.get(uid)
                again.add(uid if record and record.state == PRESENT
                          else self._receiver.root_uid)
        self._watcher.again(again)

    def _take(self):
        """Directories with changes on the disk or in the state: an object that is
        not ours any more can still be there, and becomes a new one."""
        found, touched = self._watcher.take(), self._state.touched
        self._state.touched = set()
        return None if found is None or None in touched else found | touched

    def _find_some(self, dirty):
        for _ in range(3):
            found = self._compare_some(dirty)
            if not found[-1]:
                break
            # Something is missing. If it has moved just now, the directory where
            # it is has to be looked at, too.
            more = self._take()
            if more is None:
                raise Unclear("much is happening")
            if not more:
                break
            dirty = dirty | more
        else:
            self._watcher.again(dirty)
        self._watcher.again(self._waiting)
        return found

    def _scan(self, partly=False):
        receiver, state = self._receiver, self._state
        started = time.monotonic()
        if partly:
            self._check_root()  # _compare() does it, too
        dirty = self._take() if self._watcher else None
        found = None
        if partly and dirty is not None:
            self.more, self.failed, self.unsettled = False, False, 0
            if not dirty:
                return 0
            try:
                found = self._find_some(dirty)
            except (Unclear, Changed, OSError) as e:
                log.info("looking at everything: %s", e)
        everything = found is None
        entries, blocked, known, staged, missing = found or self._compare()
        version = state.version
        changes, unsettled = [], []
        # Listing takes time as well; most of it should be used for reading.
        now = time.monotonic()
        self._deadline = now + max(PORTION, 2 * (now - started))
        self._read, self.more, self.failed = 0, False, False
        # Directories first, in the order of the list: a new one needs its uid
        # before its entries. Then changes of what the partners have already, then
        # the newest files: a large copy must not hold up what comes after it.
        files = [e for e in entries if not e.directory]
        files.sort(key=lambda e: (e.uid not in known, -e.info.st_ctime_ns))
        for entry in [*(e for e in entries if e.directory), *files]:
            parent = entry.parent.uid if entry.parent else receiver.root_uid
            if parent is None:
                unsettled.append(entry)
                continue  # the directory itself is postponed
            record = known.get(entry.uid)
            if record and record.order == INCOMPLETE:
                continue
            try:
                fields, seen = self._examine(entry, record)
            except Later:
                self.more = True
                unsettled.append(entry)
                continue
            except (Changed, FileNotFoundError):
                unsettled.append(entry)
                continue
            except (OSError, RuntimeError) as e:
                log.warning("%s: %s", entry.name, e)
                self.failed = True
                continue
            if not fields:
                if seen != record.seen:
                    state.see(entry.uid, seen)
                continue
            version += 1
            old = unpack(record.raw) if record else None
            if old is None:
                entry.uid = state.db, version
                old = frstrans.Update(
                    1, 0, 0, FENCE, 0, 0, receiver.root_uid[0], b"\0" * 20,
                    b"\0" * 16, *entry.uid, *entry.uid, *parent, "", 0)
            fields.setdefault("fence", max(old.fence, FENCE))
            log.info("changed %s", entry.name)
            changes.append((receiver.mint(old, version, **fields), PRESENT, seen))
        hidden = {e.uid for e in blocked}
        # Entries before their directories: Windows does not delete a directory
        # with entries it believes to exist.
        for uid, record in sorted(missing.items(), reverse=True,
                                  key=lambda item: self._depth(item[0], known)):
            if self._below(uid, hidden, known) or record.order == INCOMPLETE:
                continue  # the latter will be fetched again
            version += 1
            old = unpack(record.raw)
            log.info("deleted %s", old.name)
            changes.append((receiver.mint(old, version, present=0,
                                          fence=max(old.fence, FENCE)),
                            GONE, None))
        changes, postponed = self._without_held_names(changes, known, staged)
        unsettled += postponed
        if changes:
            state.commit(changes, version)
            if self._watcher:
                state.touched = set()  # these are known
        self.unsettled = (len(unsettled) + self.failed
                          + (0 if everything else len(self._waiting)))
        if self._watcher and self._watcher.full:
            log.warning("changes are only found by searching everything: "
                        "fs.inotify.max_user_watches is too low")
            self.unwatch()
        elif self._watcher:
            self._name_watches(entries, everything)
            self._look_again(unsettled)
        if unsettled:
            log.info("%d objects are looked at later, for example %s",
                     len(unsettled), unsettled[0].name)
        return len(changes)

    @staticmethod
    def _without_held_names(changes, known, staged):
        """Postpone changes that take a name before its owner has left it.

        The owner can be unsettled, for example while a program replaces a
        file. Partners would see two objects with one name and bury one.
        Returns (remaining changes, postponed updates).
        """
        def place(x):
            return x.parent, fold(x.name)

        changes = {c[0].uid: c for c in changes}
        postponed = []
        while True:
            places = {uid: place(r) for uid, r in known.items()
                      if uid not in staged}
            for uid, (update, state, _) in changes.items():
                if state == PRESENT:
                    places[uid] = place(update)
                else:
                    places.pop(uid, None)
            held = {where: uid for uid, where in places.items()
                    if uid not in changes}
            new = {u.uid for u in postponed if u.uid not in known}
            late = [update for uid, (update, state, _) in changes.items()
                    if state == PRESENT
                    and (place(update) in held or update.parent in new)]
            if not late:
                return list(changes.values()), postponed
            for update in late:
                del changes[update.uid]
            postponed += late

    @staticmethod
    def _depth(uid, known):
        depth = 0
        while uid in known:
            uid = known[uid].parent
            depth += 1
        return depth

    @staticmethod
    def _below(uid, directories, known):
        while uid in known:
            uid = known[uid].parent
            if uid in directories:
                return True
        return False
