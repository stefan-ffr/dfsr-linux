"""Which directories have changed, from the kernel (inotify).

It only tells where to look. The scanner finds out what has happened, and looks
at everything from time to time: events can be missing, for example for writes
through mmap() or another hard link.
"""

import ctypes
import errno
import os
import select
import struct
import time

ATTRIB, CLOSE_WRITE = 0x4, 0x8
MOVED_FROM, MOVED_TO, CREATE, DELETE = 0x40, 0x80, 0x100, 0x200
OVERFLOW, IGNORED = 0x4000, 0x8000
ONLYDIR, EXCL_UNLINK = 0x1000000, 0x4000000
MASK = (ATTRIB | CLOSE_WRITE | MOVED_FROM | MOVED_TO | CREATE | DELETE
        | ONLYDIR | EXCL_UNLINK)
HEADER = struct.Struct("iIII")

_libc = ctypes.CDLL(None, use_errno=True)


def _call(name, *args):
    result = getattr(_libc, name)(*args)
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return result


class Watcher:
    def __init__(self):
        self._fd = _call("inotify_init1", os.O_NONBLOCK | os.O_CLOEXEC)
        self._watches = {}    # {watch: (inode, uid of the directory or None)}
        self._inodes = {}     # {inode: watch}
        self._names = {}      # {uid: watch}
        self._moves = set()   # left a directory, not seen anywhere else
        self._dirty = set()   # uids of directories
        self._lost = True     # everything has to be searched
        self.full = False     # there are more directories than allowed watches

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    def add(self, fd):
        """Watch this open directory. Call it before listing it."""
        inode = os.fstat(fd).st_ino
        try:
            watch = _call("inotify_add_watch", self._fd,
                          b"/proc/self/fd/%d" % fd, MASK)
        except OSError as e:
            if e.errno == errno.ENOENT:  # deleted since
                return None
            if e.errno == errno.ENOSPC:
                self.full = True
                return None
            raise
        old = self._watches.get(watch)
        self._watches[watch] = inode, old[1] if old else None
        self._inodes[inode] = watch
        return watch

    def uid(self, inode):
        """Of a watched directory, or None."""
        return self._watches[self._inodes[inode]][1] if inode in self._inodes \
            else None

    def name(self, watch, uid):
        """This directory is known by that uid now."""
        if watch in self._watches:
            before = self._names.get(uid)
            if before != watch and before in self._watches:  # was replaced
                self._watches[before] = self._watches[before][0], None
            self._watches[watch] = self._watches[watch][0], uid
            self._names[uid] = watch

    def keep(self, watches):
        """All others are directories that do not belong to us any more."""
        for watch in set(self._watches) - watches:
            self._forget(watch)
            _libc.inotify_rm_watch(self._fd, watch)

    def _forget(self, watch):
        inode, uid = self._watches.pop(watch, (None, None))
        if self._names.get(uid) == watch:
            del self._names[uid]
        if self._inodes.get(inode) == watch:
            del self._inodes[inode]

    def wait(self, timeout):
        """Until something happens; return whether it did."""
        return bool(self._lost or self._dirty
                    or select.select([self._fd], [], [], timeout)[0])

    def _read(self):
        while True:
            try:
                data = os.read(self._fd, 1 << 18)
            except BlockingIOError:
                return
            offset = 0
            while offset < len(data):
                watch, mask, cookie, size = HEADER.unpack_from(data, offset)
                offset += HEADER.size + size
                self._event(watch, mask, cookie)

    def _event(self, watch, mask, cookie):
        if mask & OVERFLOW:
            self._lost = True
        elif mask & IGNORED:
            self._forget(watch)
        else:
            if mask & MOVED_FROM:
                self._moves.add(cookie)
            elif mask & MOVED_TO:
                self._moves.discard(cookie)
            if watch in self._watches:
                uid = self._watches[watch][1]
                if uid is None:
                    self._lost = True
                else:
                    self._dirty.add(uid)

    def take(self):
        """The uids of changed directories, or None: look at everything."""
        self._read()
        if self._moves:
            # The other half follows at once, unless it is not ours: then the
            # object has left the tree, or is in a new directory that has made
            # its parent dirty.
            time.sleep(.02)
            self._read()
        found = None if self._lost else self._dirty
        self._lost, self._moves, self._dirty = False, set(), set()
        return found

    def again(self, uids=None):
        """These, or everything, have to be looked at once more."""
        if uids is None:
            self._lost = True
        else:
            self._dirty |= uids
