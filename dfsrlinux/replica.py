"""A replicated folder as server.Handler offers it to partners.

Reads the database through connections of its own and takes no lock, so that
partners get answers while files are received.
"""

import os
import sqlite3
import tempfile

from . import xpress
from .filestore import ObjectReader
from .receiver import (GONE, SKIPPED, ReceiveError, State, fingerprint, same,
                       unpack)
from .server import KINDS, Busy, answer


class Replica:
    def __init__(self, receiver):
        self._receiver = receiver
        self._callbacks = []
        self.read_only = False  # a partner must not receive from here
        self.generation = 1
        receiver.changed = self._changed

    def _changed(self):
        self.generation += 1
        for callback in self._callbacks:
            callback()

    def subscribe(self, callback):
        self._callbacks.append(callback)

    def _state(self):
        return _Reading(self._receiver.state.path)

    def version_vector(self):
        with self._state() as state:
            return state.everything()

    def updates(self, vector, kind, limit):
        with self._state() as state:
            return answer(
                state.versions(vector, KINDS.get(kind, (0, 1)), limit + 1), limit)

    def open(self, uid):
        """See server.py. The file is copied first: its hash comes before its
        content, and it must not change in between."""
        with self._state() as state:
            record = state.get(uid)
            if record is None or not record.raw or record.state == SKIPPED:
                raise KeyError(uid)
            receiver = self._receiver
            update = unpack(record.raw)
            if record.state == GONE:
                return update, None
            if uid == receiver.root_uid:
                fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC,
                             dir_fd=receiver._root_fd)
            else:
                try:
                    fd = receiver._open(uid, record, state)
                except (FileNotFoundError, NotADirectoryError,
                        ReceiveError) as e:
                    # moved or deleted, the next scan will tell
                    raise Busy("%s is not in its place" % update.name) from e
        try:
            if uid != receiver.root_uid and not same(fingerprint(fd), record.seen):
                raise Busy("%s has changed" % update.name)
            before = fingerprint(fd)
            reader = ObjectReader(fd, receiver.acls)
            copy = tempfile.TemporaryFile(
                dir="/proc/self/fd/%d" % receiver._staging_fd)
            try:
                for chunk in xpress.compress(reader.chunks()):
                    copy.write(chunk)
                if not same(fingerprint(fd), before):
                    raise Busy("%s changes" % update.name)
                copy.seek(0)
            except BaseException:
                copy.close()
                raise
        finally:
            os.close(fd)
        return update._replace(hash=reader.hash), _chunks(copy)


def _chunks(file):
    with file:
        while data := file.read(1 << 18):
            yield data


class _Reading(State):
    """The database at one point in time, read only."""

    def __init__(self, path):
        self._db = sqlite3.connect("file:%s?mode=ro" % path.replace("%", "%25")
                                   .replace("?", "%3f").replace("#", "%23"),
                                   uri=True, isolation_level=None)
        self._db.execute("BEGIN")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
