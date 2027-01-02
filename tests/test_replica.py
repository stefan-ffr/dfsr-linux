"""Two directories that replicate through the real server and client code."""

import contextlib
import functools
import itertools
import logging
import os
import random
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock
from uuid import uuid4

from dfsrlinux import (dcerpc, frstrans, ndr, receiver, replica, rpcserver,
                       scanner, server)


class Member:
    def __init__(self, base, name, folder, group):
        self.root = os.path.join(base, name)
        os.mkdir(self.root)
        self.folder = folder
        self.state = receiver.State(os.path.join(base, name + ".db"))
        self.receiver = receiver.Receiver(self.root, self.state, folder)
        self.scanner = scanner.Scanner(self.receiver)
        self.replica = replica.Replica(self.receiver)
        self.connection = uuid4()
        self.group = group
        self.handler = server.Handler({self.connection: (group, "")},
                                      {folder: (group, self.replica)})
        self.server = rpcserver.Server(frstrans.INTERFACE, self.handler,
                                       "127.0.0.1")

    def close(self):
        self.server.close()
        self.receiver.close()
        self.state.close()

    def fetch_from(self, other, before_download=None):
        def connect():
            return stack.enter_context(frstrans.FrsTransport(
                dcerpc.Connection("127.0.0.1", other.server.port,
                                  frstrans.INTERFACE, timeout=10)))

        def patch(download):
            def patched(*args):
                before_download()
                return download(*args)
            return patched if before_download else download

        def more():
            return [functools.partial(patch(connect().download), other.connection)
                    for _ in range(3)]

        with contextlib.ExitStack() as stack:
            transport = connect()
            transport.establish_connection(other.group, other.connection)
            transport.establish_session(other.connection, self.folder)
            transport.download = patch(transport.download)
            return self.receiver.synchronize(transport, other.connection, more)[0]

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def write(self, name, content):
        with open(self.path(name), "wb") as f:
            f.write(content)

    def tree(self):
        found = {}
        for base, dirs, files in os.walk(self.root):
            if receiver.STAGING in dirs:
                dirs.remove(receiver.STAGING)
            for name in dirs:
                found[os.path.relpath(os.path.join(base, name), self.root)] = None
            for name in files:
                with open(os.path.join(base, name), "rb") as f:
                    found[os.path.relpath(os.path.join(base, name),
                                          self.root)] = f.read()
        return found

    def kept(self):
        """Contents of the files that lost a conflict."""
        found = []
        for base, _, files in os.walk(self.path(receiver.STAGING)):
            for name in files:
                with open(os.path.join(base, name), "rb") as f:
                    found.append(f.read())
        return found


class Versions(unittest.TestCase):
    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "state")
        self.addCleanup(shutil.rmtree, os.path.dirname(self.path))

    def fill(self):
        """Versions of three origins, also above 2^63 and with gaps."""
        state = receiver.State(self.path)
        origins, folder, updates = [uuid4() for _ in range(3)], uuid4(), []
        for i in range(300):
            uid = uuid4(), i
            updates.append(frstrans.Update(
                i % 3 != 0, 0, 0, 3, 0, 0, folder, b"\0" * 20, b"\0" * 16, *uid,
                origins[i % 3], i * 7 + (2 ** 63 if i % 2 else 0), folder, 1,
                "n%d" % i, 0))
            state.put(updates[-1], receiver.PRESENT)
        vector = [frstrans.Interval(origins[0], 0, 900),
                  frstrans.Interval(origins[0], 1000, 2 ** 64 - 1),
                  frstrans.Interval(origins[2], 2 ** 63 + 100, 2 ** 63 + 1500),
                  frstrans.Interval(uuid4(), 0, 99)]
        return state, updates, vector

    def compare(self, state, updates, vector):
        for kind in (frstrans.UPDATE_ALL, frstrans.UPDATE_TOMBSTONES,
                     frstrans.UPDATE_LIVE):
            for limit in (1, 10, 1000):
                self.assertEqual(
                    server.answer(state.versions(
                        vector, server.KINDS.get(kind, (0, 1)), limit + 1), limit),
                    server.page(updates, vector, kind, limit))

    def test_same_answers_as_without_an_index(self):
        state, *rest = self.fill()
        self.compare(state, *rest)
        state.close()

    def test_older_state_files_get_the_index(self):
        state, *rest = self.fill()
        state._db.execute("DROP INDEX versions")
        for column in ("origin", "number", "present"):
            state._db.execute("ALTER TABLE objects DROP COLUMN " + column)
        state.close()
        state = receiver.State(self.path)
        self.compare(state, *rest)
        state.close()


class TwoWay(unittest.TestCase):
    compared = receiver.GONE, receiver.PRESENT, receiver.SKIPPED

    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        patch = mock.patch.object(scanner, "SETTLE", 0)
        patch.start()
        self.addCleanup(patch.stop)
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base)
        folder, group = uuid4(), uuid4()
        self.a = Member(base, "a", folder, group)
        self.addCleanup(self.a.close)
        self.b = Member(base, "b", folder, group)
        self.addCleanup(self.b.close)

    def sync(self, rounds=4, failures=0):
        """failures: rounds at the beginning that may be incomplete"""
        for i in range(rounds):
            changes = [m.scanner.scan() for m in (self.a, self.b)]
            results = [self.a.fetch_from(self.b), self.b.fetch_from(self.a)]
            if i >= failures:
                self.assertEqual([r.failed for r in results], [0, 0])
        self.assertEqual(changes, [0, 0])
        self.assertFalse(any(any(r) for r in results), results)
        self.assertEqual(self.a.tree(), self.b.tree())
        self.assertEqual(*(
            {u: r.order for u, r in m.state.objects() if r.state in self.compared}
            for m in (self.a, self.b)))
        return self.a.tree()

    def fill(self):
        os.mkdir(self.a.path("dir"))
        self.a.write("dir/large", os.urandom(1000000))
        self.a.write("empty", b"")
        self.b.write("text", b"text " * 5000)
        os.setxattr(self.b.path("text"), "user.DosStream.more:$DATA", b"stream\0")
        self.assertEqual(set(self.sync()), {"dir", "dir/large", "empty", "text"})

    def test_deleted_between_the_list_and_the_download(self):
        a, b = self.a, self.b
        os.makedirs(a.path("dir", "sub"))
        a.write("dir/one", b"1")
        a.write("dir/sub/two", b"2")
        a.write("stays", b"3")
        a.scanner.scan()

        lock = threading.Lock()

        def delete():
            with lock:
                if os.path.exists(a.path("dir")):
                    shutil.rmtree(a.path("dir"))
                    a.scanner.scan()
        result = b.fetch_from(a, delete)
        self.assertEqual((result.stored, result.failed), (1, 0))
        self.assertEqual(b.tree(), {"stays": b"3"})
        b.fetch_from(a)
        self.assertEqual(b.tree(), a.tree())
        self.assertEqual(b.fetch_from(a), (0, 0, 0, 0))

    def test_both_directions(self):
        self.fill()
        self.assertEqual(os.getxattr(self.a.path("text"),
                                     "user.DosStream.more:$DATA"), b"stream\0")

    def test_changes(self):
        self.fill()
        self.a.write("text", b"new")
        os.rename(self.b.path("dir"), self.b.path("moved"))
        os.remove(self.b.path("empty"))
        self.b.write("moved/other", b"1")
        tree = self.sync()
        self.assertEqual(set(tree), {"moved", "moved/large", "moved/other", "text"})
        self.assertEqual(tree["text"], b"new")
        self.assertEqual(self.a.kept() + self.b.kept(), [])
        shutil.rmtree(self.a.path("moved"))
        self.assertEqual(set(self.sync()), {"text"})
        self.assertEqual(self.a.kept() + self.b.kept(), [])

    def test_rename_transfers_versions_not_identity(self):
        self.fill()
        before = {r.name: u for u, r in self.a.state.objects()}
        os.rename(self.a.path("text"), self.a.path("renamed"))
        os.rename(self.a.path("empty"), self.a.path("text"))
        self.a.write("dir/new", b"saved by replacing")
        os.rename(self.a.path("dir/new"), self.a.path("dir/large"))
        self.sync()
        after = {r.name: u for u, r in self.b.state.objects(receiver.PRESENT)}
        self.assertEqual(after["renamed"], before["text"])
        self.assertEqual(after["text"], before["empty"])
        self.assertEqual(after["large"], before["large"])

    def test_same_file_changed_on_both_sides(self):
        self.fill()
        self.a.write("text", b"from a")
        self.b.write("text", b"from b")
        self.assertEqual(self.sync()["text"], b"from b")  # scanned later
        self.assertEqual(self.a.kept(), [b"from a"])
        self.assertEqual(self.b.kept(), [])

    def test_change_that_was_not_scanned_yet_is_kept(self):
        self.fill()
        self.a.write("text", b"from a")
        self.a.scanner.scan()
        self.b.write("text", b"from b")
        self.b.fetch_from(self.a)
        self.assertEqual(self.sync()["text"], b"from a")
        self.assertEqual(self.b.kept(), [b"from b"])

    def test_same_name_created_on_both_sides(self):
        self.fill()
        self.a.write("New", b"from a")
        self.b.write("new", b"from b")
        tree = self.sync()
        self.assertEqual(len(tree), 5)
        self.assertEqual(sorted(self.a.kept() + self.b.kept()
                                + [tree.get("New") or tree.get("new")]),
                         [b"from a", b"from b"])

    def test_same_directory_created_on_both_sides(self):
        self.fill()
        for member, name in ((self.a, "a"), (self.b, "b")):
            os.makedirs(member.path("both/below"))
            member.write("both/" + name, name.encode())
            member.write("both/below/" + name, name.encode())
        self.assertEqual(
            {n for n in self.sync(6) if n.startswith("both")},
            {"both", "both/a", "both/b", "both/below", "both/below/a",
             "both/below/b"})

    def test_outer_and_inner_directory_have_different_winners(self):
        self.fill()
        for member, name in ((self.b, "b"), (self.a, "a")):
            os.makedirs(member.path("both/below"))
            member.write("both/below/" + name, name.encode())
        # The creation time decides first. b wins outside, a inside.
        times = {self.a: {"both": 1, "below": 2}, self.b: {"both": 2, "below": 1}}
        for member in (self.a, self.b):
            member.scanner.scan()
            for uid, record in member.state.objects():
                if record.name in times[member]:
                    update = receiver.unpack(record.raw)
                    member.state.put(update._replace(
                        created=update.created + times[member][record.name]
                        * 10 ** 7), record.state)
                    member.state.see(uid, record.seen)
        tree = self.sync(6)
        self.assertEqual({n for n in tree if n.startswith("both")},
                         {"both", "both/below", "both/below/a", "both/below/b"})
        self.assertEqual(self.a.kept() + self.b.kept(), [])

    def test_merged_directory_is_fetched_again_after_an_error(self):
        os.mkdir(self.b.path("both"))
        self.b.write("both/b", b"b")
        self.b.scanner.scan()
        os.mkdir(self.a.path("both"))
        os.chmod(self.a.path("both"), 0o711)
        self.a.scanner.scan()  # later, so a wins
        self.assertGreater(self.a.state.objects()[0][1].order,
                           self.b.state.objects()[0][1].order)
        with mock.patch.object(self.b.receiver, "_fetch", side_effect=OSError):
            self.assertEqual(self.b.fetch_from(self.a).failed, 1)
        self.b.scanner.scan()
        uid = self.a.state.objects()[0][0]
        self.assertEqual(self.b.state.get(uid).order, receiver.INCOMPLETE)
        fetched = []
        original = self.b.receiver._fetch

        def fetch(download, update, *args):
            fetched.append(update.name)
            return original(download, update, *args)

        with mock.patch.object(self.b.receiver, "_fetch", fetch):
            self.assertEqual(self.b.fetch_from(self.a).failed, 0)
        self.assertEqual(fetched, ["both"])
        self.assertEqual(set(self.sync()), {"both", "both/b"})

    def test_local_change_survives_an_update_that_cannot_be_stored(self):
        for lost in (True, False):
            self.a.write("file", b"old")
            self.sync()
            if lost:
                self.b.write("file", b"only here")
            self.a.write("file", b"newer")
            self.a.scanner.scan()
            with mock.patch.object(self.b.receiver, "_store",
                                   side_effect=receiver.Unsupported("test")):
                self.assertEqual(self.b.fetch_from(self.a).skipped, 1)
            self.assertEqual(self.b.kept(), [b"only here"])
            self.assertEqual(self.b.tree(), {})
            os.remove(self.a.path("file"))

    def test_scan_after_an_interruption(self):
        self.fill()
        ids = {r.name: u for u, r in self.a.state.objects()}
        staging = self.a.path(receiver.STAGING)
        for name in ("dir", "text"):
            os.rename(self.a.path(name),
                      os.path.join(staging, receiver.key(ids[name])))
        self.a.write("text", b"a new file with the name of a staged one")
        self.a.write("other", b"other")
        self.assertEqual(self.a.scanner.scan(), 2)
        for name in ("dir", "large", "text"):
            self.assertEqual(self.a.state.get(ids[name]).state, receiver.PRESENT)

    def test_directory_renamed_here_filled_there(self):
        self.fill()
        self.b.write("dir/new", b"new")
        self.b.scanner.scan()
        os.rename(self.a.path("dir"), self.a.path("renamed"))
        self.assertEqual(self.a.fetch_from(self.b).failed, 1)
        self.assertEqual(set(self.sync()), {
            "renamed", "renamed/new", "renamed/large", "empty", "text"})

    def test_entries_are_deleted_before_their_directory(self):
        self.fill()
        shutil.rmtree(self.a.path("dir"))
        self.a.scanner.scan()
        found, _, _ = self.a.replica.updates(self.a.replica.version_vector(), 1, 9)
        self.assertEqual([u.name for u in found], ["large", "dir"])

    def test_deep_directories(self):
        self.fill()
        deep = self.a.path(*"d" * 8)
        os.makedirs(deep)
        self.sync()
        with mock.patch.object(scanner, "MAX_DEPTH", 3):
            self.assertEqual(self.a.scanner.scan(), 0)  # nothing is deleted

    def test_unreadable_directory_deletes_nothing(self):
        self.fill()
        listdir = os.listdir
        large = os.stat(self.a.path("dir")).st_ino

        def broken(fd):
            if isinstance(fd, int) and os.fstat(fd).st_ino == large:
                raise OSError(5, "input/output error")
            return listdir(fd)

        with mock.patch.object(os, "listdir", broken):
            self.assertEqual(self.a.scanner.scan(), 0)
        self.sync(1)

    def test_deleted_here_filled_there(self):
        self.fill()
        shutil.rmtree(self.a.path("dir"))
        self.b.write("dir/new", b"new")
        self.sync()
        self.assertIn(b"new", self.b.kept() + list(self.b.tree().values()))

    def test_nothing_happens_without_changes(self):
        self.fill()
        version = self.a.state.version
        os.utime(self.a.path("text"))
        os.chmod(self.a.path("dir"), os.stat(self.a.path("dir")).st_mode)
        self.sync(1)
        self.assertEqual(self.a.state.version, version)

    def test_not_replicated(self):
        self.fill()
        os.symlink("text", self.a.path("link"))
        os.mkfifo(self.a.path("fifo"))
        self.a.write("a:b", b"")
        self.a.write("TEXT2", b"1")
        self.a.write("text2", b"2")
        self.assertEqual(self.a.scanner.scan(), 1)
        self.b.fetch_from(self.a)
        self.assertEqual(self.b.tree()["TEXT2"], b"1")
        self.assertEqual(len(self.b.tree()), 5)

    def test_missing_mount_deletes_nothing(self):
        self.fill()
        self.a.receiver.close()
        os.rename(self.a.root, self.a.root + ".away")
        os.mkdir(self.a.root)
        with self.assertRaises(receiver.ReceiveError):
            receiver.Receiver(self.a.root, self.a.state, self.a.folder)
        os.rmdir(self.a.root)
        os.rename(self.a.root + ".away", self.a.root)
        self.a.receiver = receiver.Receiver(self.a.root, self.a.state,
                                            self.a.folder)

    def test_file_that_changes_is_postponed(self):
        self.fill()
        with mock.patch.object(scanner, "SETTLE", 10 ** 12):
            self.a.write("text", b"half")
            self.a.write("new", b"half")
            self.assertEqual(self.a.scanner.scan(), 0)
            self.assertEqual(self.a.scanner.unsettled, 2)
        uid = self.a.state.named((self.a.folder, 1), "text")[0][0]
        with self.assertRaises(server.Busy):
            self.a.replica.open(uid)
        self.assertEqual(self.a.scanner.scan(), 2)

    def test_changed_here_while_receiving(self):
        self.fill()
        self.a.write("one", b"a")
        self.a.write("text", b"from a")
        self.a.scanner.scan()
        todo = ["text", "local"]

        def change():
            while todo:
                self.b.write(todo.pop(), b"from b")
            self.b.scanner.scan()

        with mock.patch.object(self.b.receiver, "_pause", change):
            self.assertEqual(self.b.fetch_from(self.a), (1, 0, 0, 0))
        tree = self.sync()
        self.assertEqual((tree["text"], tree["local"], tree["one"]),
                         (b"from b", b"from b", b"a"))

    def bury(self, name):
        """b buries the object while a changes it."""
        uid, record = self.b.state.named((self.b.folder, 1), name)[0]
        self.b.receiver._move_away(uid, record)
        self.b.receiver._dispose(uid, record)
        self.b.receiver._bury(receiver.unpack(record.raw))
        return uid

    def test_lost_name_is_final_for_everybody(self):
        for first in (True, False):  # both orders of arrival
            self.fill()
            uid = self.bury("text")
            os.rename(self.a.path("text"), self.a.path("renamed"))
            self.a.write("empty", b"edited")
            self.a.scanner.scan()
            if first:
                self.b.fetch_from(self.a)
            self.a.fetch_from(self.b)
            tree = self.sync()
            self.assertEqual(tree["renamed"], b"text " * 5000)
            self.assertNotIn("text", tree)
            self.assertEqual(tree["empty"], b"edited")
            self.assertEqual(self.a.state.get(uid).state, receiver.GONE)
            for name in ("renamed", "empty", "dir/large"):
                os.remove(self.a.path(name))
            os.rmdir(self.a.path("dir"))
            self.sync()

    def test_change_of_an_object_that_lost_its_name_is_kept(self):
        self.fill()
        self.bury("text")
        self.a.write("text", b"edited")
        self.a.scanner.scan()
        self.b.fetch_from(self.a)
        self.a.fetch_from(self.b)
        self.assertNotIn("text", self.sync())
        self.assertEqual(self.a.kept(), [b"edited"])

    def test_name_is_not_given_away_before_its_owner_left_it(self):
        self.fill()
        os.rename(self.a.path("text"), self.a.path("backup"))
        self.a.write("text", b"the new one")
        os.mkdir(self.a.path("new"))
        self.a.write("new/file", b"1")
        examine = self.a.scanner._examine

        def busy(entry, *args):
            if entry.name == "backup":
                raise scanner.Changed()
            return examine(entry, *args)
        with mock.patch.object(self.a.scanner, "_examine", busy):
            self.assertEqual(self.a.scanner.scan(), 2)
        self.assertEqual(self.a.scanner.unsettled, 2)
        self.b.fetch_from(self.a)
        self.assertEqual(self.b.tree()["text"], b"text " * 5000)
        tree = self.sync()
        self.assertEqual((tree["text"], tree["backup"]),
                         (b"the new one", b"text " * 5000))
        self.assertEqual(self.a.kept() + self.b.kept(), [])

    def test_new_change_does_not_wait_for_a_large_copy(self):
        self.a.write("important", b"old")
        self.sync()
        for i in range(60):
            self.a.write("copy%02d" % i, b"x")
        self.a.scanner.scan()
        stored, store = [], self.b.receiver._store

        def spy(downloads, update, fetched=None):
            stored.append(update.name)
            if len(stored) == 5:
                self.a.write("important", b"new")
                self.a.scanner.scan()
            return store(downloads, update, fetched)
        with mock.patch.object(self.b.receiver, "_store", spy), \
                mock.patch.object(receiver, "NEWS_INTERVAL", 0):
            self.assertEqual(self.b.fetch_from(self.a), (61, 0, 0, 0))
        self.assertLess(stored.index("important"), 30)
        self.sync()

    def test_new_change_does_not_wait_for_many_deletions(self):
        os.mkdir(self.a.path("dir"))
        for i in range(60):
            self.a.write("dir/n%02d" % i, b"x")
        self.a.write("important", b"old")
        self.sync()
        shutil.rmtree(self.a.path("dir"))
        self.a.scanner.scan()
        steps, state, store = [], self.b.state, self.b.receiver._store
        put_gone = state.put_gone

        def gone(update):
            steps.append("gone")
            if len(steps) == 5:
                self.a.write("important", b"new")
                self.a.scanner.scan()
            put_gone(update)

        def spy(*args):
            steps.append("stored")
            return store(*args)
        with mock.patch.object(state, "put_gone", gone), \
                mock.patch.object(self.b.receiver, "_store", spy), \
                mock.patch.object(receiver, "NEWS_INTERVAL", 0):
            self.assertEqual(self.b.fetch_from(self.a), (1, 61, 0, 0))
        self.assertLess(steps.index("stored"), 20)
        self.assertEqual(self.sync(), {"important": b"new"})

    def test_waiting_for_a_directory_that_is_deleted(self):
        """After a failure or an interruption, something known can wait in the
        staging directory while its directory is deleted."""
        os.makedirs(self.a.path("top/dir"))
        self.a.write("top/dir/x", b"x")
        self.a.write("top/x", b"other")
        self.a.scanner.scan()
        self.b.fetch_from(self.a)
        uid = next(u for u, r in self.b.state.objects()
                   if r.name == "x" and r.parent != self.b.state.get(
                       r.parent).parent and self.b.state.get(r.parent).name == "dir")
        os.rename(self.b.path("top/dir/x"),
                  self.b.path(receiver.STAGING, receiver.key(uid)))
        os.rmdir(self.b.path("top/dir"))
        self.b.scanner.scan()
        self.a.write("new", b"new")
        self.a.scanner.scan()
        self.b.fetch_from(self.a)
        tree = self.b.tree()
        name = next(n for n in tree if n.startswith("top/x ("))
        self.assertEqual(tree[name], b"x")
        self.assertNotIn("top/dir", tree)
        self.b.scanner.scan()
        self.a.fetch_from(self.b)
        self.assertEqual(self.a.tree(), tree)

    def test_directory_deleted_here_is_used_there(self):
        """Something new in it brings it back, as on Windows."""
        os.mkdir(self.a.path("dir"))
        self.sync()
        os.rmdir(self.b.path("dir"))
        self.b.scanner.scan()
        self.a.write("dir/file", b"x")
        self.a.scanner.scan()
        self.b.fetch_from(self.a)
        self.assertEqual(self.b.tree(), {"dir": None, "dir/file": b"x"})
        time.sleep(.01)
        os.rename(self.a.path("dir"), self.a.path("renamed"))
        self.assertEqual(self.sync(), {"renamed": None, "renamed/file": b"x"})

    def test_directory_moved_into_a_new_one_with_its_name(self):
        os.mkdir(self.a.path("dir"))
        self.a.write("dir/file", b"x")
        self.sync()
        os.rename(self.a.path("dir"), self.a.path("other"))
        os.mkdir(self.a.path("dir"))
        os.rename(self.a.path("other"), self.a.path("dir/dir"))
        self.assertEqual(self.sync(), {
            "dir": None, "dir/dir": None, "dir/dir/file": b"x"})

    def test_latest_changes_come_first(self):
        for name in "copy1", "copy2", "latest":
            self.a.write(name, b"x")
            self.a.scanner.scan()
        stored, store = [], self.b.receiver._store

        def spy(downloads, update, fetched=None):
            stored.append(update.name)
            return store(downloads, update, fetched)
        with mock.patch.object(self.b.receiver, "_store", spy):
            self.b.fetch_from(self.a)
        if receiver.MANY > 1:  # otherwise the first complete one
            self.assertEqual(stored[0], "latest")
        self.assertEqual(len(stored), 3)

    def test_other_partner_has_its_turn(self):
        for i in range(60):
            self.a.write("n%02d" % i, b"x")
        self.a.scanner.scan()
        stored, others, store = [], [], self.b.receiver._store

        def other():
            with self.b.receiver._receiving, self.b.receiver.lock:
                others.append(len(stored))

        def spy(*args):
            stored.append(None)
            if len(stored) == 5:
                thread = threading.Thread(target=other)
                thread.start()
                self.addCleanup(thread.join)
                while not self.b.receiver._receiving.wanted:
                    time.sleep(.001)
            return store(*args)
        with mock.patch.object(self.b.receiver, "_store", spy), \
                mock.patch.object(receiver, "NEWS_INTERVAL", 0):
            self.assertEqual(self.b.fetch_from(self.a), (60, 0, 0, 0))
        self.assertLess(others[0], 30)

    def test_much_to_read_is_published_in_portions(self):
        self.a.write("known", b"old")
        self.a.scanner.scan()
        os.mkdir(self.a.path("dir"))
        for i in range(5):
            self.a.write("dir/n%d" % i, b"x")
        self.a.write("known", b"new one")
        clock = mock.Mock(wraps=time)
        clock.monotonic.side_effect = (10 ** n for n in itertools.count())
        with mock.patch.object(scanner, "PORTION", 0), \
                mock.patch.object(scanner, "time", clock):
            # One file each time; what the partners have already comes first
            self.assertEqual(self.a.scanner.scan(), 2)
            self.assertTrue(self.a.scanner.more)
            self.b.fetch_from(self.a)
            self.assertEqual(self.b.tree(), {"known": b"new one", "dir": None})
            for _ in range(4):
                self.assertEqual(self.a.scanner.scan(), 1)
            self.assertTrue(self.a.scanner.more)
            self.assertEqual(self.a.scanner.scan(), 1)
            self.assertFalse(self.a.scanner.more)
        self.sync()

    def test_replaced_object_is_on_disk_before_the_state_knows_it(self):
        self.a.write("file", b"x")
        self.sync()
        os.unlink(self.a.path("file"))
        self.sync()
        os.mkdir(self.a.path("dir"))
        self.a.write("moved", b"y")
        self.sync()
        os.rename(self.a.path("moved"), self.a.path("dir/moved"))
        self.a.scanner.scan()
        steps, target = [], self.b.receiver
        sync, put = os.fsync, target.state.put

        def spy(fd):
            steps.append("sync" if fd == target._staging_fd else "other")
            sync(fd)

        def put_spy(*args):
            steps.append("put")
            put(*args)
        with mock.patch.object(os, "fsync", spy), \
                mock.patch.object(target.state, "put", put_spy):
            self.assertEqual(self.b.fetch_from(self.a), (1, 0, 0, 0))
        # The second put only adds what is known after the final rename.
        self.assertEqual([s for s in steps if s != "other"],
                         ["sync", "put", "put"])
        self.assertEqual(steps[0], "other")

    def test_power_failure_during_the_first_copy(self):
        """Neither the files nor the last part of the state are on disk yet."""
        for name in "ok", "ok/file", "lost", "lost/file":
            if name.endswith("file"):
                self.a.write(name, name.encode() * 9)
            else:
                os.mkdir(self.a.path(name))
        for name in "gone", "short", "unknown":
            self.a.write(name, name.encode() * 9)
        self.a.scanner.scan()
        tree = self.a.tree()
        target = self.b.receiver
        stop = mock.Mock(side_effect=OSError("power failure"))
        with mock.patch.object(receiver, "sync_file_system", stop), \
                self.assertRaises(OSError):
            self.b.fetch_from(self.a)
        self.assertEqual(self.b.tree(), tree)
        os.unlink(self.b.path("gone"))
        shutil.rmtree(self.b.path("lost"))
        self.b.write("short", b"")
        self.b.write("unknown", b"unk")
        with self.b.state._db as db:
            db.execute("DELETE FROM objects WHERE name = 'unknown'")
        with mock.patch.object(receiver, "running_system", lambda: "another"):
            again = receiver.Receiver(self.b.root, self.b.state, self.b.folder)
        self.addCleanup(target.close)
        self.b.receiver = self.b.replica._receiver = again
        self.b.scanner = scanner.Scanner(again)
        self.b.scanner.scan()
        self.assertFalse(self.a.fetch_from(self.b).failed)
        self.assertFalse(self.b.fetch_from(self.a).failed)
        self.assertEqual(self.sync(), tree)

    def arriving(self):
        return self.b.state._db.execute("SELECT * FROM arriving").fetchall()

    def test_local_version_of_a_file_that_just_arrived(self):
        """It has to be on disk before it gets a version of our own."""
        self.a.write("file", b"content")
        self.a.scanner.scan()
        stop = mock.Mock(side_effect=OSError("power failure"))
        with mock.patch.object(receiver, "sync_file_system", stop):
            with self.assertRaises(OSError):
                self.b.fetch_from(self.a)
            self.assertEqual(len(self.arriving()), 1)
            os.rename(self.b.path("file"), self.b.path("new name"))
            version = self.b.state.version
            with self.assertRaises(OSError):
                self.b.scanner.scan()
            self.assertEqual(self.b.state.version, version)
        self.b.scanner.scan()
        self.assertEqual(self.arriving(), [])
        self.assertEqual(self.sync(), {"new name": b"content"})

    def test_changed_after_it_was_announced(self):
        self.a.write("file", b"old")
        self.a.scanner.scan()
        target = self.b.receiver
        announce, announced = self.b.state.announce, []

        def record(updates):
            announced.append([u.gvsn_version for u in updates])
            announce(updates)

        with mock.patch.object(self.b.state, "announce", record):
            uid, found = next((u, r) for u, r in self.a.state.objects()
                              if r.name == "file")
            update = receiver.unpack(found.raw)
            target._announced[uid] = update.gvsn_db, update.gvsn_version - 1
            self.b.fetch_from(self.a)
        self.assertEqual(announced, [[update.gvsn_version]])

    def test_old_deletions_are_forgotten(self):
        self.a.write("stays", b"1")
        os.mkdir(self.a.path("d"))
        self.a.write("d/gone", b"2")
        self.sync()
        shutil.rmtree(self.a.path("d"))
        self.b.receiver.give_sign()
        self.assertEqual(self.sync(), {"stays": b"1"})
        signs = sum(receiver.is_sign(receiver.unpack(r.raw)) for _, r in
                    self.a.state.objects(receiver.GONE) if r.raw)
        now = receiver.to_filetime(time.time_ns())
        for member in self.a, self.b:
            self.assertEqual(member.state.expire(now - 10 ** 10), 0)
            self.assertEqual(member.state.expire(now + 10 ** 10), 2)
            self.assertEqual(member.scanner.scan(), 0)
        self.assertEqual(sum(1 for _, r in self.a.state.objects(receiver.GONE)
                             if r.raw), signs)
        self.a.write("d", b"new")
        self.assertEqual(self.sync(), {"stays": b"1", "d": b"new"})

    def test_killed_during_the_first_copy(self):
        self.a.write("file", b"content")
        self.a.scanner.scan()
        with mock.patch.object(receiver, "sync_file_system",
                               side_effect=OSError("killed")), \
                self.assertRaises(OSError):
            self.b.fetch_from(self.a)
        again = receiver.Receiver(self.b.root, self.b.state, self.b.folder)
        self.addCleanup(again.close)
        self.assertEqual(self.b.state._db.execute(
            "SELECT * FROM arriving").fetchall(), [])
        self.assertEqual(self.sync(), {"file": b"content"})

    def test_directories_moved_into_each_other(self):
        for name in "x", "y":
            os.mkdir(self.a.path(name))
            self.a.write(name + "/file", name.encode())
        self.sync()
        os.rename(self.a.path("x"), self.a.path("y/x"))
        os.rename(self.b.path("y"), self.b.path("x/y"))
        tree = self.sync(failures=1)
        self.assertEqual(sorted(c for c in tree.values() if c), [b"x", b"y"])
        self.assertEqual(self.a.kept() + self.b.kept(), [])

    def test_longer_cycle(self):
        for name in "x", "y", "z", "x/a", "y/b", "z/c":
            os.mkdir(self.a.path(name))
        self.sync()
        os.rename(self.a.path("x"), self.a.path("y/b/x"))
        os.rename(self.a.path("z"), self.a.path("y/b/x/a/z"))
        os.rename(self.b.path("y"), self.b.path("z/c/y"))
        tree = self.sync(failures=1)
        self.assertEqual({os.path.basename(n) for n in tree}, set("xyzabc"))

    def test_cycle_whose_old_place_is_gone(self):
        for name in "y", "old", "old/x":
            os.mkdir(self.a.path(name))
        self.a.write("old/x/file", b"1")
        self.sync()
        os.rename(self.a.path("y"), self.a.path("old/x/y"))
        os.rename(self.b.path("old/x"), self.b.path("y/x"))
        os.rmdir(self.b.path("old"))
        os.mkdir(self.b.path("x"))
        tree = self.sync(failures=2)
        self.assertEqual([c for c in tree.values() if c], [b"1"])

    def test_swapped_order_is_no_cycle(self):
        """x/y becomes y/x: nobody else has changed anything."""
        os.makedirs(self.a.path("x/m/y"))
        self.sync()
        os.rename(self.a.path("x/m/y"), self.a.path("y"))
        os.rename(self.a.path("x"), self.a.path("y/x"))
        self.assertEqual(set(self.sync()), {"y", "y/x", "y/x/m"})

    def test_signs_of_life(self):
        self.a.write("x", b"1")
        self.sync()
        uid = receiver.sign_uid(self.a.folder, self.a.state.db)
        self.a.receiver.give_sign()
        self.assertFalse(self.b.fetch_from(self.a).failed)
        # Others hear of it here, too, although there is no file.
        sent = [u for u in self.b.state.versions(self.b.state.everything(),
                                                 (0, 1), 100)
                if receiver.is_sign(u)]
        self.assertEqual([(u.uid, u.present, u.gvsn_db) for u in sent],
                         [(uid, 1, self.a.state.db)])
        # Somebody thinks that a has gone.
        version = self.b.state.version + 1
        self.b.state.commit([(sent[0]._replace(
            present=0, clock=5, gvsn_db=self.b.state.db, gvsn_version=version),
            receiver.SKIPPED, None)], version)
        for member, other in (self.a, self.b), (self.b, self.a):
            self.assertFalse(member.fetch_from(other).failed)
        last = receiver.unpack(self.b.state.get(uid).raw)
        self.assertEqual((last.present, last.gvsn_db), (1, self.a.state.db))
        # A clock at its end must not stop anything.
        self.a.state.put(last._replace(present=0, clock=2 ** 64 - 1),
                         receiver.SKIPPED)
        self.a.receiver.give_sign()
        self.assertFalse(self.b.fetch_from(self.a).failed)
        self.assertEqual(set(self.sync()), {"x"})

    def test_deleted_here_changed_there(self):
        """As observed between two Windows servers."""
        for name in "ab":
            os.makedirs(self.a.path(name + "/sub"))
            for file in "/old", "/sub/deep":
                self.a.write(name + file, b"1")
        os.mkdir(self.a.path("c"))
        for name in "c/old", "e1", "e2", "e3":
            self.a.write(name, b"1")
        self.sync()
        self.b.write("e1", b"changed")
        self.b.write("a/new", b"1")
        self.b.write("b/sub/deep", b"changed")
        os.rename(self.b.path("c"), self.b.path("c2"))
        os.rename(self.b.path("e2"), self.b.path("e2new"))
        self.b.scanner.scan()
        for name in "abc":
            shutil.rmtree(self.a.path(name))
        for name in "e1", "e2", "e3":
            os.unlink(self.a.path(name))
        self.a.scanner.scan()
        self.b.fetch_from(self.a)
        tree = self.sync()
        self.assertEqual(set(tree), {"a", "a/new", "b", "b/sub", "b/sub/deep",
                                     "c2", "e1", "e2new"})
        self.assertEqual(tree["e1"], b"changed")
        self.assertEqual(tree["b/sub/deep"], b"changed")

    def test_something_new_in_a_deleted_directory(self):
        """It brings the directories back, with their properties."""
        os.makedirs(self.a.path("dir/sub"))
        self.a.write("dir/old", b"1")
        self.sync()
        self.a.write("dir/sub/x", b"1")
        os.utime(self.a.path("dir"), (1, 1))
        self.a.scanner.scan()
        shutil.rmtree(self.b.path("dir"))
        self.b.scanner.scan()
        self.assertEqual(self.b.fetch_from(self.a), (3, 0, 0, 0))
        self.assertEqual(set(self.b.tree()), {"dir", "dir/sub", "dir/sub/x"})
        self.assertEqual(set(self.sync()), {"dir", "dir/sub", "dir/sub/x"})

    def test_deletion_of_what_has_just_arrived(self):
        """The partner must learn that its version was known."""
        self.a.write("x", b"1")
        self.a.write("y", b"1")
        self.a.scanner.scan()
        uid, record = next((u, r) for u, r in self.a.state.objects()
                           if r.name == "x")
        version = receiver.split_key(record.gvsn)
        complete = receiver._Run._complete

        def interrupted(run, wanted):
            complete(run, wanted)
            run._receiver.state.vector = []
            raise OSError("connection lost")
        with mock.patch.object(receiver._Run, "_complete", interrupted):
            with self.assertRaises(OSError):
                self.b.fetch_from(self.a)
        self.assertFalse(receiver.covers(self.b.state.everything(), *version))
        os.unlink(self.b.path("x"))
        self.b.scanner.scan()
        self.assertTrue(receiver.covers(self.b.state.everything(), *version))
        self.a.fetch_from(self.b)
        self.assertEqual(set(self.sync()), {"y"})

    def disturb(self, chance):
        """For other classes. None: the end of the random changes."""

    def test_random_changes_while_receiving(self):
        for seed in range(15):
            with self.subTest(seed=seed):
                chance = random.Random(seed)

                def change(member):
                    found = sorted(member.tree().items())
                    dirs = [""] + [n for n, c in found if c is None]
                    place = os.path.join(chance.choice(dirs),
                                         "n%d" % chance.randrange(12))
                    old = chance.choice(found)[0] if found else None
                    what = chance.randrange(5)
                    full = member.path(place)
                    if what == 0 and not os.path.exists(full):
                        os.mkdir(full)
                    elif what in (1, 2) and not os.path.isdir(full):
                        member.write(place, chance.randbytes(50))
                    elif what == 3 and old and not os.path.exists(full) \
                            and not (place + "/").startswith(old + "/"):
                        os.rename(member.path(old), full)
                    elif what == 4 and old:
                        if os.path.isdir(member.path(old)):
                            shutil.rmtree(member.path(old))
                        else:
                            os.remove(member.path(old))

                def interrupt(run):
                    # Time passes quickly in this test
                    return asks(run) or chance.random() < .2

                def any_order(run, vector):
                    updates = list(lists(run, vector))
                    return chance.sample(updates, len(updates))

                def pause(receiving):
                    member = (self.a if receiving is self.a.receiver else self.b)
                    # Without a limit every change would lead to further ones.
                    if self.changes and chance.random() < .5:
                        self.changes -= 1
                        change(member)
                    if chance.random() < .5:
                        member.scanner.scan()

                asks = receiver._Run._interrupt
                lists = receiver._Run._updates
                with mock.patch.object(receiver.Receiver, "_pause", pause), \
                        mock.patch.object(receiver._Run, "_interrupt",
                                          interrupt), \
                        mock.patch.object(receiver._Run, "_updates",
                                          any_order), \
                        mock.patch.object(receiver, "NEWS_INTERVAL", 0):
                    for _ in range(12):
                        for member in (self.a, self.b):
                            for _ in range(chance.randrange(6)):
                                change(member)
                            member.scanner.scan()
                        self.disturb(chance)
                        for member, other in ((self.a, self.b), (self.b, self.a)):
                            self.changes = 6
                            member.fetch_from(other)
                self.changes = 0
                self.disturb(None)
                # One side may have moved something into a directory that the
                # other one has deleted. That takes one more round.
                self.sync(8, failures=3)


class TwoFolders(unittest.TestCase):
    """Several folders share one connection, and it has only one answer queue."""

    def test_changes_are_told_apart(self):
        base, group, connection = tempfile.mkdtemp(), uuid4(), uuid4()
        self.addCleanup(shutil.rmtree, base)
        folders = [uuid4(), uuid4()]
        members = [Member(base, "m%d" % i, folder, group)
                   for i, folder in enumerate(folders)]
        for member in members:
            self.addCleanup(member.close)
        handler = server.Handler(
            {connection: (group, "")},
            {m.folder: (group, m.replica) for m in members})
        own = rpcserver.Server(frstrans.INTERFACE, handler, "127.0.0.1")
        self.addCleanup(own.close)
        with mock.patch.object(scanner, "SETTLE", 0), frstrans.FrsTransport(
                dcerpc.Connection("127.0.0.1", own.port, frstrans.INTERFACE,
                                  timeout=10)) as transport:
            transport.establish_connection(group, connection)
            numbers = []
            for folder in folders:
                transport.establish_session(connection, folder)
                generation, _ = transport.version_vector(connection, folder)
                numbers.append(transport.notify(connection, folder, generation))
            for i in (1, 0):
                members[i].write("new", b"1")
                members[i].scanner.scan()
                # The answer for the folder that has changed comes first.
                _, vector = transport.version_vector(connection, folders[1 - i])
                self.assertEqual(vector, members[1 - i].state.everything())
                self.assertEqual(transport.next_change(connection), numbers[i])
            with mock.patch.object(transport, "async_poll",
                                   return_value=(numbers[0], 1, [])):
                with self.assertRaises(ndr.NdrError):  # answered twice
                    transport.next_change(connection)
                with self.assertRaises(ndr.NdrError):
                    transport.version_vector(connection, folders[0])


class TwoWayAtTheSameTime(TwoWay):
    """The same with several files that are received at the same time."""

    def setUp(self):
        super().setUp()
        patch = mock.patch.object(receiver, "MANY", 1)
        patch.start()
        self.addCleanup(patch.stop)

    def sync(self, *args, **options):
        tree = super().sync(*args, **options)
        for member in (self.a, self.b):
            self.assertEqual([n for n in os.listdir(member.path(receiver.STAGING))
                              if n.endswith(".new")], [])
        return tree

    def test_many_files(self):
        for i in range(100):
            self.a.write("n%d" % i, os.urandom(i * 1000))
        self.a.scanner.scan()
        threads = set()
        fetch = self.b.receiver._fetch

        def spy(*args):
            threads.add(threading.get_ident())
            return fetch(*args)
        with mock.patch.object(self.b.receiver, "_fetch", spy):
            self.assertEqual(self.b.fetch_from(self.a), (100, 0, 0, 0))
        self.assertGreater(len(threads), 1)
        self.sync()

    def test_broken_connection(self):
        for i in range(50):
            self.a.write("n%d" % i, b"%d" % i)
        self.a.scanner.scan()
        original, calls = self.b.receiver._receive, []

        def broken(download, *args):
            calls.append(1)
            if len(calls) > 20:
                raise dcerpc.RpcError("connection closed by peer")
            return original(download, *args)
        with mock.patch.object(self.b.receiver, "_receive", broken):
            with contextlib.suppress(dcerpc.RpcError):
                self.assertGreater(self.b.fetch_from(self.a).failed, 0)
        self.assertEqual(len(self.sync()), 50)


class TwoWayWithScans(TwoWay):
    """The same while the scanner works in every pause of the receiver."""

    def setUp(self):
        super().setUp()

        def pause(receiving):
            (self.a if receiving is self.a.receiver else self.b).scanner.scan()
        patch = mock.patch.object(receiver.Receiver, "_pause", pause)
        patch.start()
        self.addCleanup(patch.stop)

    # The scanner finds the local change in time, so there is no conflict.

    def test_change_that_was_not_scanned_yet_is_kept(self):
        self.fill()
        self.a.write("text", b"from a")
        self.a.scanner.scan()
        self.b.write("text", b"from b")
        self.b.fetch_from(self.a)
        self.assertEqual(self.sync()["text"], b"from b")

    def test_directory_renamed_here_filled_there(self):
        self.fill()
        self.b.write("dir/new", b"new")
        self.b.scanner.scan()
        os.rename(self.a.path("dir"), self.a.path("renamed"))
        self.assertEqual(self.a.fetch_from(self.b).failed, 0)
        self.assertEqual(set(self.sync()), {
            "renamed", "renamed/new", "renamed/large", "empty", "text"})

    def test_local_change_survives_an_update_that_cannot_be_stored(self):
        self.a.write("file", b"old")
        self.sync()
        self.b.write("file", b"only here")
        self.a.write("file", b"newer")
        self.a.scanner.scan()
        with mock.patch.object(self.b.receiver, "_store",
                               side_effect=receiver.Unsupported("test")):
            self.assertEqual(self.b.fetch_from(self.a), (0, 0, 0, 0))
        self.assertEqual(self.sync(), {"file": b"only here"})


if __name__ == "__main__":
    unittest.main()
