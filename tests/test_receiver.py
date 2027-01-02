import logging
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock
from uuid import uuid4

from dfsrlinux import receiver
from dfsrlinux.frstrans import Interval
from tests.fakes import Volume


class Crash(BaseException):
    """Stands for a killed process: nothing may catch it."""


class Base(unittest.TestCase):
    def setUp(self):
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir)
        self.root = os.path.join(self.dir, "root")
        os.mkdir(self.root)
        self.volume = Volume(uuid4())

    def sync(self):
        state = receiver.State(os.path.join(self.dir, "state"))
        worker = None
        try:
            worker = receiver.Receiver(self.root, state, self.volume.folder)
            result, _ = worker.synchronize(self.volume, None)
        finally:
            if worker:
                worker.close()
            state.close()
        return result

    def tree(self):
        found = {}
        for base, dirs, files in os.walk(self.root):
            if receiver.STAGING in dirs:
                dirs.remove(receiver.STAGING)
            for name in dirs:
                found[os.path.relpath(os.path.join(base, name), self.root)] = None
            for name in files:
                path = os.path.join(base, name)
                with open(path, "rb") as f:
                    found[os.path.relpath(path, self.root)] = f.read()
        return found

    def staging(self):
        return os.listdir(os.path.join(self.root, receiver.STAGING))

    def expected(self):
        v = self.volume

        def path(u):
            if u.parent == v.root:
                return u.name
            return os.path.join(path(v.files[u.parent]), u.name)
        return {path(u) for u in v.files.values() if u.present and u.uid != v.root}

    def check(self):
        self.assertEqual(set(self.tree()), self.expected())
        self.assertEqual(self.staging(), [])


class Receive(Base):
    def test_content_and_metadata(self):
        v = self.volume
        d = v.add("Ordner Ä")
        v.add("grüsse.txt", b"x" * 20000, d,
              streams=[(":zusatz:$DATA", b"zweiter")], attributes=0x21)
        self.assertEqual(self.sync().stored, 3)
        path = os.path.join(self.root, "Ordner Ä", "grüsse.txt")
        self.assertEqual(self.tree()["Ordner Ä/grüsse.txt"], b"x" * 20000)
        self.assertEqual(os.getxattr(path, "user.DosStream.zusatz:$DATA"),
                         b"zweiter\0")
        self.assertEqual(os.getxattr(path, "user.DOSATTRIB")[12:16],
                         b"\x21\0\0\0")
        self.assertEqual(os.stat(path).st_mtime_ns, 1355526400 * 10 ** 9)
        self.assertEqual(os.stat(os.path.dirname(path)).st_mtime_ns,
                         1355526400 * 10 ** 9)
        self.check()

    def test_second_run_downloads_nothing(self):
        self.volume.add("a", b"1")
        self.sync()
        before = self.volume.downloads
        self.assertFalse(any(self.sync()))
        self.assertEqual(self.volume.downloads, before)

    def test_swap_reuse_move_and_delete(self):
        v = self.volume
        d1, d2 = v.add("d1"), v.add("d2")
        a, b = v.add("a", b"A", d1), v.add("b", b"B", d1)
        gone = v.add("gone", b"old")
        self.sync()
        v.change(a, name="b")
        v.change(b, name="a")
        v.delete(gone)
        v.add("gone", b"new")
        inner = v.add("inner", None, d2)
        v.change(d1, parent_db=inner[0], parent_version=inner[1])
        self.assertEqual(self.sync().failed, 0)
        self.check()
        self.assertEqual(self.tree()["d2/inner/d1/b"], b"A")
        self.assertEqual(self.tree()["gone"], b"new")
        v.delete(a), v.change(b, parent_db=v.root[0], parent_version=1)
        v.delete(d1), v.delete(inner), v.delete(d2)
        self.assertEqual(self.sync().failed, 0)
        self.assertEqual(self.tree(), {"a": b"B", "gone": b"new"})

    def test_foreign_files_survive(self):
        v = self.volume
        d = v.add("d")
        v.add("x", b"theirs", d)
        self.sync()
        with open(os.path.join(self.root, "y"), "w") as f:
            f.write("mine")
        with open(os.path.join(self.root, "d", "z"), "w") as f:
            f.write("mine too")
        v.add("y", b"theirs")
        for uid, u in list(v.files.items()):
            if u.name in ("d", "x"):
                v.delete(uid)
        self.assertEqual(self.sync().failed, 0)
        # Nobody has known d/z, so its directory stays.
        self.assertEqual(self.tree(), {"d": None, "d/z": b"mine too",
                                       "y": b"theirs"})
        kept = os.path.join(self.root, receiver.STAGING, receiver.FOREIGN)
        self.assertEqual([name for _, _, files in os.walk(kept)
                          for name in files], ["y"])

    def test_a_local_search_is_not_a_first_copy(self):
        state = receiver.State(os.path.join(self.dir, "state"))
        self.addCleanup(state.close)
        worker = receiver.Receiver(self.root, state, self.volume.folder)
        self.addCleanup(worker.close)
        with mock.patch.object(receiver.State, "synchronized", True):
            kind, fd = worker._conflicts()
        os.close(fd)
        self.assertEqual(kind, receiver.PREEXISTING)

    def test_old_conflicts_are_deleted(self):
        v = self.volume
        mine = os.path.join(self.root, "first")
        with open(mine, "wb") as f:
            f.write(b"m" * 100000)
        v.add("first", b"theirs")
        self.sync()
        staging = os.path.join(self.root, receiver.STAGING)
        for name in ("a", "b", "c"):
            with open(os.path.join(self.root, name), "wb") as f:
                f.write(b"m" * 100000)
            v.add(name, b"theirs")
            self.sync()
        foreign = os.path.join(staging, receiver.FOREIGN)
        ages = {"a": 9000, "b": 8000, "c": 10}
        places = {os.listdir(os.path.join(foreign, n))[0]: n
                  for n in os.listdir(foreign)}
        self.assertEqual(set(places), set(ages))
        outside = os.path.join(self.dir, "outside")
        os.mkdir(outside)
        os.symlink(outside, os.path.join(foreign, places["b"], "link"))
        for name, age in ages.items():
            then = time.time() - age
            os.utime(os.path.join(foreign, places[name]), (then, then))
        state = receiver.State(os.path.join(self.dir, "state"))
        self.addCleanup(state.close)
        worker = receiver.Receiver(self.root, state, v.folder)
        self.addCleanup(worker.close)
        # An entry that cannot be deleted does not protect the others.
        remove = shutil.rmtree

        def fail_once(name, **options):
            if name == places["a"]:
                raise RecursionError
            remove(name, **options)
        os.mkdir(os.path.join(foreign, "d"))
        os.utime(os.path.join(foreign, "d"), (1, 1))
        places["d"] = "d"
        with mock.patch.object(receiver.shutil, "rmtree", fail_once):
            worker.clean_foreign(250000)
        self.assertEqual(set(os.listdir(foreign)), {places[n] for n in "ac"})
        for limit, left in ((10 ** 9, "ac"), (150000, "c"), (0, "c")):
            worker.clean_foreign(limit)
            self.assertEqual(set(os.listdir(foreign)), {places[n] for n in left})
        self.assertTrue(os.path.isdir(outside))
        # What was there before the first copy is never deleted.
        kept = os.path.join(staging, receiver.PREEXISTING)
        self.assertEqual([f for _, _, files in os.walk(kept) for f in files],
                         ["first"])

    def test_foreign_file_with_the_longest_name(self):
        name = "n" * 255
        self.volume.add(name, b"theirs")
        with open(os.path.join(self.root, name), "w") as f:
            f.write("mine")
        self.assertEqual(self.sync().failed, 0)
        self.assertEqual(self.tree(), {name: b"theirs"})

    def test_extreme_times_and_invalid_names(self):
        v = self.volume
        for number, created in enumerate((0, 2 ** 64 - 1)):
            v.add("f%d" % number, b"x", created=created)
            v.add("d%d" % number, created=created)
        v.add("bad\ud800", b"x")
        v.add("bad\udc80dir")
        result = self.sync()
        self.assertEqual((result.stored, result.skipped, result.failed),
                         (5, 2, 0))
        self.assertFalse(any(self.sync()))

    def test_staging_swapped_during_the_download(self):
        v = self.volume
        a = v.add("a", b"1")
        self.sync()
        outside = os.path.join(self.dir, "outside")
        os.mkdir(outside)
        staging = os.path.join(self.root, receiver.STAGING)
        original = v.download

        def swap(connection, update):
            os.rename(staging, staging + "-moved")
            os.symlink(outside, staging)
            return original(connection, update)

        v.download = swap
        v.write(a, b"2")
        self.assertEqual(self.sync().failed, 0)
        self.assertEqual(os.listdir(outside), [])
        with open(os.path.join(self.root, "a"), "rb") as f:
            self.assertEqual(f.read(), b"2")
        with self.assertRaises(OSError):  # the next start refuses the link
            self.sync()

    def test_directory_swapped_during_the_download(self):
        """Metadata must reach the opened directory, not its path."""
        v = self.volume
        d = v.add("d")
        self.sync()
        place = os.path.join(self.root, "d")
        original = v.download

        def swap(connection, update):
            current, chunks = original(connection, update)

            def lazy():
                yield next(chunks)
                os.rename(place, place + "-moved")
                os.mkdir(place)
                yield from chunks
            return current, lazy()

        v.download = swap
        v.change(d)
        self.sync()
        self.assertEqual(os.listxattr(place), [])

    def test_outdated_hash_is_accepted(self):
        # Windows keeps the hash of the original sender after a rename.
        v = self.volume
        v.change(v.add("file", b"content"), hash=b"x" * 20)
        self.assertEqual(self.sync().failed, 0)
        self.assertEqual(self.tree(), {"file": b"content"})

    def test_wrong_size_is_refused(self):
        for given, real in ((5, 9), (9, 5), (0, 4)):
            v = self.volume
            uid = v.add("file", b"x" * given, meta_size=real)
            self.assertEqual(self.sync().failed, 1)
            self.assertEqual(self.tree(), {})
            v.delete(uid)

    def test_damaged_transfer_is_not_stored_and_retried(self):
        v = self.volume
        uid = v.add("file", b"content" * 100)
        good = v.content[uid]
        v.content[uid] = good[:-5]
        self.assertEqual(self.sync().failed, 1)
        self.assertEqual(self.tree(), {})
        v.content[uid] = good
        self.assertEqual(self.sync().failed, 0)
        self.assertEqual(self.tree(), {"file": b"content" * 100})
        self.check()

    def test_hostile_names_and_symlinks(self):
        v = self.volume
        d = v.add("d")
        self.sync()
        outside = os.path.join(self.dir, "outside")
        os.mkdir(outside)
        os.rmdir(os.path.join(self.root, "d"))
        os.symlink(outside, os.path.join(self.root, "d"))
        v.add("f", b"x", d)
        v.add("../up", b"x")
        v.add("..", b"x")
        v.add(receiver.STAGING, b"x")
        result = self.sync()
        self.assertEqual((result.failed, result.skipped), (1, 3))
        self.assertEqual(os.listdir(outside), [])
        self.assertFalse(os.path.exists(os.path.join(self.dir, "up")))

    def test_skipped_directory_skips_children(self):
        v = self.volume
        d = v.add("ä" * 200)
        v.add("child", b"x", d)
        v.add("ok", b"y")
        result = self.sync()
        self.assertEqual((result.stored, result.skipped, result.failed), (2, 2, 0))
        self.assertEqual(self.tree(), {"ok": b"y"})
        v.change(d, name="short")
        self.assertEqual(self.sync().failed, 0)
        self.assertEqual(self.tree(), {"ok": b"y", "short": None,
                                       "short/child": b"x"})
        v.change(d, name="ä" * 200)  # must not lose the children
        self.assertEqual(self.sync().failed, 1)
        v.change(d, name="again")
        self.assertEqual(self.sync().failed, 0)
        self.assertEqual(self.tree()["again/child"], b"x")

    def test_state_of_another_folder_is_refused(self):
        self.sync()
        self.volume = Volume(uuid4())
        with self.assertRaises(receiver.ReceiveError):
            self.sync()

    def test_crash_at_every_step(self):
        """Kill the process before each file system change and start again."""
        step = 0
        while True:
            step += 1
            self.setUp()
            v = self.volume
            d1, d2 = v.add("d1"), v.add("d2")
            a, b = v.add("a", b"A", d1), v.add("b", b"B", d2)
            v.add("c", b"C", d2)
            self.sync()
            v.change(a, name="b", parent_db=d2[0], parent_version=d2[1])
            v.change(b, name="a", parent_db=d1[0], parent_version=d1[1])
            v.change(d1, name="d2")
            v.change(d2, name="d1")
            v.delete(next(u for u, x in v.files.items() if x.name == "c"))
            v.write(v.add("n", b"1", d1), b"2")

            count = 0

            def guard(original):
                def call(*args, **kw):
                    nonlocal count
                    count += 1
                    if count == step:
                        raise Crash
                    return original(*args, **kw)
                return call

            names = ("rename", "unlink", "rmdir", "mkdir", "utime")
            with mock.patch.multiple(
                    os, **{n: guard(getattr(os, n)) for n in names}), \
                    mock.patch.object(receiver.State, "put",
                                      guard(receiver.State.put)):
                try:
                    self.sync()
                    finished = True
                except Crash:
                    finished = False
            if finished:
                break
            self.assertEqual(self.sync().failed, 0, step)
            self.check()
            tree = self.tree()
            self.assertEqual((tree["d1/b"], tree["d2/a"], tree["d2/n"]),
                             (b"A", b"B", b"2"), step)
            for name in ("d1", "d2"):
                self.assertEqual(os.stat(os.path.join(self.root, name)).st_mtime,
                                 1355526400, step)
        self.assertGreater(step, 20)


class Vectors(unittest.TestCase):
    def test_subtract(self):
        db, other = uuid4(), uuid4()
        have = [Interval(db, 5, 10), Interval(db, 20, 30)]
        self.assertEqual(
            receiver.subtract([Interval(db, 0, 40), Interval(other, 1, 2)], have),
            [Interval(db, 0, 5), Interval(db, 10, 20), Interval(db, 30, 40),
             Interval(other, 1, 2)])
        self.assertEqual(receiver.subtract(have, have), [])


if __name__ == "__main__":
    unittest.main()
