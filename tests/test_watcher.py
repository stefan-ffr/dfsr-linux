import os
import random
import shutil
import unittest
from unittest import mock

from dfsrlinux import receiver, scanner, watcher
from tests import test_replica


def watched(test, member):
    """Let the scanner look only at what has changed. Another one, that looks at
    everything, must not find anything afterwards."""
    partly, everything = member.scanner, scanner.Scanner(member.receiver)
    partly.watch()
    test.addCleanup(partly.unwatch)
    original = partly.scan

    def scan(_=True):
        with member.receiver.lock:
            count = original(True)
            if not partly.unsettled:
                missed = everything.scan()
                test.missed.extend([missed] * bool(missed))
        return count
    partly.scan = scan


class TwoWayWatched(test_replica.TwoWay):
    def setUp(self):
        test_replica.TwoWay.setUp(self)
        self.watch()

    def watch(self):
        self.missed = []
        self.addCleanup(lambda: self.assertEqual(self.missed, []))
        for member in (self.a, self.b):
            watched(self, member)


class TwoWayWatchedWithScans(test_replica.TwoWayWithScans):
    watch = TwoWayWatched.watch

    def setUp(self):
        super().setUp()
        self.watch()


class Partly(unittest.TestCase):
    def setUp(self):
        test_replica.TwoWay.setUp(self)
        self.member, self.missed = self.a, []
        self.scanner = self.a.scanner
        self.complete = 0
        compare = self.scanner._compare

        def counted():
            self.complete += 1
            return compare()
        self.scanner._compare = counted
        watched(self, self.a)
        self.addCleanup(lambda: self.assertEqual(self.missed, []))

    def scan(self, complete=0):
        self.complete = 0
        count = self.scanner.scan()
        self.assertEqual(self.complete, complete)
        return count

    def uids(self):
        return {r.name: u for u, r in self.a.state.objects(receiver.PRESENT)}

    def fill(self):
        for name in ("one/two/three", "other"):
            os.makedirs(self.a.path(*name.split("/")))
        for name in ("top", "one/a", "one/two/b", "one/two/three/c", "other/d"):
            self.a.write(name, name.encode())
        self.assertEqual(self.scan(1), 9)
        self.assertEqual(self.scan(), 0)
        return self.uids()

    def test_only_changed_directories_are_listed(self):
        self.fill()
        self.a.write("one/two/b", b"new")
        listed = []
        with mock.patch.object(scanner, "listing", side_effect=lambda fd: (
                listed.append(os.readlink("/proc/self/fd/%d" % fd)),
                receiver.listing(fd))[1]):
            self.assertEqual(self.scanner._scan(True), 1)
        self.assertEqual(listed, [self.a.path("one", "two")])

    def test_nothing_changed(self):
        self.fill()
        with mock.patch.object(scanner, "listing", side_effect=AssertionError):
            self.assertEqual(self.scanner._scan(True), 0)

    def test_new_directories(self):
        self.fill()
        os.makedirs(self.a.path("one", "x", "y", "z"))
        self.a.write("one/x/y/z/file", b"1")
        self.assertEqual(self.scan(), 4)
        self.a.write("one/x/y/more", b"1")
        os.remove(self.a.path("one", "x", "y", "z", "file"))
        self.assertEqual(self.scan(), 2)

    def test_moves_keep_the_identity(self):
        before = self.fill()
        os.rename(self.a.path("one", "two"), self.a.path("other", "moved"))
        os.rename(self.a.path("top"), self.a.path("one", "top"))
        self.assertEqual(self.scan(), 2)
        self.a.write("other/moved/three/c", b"new")
        self.assertEqual(self.scan(), 1)
        after = self.uids()
        self.assertEqual(after["moved"], before["two"])
        self.assertEqual({n: after[n] for n in "abcd"},
                         {n: before[n] for n in "abcd"})
        self.assertEqual(after["top"], before["top"])

    def test_moved_into_a_new_directory(self):
        before = self.fill()
        os.makedirs(self.a.path("new", "deep"))
        os.rename(self.a.path("one"), self.a.path("new", "deep", "one"))
        self.assertEqual(self.scan(), 3)
        self.assertEqual(self.uids()["c"], before["c"])

    def test_moved_and_changed_inside(self):
        before = self.fill()
        os.rename(self.a.path("one"), self.a.path("uno"))
        self.a.write("uno/two/b", b"new")
        self.assertEqual(self.scan(1), 2)
        self.assertEqual(self.uids()["b"], before["b"])

    def test_deleted_tree(self):
        self.fill()
        os.rename(self.a.path("one", "two", "three"), self.a.path("three"))
        shutil.rmtree(self.a.path("one"))
        self.assertEqual(self.scanner.scan(), 5)
        self.assertEqual(set(self.uids()) & set("abcd"), {"c", "d"})

    def test_moved_away_changed_and_back(self):
        self.fill()
        outside = self.a.root + ".outside"
        os.rename(self.a.path("one"), outside)
        self.assertEqual(self.scan(), 6)
        with open(os.path.join(outside, "two", "b"), "wb") as f:
            f.write(b"changed outside")
        self.assertEqual(self.scan(), 0)
        os.rename(outside, self.a.path("one"))
        self.assertEqual(self.scan(), 6)
        self.a.write("one/two/b", b"and again")
        self.assertEqual(self.scan(), 1)

    def test_replaced_directory(self):
        self.fill()
        shutil.rmtree(self.a.path("other"))
        os.mkdir(self.a.path("other"))
        self.a.write("other/e", b"1")
        self.scanner.scan()
        self.a.write("other/f", b"1")
        self.assertEqual(self.scan(), 1)
        self.assertEqual(set(self.uids()) & set("def"), {"e", "f"})

    def test_moved_while_looking(self):
        before = self.fill()
        self.a.write("one/a", b"new")
        compare = self.scanner._compare_some

        def move(dirty):
            if os.path.exists(self.a.path("one", "two")):
                os.rename(self.a.path("one", "two"), self.a.path("other", "two"))
            return compare(dirty)
        self.scanner._compare_some = move
        self.assertEqual(self.scan(), 2)
        self.assertEqual(self.uids()["c"], before["c"])

    def test_postponed_move(self):
        before = self.fill()
        os.rename(self.a.path("top"), self.a.path("other", "top"))
        with mock.patch.object(self.scanner, "_examine",
                               side_effect=scanner.Changed):
            self.assertEqual(self.scan(), 0)
        self.assertEqual(self.scan(), 1)
        self.assertEqual(self.uids()["top"], before["top"])

    def test_replaced_root(self):
        before = self.fill()
        aside = self.a.root + ".aside"
        os.rename(self.a.root, aside)
        os.mkdir(self.a.root)
        shutil.rmtree(os.path.join(aside, "one"))
        for _ in range(2):  # with and without changed directories
            with self.assertRaisesRegex(receiver.ReceiveError, "was replaced"):
                self.scanner._scan(True)
        self.assertEqual(self.uids(), before)
        shutil.rmtree(self.a.root)
        os.rename(aside, self.a.root)

    def test_lost_events(self):
        self.fill()
        self.a.write("one/two/b", b"new")
        w = self.scanner._watcher
        w._read()
        w._dirty.clear()
        w._event(-1, watcher.OVERFLOW, 0)
        self.assertEqual(self.scan(1), 1)

    def test_error_means_look_at_everything(self):
        self.fill()
        self.a.write("top", b"new")
        with mock.patch.object(self.scanner, "_examine", side_effect=KeyError):
            with self.assertRaises(KeyError):
                self.scanner.scan()
        self.assertEqual(self.scan(1), 1)

    def test_too_few_watches(self):
        self.fill()
        real = watcher._call

        def call(name, *args):
            if name == "inotify_add_watch":
                raise OSError(28, "No space left on device")
            return real(name, *args)
        os.mkdir(self.a.path("new"))
        self.a.write("new/file", b"1")
        with mock.patch.object(watcher, "_call", call):
            self.assertEqual(self.scanner.scan(), 2)
        self.assertIsNone(self.scanner._watcher)
        self.a.write("top", b"new")
        self.assertEqual(self.scan(1), 1)

    def test_random(self):
        for seed in range(int(os.environ.get("FIRST", 0)),
                          int(os.environ.get("FIRST", 0))
                          + int(os.environ.get("RUNS", 15))):
            with self.subTest(seed=seed):
                self.change(random.Random(seed))

    def change(self, chance):
        outside = self.a.root + ".outside"
        os.makedirs(outside, exist_ok=True)
        for step in range(40):
            for _ in range(chance.choice((1, 1, 2, 5, 12))):
                directories, files = [self.a.root], []
                for above, below, names in os.walk(self.a.root):
                    if receiver.STAGING in below:
                        below.remove(receiver.STAGING)
                    directories += [os.path.join(above, n) for n in below]
                    files += [os.path.join(above, n) for n in names]
                away = [os.path.join(outside, n) for n in os.listdir(outside)]
                target = os.path.join(chance.choice(directories),
                                      chance.choice("abcdefgh"))
                what = chance.random()
                try:
                    if what < .2:
                        os.mkdir(target)
                    elif what < .45:
                        with open(target, "wb") as f:
                            f.write(chance.randbytes(9))
                    elif what < .7:
                        os.rename(chance.choice(directories[1:] + files), target)
                    elif what < .78:
                        os.remove(chance.choice(files))
                    elif what < .84:
                        shutil.rmtree(chance.choice(directories[1:]))
                    elif what < .9:
                        os.rename(chance.choice(directories[1:] + files),
                                  os.path.join(outside, chance.choice("abc")))
                    elif what < .96:
                        os.rename(chance.choice(away), target)
                    else:
                        os.utime(chance.choice(files + directories[1:]))
                except (OSError, IndexError):
                    pass
            self.scanner.scan()
            self.assertEqual(self.missed, [], "step %d" % step)


if __name__ == "__main__":
    unittest.main()
