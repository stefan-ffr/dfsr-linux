import os
import shutil
import unittest

from dfsrlinux import receiver
from dfsrlinux.filters import Filter
from tests import test_replica


class Patterns(unittest.TestCase):
    def test_names(self):
        f = Filter("~*, *.bak,*.TMP , a?c, [x].d, ,", "cache*")
        for name in "~x", "x.bak", "X.BAK", "y.tmp", ".bak", "abc", "[X].d", "a\n.bak":
            self.assertTrue(f(name, False), name)
        for name in "x~", "x.bak2", "ac", "x.d", "cache1":
            self.assertFalse(f(name, False), name)
        self.assertTrue(f("Cache1", True))
        self.assertFalse(f("x.bak", True))

    def test_nothing(self):
        self.assertFalse(Filter()("", False))
        self.assertFalse(Filter(None, " , ")("x", True))

    def test_equal(self):
        self.assertEqual(Filter("*.a, *.B"), Filter("*.b,*.a"))
        self.assertNotEqual(Filter("*.a"), Filter("", "*.a"))

    def test_many_stars_are_not_slow(self):
        self.assertFalse(Filter("*a" * 30 + "b")("a" * 255, False))


class Filtered(test_replica.TwoWay):
    """Everything still works, and filters do what they do on Windows."""

    # What a server has forgotten may have been deleted elsewhere.
    compared = receiver.PRESENT,

    def setUp(self):
        super().setUp()
        self.filter("~*, *.bak, *.tmp", "cache*")

    def filter(self, files="", directories="", members=None):
        for member in members or (self.a, self.b):
            member.receiver.set_filter(Filter(files, directories))

    def disturb(self, chance):
        if chance is None:
            self.filter()
        elif chance.random() < .3:
            self.filter(*chance.choice([("", ""), ("n1, n2", "n2, n3"),
                                        ("n1?", "")]),
                        chance.choice([None, [self.a], [self.b]]))

    def names(self, member):
        return set(member.tree())

    def test_what_matches_stays_here(self):
        os.makedirs(self.a.path("dir/cache1"))
        for name in "x.txt", "x.bak", "dir/~y", "dir/cache1/z":
            self.a.write(name, b"1")
        self.a.scanner.scan()
        self.b.fetch_from(self.a)
        self.assertEqual(self.names(self.b), {"x.txt", "dir"})

    def test_renaming_deletes_and_creates(self):
        for name in "x.txt", "never.bak":
            self.a.write(name, b"1")
        os.makedirs(self.a.path("dir/sub"))
        self.a.write("dir/sub/y", b"2")

        def names():
            self.a.scanner.scan()
            self.assertEqual(self.b.fetch_from(self.a).failed, 0)
            self.assertEqual(self.a.fetch_from(self.b).failed, 0)
            return self.names(self.b)
        below = {"dir", "dir/sub", "dir/sub/y"}
        self.assertEqual(names(), {"x.txt"} | below)
        os.rename(self.a.path("x.txt"), self.a.path("x.bak"))
        os.rename(self.a.path("never.bak"), self.a.path("now.txt"))
        self.assertEqual(names(), {"now.txt"} | below)
        os.rename(self.a.path("x.bak"), self.a.path("x2.txt"))
        os.rename(self.a.path("dir"), self.a.path("cache1"))
        self.assertEqual(names(), {"now.txt", "x2.txt"})
        os.rename(self.a.path("cache1"), self.a.path("dir2"))
        self.assertEqual(names(), {"now.txt", "x2.txt",
                                   "dir2", "dir2/sub", "dir2/sub/y"})

    def test_parent_that_is_only_late(self):
        """Without a filter nothing is put aside, above all nothing new."""
        os.mkdir(self.a.path("dir"))
        self.sync()
        os.mkdir(self.a.path("late"))
        os.rename(self.a.path("dir"), self.a.path("late/dir"))
        self.a.scanner.scan()
        self.b.write("dir/new", b"1")
        self.b.scanner.scan()
        found = {r.name: receiver.unpack(r.raw)
                 for _, r in self.a.state.objects(receiver.PRESENT) if r.raw}
        self.b.state.put(found["late"], receiver.SKIPPED)
        with self.b.receiver.lock:
            result = self.b.receiver.apply([found["dir"]], None)
        self.assertEqual(result.failed, 1)
        self.b.fetch_from(self.a)
        self.assertEqual(self.names(self.b), {"late", "late/dir", "late/dir/new"})

    def test_back_before_anybody_has_listed(self):
        self.filter()
        self.a.write("1.log", b"1")
        self.sync()
        self.filter("*.log", "", [self.b])
        os.unlink(self.b.path("1.log"))
        self.filter("", "", [self.b])
        self.b.fetch_from(self.a)
        self.assertEqual(self.names(self.b), {"1.log"})

    def fill_logs(self):
        os.makedirs(self.a.path("old"))
        for name in "1.log", "2.log", "3.log", "old/in", "rest":
            self.a.write(name, b"1")
        self.sync()

    def test_new_filter_deletes_nothing(self):
        self.fill_logs()
        before = self.names(self.b)
        self.filter("*.log", "old")
        self.sync_all()
        self.assertEqual(self.names(self.a), before)
        self.a.write("1.log", b"new")
        os.remove(self.a.path("2.log"))
        os.rename(self.a.path("3.log"), self.a.path("3.txt"))
        shutil.rmtree(self.a.path("old"))
        self.sync_all()
        self.assertEqual(self.names(self.b), before | {"3.txt"})
        self.assertEqual(self.b.tree()["1.log"], b"1")
        self.assertEqual(self.names(self.a), {"1.log", "3.txt", "rest"})
        # Without the filter everything that is left comes back.
        self.filter()
        tree = self.sync()
        self.assertEqual(set(tree), before | {"3.txt"})
        self.assertEqual(tree["old/in"], b"1")

    def sync_all(self):
        for _ in range(3):
            self.a.scanner.scan(), self.b.scanner.scan()
            for one, other in ((self.a, self.b), (self.b, self.a)):
                self.assertEqual(one.fetch_from(other).failed, 0)

    def test_partner_without_the_filter(self):
        """Changes of the configuration do not arrive everywhere at once."""
        self.fill_logs()
        self.filter("*.log", "old", [self.b])
        self.a.write("1.log", b"newer")
        self.a.write("4.log", b"new")
        self.a.write("old/new", b"new")
        os.mkdir(self.a.path("old/sub"))
        os.remove(self.a.path("2.log"))
        self.sync_all()
        self.assertEqual(self.b.tree(), {
            "1.log": b"1", "2.log": b"1", "3.log": b"1", "rest": b"1",
            "old": None, "old/in": b"1"})
        self.assertIn("old/in", self.names(self.a))
        self.filter("", "", [self.b])
        tree = self.sync()
        self.assertEqual(tree["4.log"], b"new")
        self.assertEqual(tree["old/new"], b"new")
        self.assertEqual(set(tree), {"1.log", "2.log", "3.log", "4.log", "rest",
                                     "old", "old/in", "old/new", "old/sub"})

    def test_partner_forgets_what_is_being_moved(self):
        self.a.write("x", b"1")
        self.sync()
        os.rename(self.a.path("x"), self.a.path("x.log"))
        self.a.scanner.scan()

        def forget():
            self.filter("*.log", "", [self.a])
        self.b.fetch_from(self.a, before_download=forget)
        self.assertEqual(self.b.fetch_from(self.a).failed, 0)
        self.assertEqual(self.b.tree(), {"x": b"1"})
        self.assertEqual(self.b.receiver.staged(), set())

    def test_partner_gives_a_filtered_name(self):
        """What was here is kept, and the partner loses nothing."""
        self.fill_logs()
        os.makedirs(self.a.path("dir/sub"))
        self.a.write("dir/sub/file", b"2")
        os.mkdir(self.a.path("dir2"))
        self.a.write("dir2/file", b"3")
        self.sync()
        self.filter("*.log", "old", [self.b])
        os.rename(self.a.path("dir"), self.a.path("old/dir"))
        os.rename(self.a.path("dir2"), self.a.path("old2"))
        os.rename(self.a.path("old"), self.a.path("gone"))
        os.rename(self.a.path("old2"), self.a.path("old"))
        os.rename(self.a.path("rest"), self.a.path("rest.log"))
        names = self.names(self.a)
        self.sync_all()
        self.assertEqual(self.names(self.a) - names, {"old/in"} & self.names(self.a))
        self.assertTrue(names <= self.names(self.a))
        self.assertIn(b"3", self.b.kept())
        self.assertNotIn("rest", self.names(self.b))
        self.filter("", "", [self.b])
        self.assertTrue(names <= set(self.sync(6, failures=2)))


if __name__ == "__main__":
    unittest.main()
