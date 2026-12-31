import os
import tempfile
import unittest

from dfsrlinux.linktree import LinkTree, link_content, plan
from dfsrlinux.namespaces import Link, Target


def target(path, online=True, cls="siteCostNormal", rank=0):
    return Target(path, online, cls, rank)


def link(path, *targets, online=True):
    return Link(path, online, list(targets) or [target("\\\\fs1\\x")])


class Content(unittest.TestCase):
    def test_order_and_filter(self):
        self.assertEqual(link_content([
            target("\\\\c\\s", cls="globalLow"), target("\\\\b\\s", rank=1),
            target("\\\\a\\s\\sub"), target("\\\\off\\s", online=False),
            target("\\\\bad\\a,b"), target("\\\\noshare"),
        ]), "msdfs:a\\s\\sub,b\\s,c\\s")
        self.assertIsNone(link_content([target("\\\\a\\s", online=False)]))

    def test_length_limit(self):
        content = link_content([target("\\\\server%03d\\%s" % (i, "s" * 60))
                                for i in range(200)])
        self.assertLessEqual(len(content), 4000)
        self.assertTrue(content.endswith("s" * 60))


class Plan(unittest.TestCase):
    def test_unsafe_paths(self):
        bad = ["../x", "a/../b", "", "/etc", "a//b", "a/./b", "a\0b", "x" * 300]
        wanted, warnings = plan([link(p) for p in bad])
        self.assertEqual(wanted, {})
        self.assertEqual(len(warnings), len(bad))

    def test_case_and_nesting(self):
        wanted, warnings = plan([link("Dept/A"), link("dept/B"),
                                 link("DEPT/a/deep"), link("dept/a")])
        self.assertEqual(sorted(wanted), ["Dept/A", "Dept/B"])
        self.assertEqual(len(warnings), 2)


class Tree(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.join(tmp.name, "root")
        self.state = os.path.join(tmp.name, "state.json")
        os.mkdir(self.root)

    def sync(self, *links, **kw):
        return LinkTree(self.root, self.state, **kw).sync(list(links))

    def path(self, *parts):
        return os.path.join(self.root, *parts)

    def test_lifecycle(self):
        self.assertEqual(self.sync(link("a/b"), link("c")).created, ["a/b", "c"])
        self.assertEqual(os.readlink(self.path("a", "b")), "msdfs:fs1\\x")
        self.assertEqual(self.sync(link("a/b"), link("c")).unchanged,
                         ["a/b", "c"])
        r = self.sync(link("a/b", target("\\\\fs2\\y")))
        self.assertEqual((r.updated, r.removed), (["a/b"], ["c"]))
        self.assertEqual(os.readlink(self.path("a", "b")), "msdfs:fs2\\y")
        self.sync()
        self.assertEqual(os.listdir(self.root), [])

    def test_link_becomes_directory_and_back(self):
        self.sync(link("a"))
        self.sync(link("a/b"))
        self.assertTrue(os.path.islink(self.path("a", "b")))
        self.sync(link("a"))
        self.assertTrue(os.path.islink(self.path("a")))

    def test_foreign_files_survive(self):
        with open(self.path("file"), "w"):
            pass
        os.symlink("msdfs:other\\x", self.path("manual"))
        r = self.sync(link("file"), link("manual"), link("d/x"))
        self.assertEqual(len(r.warnings), 2)
        with open(self.path("d", "keep"), "w"):
            pass
        self.sync()
        self.assertEqual(os.readlink(self.path("manual")), "msdfs:other\\x")
        self.assertTrue(os.path.isfile(self.path("file")))
        self.assertEqual(os.listdir(self.path("d")), ["keep"])

    def test_modified_link_is_not_removed(self):
        self.sync(link("a"))
        os.unlink(self.path("a"))
        os.symlink("msdfs:manual\\x", self.path("a"))
        self.assertEqual(len(self.sync().warnings), 1)
        self.assertEqual(os.readlink(self.path("a")), "msdfs:manual\\x")

    def test_symlinked_directory_is_not_followed(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        os.symlink(outside.name, self.path("d"))
        self.assertEqual(len(self.sync(link("d/x")).warnings), 1)
        self.assertEqual(os.listdir(outside.name), [])

    def test_dry_run_changes_nothing(self):
        self.assertEqual(self.sync(link("a/b"), dry_run=True).created, ["a/b"])
        self.assertEqual(os.listdir(self.root), [])
        self.assertFalse(os.path.exists(self.state))

    def test_state_of_another_root_is_refused(self):
        self.sync(link("a"))
        with self.assertRaises(ValueError):
            LinkTree(os.path.dirname(self.root), self.state)


if __name__ == "__main__":
    unittest.main()
