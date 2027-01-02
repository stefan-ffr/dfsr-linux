"""Read-only members."""

import os
import random
import shutil
import unittest

from dfsrlinux import frstrans, readonly, receiver
from tests import test_replica


class ReadOnly(unittest.TestCase):
    setUp = test_replica.TwoWay.setUp

    def protect(self, member=None, read_only=True):
        member = member or self.b
        member.receiver.set_read_only(read_only)
        member.replica.read_only = read_only
        member.guard = readonly.Guard(member.receiver)

    def check(self, rounds=6, complete=True):
        """Like the service: until everything is as it should be. Without
        complete, something may have to wait for the next list of the partner."""
        state = self.b.state
        for _ in range(rounds):
            updates = self.b.guard.check()
            if updates:
                self.repair(updates)
            elif not self.b.guard.more:
                if state.mode == "back":
                    state.mode, self.b.receiver.read_only = "", False
                elif not state.former:
                    state.mode = "ro"
                return
        if complete:
            self.fail("no end")

    def repair(self, updates):
        transport = frstrans.FrsTransport(test_replica.dcerpc.Connection(
            "127.0.0.1", self.a.server.port, frstrans.INTERFACE, timeout=10))
        with transport:
            transport.establish_connection(self.a.group, self.a.connection)
            transport.establish_session(self.a.connection, self.a.folder)
            return self.b.receiver.repair(
                updates, lambda u: transport.download(self.a.connection, u))

    def fetch(self):
        self.a.scanner.scan()
        return self.b.fetch_from(self.a)

    def fill(self):
        os.makedirs(self.a.path("dir/sub"))
        for name in "x", "y", "dir/z", "dir/sub/deep":
            self.a.write(name, name.encode())
        self.fetch()
        self.assertEqual(self.b.tree(), self.a.tree())

    def same(self):
        self.assertEqual(self.b.tree(), self.a.tree())
        self.assertEqual(self.b.receiver.staged(), set())
        self.assertEqual(self.b.state.spoiled(), [])

    def test_everything_is_reverted(self):
        self.protect()
        self.fill()
        self.check()
        self.b.write("x", b"changed")
        os.unlink(self.b.path("y"))
        self.b.write("new", b"new")
        os.makedirs(self.b.path("more/below"))
        self.b.write("more/below/new2", b"new2")
        os.rename(self.b.path("dir/sub"), self.b.path("more/below/sub"))
        os.rename(self.b.path("dir/z"), self.b.path("z2"))
        self.check()
        self.same()
        self.assertEqual(sorted(self.b.kept()), [b"changed", b"new", b"new2"])
        self.assertEqual(self.fetch(), (0, 0, 0, 0))

    def test_deleted_directory(self):
        self.protect()
        self.fill()
        shutil.rmtree(self.b.path("dir"))
        self.check()
        self.same()

    def test_changes_of_partners_arrive(self):
        self.protect()
        self.fill()
        self.b.write("dir/z", b"here")
        self.a.write("dir/z", b"there")
        os.rename(self.a.path("dir"), self.a.path("dir2"))
        os.unlink(self.a.path("x"))
        self.b.write("x", b"here, too")
        self.fetch()
        self.check()
        self.same()

    def test_nobody_can_receive_from_it(self):
        self.protect()
        self.fill()
        with self.assertRaises(frstrans.FrsError) as caught:
            self.a.fetch_from(self.b)
        self.assertEqual(caught.exception.code, 0x2375)

    def test_it_was_writable(self):
        """Changes that nobody has heard of are reverted."""
        self.fill()
        os.utime(self.b.path("y"), (5, 5))
        self.b.scanner.scan()
        self.a.fetch_from(self.b)  # this one is known
        self.b.write("x", b"changed")
        os.unlink(self.b.path("y"))
        os.rename(self.b.path("dir/sub"), self.b.path("sub2"))
        os.mkdir(self.b.path("own"))
        self.b.write("own/file", b"own")
        self.b.scanner.scan()
        self.protect()
        self.assertFalse(self.fetch().failed)
        self.check()
        self.same()
        self.assertIn(b"own", self.b.kept())
        self.assertTrue(os.listdir(self.b.path(receiver.STAGING,
                                               receiver.PREEXISTING)))
        self.assertEqual(self.b.state.mode, "ro")
        self.assertIsNone(self.b.state.former)

    def test_partner_without_anything(self):
        """It may not have its first copy yet."""
        self.b.write("x", b"x")
        self.b.scanner.scan()
        self.protect()
        self.fetch()
        self.assertEqual(self.b.tree(), {"x": b"x"})
        self.a.write("y", b"y")
        self.fetch()
        self.check()
        self.same()
        self.assertIn(b"x", self.b.kept())

    def test_a_file_became_a_directory(self):
        self.protect()
        self.fill()
        self.check()
        for name in "x", "y":
            os.unlink(self.b.path(name))
            os.makedirs(self.b.path(name, "new"))
        self.a.write("x", b"changed")
        os.rename(self.a.path("y"), self.a.path("z"))
        self.assertFalse(self.fetch().failed)
        self.check()
        self.same()

    def test_it_becomes_writable(self):
        self.protect()
        self.fill()
        self.check()
        self.b.write("x", b"changed while it was read-only")
        self.protect(read_only=False)
        self.check()
        self.assertFalse(self.b.receiver.read_only)
        self.same()
        self.b.write("x", b"changed")
        self.b.scanner.scan()
        self.a.fetch_from(self.b)
        self.same()
        self.assertEqual(self.a.tree()["x"], b"changed")

    def test_random_changes(self):
        for seed in range(int(os.environ.get("READONLY", 30))):
            with self.subTest(seed=seed):
                self.doCleanups()
                self.setUp()
                chance = random.Random(seed)
                self.a.write("first", b"1")
                self.a.scanner.scan()
                if seed % 3:
                    self.protect()

                def change(member):
                    places = [""] + [n for n, c in member.tree().items() if c is None]
                    place = chance.choice(places)
                    name = os.path.join(place, "n%d" % chance.randrange(6))
                    path = member.path(name)
                    what = chance.randrange(5)
                    tree = list(member.tree())
                    if what == 0 and not os.path.exists(path):
                        os.mkdir(path)
                    elif what == 1 and not os.path.isdir(path):
                        member.write(name, b"%d" % chance.randrange(10 ** 9))
                    elif tree:
                        other = chance.choice(tree)
                        if what == 2:
                            if os.path.isdir(member.path(other)):
                                shutil.rmtree(member.path(other))
                            else:
                                os.unlink(member.path(other))
                        elif (not os.path.exists(path)
                              and not (name + "/").startswith(other + "/")):
                            os.rename(member.path(other), path)
                for step in range(8):
                    if step == 4 and not seed % 3:
                        self.protect()
                    for _ in range(chance.randrange(6)):
                        change(self.a)
                    for _ in range(chance.randrange(6)):
                        change(self.b)
                    if step < 4 and not seed % 3:
                        self.b.scanner.scan()
                    elif chance.random() < .5 and self.b.state.synchronized:
                        for update in [self.b.guard.check()]:
                            if update:
                                self.repair(update)
                    self.fetch()
                for last in False, False, False, True:
                    self.fetch()
                    self.check(12, last)
                self.same()


if __name__ == "__main__":
    unittest.main()
