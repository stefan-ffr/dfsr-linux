import unittest

from dfsrlinux import nsadmin, nscli
from dfsrlinux.directory import DirectoryError, Entry
from tests.test_dfsnm import DFS, FakeDirectory


class Directory(FakeDirectory):
    def __init__(self):
        super().__init__()
        self.servers = []

    def search(self, base, scope, expression, attrs):
        if "sAMAccountName=" in expression or base.startswith("CN=pc-"):
            name = (base.split(",")[0][6:] if base.startswith("CN=pc-")
                    else expression.split("sAMAccountName=")[1].split("$")[0])
            return [] if name == "gone" else [Entry(
                "CN=pc-%s,%s" % (name, self.base_dn),
                {"dNSHostName": [b"%s.lab.test" % name.encode()]})]
        return super().search(base, scope, expression, attrs)

    def set_server(self, anchor, computer, allow):
        self.servers.append((computer.dn.split(",")[0], allow))


class Commands(unittest.TestCase):
    def setUp(self):
        self.directory, self.lines = Directory(), []
        self.admin = nscli.Admin(self.directory, "LAB.TEST", self.lines.append)

    def show(self, name):
        self.lines.clear()
        self.admin.show(name)
        return self.lines

    def test_life_of_a_namespace(self):
        self.admin.create("new", "lin", "hello")
        with self.assertRaises(nsadmin.Refused):
            self.admin.create("new", "lin")
        self.admin.add_server("new", "fs1")
        self.admin.add_folder("new", "a/b", "\\\\fs1\\data\\x")
        self.admin.add_folder("new", "a/b", "\\\\fs2\\data")
        self.admin.remove_folder("new", "a/b", "\\\\fs2\\data")
        self.admin.move_folder("new", "a/b", "c")
        self.admin.set("new", "c", {"state": nsadmin.OFFLINE, "comment": "x"})
        self.assertEqual(self.show("new"), [
            "\\\\lab.test\\new  # hello",
            "    \\\\lin.lab.test\\new", "    \\\\fs1.lab.test\\new",
            "\\\\lab.test\\new\\c  (offline)  # x", "    \\\\fs1\\data\\x"])
        self.admin.remove_server("new", "lin")
        self.assertEqual(self.directory.servers, [
            ("CN=pc-lin", True), ("CN=pc-fs1", True), ("CN=pc-lin", False)])
        with self.assertRaises(DirectoryError):
            self.admin.remove_server("new", "fs1")
        self.admin.remove("new")
        self.assertFalse([dn for dn in self.directory.objects
                          if dn.endswith("CN=new," + DFS)])
        self.assertEqual(self.show(None), ["\\\\lab.test\\pub"])

    def test_server_without_an_account(self):
        self.admin.remove_server("pub", "fs1.lab.test")
        self.assertEqual(self.directory.servers, [("CN=pc-fs1", False)])

    def test_permissions_end_with_the_service(self):
        # Removed with other tools before: only the permissions are left
        self.admin.remove_server("pub", "fs2")
        self.assertEqual(self.directory.servers, [("CN=pc-fs2", False)])
        # A failed attempt leaves none
        self.directory.servers.clear()

        def fail(*args):
            raise DirectoryError("no")

        self.directory.exchange = fail
        with self.assertRaises(DirectoryError):
            self.admin.add_server("pub", "fs2")
        self.assertEqual(self.directory.servers,
                         [("CN=pc-fs2", True), ("CN=pc-fs2", False)])

    def test_output_is_harmless(self):
        self.admin.set("pub", None, {"comment": "a\x1b[2J\nb"})
        self.assertNotRegex("".join(self.show("pub")), "[\x1b\n]")


if __name__ == "__main__":
    unittest.main()
