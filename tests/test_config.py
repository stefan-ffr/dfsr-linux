import os
import shutil
import tempfile
import unittest
from unittest import mock
from uuid import uuid4

from dfsrlinux import adconfig, config

GOOD = """
[data]
group = RG
folder = data
path = /srv/data
share = data
"""


class Config(unittest.TestCase):
    def test_defaults(self):
        found = config.parse(GOOD)
        self.assertEqual(found.folders, [config.Folder(
            "data", "RG", "data", "/srv/data", "data",
            "/var/lib/dfsr-linux/data.db", False, False, 4096)])
        self.assertEqual((found.transfers, found.port, found.endpoint_mapper,
                          found.dc, found.keytab),
                         (8, 0, True, None, "/etc/krb5.keytab"))

    def test_everything(self):
        found = config.parse("""
[global]
dc = dc1.example.test dc2.example.test
transfers = 2
scan interval = 60
endpoint mapper = no
; a comment
[Büro 1]
group = Büro = 50%
folder = data
path = /srv/a; b
share = data
state = /var/lib/x.db
primary = yes
""")
        self.assertEqual(found.dc, ["dc1.example.test", "dc2.example.test"])
        self.assertEqual((found.transfers, found.scan_interval,
                          found.endpoint_mapper), (2, 60, False))
        folder = found.folders[0]
        self.assertEqual((folder.name, folder.group, folder.path, folder.primary),
                         ("Büro 1", "Büro = 50%", "/srv/a; b", True))

    def test_mistakes_are_named(self):
        for text, message in (
                ("", "no folder"),
                ("[global]\ntransfer = 3\n" + GOOD, "unknown setting: transfer"),
                ("[global]\ntransfers = 0\n" + GOOD, "from 1 to 32"),
                ("[global]\nport = x\n" + GOOD, "not a number"),
                (GOOD + "primary = maybe\n", "yes or no"),
                (GOOD.replace("share = data", ""), "missing: share"),
                (GOOD.replace("/srv", "srv"), "absolute path"),
                (GOOD + GOOD, "already exists"),
                ("[../x]\n", "use letters"),
                ("group = x\n", "no section headers"),
                (GOOD + GOOD.replace("[data]", "[two]"), "same group and folder"),
                (GOOD + GOOD.replace("[data]", "[two]").replace("RG", "R2")
                 .replace("/srv/data", "/srv/data/sub"), "is inside of"),
                (GOOD + "state = /srv/data/x.db\n", "must be outside"),
                (GOOD + "state = /x.db\n" + GOOD.replace("[data]", "[two]")
                 .replace("RG", "R2").replace("/srv/data", "/srv/two")
                 + "state = /x.db\n", "same state file")):
            with self.subTest(message):
                with self.assertRaisesRegex(config.ConfigError, message):
                    config.parse(text)

    def test_unreadable_file(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(config.ConfigError, "cannot read"):
                config.read(os.path.join(directory, "missing"))


class FromDirectory(unittest.TestCase):
    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base)

    def test_paths_stay_below_the_base_directory(self):
        self.assertEqual(config.local_path(self.base, "D:\\Daten\\Büro 1\\"),
                         self.base + "/Daten/Büro 1")
        os.symlink("/etc", self.base + "/link")
        for path in ("", "D:", "D:\\", "/etc", "\\\\host\\share", "D:\\..\\etc",
                     "D:\\a\\..\\..\\b", "D:\\a/../../b", "D:\\.", "D:\\a\0b",
                     "D:\\a\\\\b", "D:\\link", "D:\\link\\x", "D:\\.dfsr-staging",
                     "D:\\a:b", "D:\\a\nb"):
            with self.subTest(path), self.assertRaises(config.ConfigError):
                config.local_path(self.base, path)

    def test_the_closest_share_is_used(self):
        paths = {"global": "", "homes": "/home/%U", "all": "/",
                 "base": self.base, "one": self.base + "/one",
                 "on": self.base + "/on"}
        lp = mock.Mock(services=lambda: list(paths),
                       get=lambda name, share: paths[share])
        entry = adconfig.Subscription("RG", "f", uuid4(), "D:\\one\\f", True,
                                      False, True, None)
        with mock.patch.object(config, "load_smb_conf", return_value=lp):
            found = config.from_directory(entry, self.base)
            self.assertEqual((found.share, found.primary, found.conflict_size),
                             ("one", True, 4096))
            other = config.from_directory(entry._replace(path="D:\\two"), self.base)
            self.assertEqual(other.share, "base")
            self.assertNotEqual(other.state, found.state)
            self.assertEqual(
                config.from_directory(entry._replace(path=None), self.base).path,
                self.base + "/RG/f")
            with self.assertRaises(config.ConfigError):
                config.from_directory(
                    entry._replace(path=None, group=".."), self.base)
            inner = config.from_directory(
                entry._replace(path="D:\\one\\f\\x", folder="g"), self.base)
            with self.assertRaisesRegex(config.ConfigError, "inside"):
                config.check_apart(inner, [found])
            del paths["all"], paths["base"]
            with self.assertRaisesRegex(config.ConfigError, "no share"):
                config.from_directory(entry._replace(path="D:\\two"), self.base)


if __name__ == "__main__":
    unittest.main()
