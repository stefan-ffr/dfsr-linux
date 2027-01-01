import os
import tempfile
import unittest

from dfsrlinux import config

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


if __name__ == "__main__":
    unittest.main()
