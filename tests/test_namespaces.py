import unittest

from dfsrlinux.namespaces import FormatError, parse_pkt, parse_target_xml
from tests.fakes import pkt, pkt_element, pkt_target, target_xml


class Version2(unittest.TestCase):
    def test_encodings(self):
        args = (("\\\\fs1\\daten-ü", "online", "globalHigh", 3),
                ("\\\\fs2\\daten", "offline", "siteCostNormal", 0))
        for encoding in ("utf-16", "utf-8", "utf-16-le"):
            with self.subTest(encoding):
                a, b = parse_target_xml(target_xml(*args, encoding=encoding))
                self.assertEqual(a, ("\\\\fs1\\daten-ü", True, "globalHigh", 3))
                self.assertFalse(b.online)

    def test_rejects(self):
        for bad in (b"", b"<targets/>", b"<!DOCTYPE x><targets/>",
                    target_xml(("\\\\a\\b", "online", "bogus", 0))):
            with self.subTest(bad), self.assertRaises(FormatError):
                parse_target_xml(bad)


class Version1(unittest.TestCase):
    def blob(self):
        return pkt(
            pkt_element("\\LAB\\pub", [pkt_target("DC1", "pub")], kind=0x81),
            # stamp 0x22: class 1 (globalHigh), rank 2
            pkt_element("\\LAB\\pub\\a\\b", [pkt_target("FS1", "x", stamp=0x22),
                                            pkt_target("FS2", "x", state=1)]),
            pkt_element("\\LAB\\pub\\off", [pkt_target("FS1", "y")], state=3))

    def test_parse(self):
        roots, links = parse_pkt(self.blob())
        self.assertEqual(roots[0].path, "\\\\DC1\\pub")
        self.assertEqual([(k.path, k.online) for k in links],
                         [("a/b", True), ("off", False)])
        first, second = links[0].targets
        self.assertEqual((first.priority_class, first.rank), ("globalHigh", 2))
        self.assertFalse(second.online)

    def test_every_truncation_is_detected(self):
        # Up to the last link, then only the ignored site blob follows.
        blob = self.blob()
        for size in range(0, len(blob) - 1):
            with self.assertRaises((FormatError, UnicodeDecodeError)):
                parse_pkt(blob[:size])


if __name__ == "__main__":
    unittest.main()
