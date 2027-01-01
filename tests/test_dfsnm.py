import contextlib
import unittest
import uuid

from dfsrlinux import dfsnd, dfsnm, ndr, nsadmin, nsnotify
from dfsrlinux.directory import DirectoryError, Entry
from dfsrlinux.namespaces import build_target_xml, parse_target_xml, Target
from dfsrlinux.pipeserver import Identity

BASE = "DC=lab,DC=test"
DFS = "CN=Dfs-Configuration,CN=System," + BASE
ANCHOR = "CN=pub," + DFS
ROOT = "CN=pub," + ANCHOR
LINK_GUID = uuid.UUID(int=5)
ADMIN = Identity("LAB\\admin", frozenset({"S-1-5-11", "admins"}))
USER = Identity("LAB\\user", frozenset({"S-1-5-11", "S-1-5-32-544"}))
ANONYMOUS = Identity("\\", frozenset())


def own(path, **changes):
    return Target(path, True, "siteCostNormal", 0)._replace(**changes)


class FakeDirectory:
    """Objects as {dn: (class, {attribute: [bytes]})}"""
    base_dn = BASE

    def __init__(self):
        self.objects = {}
        self.add(ANCHOR, "msDFS-NamespaceAnchor",
                 {"nTSecurityDescriptor": b"sd"})
        self.add(ROOT, "msDFS-Namespacev2", {
            "msDFS-TargetListv2": build_target_xml(
                [own("\\\\fs1.lab.test\\pub"), own("\\\\lin.lab.test\\pub")]),
            "msDFS-Propertiesv2": ["State=okay", "Unknown=on"],
            "msDFS-Ttlv2": "300",
            "msDFS-NamespaceIdentityGUIDv2": uuid.UUID(int=1).bytes_le})
        self.add("CN=link-5," + ROOT, "msDFS-Linkv2", {
            "msDFS-TargetListv2": build_target_xml([own("\\\\fs1\\data")]),
            "msDFS-Propertiesv2": "State=okay", "msDFS-Ttlv2": "300",
            "msDFS-LinkPathv2": "/a/data",
            "msDFS-LinkIdentityGUIDv2": LINK_GUID.bytes_le})

    @staticmethod
    def _values(value):
        return [v if isinstance(v, bytes) else v.encode()
                for v in (value if isinstance(value, list) else [value])]

    def child(self, parent, name):
        return "CN=%s,%s" % (name, parent)

    def search(self, base, scope, expression, attrs):
        found = []
        for dn, (kind, values) in self.objects.items():
            name = dn.split(",")[0][3:]
            wanted = expression.split("(name=")[1].split(")")[0] \
                if "(name=" in expression else name
            direct = dn.split(",", 1)[1] == base
            if (str(kind) in expression and wanted.lower() == name.lower()
                    and (direct or scope == "sub" and dn.endswith("," + base))):
                found.append(Entry(dn, {**values, "name": [name.encode()]}))
        return found

    def add(self, dn, kind, attrs):
        if dn in self.objects:
            raise DirectoryError("exists")
        self.objects[dn] = (kind if isinstance(kind, str) else kind[-1],
                            {k: self._values(v) for k, v in attrs.items()})

    def change(self, dn, values):
        for name, value in values.items():
            self.objects[dn][1][name] = self._values(value)

    def exchange(self, dn, name, old, new, others):
        if self.objects[dn][1][name] != [old]:
            raise DirectoryError("changed by somebody else")
        self.change(dn, {name: new, **others})

    def delete(self, dn):
        del self.objects[dn]

    def delete_tree(self, dn):
        for other in [o for o in self.objects if o.endswith(dn)]:
            del self.objects[other]

    def targets(self, dn):
        return parse_target_xml(self.objects[dn][1]["msDFS-TargetListv2"][0])


class Call:
    def __init__(self, peer, opnum, stub):
        self.peer, self.opnum, self.stub = peer, opnum, stub

    def reply(self, data):
        self.answer = data


class Base(unittest.TestCase):
    def setUp(self):
        self.directory = FakeDirectory()
        self.told = []
        self.addCleanup(setattr, nsadmin, "may_manage", nsadmin.may_manage)
        nsadmin.may_manage = lambda descriptor, sids: "admins" in sids
        self.handler = dfsnm.Handler(self.management, self.told.append)

    @contextlib.contextmanager
    def management(self, sids):
        yield nsadmin.Management(self.directory, "lab.test",
                                 {"lin", "lin.lab.test"}, {"pub", "new"}, sids)

    def call(self, opnum, *values, peer=ADMIN):
        """values: int, text, [text or None] for a unique pointer, bytes"""
        w = dfsnm._Writer()
        for value in values:
            if isinstance(value, int):
                w.u32(value)
            elif isinstance(value, str):
                w.align(4).text(value)
            elif isinstance(value, bytes):
                w.bytes(value)
            elif value[0] is None:
                w.u32(0)
            else:
                w.pointer().text(value[0])
        call = Call(peer, opnum, w.data())
        with self.assertNoLogs("none"):
            self.handler.handle(call)
        return call.answer

    def status(self, *args, **kw):
        return int.from_bytes(self.call(*args, **kw)[-4:], "little")

    def links(self):
        return {v["msDFS-LinkPathv2"][0].decode(): dn
                for dn, (kind, v) in self.directory.objects.items()
                if kind == "msDFS-Linkv2"}


NS = "\\\\lab.test\\pub"
LINK = NS + "\\a\\data"


class Permissions(Base):
    def test_local_administrators_are_not_enough(self):
        for opnum, args in ((1, (LINK, "fs2", ["x"], [None], 0)),
                            (2, (LINK, [None], [None])),
                            (3, (LINK, [None], [None], 102, 102, 1, 5)),
                            (6, (LINK, NS + "\\b", 0)),
                            (23, ([NS], ["\\\\lin\\pub"], 2, [None], b"\0", 0)),
                            (24, ([NS], ["\\\\lin.lab.test\\pub"], 0))):
            with self.subTest(opnum), self.assertLogs("dfs-management"):
                before = repr(self.directory.objects)
                self.assertEqual(self.status(opnum, *args, peer=USER), 5)
                self.assertEqual(repr(self.directory.objects), before)

    def test_reading(self):
        args = (LINK, [None], [None], 1)
        self.assertEqual(self.status(4, *args, peer=USER), 0)
        with self.assertLogs("dfs-management"):
            self.assertEqual(self.status(4, *args, peer=ANONYMOUS), 5)

    def test_descriptor(self):
        try:
            from samba.dcerpc import security
            from samba.ndr import ndr_pack
        except ImportError:
            self.skipTest("needs python3-samba")
        self.doCleanups()
        domain = "S-1-5-21-1-2-3"
        data = ndr_pack(security.descriptor.from_sddl(
            "D:(A;;FA;;;%s-512)(A;;CCDC;;;%s-1105)(A;;FA;;;BA)(A;;GR;;;AU)"
            "(A;CIIO;FA;;;%s-513)" % (domain, domain, domain),
            security.dom_sid(domain)))
        for sids, expected in (([domain + "-512"], True),
                               (["S-1-5-11", domain + "-1105"], True),
                               (["S-1-5-11", "S-1-5-32-544"], False),
                               ([domain + "-513"], False), ([], False)):
            with self.subTest(sids):
                self.assertEqual(nsadmin.may_manage(data, sids), expected)


class Links(Base):
    def test_add_and_second_target(self):
        path = NS + "\\b\\Büro"
        add = (1, path, "fs2", ["data\\x"], ["hello"])
        self.assertEqual(self.status(*add, 0), 0)
        dn = self.links()["/b/Büro"]
        values = self.directory.objects[dn][1]
        self.assertEqual(values["msDFS-Commentv2"], [b"hello"])
        self.assertEqual(values["msDFS-NamespaceIdentityGUIDv2"],
                         [uuid.UUID(int=1).bytes_le])
        self.assertEqual(self.told, [[("\\\\lab.test\\pub", "fs1.lab.test")]])
        self.assertEqual(self.status(*add, 0), 80)
        self.assertEqual(self.status(1, path, "fs3", ["y"], [None], 1), 80)
        self.assertEqual(self.status(1, path, "fs3", ["y"], [None], 0), 0)
        self.assertEqual([t.path for t in self.directory.targets(dn)],
                         ["\\\\fs2\\data\\x", "\\\\fs3\\y"])

    def test_refused_paths(self):
        for path, expected in (
                (LINK + "\\deeper", 80), (NS + "\\a", 80), (NS, 87),
                (NS + "\\x\uffff", 87), (NS + "\\x ", 87),
                (NS + "\\x\ud800", 87), (NS + "\\..\\x", 87), (NS + "\\a/b", 87),
                ("\\\\other\\pub\\x", 1168), ("\\\\lab.test\\none\\x", 1168)):
            with self.subTest(path):
                self.assertEqual(
                    self.status(1, path, "fs2", ["x"], [None], 0), expected)
        self.assertEqual(self.status(1, NS + "\\x", "a<b", ["x"], [None], 0), 87)
        self.assertEqual(list(self.links()), ["/a/data"])

    def test_log_has_one_line(self):
        with self.assertLogs("dfs-management") as logs:
            self.status(2, NS + "\\x\nroot: fine\u2028", [None], [None])
        self.assertNotRegex(logs.output[0], "[\n\u2028]")

    def test_interlink(self):
        self.assertEqual(
            self.status(1, NS + "\\i", "lab.test", ["new"], [None], 0), 0)
        values = self.directory.objects[self.links()["/i"]][1]
        self.assertIn(b"Interlink=on", values["msDFS-Propertiesv2"])
        self.assertEqual(
            self.status(1, NS + "\\i", "fs1", ["x"], [None], 0), 87)

    def test_remove(self):
        self.assertEqual(self.status(2, LINK, ["fs9"], ["data"]), 2)
        self.assertEqual(self.status(2, LINK, ["FS1"], ["data"]), 0)
        self.assertEqual(self.links(), {})
        note = self.directory.objects["CN=deletedlink-%s,%s" % (LINK_GUID, ROOT)]
        self.assertEqual(note[1]["msDFS-LinkPathv2"], [b"/a/data"])
        self.assertEqual(self.status(2, LINK, [None], [None]), 1168)

    def test_move(self):
        self.assertEqual(
            self.status(1, NS + "\\b", "fs2", ["x"], [None], 0), 0)
        self.assertEqual(self.status(6, NS + "\\a", NS + "\\b", 0), 80)
        self.assertEqual(self.status(6, NS + "\\a", NS + "\\c", 0), 0)
        self.assertEqual(set(self.links()), {"/c/data", "/b"})
        self.assertEqual(self.status(6, NS + "\\c\\data", NS + "\\b", 1), 0)
        self.assertEqual(set(self.links()), {"/b"})
        self.assertEqual(self.status(6, NS + "\\b", "\\\\lab.test\\x\\b", 0), 87)


class Settings(Base):
    def set(self, path, level, *values, target=None):
        server, share = target or (None, None)
        return self.status(3, path, [server], [share], level, level, 1, *values)

    def values(self, path, name):
        dn = ROOT if path == NS else self.links()["/a/data"]
        return self.directory.objects[dn][1].get(name)

    def test_state_keeps_other_properties(self):
        self.assertEqual(self.set(LINK, 101, 3), 0)
        self.assertEqual(self.values(LINK, "msDFS-Propertiesv2"),
                         [b"State=offline"])
        self.assertEqual(self.set(NS, 101, 3), 87)
        self.assertEqual(self.set(NS, 103, 0x24, 0x20), 0)
        self.assertEqual(self.values(NS, "msDFS-Propertiesv2"),
                         [b"State=okay", b"Unknown=on", b"ABDE=on"])
        self.assertEqual(self.set(LINK, 103, 0x20, 0x20), 87)

    def test_everything_at_once(self):
        self.assertEqual(
            self.set(LINK, 105, 1, 0, 0xFFFFFFFF, 9, 8, "text"), 0)
        self.assertEqual(self.values(LINK, "msDFS-Ttlv2"), [b"-1"])
        self.assertEqual(self.values(LINK, "msDFS-Commentv2"), [b"text"])
        # Without a comment it stays
        self.assertEqual(self.set(LINK, 105, 0, 0, 60, 0, 0), 0)
        self.assertEqual(self.values(LINK, "msDFS-Commentv2"), [b"text"])

    def test_target(self):
        target = ("fs1", "data")
        self.assertEqual(self.set(LINK, 106, 1, 1, 3, target=target), 0)
        dn = self.links()["/a/data"]
        self.assertEqual(self.directory.targets(dn), [
            own("\\\\fs1\\data", online=False, priority_class="globalHigh",
                rank=3)])
        self.assertEqual(self.set(LINK, 106, 9, 1, 3, target=target), 87)
        self.assertEqual(self.set(LINK, 104, 7, 3, target=target), 87)
        self.assertEqual(self.set(LINK, 101, 1, target=("fs9", "data")), 2)

    def test_resynchronize_tells_nobody_else(self):
        call = Call(ADMIN, 3, nsnotify.request(NS))
        self.handler.handle(call)
        self.assertEqual(call.answer, bytes(4))
        self.assertEqual(self.told, [[]])


class Servers(Base):
    def add(self, target, new=0, version=2, path=NS):
        return self.status(23, [path], [target], version, [None],
                           bytes([new]), 0)

    def test_join_and_leave(self):
        here = "\\\\lin.lab.test\\pub"
        self.assertEqual(self.add(here), 183)
        self.assertEqual(self.add("\\\\LIN\\pub"), 183)
        self.assertEqual(self.status(24, [NS], [here], 0), 0)
        self.assertEqual([t.path for t in self.directory.targets(ROOT)],
                         ["\\\\fs1.lab.test\\pub"])
        self.assertEqual(self.status(24, [NS], [here], 0), 1168)
        self.assertEqual(self.add(here), 0)
        self.assertEqual(self.directory.targets(ROOT)[1], own(here))

    def test_only_for_this_host_and_existing_shares(self):
        self.assertEqual(self.add("\\\\fs2.lab.test\\pub"), 87)
        self.assertEqual(self.add("\\\\lin\\new"), 87)
        self.assertEqual(
            self.add("\\\\lin\\x", 1, path="\\\\lab.test\\x"), 1168)
        self.assertEqual(self.status(24, [NS], ["\\\\fs1.lab.test\\pub"], 0), 87)
        self.assertEqual(
            self.status(24, [NS], ["\\\\fs1.lab.test\\pub"], nsadmin.FORCE), 0)

    def test_new_namespace(self):
        new = "\\\\LAB\\new"
        self.assertEqual(self.add("\\\\lin\\new", 1, path=new), 1168)
        self.directory.add("CN=new," + DFS, "msDFS-NamespaceAnchor",
                           {"nTSecurityDescriptor": b"sd"})
        self.assertEqual(self.add("\\\\lin\\new", 1, 1, path=new), 50)
        self.assertEqual(self.add("\\\\lin\\new", 1, path=new), 0)
        self.assertEqual(self.add("\\\\lin\\new", 1, path=new), 183)
        self.assertEqual(self.status(24, [new], ["\\\\lin\\new"], 0), 0)
        self.assertNotIn("CN=new,CN=new," + DFS, self.directory.objects)

    def test_another_change_at_the_same_time(self):
        original = self.directory.exchange

        def late(dn, name, old, new, others):
            self.directory.change(dn, {name: build_target_xml([])})
            original(dn, name, old, new, others)

        self.directory.exchange = late
        with self.assertLogs("dfs-management", "ERROR"):
            self.assertEqual(
                self.status(24, [NS], ["\\\\lin.lab.test\\pub"], 0), 1359)


class Params(dict):
    def services(self):
        return [s for s in self if isinstance(s, str) and s != "realm"]

    def get(self, name, share=None):
        if share:
            return super().get(share)[name]
        return {"realm": "LAB.TEST", "netbios name": "LIN"}[name]


class Discovery(Base):
    def find(self, before=()):
        share = {"msdfs root": True}
        return dfsnd.find_maps(
            self.directory, Params(pub={**share, "path": "/srv/pub"},
                                   x={**share, "path": "/srv/x"}),
            "lin.lab.test", before)

    def test_only_the_share_of_the_same_name(self):
        self.assertEqual(self.find(), [("pub", "/srv/pub")])
        # Somebody else's namespace points to the share of this one
        self.directory.add("CN=evil," + DFS, "msDFS-NamespaceAnchor", {})
        for name, served in (("evil", "pub"), ("x", "x"), ("pub", "pub")):
            self.directory.add("CN=%s,CN=evil,%s" % (name, DFS),
                               "msDFS-Namespacev2", {
                "msDFS-TargetListv2": build_target_xml(
                    [own("\\\\lin\\" + served)])})
        self.assertEqual(self.find(), [("pub", "/srv/pub")])
        self.assertEqual(self.status(4, NS, [None], [None], 1), 0)

    def test_a_damaged_namespace_does_not_matter_to_others(self):
        self.directory.add("CN=x," + DFS, "msDFS-NamespaceAnchor", {})
        self.directory.add("CN=x,CN=x," + DFS, "msDFS-Namespacev2",
                           {"msDFS-TargetListv2": b"<broken"})
        with self.assertLogs("dfsnd", "ERROR"):
            self.assertEqual(self.find(), [("pub", "/srv/pub")])
        with self.assertLogs("dfsnd", "ERROR"):
            self.assertEqual(self.find([("x", "/srv/x")]),
                             [("pub", "/srv/pub"), ("x", "/srv/x")])
        # A damaged link neither
        self.directory.objects[self.links()["/a/data"]][1][
            "msDFS-TargetListv2"] = [b"<"]
        with self.assertLogs("dfsnd", "ERROR"):
            self.assertIn(("pub", "/srv/pub"), self.find())


class Answers(Base):
    """Compared with the bytes that Windows Server 2022 sends."""

    def test_level_3(self):
        def text(value):
            size = (len(value) + 1).to_bytes(4, "little")
            data = size + bytes(4) + size + value.encode("utf-16-le") + bytes(2)
            return data + bytes(-len(data) % 4)

        expected = (
            bytes.fromhex("03000000 00000200 04000200 08000200 01000000"
                          "01000000 0c000200") + text(LINK) + text("")
            + bytes.fromhex("01000000 02000000 10000200 14000200")
            + text("fs1") + text("data") + bytes(4))
        self.assertEqual(self.call(4, LINK, [None], [None], 3), expected)

    def test_other_levels(self):
        for path, level, expected in (
                (NS, 7, 0), (NS, 50, 0), (NS, 100, 0), (NS, 150, 50),
                (LINK, 7, 87), (LINK, 50, 87), (LINK, 150, 0), (LINK, 101, 87),
                (LINK + "x", 1, 1168)):
            with self.subTest((path, level)):
                self.assertEqual(
                    self.status(4, path, [None], [None], level), expected)
        for level in range(1, 10):
            for path in (NS, LINK):
                if level != 7:
                    self.assertEqual(
                        self.status(4, path, [None], [None], level), 0)

    def enumerate(self, path, level, resume=0):
        return self.call(21, path, level, 0xFFFFFFFF, 1, level, level, 1, 0, 0,
                         1, resume)

    def test_enumerate(self):
        answer = self.enumerate("lab.test\\pub", 1)
        self.assertEqual(ndr.Reader(answer[16:20]).u32(), 2)
        self.assertEqual(answer[-8:], bytes.fromhex("02000000 00000000"))
        self.assertEqual(self.enumerate(NS, 1, 2)[-4:],
                         (259).to_bytes(4, "little"))
        self.assertIn("\\lab.test\\pub\0".encode("utf-16-le"),
                      self.enumerate("\\\\lin", 300))
        for bad in (7, 200):
            self.assertEqual(self.enumerate(NS, bad)[-4:], bytes([87, 0, 0, 0]))


if __name__ == "__main__":
    unittest.main()
