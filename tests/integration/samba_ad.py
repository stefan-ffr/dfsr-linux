"""Tests against a real Samba AD DC. Run through run.sh, not directly."""

import contextlib
import io
import logging
import os
import shutil
import socket
import subprocess
import sys
import time
import unittest
import uuid
from unittest import mock

import ldb
from samba.auth import system_session
from samba.credentials import Credentials
from samba.param import LoadParm
from samba.samdb import SamDB

from dfsrlinux import adconfig, admin, dcerpc, dfsnd, directory, frstrans, probe, rpcserver, web
from dfsrlinux.directory import (
    Directory, DirectoryError, DomainControllers, credentials, ticket_cache)
from dfsrlinux.namespaces import read_namespace
from tests.fakes import (FrsServer, RpcServer, pkt, pkt_element, pkt_target, target_xml)

WORK = os.environ["WORK"]
DC = "dc1.dfsrlab.test"
FS1 = "fs1.dfsrlab.test"
KEYTAB = WORK + "/fs1.keytab"
PASSWORD = "Lab-Passw0rd!"
SMB_CONF = WORK + "/dc/etc/smb.conf"
CCACHE = "FILE:" + WORK + "/admin.ccache"
LINKS = 1203  # more than the usual LDAP page limit of 1000


def provision():
    # skip_sysvolacl: file ACLs need several UIDs, and SYSVOL is not tested.
    code = """
import logging, sys
from samba.auth import system_session
from samba.provision import provision
provision(logging.getLogger("provision"), system_session(),
    targetdir=sys.argv[1], realm="DFSRLAB.TEST", domain="DFSRLAB",
    hostname="dc1", hostip="127.0.0.1", adminpass=sys.argv[2],
    serverrole="active directory domain controller", dns_backend="NONE",
    skip_sysvolacl=True)
"""
    subprocess.run([sys.executable, "-c", code, WORK + "/dc", PASSWORD], check=True,
                   stdout=subprocess.DEVNULL,
                   env={**os.environ, "LD_PRELOAD": os.environ["NOCHOWN"]})
    with open(SMB_CONF) as f:
        text = "".join(line for line in f if "server services" not in line)
    with open(SMB_CONF, "w") as f:
        f.write(text.replace("[global]", "[global]\n"
                             "\tserver services = rpc, ldap, cldap, kdc\n"
                             "\tinterfaces = lo\n"
                             "\tbind interfaces only = yes\n", 1))
    with open(WORK + "/krb5.conf", "w") as f:
        f.write("[libdefaults]\ndefault_realm = DFSRLAB.TEST\n"
                "dns_lookup_kdc = false\ndns_lookup_realm = false\nrdns = false\n"
                "[realms]\nDFSRLAB.TEST = {\n kdc = 127.0.0.1\n}\n")
    os.environ["KRB5_CONFIG"] = WORK + "/krb5.conf"


def fill():
    """Create the objects the Windows tools would create. Returns the GUIDs."""
    lp = LoadParm()
    lp.load(SMB_CONF)
    sam = SamDB(url=lp.samdb_url(), session_info=system_session(), lp=lp)
    base = str(sam.get_default_basedn())
    ids = {}

    def add(dn, cls, **attrs):
        msg = {"dn": dn, "objectClass": cls}
        msg.update({k.replace("_", "-"): v for k, v in attrs.items()})
        sam.add(msg)
        guid = sam.search(dn, ldb.SCOPE_BASE, attrs=["objectGUID"])[0]
        ids[dn] = uuid.UUID(bytes_le=bytes(guid["objectGUID"][0]))
        return dn

    # Normally registered by samba_spnupdate, which does not run here.
    dc = ldb.Message(ldb.Dn(sam, "CN=DC1,OU=Domain Controllers," + base))
    dc["spn"] = ldb.MessageElement(["ldap/" + DC, "ldap/%s/dfsrlab.test" % DC],
                                   ldb.FLAG_MOD_ADD,
                                   "servicePrincipalName")
    sam.modify(dc)

    computers = {}
    for name in ("fs1", "deb1"):
        computers[name] = add("CN=%s,CN=Computers,%s" % (name, base), "computer",
                              sAMAccountName=name.upper() + "$",
                              userAccountControl="4096",
                              servicePrincipalName="HOST/%s.dfsrlab.test" % name,
                              msDS_SupportedEncryptionTypes="24")
        sam.setpassword("(sAMAccountName=%s$)" % name.upper(), PASSWORD)

    subprocess.run(["samba-tool", "domain", "exportkeytab", KEYTAB,
                    "--principal=HOST/" + FS1, "-s", SMB_CONF],
                   check=True, stdout=subprocess.DEVNULL)

    settings = "CN=DFSR-GlobalSettings,CN=System," + base
    if not sam.search(base, ldb.SCOPE_SUBTREE, "(cn=DFSR-GlobalSettings)"):
        add(settings, "msDFSR-GlobalSettings")
    rg = add("CN=rg1," + settings, "msDFSR-ReplicationGroup",
             msDFSR_ReplicationGroupType="0")
    content = add("CN=Content," + rg, "msDFSR-Content")
    folder = add("CN=data," + content, "msDFSR-ContentSet")
    topology = add("CN=Topology," + rg, "msDFSR-Topology")
    member = {n: add("CN=%s,%s" % (uuid.uuid4(), topology), "msDFSR-Member",
                     msDFSR_ComputerReference=computers[n]) for n in computers}
    inbound = add("CN=%s,%s" % (uuid.uuid4(), member["deb1"]),
                  "msDFSR-Connection", fromServer=member["fs1"],
                  msDFSR_Enabled="TRUE")
    outbound = add("CN=%s,%s" % (uuid.uuid4(), member["fs1"]),
                   "msDFSR-Connection", fromServer=member["deb1"],
                   msDFSR_Enabled="TRUE")

    config = "CN=Dfs-Configuration,CN=System," + base
    if not sam.search(base, ldb.SCOPE_SUBTREE, "(cn=Dfs-Configuration)"):
        add(config, "dfsConfiguration")
    add("CN=old," + config, "fTDfs", remoteServerName="*",
        pKTGuid=uuid.uuid4().bytes_le,
        pKT=pkt(pkt_element("\\DFSRLAB\\old", [pkt_target("DEB1", "old")], 0x81),
                pkt_element("\\DFSRLAB\\old\\sub\\link",
                            [pkt_target("fs1", "one"), pkt_target("fs2", "one")])))
    anchor = add("CN=new," + config, "msDFS-NamespaceAnchor",
                 msDFS_SchemaMajorVersion="2")
    ns_guid = uuid.uuid4().bytes_le
    common = dict(msDFS_NamespaceIdentityGUIDv2=ns_guid,
                  msDFS_GenerationGUIDv2=ns_guid,
                  msDFS_LastModifiedv2="20260101000000.0Z", msDFS_Ttlv2="300")
    ns = add("CN=new," + anchor, "msDFS-Namespacev2",
             msDFS_SchemaMajorVersion="2", msDFS_SchemaMinorVersion="0",
             msDFS_Propertiesv2="State=Okay",
             msDFS_TargetListv2=target_xml(
                 ("\\\\deb1.dfsrlab.test\\new", "online", "siteCostNormal", 0)),
             **common)
    for i in range(LINKS):
        add("CN=link-%s,%s" % (uuid.uuid4(), ns), "msDFS-Linkv2",
            msDFS_LinkIdentityGUIDv2=uuid.uuid4().bytes_le,
            msDFS_LinkPathv2="dir%d/link%d" % (i % 7, i),
            msDFS_Propertiesv2="State=Offline" if i == 0 else "State=Okay",
            msDFS_TargetListv2=target_xml(
                ("\\\\fs1\\share%d" % i, "online", "siteCostNormal", 0)),
            **common)
    return {"group": ids[rg], "folder": ids[folder],
            "inbound": ids[inbound], "outbound": ids[outbound]}


class SambaAD(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        provision()
        cls.ids = fill()
        with open(WORK + "/samba.log", "w") as log:
            cls.dc = subprocess.Popen(
                ["samba", "-F", "--no-process-group", "--debug-stdout",
                 "-s", SMB_CONF], stdout=log, stderr=log)
        cls.addClassCleanup(cls.dc.terminate)
        deadline = time.time() + 60
        for port in (88, 389, 135):
            while True:
                try:
                    socket.create_connection(("127.0.0.1", port), 1).close()
                    break
                except OSError:
                    if time.time() > deadline or cls.dc.poll() is not None:
                        with open(WORK + "/samba.log") as f:
                            print(f.read()[-3000:])
                        raise
                    time.sleep(0.3)
        subprocess.run([shutil.which("kinit") or "kinit.mit", "-c", CCACHE, "Administrator@DFSRLAB.TEST"],
                       input=PASSWORD + "\n", text=True, check=True,
                       stdout=subprocess.DEVNULL)
        cls.lp, cls.creds = credentials(SMB_CONF, CCACHE)
        cls.directory = Directory(DC, cls.lp, cls.creds)

    def test_partnership(self):
        p = adconfig.read_partnership(
            self.directory, "RG1", "deb1.dfsrlab.test", "fs1.dfsrlab.test")
        self.assertEqual(p.group_guid, self.ids["group"])
        self.assertEqual([f[:2] for f in p.folders],
                         [("data", self.ids["folder"])])
        self.assertEqual([c[:2] for c in p.inbound], [(self.ids["inbound"], True)])
        self.assertEqual([c[:2] for c in p.outbound], [(self.ids["outbound"], True)])
        with self.assertRaises(adconfig.DirectoryError):
            adconfig.read_partnership(self.directory, "*", "deb1", "fs1")

    def run_admin(self, *args, code=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = admin.main(["--dc", DC, "--ccache", CCACHE,
                                 "--smb-conf", SMB_CONF, *args])
        self.assertEqual(result, code, out.getvalue() + err.getvalue())
        return out.getvalue() + err.getvalue()

    def count(self, expression):
        return len(self.directory.search(self.directory.base_dn, "sub",
                                         expression, ["name"]))

    def test_admin(self):
        name = "Büro, +(Süd)"  # special in DNs and in filters
        everything = "(|%s)" % "".join("(objectClass=msDFSR-%s)" % c for c in (
            "ReplicationGroup", "Content", "ContentSet", "Topology", "Member",
            "Connection", "Subscriber", "Subscription"))
        before = self.count(everything)
        self.run_admin("create-group", name, "--folder", "one")
        self.run_admin("add-member", name, "fs1.dfsrlab.test",
                       "--path", "ONE=D:\\Data")
        self.run_admin("add-member", name, "deb1")
        self.run_admin("connect", name)
        self.run_admin("add-folder", name, "two")
        self.assertEqual(self.count(everything) - before, 3 + 2 + 2 + 2 + 2 + 4)

        p = adconfig.read_partnership(self.directory, name, "deb1", "fs1")
        self.assertEqual([f.name for f in p.folders], ["one", "two"])
        self.assertEqual([c.enabled for c in p.inbound + p.outbound], [True, True])
        paths = [e.text("msDFSR-StagingPath") for e in self.directory.search(
            self.directory.base_dn, "sub", "(msDFSR-RootPath=*)",
            ["msDFSR-StagingPath"])]
        self.assertEqual(paths, ["D:\\Data\\DfsrPrivate\\Staging"])
        found = {s.folder: s for s in
                 adconfig.subscriptions(self.directory, "fs1")}
        self.assertEqual(set(found), {"one", "two"})
        self.assertEqual(found["one"][3:], ("D:\\Data", True, False, False, 4096))
        self.assertIsNone(found["two"].path)
        for host in ("fs1", "deb1"):
            self.run_admin("set-primary", name, host, "--folder", "one")
            self.assertEqual("", self.run_admin("set-primary", name, host,
                                                "--folder", "one"))
            self.assertEqual(
                [(h, s.folder) for h in ("fs1", "deb1") for s in
                 adconfig.subscriptions(self.directory, h) if s.primary],
                [(host, "one")])
        for args, expected in (([], ["one", "two"]),
                               (["--off", "--folder", "one"], ["two"])):
            self.run_admin("set-read-only", name, "deb1", *args)
            self.assertEqual("", self.run_admin("set-read-only", name, "deb1",
                                                *args))
            self.assertEqual(
                sorted((h, s.folder) for h in ("fs1", "deb1") for s in
                       adconfig.subscriptions(self.directory, h) if s.read_only),
                [("deb1", f) for f in expected])
            self.assertEqual(self.run_admin("show", name).count("read-only: "),
                             len(expected))
        self.assertEqual(found["one"].folder_guid,
                         [f.guid for f in p.folders if f.name == "one"][0])

        # Repeating changes nothing, and a disabled connection is enabled.
        self.assertEqual("", self.run_admin("create-group", name, "--folder", "one"))
        self.assertIn("files ~*, *.bak, *.tmp; directories -",
                      self.run_admin("show", name))
        self.run_admin("set-filter", name, "ONE", "--directories", "cache*,x")
        self.assertIn("files ~*, *.bak, *.tmp; directories cache*, x",
                      self.run_admin("show", name))
        self.run_admin("set-filter", name, "one", "--files", "")
        self.assertIn("files -; directories cache*, x",
                      self.run_admin("show", name))
        self.assertEqual("", self.run_admin("add-member", name, "fs1",
                                            "--path", "one=D:\\Data"))
        self.assertEqual("", self.run_admin("connect", name, "fs1", "deb1"))
        self.run_admin("add-member", name, "fs1", "--path", "one=E:\\Data", code=1)
        writable = admin.WritableDirectory(DC, self.lp, self.creds)
        writable.replace(p.inbound[0].dn, "msDFSR-Enabled", "FALSE")
        self.assertIn("(disabled)", self.run_admin("show", name))
        self.assertIn("enabled", self.run_admin("connect", name))
        self.assertNotIn("(disabled)", self.run_admin("show"))

        self.run_admin("remove-member", name, "fs1", "--yes")
        with self.assertRaises(adconfig.NotConfigured):
            adconfig.read_partnership(self.directory, name, "deb1", "fs1")
        self.assertEqual(self.count("(msDFSR-RootPath=*)"), 0)
        self.run_admin("remove-group", name, "--yes")
        self.assertEqual(self.count(everything), before)

    def worker(self, user, password, allowed=("Domain Admins",)):
        """(answer to the login, function for requests)"""
        process = subprocess.Popen(
            [sys.executable, "-m", "dfsrlinux.webworker"], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, env={**os.environ, "SMB_CONF_PATH": SMB_CONF})

        def end():
            process.stdin.close()
            process.stdout.close()
            process.wait(10)
        self.addCleanup(end)

        def ask(command, **arguments):
            found = web.ask(process, {"command": command, "arguments": arguments})
            self.assertNotIn("error", found, command)
            return found["result"]
        return web.ask(process, {"user": user, "password": password, "dc": [DC],
                                 "allowed": list(allowed)}), ask

    def test_web_login(self):
        lp = LoadParm()
        lp.load(SMB_CONF)
        sam = SamDB(url=lp.samdb_url(), session_info=system_session(), lp=lp)
        for name in ("visitor", "helper"):
            sam.newuser(name, PASSWORD)
        sam.newgroup("inner")
        sam.newgroup("dfs managers")
        sam.add_remove_group_members("inner", ["helper"])
        sam.add_remove_group_members("dfs managers", ["inner"])
        for user, password, allowed, expected in (
                ("administrator", PASSWORD, ["Domain Admins"], None),
                ("DFSRLAB\\Administrator", PASSWORD, ["Domain Admins"], None),
                ("helper@dfsrlab.test", PASSWORD, ["x", "DFS managers"], None),
                ("visitor", PASSWORD, ["Domain Admins", "dfs managers"], "group"),
                ("administrator", "wrong", ["Domain Admins"], "login"),
                ("nobody", PASSWORD, ["Domain Admins"], "login"),
                ("administrator@other.test", PASSWORD, ["Domain Admins"], "realm")):
            found, _ = self.worker(user, password, allowed)
            self.assertEqual(found.get("error"), expected, (user, found))

        # Allowed to log in here, but AD does not let this account write.
        found, _ = self.worker("helper", PASSWORD, ["dfs managers"])
        self.assertEqual(found["result"]["user"], "helper")
        with self.assertRaises(AssertionError):
            self.worker("helper", PASSWORD, ["dfs managers"])[1](
                "create-group", group="forbidden", folders=["a"],
                members=[{"host": "fs1"}, {"host": "deb1"}])
        self.assertEqual(self.count("(name=forbidden)"), 0)

    def test_web(self):
        before = self.count("(objectClass=*)")
        _, ask = self.worker("Administrator", PASSWORD)
        self.assertLessEqual({"FS1", "DEB1", "DC1"},
                             {c["name"].upper() for c in ask("computers")})

        def group():
            return next((g for g in ask("groups") if g["name"] == "Büro, 1"), None)

        def folder(host, name):
            member = next(m for m in group()["members"] if m["name"] == host)
            return next(f for f in member["folders"] if f["folder"] == name)

        ask("create-group", group="Büro, 1", folders=["one", "two"], members=[
            {"host": "fs1", "paths": {"one": "D:\\one", "two": ""}},
            {"host": "deb1"}], primary="fs1")
        found = group()
        self.assertEqual([f["name"] for f in found["folders"]], ["one", "two"])
        self.assertEqual(sorted((c["receiver"], c["sender"], c["enabled"])
                                for c in found["connections"]),
                         [("deb1", "fs1", True), ("fs1", "deb1", True)])
        self.assertEqual(folder("fs1", "one")["path"], "D:\\one")
        self.assertTrue(folder("fs1", "one")["primary"])
        self.assertFalse(folder("deb1", "one")["primary"])

        ask("set-read-only", group="Büro, 1", host="deb1", folder="one",
            read_only=True)
        ask("set-enabled", group="Büro, 1", host="deb1", folder="two",
            enabled=False)
        self.assertTrue(folder("deb1", "one")["readOnly"])
        self.assertFalse(folder("deb1", "two")["enabled"])
        ask("set-filter", group="Büro, 1", name="one", files="*.x", directories="")
        self.assertEqual(group()["folders"][0]["files"], "*.x")
        one_way = dict(group="Büro, 1", receiver="fs1", sender="deb1")
        ask("set-connection", **one_way, enabled=False)
        self.assertEqual([c["enabled"] for c in group()["connections"]
                          if c["receiver"] == "fs1"], [False])
        ask("disconnect", **one_way)
        self.assertEqual(len(group()["connections"]), 1)
        ask("connect", group="Büro, 1", hosts=["fs1", "deb1"])
        ask("remove-member", group="Büro, 1", host="deb1")
        self.assertEqual(len(group()["members"]), 1)
        ask("add-member", group="Büro, 1", host="deb1", paths={"one": "D:\\x"})
        self.assertEqual(len(group()["connections"]), 2)
        self.assertEqual(folder("deb1", "one")["path"], "D:\\x")
        ask("remove-folder", group="Büro, 1", folder="two")
        self.assertEqual([len(m["folders"]) for m in group()["members"]], [1, 1])
        ask("remove-group", group="Büro, 1")
        self.assertIsNone(group())

        found = {n["name"]: n for n in ask("namespaces")}
        self.assertEqual(len(found["new"]["folders"]), LINKS)
        self.assertTrue(found["old"]["old"])
        ask("set-namespace", name="new", folder="dir1\\link1", comment="text",
            ttl=60, online=False)
        target = dict(name="new", folder="dir1\\link1", target="\\\\fs2\\b")
        ask("add-namespace-folder", **target)
        ask("set-target", **target, online=False)
        link = next(f for n in ask("namespaces") if n["name"] == "new"
                    for f in n["folders"] if f["folder"] == "dir1\\link1")
        self.assertEqual((link["comment"], link["ttl"], link["online"]),
                         ("text", 60, False))
        self.assertEqual({(t["path"], t["online"]) for t in link["targets"]},
                         {("\\\\fs1\\share1", True), ("\\\\fs2\\b", False)})
        ask("remove-namespace-folder", **target)
        ask("set-namespace", name="new", folder="dir1\\link1", comment="",
            online=True)
        # The containers of local settings stay, as with the Windows tools.
        left = self.count("(objectClass=msDFSR-LocalSettings)")
        self.assertLessEqual(self.count("(objectClass=*)") - before, left)

    def test_admin_leaves_sysvol_alone(self):
        # Samba creates this group when it provisions the domain.
        everything = "(objectClass=*)"
        before = self.count(everything)
        for args in (["remove-group", "Domain System Volume", "--yes"],
                     ["add-member", "Domain System Volume", "fs1"],
                     ["create-group", "Domain System Volume"]):
            self.assertIn("SYSVOL", self.run_admin(*args, code=1))
        self.assertEqual(self.count(everything), before)

    def test_sysvol_group(self):
        before = self.count("(objectClass=*)")
        self.assertIn("SYSVOL Share", self.run_admin("init-sysvol"))
        self.assertEqual("", self.run_admin("init-sysvol"))
        shown = self.run_admin("show", adconfig.SYSVOL_GROUP)
        self.assertIn("member CN=DC1,OU=Domain Controllers", shown)
        self.assertEqual(adconfig.partner_hosts(
            self.directory, adconfig.SYSVOL_GROUP, DC), [])

        # A second controller, as far as the configuration is concerned.
        writable = admin.WritableDirectory(DC, self.lp, self.creds)
        members = {m.text("name"): m for m in admin.Admin(writable).members(
            adconfig.find_group(self.directory, adconfig.SYSVOL_GROUP))}
        own = members["DC1"].dn
        settings = self.directory.search(own, "base", "(objectClass=*)",
                                         ["serverReference"])[0]
        self.assertTrue(settings.text("serverReference").startswith(
            "CN=NTDS Settings,CN=DC1,"))
        self.assertEqual(adconfig.connections(
            self.directory, own, own, sysvol=True), [])
        for dn in ("CN=SYSVOL Share," + own.split(",", 1)[1].replace(
                       "CN=Topology", "CN=Content", 1),
                   own, "CN=DFSR-LocalSettings,CN=DC1,OU=Domain Controllers,"
                   + self.directory.base_dn):
            writable.delete_tree(dn)
        self.assertEqual(self.count("(objectClass=*)"), before)

    def test_partner_with_the_name_of_another_computer(self):
        name = "names"
        self.run_admin("create-group", name)
        for host in ("fs1", "deb1"):
            self.run_admin("add-member", name, host)
        writable = admin.WritableDirectory(DC, self.lp, self.creds)
        dn = adconfig.find_computer(self.directory, "fs1").dn
        for host, expected in (("fs1.dfsrlab.test", ["fs1.dfsrlab.test"]),
                               ("nobody.dfsrlab.test", [])):
            writable.replace(dn, "dNSHostName", host)
            self.assertEqual(adconfig.partner_hosts(
                self.directory, name, "deb1"), expected)
        writable.replace(dn, "dNSHostName", "fs1.dfsrlab.test")
        self.run_admin("remove-group", name, "--yes")

    def test_kerberos_uses_the_reachable_controller(self):
        original = os.environ["KRB5_CONFIG"]
        self.addCleanup(os.environ.__setitem__, "KRB5_CONFIG", original)
        # Without a KDC of its own, only the generated part can be the source.
        with open(WORK + "/empty.conf", "w") as f:
            f.write("[libdefaults]\ndns_lookup_kdc = false\nrdns = false\n")
        os.environ["KRB5_CONFIG"] = WORK + "/empty.conf"
        controllers = DomainControllers(["fs1.dfsrlab.test", DC])
        self.assertEqual(controllers.choose(self.lp), DC)
        creds = Credentials()
        creds.guess(self.lp)
        creds.set_username("DEB1$")
        creds.set_password(PASSWORD)
        creds.set_realm("DFSRLAB.TEST")
        with ticket_cache(self.lp, creds):
            Directory(DC, self.lp, creds)
        with self.assertRaisesRegex(DirectoryError, "no domain controller answers"):
            DomainControllers(["fs1.dfsrlab.test"]).choose(self.lp)

    def test_domain_controllers_from_dns(self):
        records = {
            "_ldap._tcp.dc._msdcs.dfsrlab.test": ["fs1.dfsrlab.test", DC],
            "_ldap._tcp.Default-First-Site-Name._sites.dc._msdcs.dfsrlab.test":
                [DC]}
        original = os.environ["KRB5_CONFIG"]
        self.addCleanup(os.environ.__setitem__, "KRB5_CONFIG", original)
        controllers = DomainControllers()
        with mock.patch.object(directory, "_srv", side_effect=records.get):
            self.assertEqual(controllers.choose(self.lp), DC)
        self.assertEqual(controllers._known, [DC, "fs1.dfsrlab.test"])
        with mock.patch.object(directory, "_srv", side_effect=DirectoryError):
            self.assertEqual(controllers.choose(self.lp), DC)  # still known
            self.assertEqual(controllers.login(SMB_CONF, CCACHE)[0], DC)

    def test_dns_names_a_member_as_domain_controller(self):
        """It proves its own name, but must not pass for a DC."""
        original = os.environ["KRB5_CONFIG"]
        self.addCleanup(os.environ.__setitem__, "KRB5_CONFIG", original)
        controllers = DomainControllers()
        with mock.patch.object(controllers, "choose", return_value=FS1), \
                self.assertRaisesRegex(DirectoryError, "not proven"):
            controllers.login(SMB_CONF, CCACHE)

    def test_namespaces(self):
        new = read_namespace(self.directory, "NEW")
        self.assertEqual((new.version, len(new.links)), (2, LINKS))
        self.assertEqual(sum(not k.online for k in new.links), 1)
        old = read_namespace(self.directory, "old")
        self.assertEqual((old.version, old.links[0].path), (1, "sub/link"))

    def test_dfsnd(self):
        maps = [(n, "%s/%s" % (WORK, n)) for n in ("new", "old", "missing")]
        for _, path in maps:
            os.mkdir(path)
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        self.assertTrue(dfsnd.sync_once(self.directory, maps[:2], WORK, "deb1"))
        self.assertFalse(dfsnd.sync_once(self.directory, maps[2:], WORK, "deb1"))
        self.assertEqual(os.readlink(WORK + "/old/sub/link"),
                         "msdfs:fs1\\one,fs2\\one")
        self.assertEqual(os.readlink(WORK + "/new/dir1/link1"),
                         "msdfs:fs1\\share1")
        self.assertEqual(sum(len(f) + len(d) for r, d, f in os.walk(WORK + "/new")
                             if r != WORK + "/new"), LINKS - 1)

    def run_probe(self, *extra):
        args = ["--dc", DC, "--partner", FS1, "--group", "rg1",
                "--host", "deb1", "--smb-conf", SMB_CONF, "--timeout", "5"]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = probe.main(args + ["--ccache", CCACHE] + list(extra))
        return code, out.getvalue()

    def serve(self, keytab, handler=None):
        handler = handler or FrsServer(
            self.ids["group"], self.ids["inbound"], self.ids["folder"])
        server = RpcServer(frstrans.INTERFACE, handler, "127.0.0.2",
                           keytab=keytab)
        mapper = rpcserver.Server(
            dcerpc.EPMAPPER,
            rpcserver.EndpointMapper({frstrans.INTERFACE: server.port}),
            "127.0.0.2", 135)
        self.addCleanup(server.close)
        self.addCleanup(mapper.close)
        return server

    def test_probe_without_partner(self):
        code, out = self.run_probe()
        self.assertEqual(code, 1)
        self.assertIn("[ ok ] AD configuration", out)
        self.assertIn(str(self.ids["inbound"]), out)
        self.assertIn("[FAIL] RPC bind", out)

    def test_probe_complete(self):
        server = self.serve(KEYTAB)
        code, out = self.run_probe()
        self.assertEqual(code, 0, out)
        self.assertIn("header signing: yes", out)
        self.assertIn("folder data", out)
        self.assertEqual(server.peers, ["Administrator@DFSRLAB.TEST"])

    def test_probe_wrong_direction_is_refused(self):
        self.serve(KEYTAB)
        code, out = self.run_probe("--connection", str(self.ids["outbound"]))
        self.assertEqual(code, 1)
        self.assertIn("FRS_ERROR_CONNECTION_INVALID", out)

    def test_probe_refuses_unauthenticated_partner(self):
        self.serve(None)
        code, out = self.run_probe()
        self.assertEqual(code, 1)
        self.assertIn("peer did not authenticate", out)

    def test_tampering_is_detected(self):
        server = self.serve(KEYTAB)
        for position in (17, 45, -30, -1):  # header, data, trailer, token
            with self.subTest(position):
                conn = frstrans.connect(FS1, CCACHE, timeout=5)._conn
                original = conn._next

                def tampered(call_id):
                    pdu = original(call_id)
                    raw = bytearray(pdu.raw)
                    raw[position] ^= 1
                    return dcerpc.Pdu(bytes(raw))

                conn._next = tampered
                with conn, self.assertRaises(dcerpc.RpcError):
                    conn.request(0, self.ids["group"].bytes_le
                                 + self.ids["inbound"].bytes_le)
        self.assertEqual(len(server.peers), 4)

    def test_ticket_cache_from_samba_credentials(self):
        """The path used with the machine account, here with a password."""
        self.serve(KEYTAB)
        creds = Credentials()
        creds.guess(self.lp)
        creds.set_username("DEB1$")
        creds.set_password(PASSWORD)
        creds.set_realm("DFSRLAB.TEST")
        with ticket_cache(self.lp, creds) as ccache:
            Directory(DC, self.lp, creds)
            with frstrans.connect(FS1, ccache, timeout=5) as transport:
                transport.check_connectivity(self.ids["group"],
                                             self.ids["inbound"])

            # Samba would silently ignore the new name here
            with self.assertRaises(RuntimeError):
                with ticket_cache(self.lp, creds):
                    pass

    def test_real_endpoint_mapper(self):
        """Samba's own endpoint mapper understands our request."""
        drsuapi = (uuid.UUID("e3514235-4b06-11d1-ab04-00c04fc2dcd2"), 4)
        port = dcerpc.resolve_port(DC, drsuapi, timeout=5)
        with dcerpc.Connection(
                DC, port, drsuapi,
                dcerpc.KerberosSecurity.client("host/" + DC, CCACHE)) as conn:
            self.assertTrue(conn.sign_header)
            # DsUnbind with an unknown handle: Samba decrypts, dispatches and
            # answers. A broken token would close the connection instead.
            try:
                conn.request(1, b"\0" * 20)
            except dcerpc.RpcFault as e:
                self.assertNotEqual(e.status, 5)
        with self.assertRaisesRegex(dcerpc.RpcError, "not registered"):
            dcerpc.resolve_port(DC, frstrans.INTERFACE, timeout=5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
