"""dfsn-admin: manage DFS namespaces in Active Directory without Windows tools.

Writes the same objects as the Windows tools ([MS-DFSNM] 2.3.4), directly into
AD. The servers of a namespace see a change within a minute (dfsnd) or an hour
(Windows). The commands need the ticket of somebody who may manage namespaces.
"""

import argparse
import sys

from . import adconfig, namespaces, nsadmin
from .admin import WritableDirectory, check_name
from .directory import DirectoryError, DomainControllers

# What the Windows tools grant to the servers of a namespace: links, the
# namespace itself, and all values.
SERVER_ACES = "(A;;CCDC;;;{0})(A;CINPIO;CCDCDT;;;{0})(A;CIIO;RPWP;;;{0})"


class NamespaceDirectory(WritableDirectory):
    def set_server(self, anchor, computer, allow):
        """Grant a computer the access of a namespace server, or withdraw it."""
        from samba import NTSTATUSError
        from samba.dcerpc import security
        from samba.ndr import ndr_pack, ndr_unpack

        sid = ndr_unpack(security.dom_sid, computer.raw("objectSid"))
        found = self.search(anchor, "base", "(objectClass=*)",
                            ["nTSecurityDescriptor"])
        if not found or found[0].raw("nTSecurityDescriptor") is None:
            raise DirectoryError("cannot read the permissions of %s" % anchor)
        descriptor = ndr_unpack(security.descriptor,
                                found[0].raw("nTSecurityDescriptor"))
        try:
            descriptor.dacl_del(sid)
        except NTSTATUSError:
            pass  # it had none
        if allow:
            extra = security.descriptor.from_sddl(
                "D:" + SERVER_ACES.format(sid),
                security.dom_sid(self._sam.get_domain_sid()))
            for ace in extra.dacl.aces:
                descriptor.dacl_add(ace)
        message = self._ldb.Message(self._ldb.Dn(self._sam, anchor))
        message["nTSecurityDescriptor"] = self._ldb.MessageElement(
            ndr_pack(descriptor), self._ldb.FLAG_MOD_REPLACE,
            "nTSecurityDescriptor")
        self._write("change", anchor, self._sam.modify, message,
                    ["sd_flags:1:4"])  # only the DACL


class DirectManagement(nsadmin.Management):
    """AD itself decides what the caller may do. Acts for any server."""

    def __init__(self, directory, realm, name, hosts=()):
        names = {n.lower() for host in hosts for n in (host, host.split(".")[0])}
        super().__init__(directory, realm, names, {name}, set())

    def _authorize(self, name):
        found = self.directory.search(
            namespaces.container(self.directory), "one",
            "(&(objectClass=msDFS-NamespaceAnchor)(name=%s))"
            % nsadmin.escape_filter(name), ["name"])
        return found[0] if len(found) == 1 else None

    def _reader(self):
        pass

    def _serves(self, name, targets):
        return True


class Admin:
    def __init__(self, directory, realm, log=print):
        self.directory, self.realm = directory, realm.lower()
        self.log = lambda text: log(nsadmin.printable(text))

    def _management(self, name, *hosts):
        return DirectManagement(self.directory, self.realm, name, hosts)

    def _path(self, name, folder=None):
        path = "\\\\%s\\%s" % (self.realm, check_name(name))
        if folder:
            path += "\\" + folder.replace("/", "\\").strip("\\")
        return path

    def _host(self, host):
        """(DNS name, entry of the computer)"""
        computer = adconfig.find_computer(self.directory, host)
        computer = self.directory.search(
            computer.dn, "base", "(objectClass=*)",
            ["objectSid", "dNSHostName"])[0]
        name = computer.text("dNSHostName") or "%s.%s" % (
            host.split(".")[0], self.realm)
        return name.lower(), computer

    def _anchor(self, name):
        return self.directory.child(
            namespaces.container(self.directory), name)

    def create(self, name, host, comment=None):
        path = self._path(name)
        dns, computer = self._host(host)
        management = self._management(name, dns)
        if management._find(name):
            raise nsadmin.Refused(nsadmin.ALREADY_EXISTS, "%s exists" % name)
        anchor = self._anchor(name)
        if not management._authorize(name):
            self.directory.add(anchor, "msDFS-NamespaceAnchor",
                               {"msDFS-SchemaMajorVersion": "2"})
        self._join(management, anchor, computer, path, dns, name, comment, True)

    def _join(self, management, anchor, computer, path, dns, name, comment, new):
        """Permissions first, as Windows, but not if the host does not join."""
        self.directory.set_server(anchor, computer, True)
        try:
            management.add_root_target(
                path, "\\\\%s\\%s" % (dns, name), 2, comment, new, 0)
        except (DirectoryError, nsadmin.Refused) as e:
            if getattr(e, "status", None) != nsadmin.ALREADY_EXISTS:
                self.directory.set_server(anchor, computer, False)
            raise

    def add_server(self, name, host):
        dns, computer = self._host(host)
        management = self._management(name, dns)
        root = management.get(self._path(name))
        self._join(management, self._anchor(name), computer, root.path, dns,
                   name, None, False)

    def remove_server(self, name, host):
        try:
            dns, computer = self._host(host)
        except adconfig.NotConfigured:  # the computer no longer exists
            dns, computer = host, None
        management = self._management(name, dns)
        root = management.get(self._path(name))
        target = "\\\\%s\\%s" % (dns, name)
        serves = any(management._same(t.path, target) for t in root.targets)
        if serves and len(root.targets) == 1:
            raise DirectoryError("%s is the last server; see remove" % host)
        # Also if it is no server any more: the Windows tools, or an
        # interrupted command, leave the permissions.
        if computer:
            self.directory.set_server(self._anchor(name), computer, False)
        if serves:
            management.remove_root_target(root.path, target, nsadmin.FORCE)
        elif not computer:
            raise DirectoryError("%s does not serve %s" % (host, name))

    def remove(self, name):
        self._management(name).get(self._path(name))
        self.directory.delete_tree(self._anchor(name))

    def add_folder(self, name, folder, target, comment=None):
        host, share, rest = nsadmin.split_path(target)
        self._management(name).add(
            self._path(name, folder), host,
            share + ("\\" + rest if rest else ""), comment, 0)

    def remove_folder(self, name, folder, target=None):
        host = share = None
        if target:
            host, share, rest = nsadmin.split_path(target)
            share += "\\" + rest if rest else ""
        self._management(name).remove(self._path(name, folder), host, share)

    def move_folder(self, name, folder, new):
        self._management(name).move(
            self._path(name, folder), self._path(name, new), 0)

    def set(self, name, folder, settings):
        self._management(name).set(
            self._path(name, folder), None, None, settings)

    def show(self, name=None):
        if not name:
            for each in namespaces.list_namespaces(self.directory):
                self.log("\\\\%s\\%s" % (self.realm, each))
            return
        for item in self._management(name).enumerate(self._path(name)):
            self.log("%s%s%s" % (
                item.path, "  (offline)" if item.state == nsadmin.OFFLINE else "",
                "  # " + item.comment if item.comment else ""))
            for t in namespaces.sorted_targets(item.targets):
                extra = [] if t.online else ["offline"]
                if (t.priority_class, t.rank) != ("siteCostNormal", 0):
                    extra.append("%s %d" % (t.priority_class, t.rank))
                self.log("    %s%s" % (
                    t.path, "  (%s)" % ", ".join(extra) if extra else ""))


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="dfsn-admin", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dc", help="domain controller (default: the PDC emulator)",
                   action="append")
    p.add_argument("--ccache", metavar="FILE",
                   help="Kerberos ticket of a domain administrator (kinit)")
    p.add_argument("--smb-conf")
    commands = p.add_subparsers(dest="command", required=True)

    def command(name, text, *arguments, **options):
        c = commands.add_parser(name, help=text, description=text)
        for argument in arguments:
            c.add_argument(argument, **options)
        return c

    command("show", "list namespaces, or the folders of one", "name", nargs="?")
    c = command("create", "create a namespace with its first server; it needs a "
                "share of the same name with msdfs root = yes", "name", "host")
    c.add_argument("--comment")
    command("add-server", "let another server serve it", "name", "host")
    command("remove-server", "the opposite", "name", "host")
    c = command("remove", "remove a namespace with all its folders; no files "
                "are touched", "name")
    c.add_argument("--yes", action="store_true", required=True,
                   help="confirm the removal")
    c = command("add-folder", "add a folder, or another target to it",
                "name", "folder", "target")
    c.add_argument("--comment")
    c = command("remove-folder", "remove a folder, or only one of its targets",
                "name", "folder")
    c.add_argument("target", nargs="?")
    command("move-folder", "rename a folder", "name", "folder", "new")
    c = command("set", "change a namespace or a folder", "name")
    c.add_argument("folder", nargs="?")
    c.add_argument("--comment")
    c.add_argument("--ttl", type=int, metavar="SECONDS",
                   help="how long clients keep the answer")
    state = c.add_mutually_exclusive_group()
    state.add_argument("--online", action="store_const", dest="state",
                       const=nsadmin.ONLINE)
    state.add_argument("--offline", action="store_const", dest="state",
                       const=nsadmin.OFFLINE)
    args = p.parse_args(argv)

    settings = {}
    if args.command == "set":
        settings = {k: v for k, v in (
            ("comment", args.comment), ("timeout", args.ttl),
            ("state", args.state)) if v is not None}
        if not settings or not 0 <= settings.get("timeout", 0) < 1 << 31:
            p.error("nothing to change, or an impossible time")
    try:
        dc, lp, creds = DomainControllers(args.dc, writing=True).login(
            args.smb_conf, args.ccache)
        admin = Admin(NamespaceDirectory(dc, lp, creds), lp.get("realm"))
        {"show": lambda: admin.show(args.name),
         "create": lambda: admin.create(args.name, args.host, args.comment),
         "add-server": lambda: admin.add_server(args.name, args.host),
         "remove-server": lambda: admin.remove_server(args.name, args.host),
         "remove": lambda: admin.remove(args.name),
         "add-folder": lambda: admin.add_folder(
             args.name, args.folder, args.target, args.comment),
         "remove-folder": lambda: admin.remove_folder(
             args.name, args.folder, args.target),
         "move-folder": lambda: admin.move_folder(
             args.name, args.folder, args.new),
         "set": lambda: admin.set(args.name, args.folder, settings),
         }[args.command]()
    except (DirectoryError, nsadmin.Refused) as e:
        print("dfsn-admin: %s" % nsadmin.printable(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
