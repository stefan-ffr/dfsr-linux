"""dfsr-admin: manage DFS-R groups in Active Directory without Windows tools.

Creates the same objects as the Windows tools ([MS-FRS2] 2.3). Every command
completes what is missing and leaves the rest alone, so one that was interrupted
can simply be repeated.
"""

import argparse
import contextlib
import os
import re
import sys
import uuid

from . import adconfig
from .directory import (
    Directory, DirectoryError, DomainControllers, escape_filter)

ALWAYS = b"\xff" * 336  # replicate in every quarter of an hour of the week
FILE_FILTER = "~*, *.bak, *.tmp"  # the default of the Windows tools
SYSVOL_FILTER = "DO_NOT_REMOVE_NtFrs_PreInstall_Directory," \
                "NtFrs_PreExisting___See_EventLog"
WINDOWS_PATH = re.compile(r"[A-Za-z]:\\[^/:*?\"<>|\x00-\x1f]+\Z")
# What Windows sets: the computer manages the settings below its own account.
FULL = "CCDCLCSWRPWPDTLOCRSDRCWDWO"
LOCAL_SETTINGS_SDDL = ("D:(A;;LCRPLORC;;;AU)(A;;%s;;;SY)(A;;%s;;;DA)(A;CI;%s;;;%%s)"
                       % (FULL, FULL, FULL))


class WritableDirectory(Directory):
    def child(self, parent, name):
        """The DN of an object, with special characters in the name escaped."""
        dn = self._ldb.Dn(self._sam, parent)
        if not dn.add_child(self._ldb.Dn(self._sam, "CN=x")):
            raise DirectoryError("cannot name an object below %s" % parent)
        dn.set_component(0, "CN", name)
        return str(dn)

    def _write(self, what, dn, function, *args):
        try:
            function(*args)
        except self._ldb.LdbError as e:
            raise DirectoryError("%s %s: %s" % (what, dn, e.args[-1])) from e

    def add(self, dn, object_class, attrs):
        message = {"dn": dn, "objectClass": object_class,
                   "showInAdvancedViewOnly": "TRUE", **attrs}
        self._write("create", dn, self._sam.add, message)

    def replace(self, dn, name, value):
        message = self._ldb.Message(self._ldb.Dn(self._sam, dn))
        message[name] = self._ldb.MessageElement(
            value, self._ldb.FLAG_MOD_REPLACE, name)
        self._write("change", dn, self._sam.modify, message)

    def change(self, dn, values):
        """Replace several values, or delete those that are []."""
        message = self._ldb.Message(self._ldb.Dn(self._sam, dn))
        for name, value in values.items():
            message[name] = self._ldb.MessageElement(
                value, self._ldb.FLAG_MOD_REPLACE, name)
        self._write("change", dn, self._sam.modify, message)

    def exchange(self, dn, name, old, new, others):
        """Replace a value only if it is still the old one."""
        message = self._ldb.Message(self._ldb.Dn(self._sam, dn))
        for flag, value in ((self._ldb.FLAG_MOD_DELETE, old),
                            (self._ldb.FLAG_MOD_ADD, new)):
            message.add(self._ldb.MessageElement(value, flag, name))
        for other, value in others.items():
            message[other] = self._ldb.MessageElement(
                value, self._ldb.FLAG_MOD_REPLACE, other)
        self._write("change", dn, self._sam.modify, message)

    def delete(self, dn):
        self._write("delete", dn, self._sam.delete, dn)

    def delete_tree(self, dn):
        self._write("delete", dn, self._sam.delete, dn, ["tree_delete:1"])

    def local_settings_descriptor(self, computer_sid):
        from samba.dcerpc import security
        from samba.ndr import ndr_pack, ndr_unpack

        sid = str(ndr_unpack(security.dom_sid, computer_sid))
        return ndr_pack(security.descriptor.from_sddl(
            LOCAL_SETTINGS_SDDL % sid,
            security.dom_sid(self._sam.get_domain_sid())))


def check_name(name):
    if (not name or len(name) > 64 or name != name.strip()
            or re.search(r'[\\/:*?"<>|\x00-\x1f]', name)):
        raise DirectoryError("%r is not a usable name" % name)
    return name


class Admin:
    def __init__(self, directory, log=print):
        self.directory = directory
        self.log = log

    # Reading

    def _children(self, dn, object_class, attrs=()):
        return self.directory.search(
            dn, "one", "(objectClass=%s)" % object_class,
            ["objectGUID", "name", *attrs])

    def _exists(self, dn):
        return bool(self.directory.search(dn, "base", "(objectClass=*)", ["name"]))

    def group(self, name):
        """The group's entry. SYSVOL's group is not ours to change."""
        group = adconfig.find_group(self.directory, name)
        if group.text("msDFSR-ReplicationGroupType", "0") != "0":
            raise DirectoryError("%s replicates SYSVOL and is not managed here"
                                 % group.text("name"))
        return group

    def _content(self, group):
        return self.directory.child(group.dn, "Content")

    def _topology(self, group):
        return self.directory.child(group.dn, "Topology")

    def folders(self, group):
        return self._children(self._content(group), "msDFSR-ContentSet",
                              ["msDFSR-FileFilter", "msDFSR-DirectoryFilter"])

    def members(self, group):
        return self._children(self._topology(group), "msDFSR-Member",
                              ["msDFSR-ComputerReference"])

    def _member(self, group, host):
        computer = adconfig.find_computer(self.directory, host)
        for member in self.members(group):
            reference = member.text("msDFSR-ComputerReference", "")
            if reference.lower() == computer.dn.lower():
                return member
        raise adconfig.NotConfigured("%s is not a member of group %r"
                                     % (host, group.text("name")))

    # Writing

    def _ensure(self, dn, object_class, attrs=None):
        if self._exists(dn):
            return False
        self.directory.add(dn, object_class, attrs or {})
        self.log("created %s" % dn)
        return True

    def create_group(self, name):
        check_name(name)
        child = self.directory.child
        settings = child(child(self.directory.base_dn, "System"),
                         "DFSR-GlobalSettings")
        self._ensure(settings, "msDFSR-GlobalSettings", {"msDFSR-Flags": "48"})
        dn = child(settings, name)
        self._ensure(dn, "msDFSR-ReplicationGroup", {
            "msDFSR-ReplicationGroupType": "0",
            "msDFSR-Version": "1.0",
            "msDFSR-Options": "1",
            "msDFSR-TombstoneExpiryInMin": "86400",
            "msDFSR-Schedule": ALWAYS})
        group = self.group(name)
        self._ensure(self._content(group), "msDFSR-Content")
        self._ensure(self._topology(group), "msDFSR-Topology")

    def add_folder(self, group_name, name):
        check_name(name)
        group = self.group(group_name)
        self._ensure(self.directory.child(self._content(group), name),
                     "msDFSR-ContentSet", {"msDFSR-FileFilter": FILE_FILTER})
        for member in self.members(group):
            self._subscribe(group, member, {})

    def set_filter(self, group_name, name, files=None, directories=None):
        """What is None stays as it is."""
        group = self.group(group_name)
        folder = next((f for f in self.folders(group)
                       if f.text("name").lower() == name.lower()), None)
        if folder is None:
            raise adconfig.NotConfigured("no replicated folder named %s" % name)
        for attribute, value in (("msDFSR-FileFilter", files),
                                 ("msDFSR-DirectoryFilter", directories)):
            if value is None:
                continue
            patterns = [p.strip() for p in value.split(",") if p.strip()]
            for pattern in patterns:
                if re.search(r'[\x00-\x1f<>:"/\\|]', pattern):
                    raise DirectoryError("%r is not a pattern for a name"
                                         % pattern)
            self.directory.change(folder.dn, {
                attribute: [", ".join(patterns)] if patterns else []})
            self.log("changed %s: %s" % (attribute, ", ".join(patterns) or "-"))

    def add_member(self, group_name, host, paths=None):
        """paths: {folder: path on a Windows server}. dfsr-sync
        uses it below its base directory, unless its own file says otherwise."""
        paths = {k.lower(): v for k, v in (paths or {}).items()}
        for path in paths.values():
            if not WINDOWS_PATH.match(path):
                raise DirectoryError("%r is not a path like D:\\Data" % path)
        group = self.group(group_name)
        unknown = set(paths) - {f.text("name").lower() for f in self.folders(group)}
        if unknown:
            raise adconfig.NotConfigured("no replicated folder named %s"
                                         % ", ".join(sorted(unknown)))
        computer = adconfig.find_computer(self.directory, host)
        try:
            member = self._member(group, host)
        except adconfig.NotConfigured:
            self._ensure(
                self.directory.child(self._topology(group), str(uuid.uuid4())),
                "msDFSR-Member", {"msDFSR-ComputerReference": computer.dn})
            member = self._member(group, host)
        self._subscribe(group, member, paths)

    def _subscribe(self, group, member, paths):
        """Tell a member's computer which folders it takes part in."""
        reference = member.text("msDFSR-ComputerReference")
        found = self.directory.search(reference, "base", "(objectClass=computer)",
                                      ["objectSid"]) if reference else []
        if not found:
            self.log("skipped member %s: its computer no longer exists" % member.dn)
            return
        child = self.directory.child
        group_guid = adconfig.guid(group).bytes_le
        settings = child(reference, "DFSR-LocalSettings")
        self._ensure(settings, "msDFSR-LocalSettings", {
            "nTSecurityDescriptor": self.directory.local_settings_descriptor(
                found[0].raw("objectSid"))})
        subscriber = child(settings, member.text("name"))
        self._ensure(subscriber, "msDFSR-Subscriber", {
            "msDFSR-MemberReference": member.dn,
            "msDFSR-ReplicationGroupGuid": group_guid})
        for folder in self.folders(group):
            guid = adconfig.guid(folder)
            dn = child(subscriber, str(guid))
            path = paths.get(folder.text("name").lower())
            attrs = {}
            if path:
                private = path.rstrip("\\") + "\\DfsrPrivate\\"
                attrs = {"msDFSR-RootPath": path,
                         "msDFSR-StagingPath": private + "Staging",
                         "msDFSR-ConflictPath": private + "ConflictAndDeleted"}
            created = self._ensure(dn, "msDFSR-Subscription", {
                "msDFSR-ContentSetGuid": guid.bytes_le,
                "msDFSR-ReplicationGroupGuid": group_guid,
                "msDFSR-Enabled": "TRUE",
                "msDFSR-RootSizeInMb": "10240",
                "msDFSR-StagingSizeInMb": "4096",
                "msDFSR-ConflictSizeInMb": "4096",
                "msDFSR-CachePolicy": "0",
                "msDFSR-MaxAgeInCacheInMin": "0",
                "msDFSR-MinDurationCacheInMin": "0",
                "msDFSR-Options": "0", **attrs})
            if attrs and not created:
                self._set_path(dn, attrs)

    def _set_path(self, dn, attrs):
        """Moving an existing folder is more than a changed attribute."""
        current = self.directory.search(dn, "base", "(objectClass=*)",
                                        list(attrs))[0]
        root = current.text("msDFSR-RootPath")
        if root and root.lower() != attrs["msDFSR-RootPath"].lower():
            raise DirectoryError("%s already uses %s" % (dn, root))
        for name, value in attrs.items():
            if current.text(name) is None:
                self.directory.replace(dn, name, value)
                self.log("set %s of %s" % (name, dn))

    def set_primary(self, group_name, host, folder=None):
        """The files of this member start the replication, as with PrimaryMember
        of Set-DfsrMembership. It only matters before the first complete copy."""
        computer = adconfig.find_computer(self.directory, host).dn.lower()
        for name, member, s in self._settings(group_name, host, folder):
            try:
                options = int(s.text("msDFSR-Options", "0"))
            except ValueError:
                continue
            wanted = options & ~1 | (member.lower() == computer)
            if wanted != options:
                self.directory.replace(s.dn, "msDFSR-Options", str(wanted))
                self.log("%s: %s is %sprimary" % (
                    name, member, "" if wanted & 1 else "not "))

    def set_read_only(self, group_name, host, folder=None, read_only=True):
        """A read-only member only receives, as with ReadOnly of
        Set-DfsrMembership. What nobody has received from it yet is reverted,
        also when it becomes writable again."""
        computer = adconfig.find_computer(self.directory, host).dn.lower()
        for name, member, s in self._settings(group_name, host, folder):
            if (member.lower() != computer or read_only
                    == (s.text("msDFSR-ReadOnly", "").upper() == "TRUE")):
                continue
            self.directory.replace(s.dn, "msDFSR-ReadOnly",
                                   "TRUE" if read_only else "FALSE")
            self.log("%s: %s is %s" % (
                name, member, "read-only" if read_only else "writable"))

    def _settings(self, group_name, host, folder):
        """[(folder, DN of the computer, subscription)] of all members; host
        has to be one of them."""
        group = self.group(group_name)
        self._member(group, host)
        folders = {adconfig.guid(f): f.text("name") for f in self.folders(group)
                   if folder is None or f.text("name").lower() == folder.lower()}
        if not folders:
            raise adconfig.NotConfigured("no replicated folder named %s" % folder)
        found = []
        for member in self.members(group):
            for s in self._subscriptions(member):
                with contextlib.suppress(ValueError):
                    guid = uuid.UUID(bytes_le=s.raw("msDFSR-ContentSetGuid") or b"")
                    if guid in folders:
                        found.append((folders[guid], member.text(
                            "msDFSR-ComputerReference", "(no computer)"), s))
        return found

    def _subscriptions(self, member):
        return [s for above in self._subscribers(member)
                for s in self.directory.search(
                    above.dn, "one", "(objectClass=msDFSR-Subscription)",
                    ["msDFSR-ContentSetGuid", "msDFSR-Options",
                     "msDFSR-ReadOnly", "msDFSR-Enabled", "msDFSR-RootPath",
                     "msDFSR-StagingSizeInMb", "msDFSR-ConflictSizeInMb"])]

    def connect(self, group_name, hosts=()):
        """Connect members in both directions; all of them without hosts."""
        group = self.group(group_name)
        members = {m.dn: m for m in
                   ([self._member(group, h) for h in hosts] or self.members(group))}
        if len(members) < 2:
            raise adconfig.NotConfigured("a connection needs two members")
        for receiver in members:
            for sender in members:
                if receiver != sender:
                    self._connect(receiver, sender)

    def _connect(self, receiver, sender):
        found = adconfig.connections(self.directory, receiver, sender)
        if any(c.enabled for c in found):
            return
        if found:
            dn = found[0].dn
            self.directory.replace(dn, "msDFSR-Enabled", "TRUE")
            self.log("enabled %s" % dn)
            return
        self._ensure(self.directory.child(receiver, str(uuid.uuid4())),
                     "msDFSR-Connection", {
                         "fromServer": sender,
                         "msDFSR-Enabled": "TRUE",
                         "msDFSR-Options": "1",
                         "msDFSR-RdcEnabled": "TRUE",
                         "msDFSR-RdcMinFileSizeInKb": "64"})

    def set_connection(self, group_name, receiver, sender, enabled):
        """Switch one direction on or off. Both servers keep their files."""
        found = self._existing_connection(group_name, receiver, sender)
        for connection in found:
            if connection.enabled != enabled:
                self.directory.replace(connection.dn, "msDFSR-Enabled",
                                       "TRUE" if enabled else "FALSE")
                self.log("%s %s" % ("enabled" if enabled else "disabled",
                                    connection.dn))

    def disconnect(self, group_name, receiver, sender):
        """Remove one direction of a connection."""
        for connection in self._existing_connection(group_name, receiver, sender):
            self._delete(connection.dn)

    def _existing_connection(self, group_name, receiver, sender):
        group = self.group(group_name)
        found = adconfig.connections(
            self.directory, self._member(group, receiver).dn,
            self._member(group, sender).dn)
        if not found:
            raise adconfig.NotConfigured("%s does not receive from %s"
                                         % (receiver, sender))
        return found

    def set_enabled(self, group_name, host, folder=None, enabled=True):
        """Let a member take part in a replicated folder, or not."""
        computer = adconfig.find_computer(self.directory, host).dn.lower()
        for name, member, s in self._settings(group_name, host, folder):
            if (member.lower() != computer or enabled
                    == (s.text("msDFSR-Enabled", "").upper() == "TRUE")):
                continue
            self.directory.replace(s.dn, "msDFSR-Enabled",
                                   "TRUE" if enabled else "FALSE")
            self.log("%s: %s is %s" % (
                name, member, "enabled" if enabled else "disabled"))

    def remove_folder(self, group_name, folder):
        """Stop replicating a folder on all members. Files are not touched."""
        group = self.group(group_name)
        found = [f for f in self.folders(group)
                 if f.text("name").lower() == folder.lower()]
        if not found:
            raise adconfig.NotConfigured("no replicated folder named %s" % folder)
        for member in self.members(group):
            for s in self._subscriptions(member):
                if s.raw("msDFSR-ContentSetGuid") == adconfig.guid(found[0]).bytes_le:
                    self._delete(s.dn)
        self._delete(found[0].dn)

    def init_sysvol(self):
        """Let all Samba domain controllers of the domain replicate SYSVOL.

        Windows domain controllers create their own objects. There are no
        connections to create: those of the AD replication are used.
        """
        child = self.directory.child
        group = adconfig.find_group(self.directory, adconfig.SYSVOL_GROUP)
        if not adconfig.is_sysvol(group):
            raise DirectoryError("%s is an ordinary group" % group.dn)
        self._ensure(self._content(group), "msDFSR-Content")
        self._ensure(self._topology(group), "msDFSR-Topology")
        self._ensure(child(self._content(group), adconfig.SYSVOL_FOLDER),
                     "msDFSR-ContentSet", {
                         "msDFSR-FileFilter": SYSVOL_FILTER,
                         "msDFSR-DirectoryFilter": SYSVOL_FILTER})
        for computer, settings in self._domain_controllers():
            name = computer.text("name")
            # A joined Samba server leaves the attribute empty.
            if computer.text("operatingSystem", "").startswith("Windows"):
                self.log("skipped %s: Windows creates its objects itself" % name)
                continue
            dn = child(self._topology(group), name)
            self._ensure(dn, "msDFSR-Member", {
                "msDFSR-ComputerReference": computer.dn,
                "serverReference": settings})
            local = child(computer.dn, "DFSR-LocalSettings")
            self._ensure(local, "msDFSR-LocalSettings", {
                "nTSecurityDescriptor": self.directory.local_settings_descriptor(
                    computer.raw("objectSid"))})
            subscriber = child(local, adconfig.SYSVOL_GROUP)
            self._ensure(subscriber, "msDFSR-Subscriber", {
                "msDFSR-MemberReference": dn,
                "msDFSR-ReplicationGroupGuid": adconfig.guid(group).bytes_le})
            folder = self.folders(group)[0]
            self._ensure(child(subscriber, "SYSVOL Subscription"),
                         "msDFSR-Subscription", {
                "msDFSR-ContentSetGuid": adconfig.guid(folder).bytes_le,
                "msDFSR-ReplicationGroupGuid": adconfig.guid(group).bytes_le,
                "msDFSR-Enabled": "TRUE",
                "msDFSR-Options": "0"})

    def _domain_controllers(self):
        """[(computer, DN of its NTDS Settings)], writable ones of this domain"""
        found = []
        sites = self.directory.child(
            "CN=Configuration," + self.directory.base_dn, "Sites")
        for settings in self.directory.search(
                sites, "sub", "(objectClass=nTDSDSA)", ["name"]):
            server = settings.dn.split(",", 1)[1]
            for entry in self.directory.search(server, "base", "(objectClass=*)",
                                               ["serverReference"]):
                found += [(computer, settings.dn) for computer in
                          self.directory.search(
                              entry.text("serverReference", ""), "base",
                              "(objectClass=computer)",
                              ["name", "objectSid", "operatingSystem"])
                          if entry.text("serverReference")]
        return found

    def _delete(self, dn):
        self.directory.delete_tree(dn)
        self.log("deleted %s" % dn)

    def _subscribers(self, member):
        return self.directory.search(
            self.directory.base_dn, "sub",
            "(&(objectClass=msDFSR-Subscriber)(msDFSR-MemberReference=%s))"
            % escape_filter(member.dn), ["name"])

    def _remove_member(self, group, member):
        # The connections first: they name the member and would be left over.
        for other in self.members(group):
            for c in adconfig.connections(self.directory, other.dn, member.dn):
                self._delete(c.dn)
        for subscriber in self._subscribers(member):
            self._delete(subscriber.dn)
        self._delete(member.dn)

    def remove_member(self, group_name, host):
        group = self.group(group_name)
        self._remove_member(group, self._member(group, host))

    def remove_group(self, group_name):
        group = self.group(group_name)
        for member in self.members(group):
            self._remove_member(group, member)
        self._delete(group.dn)

    def show(self, group_name=None):
        if group_name:
            groups = [adconfig.find_group(self.directory, group_name)]
        else:
            groups = self._children(adconfig.settings_dn(self.directory),
                                    "msDFSR-ReplicationGroup")
        for group in groups:
            self.log("group %s  %s" % (group.text("name"), adconfig.guid(group)))
            for folder in self.folders(group):
                self.log("  folder %s  %s" % (folder.text("name"),
                                              adconfig.guid(folder)))
                self.log("    not replicated: files %s; directories %s" % (
                    folder.text("msDFSR-FileFilter") or "-",
                    folder.text("msDFSR-DirectoryFilter") or "-"))
            members = self.members(group)
            folders = {adconfig.guid(f): f.text("name")
                       for f in self.folders(group)}
            names = {m.dn: m.text("msDFSR-ComputerReference", "(no computer)")
                     for m in members}
            for member in members:
                self.log("  member %s" % names[member.dn])
                for s in self._subscriptions(member):
                    if s.text("msDFSR-ReadOnly", "").upper() == "TRUE":
                        with contextlib.suppress(ValueError):
                            self.log("    read-only: %s" % folders.get(uuid.UUID(
                                bytes_le=s.raw("msDFSR-ContentSetGuid") or b"")))
                for sender in members:
                    for c in adconfig.connections(self.directory, member.dn,
                                                  sender.dn,
                                                  adconfig.is_sysvol(group)):
                        self.log("    receives from %s%s" % (
                            names[sender.dn], "" if c.enabled else "  (disabled)"))


def folder_path(text):
    folder, separator, path = text.partition("=")
    if not separator:
        raise argparse.ArgumentTypeError("expected FOLDER=PATH")
    return folder, path


def main(argv=None):
    p = argparse.ArgumentParser(prog="dfsr-admin", description=__doc__)
    p.add_argument("--dc", action="append",
                   help="use only this domain controller (FQDN, repeatable) "
                        "instead of the PDC emulator")
    p.add_argument("--ccache", default=os.environ.get("KRB5CCNAME")
                   or "FILE:/tmp/krb5cc_%d" % os.getuid(),
                   help="Kerberos ticket of a domain administrator (kinit)")
    p.add_argument("--smb-conf")
    commands = p.add_subparsers(dest="command", required=True)

    def command(name, text):
        c = commands.add_parser(name, help=text, description=text)
        c.add_argument("group", nargs="?" if name == "show" else None)
        return c

    commands.add_parser("init-sysvol", help="let Samba domain controllers "
                        "replicate SYSVOL", description=Admin.init_sysvol.__doc__)
    command("show", "list groups with folders, members and connections")
    c = command("create-group", "create a replication group")
    c.add_argument("--folder", action="append", default=[],
                   help="also create this replicated folder (repeatable)")
    command("add-folder", "add a replicated folder").add_argument("folder")
    c = command("set-filter", "choose names that are not replicated. Files that "
                "match from now on stay where they are, but every server has its "
                "own from then on")
    c.add_argument("folder")
    c.add_argument("--files", metavar="PATTERNS",
                   help="comma-separated, with * and ?, like '%s'. An empty "
                        "value removes the filter" % FILE_FILTER)
    c.add_argument("--directories", metavar="PATTERNS")
    c = command("add-member", "add a computer to a group")
    c.add_argument("host")
    c.add_argument("--path", action="append", default=[], type=folder_path,
                   metavar="FOLDER=PATH",
                   help="directory, like data=D:\\Data (repeatable). On Linux, "
                        "D:\\ stands for the base directory of dfsr-sync")
    c = command("set-primary", "let the files of one member start the replication")
    c.add_argument("host")
    c.add_argument("--folder", help="default: all folders of the group")
    c = command("set-read-only", "let a member only receive; what nobody has "
                "received from it yet is reverted")
    c.add_argument("host")
    c.add_argument("--folder", help="default: all folders of the group")
    c.add_argument("--off", action="store_true",
                   help="writable again; local changes until then are reverted")
    command("connect", "connect members in both directions").add_argument(
        "host", nargs="*", help="default: all members")
    for name, text, *arguments in (
            ("disconnect", "remove one direction of a connection",
             "receiver", "sender"),
            ("remove-folder", "stop replicating a folder", "folder"),
            ("remove-member", "remove a computer from a group", "host"),
            ("remove-group", "remove a group and its members")):
        c = command(name, text + "; files are not touched")
        for argument in arguments:
            c.add_argument(argument)
        c.add_argument("--yes", action="store_true", required=True,
                       help="confirm the removal")
    args = p.parse_args(argv)

    controllers = DomainControllers(args.dc, writing=True)
    try:
        dc, lp, creds = controllers.login(args.smb_conf, args.ccache)
        admin = Admin(WritableDirectory(dc, lp, creds))
        if args.command == "show":
            admin.show(args.group)
        elif args.command == "init-sysvol":
            admin.init_sysvol()
        elif args.command == "create-group":
            for folder in args.folder:
                check_name(folder)
            admin.create_group(args.group)
            for folder in args.folder:
                admin.add_folder(args.group, folder)
        elif args.command == "add-folder":
            admin.add_folder(args.group, args.folder)
        elif args.command == "set-filter":
            admin.set_filter(args.group, args.folder, args.files,
                             args.directories)
        elif args.command == "add-member":
            admin.add_member(args.group, args.host, dict(args.path))
        elif args.command == "set-primary":
            admin.set_primary(args.group, args.host, args.folder)
        elif args.command == "set-read-only":
            admin.set_read_only(args.group, args.host, args.folder, not args.off)
        elif args.command == "connect":
            admin.connect(args.group, args.host)
        elif args.command == "disconnect":
            admin.disconnect(args.group, args.receiver, args.sender)
        elif args.command == "remove-folder":
            admin.remove_folder(args.group, args.folder)
        elif args.command == "remove-member":
            admin.remove_member(args.group, args.host)
        elif args.command == "remove-group":
            admin.remove_group(args.group)
    except DirectoryError as e:
        print("dfsr-admin: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
