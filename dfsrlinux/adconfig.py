"""DFS-R configuration objects in Active Directory ([MS-FRS2] 2.3)."""

import logging
from collections import namedtuple
from uuid import UUID

from .directory import DirectoryError, escape_filter

log = logging.getLogger("dfsr-config")

SYSVOL_GROUP = "Domain System Volume"  # these names are the same everywhere
SYSVOL_FOLDER = "SYSVOL Share"

# files, directories: patterns of names that are not replicated
Folder = namedtuple("Folder", "name guid files directories", defaults=["", ""])
Connection = namedtuple("Connection", "guid enabled dn", defaults=[None])
Partnership = namedtuple(
    "Partnership", "group_name group_guid folders inbound outbound")

Subscription = namedtuple("Subscription", "group folder folder_guid path enabled "
                          "read_only primary conflict_size")


class NotConfigured(DirectoryError):
    """The directory answered, and the answer is no."""


def guid(entry):
    value = entry.raw("objectGUID")
    if value is None or len(value) != 16:
        raise DirectoryError("%s has no usable objectGUID" % entry.dn)
    return UUID(bytes_le=value)


def find_computer(directory, host):
    short = host.split(".")[0]
    found = directory.search(
        directory.base_dn, "sub",
        "(&(objectClass=computer)(sAMAccountName=%s$))" % escape_filter(short),
        ["sAMAccountName"])
    if len(found) != 1:
        raise NotConfigured("computer account %s$: %d matches"
                            % (short, len(found)))
    return found[0]


def _computer_dn(directory, host):
    return find_computer(directory, host).dn


def account(directory, host):
    """The account name a computer uses in its own domain, like FS1$."""
    return find_computer(directory, host).text("sAMAccountName")


def is_sysvol(group):
    return group.text("msDFSR-ReplicationGroupType") == "1"


def _replication_connections(directory, receiver_dn, sender_dn):
    """SYSVOL follows the topology of the AD replication: the connections are
    those below the NTDS Settings of the domain controllers (2.3.12)."""
    ends = []
    for dn in (receiver_dn, sender_dn):
        entry = directory.search(dn, "base", "(objectClass=*)",
                                 ["serverReference"])[0]
        ends.append(entry.text("serverReference"))
    if not all(ends):
        return []
    found = []
    for e in directory.search(ends[0], "one", "(objectClass=nTDSConnection)",
                              ["objectGUID", "fromServer", "enabledConnection"]):
        if e.text("fromServer", "").lower() == ends[1].lower():
            enabled = e.text("enabledConnection", "TRUE").upper() != "FALSE"
            found.append(Connection(guid(e), enabled, e.dn))
    return sorted(found, key=lambda c: str(c.guid))


def connections(directory, receiver_dn, sender_dn, sysvol=False):
    """Connection objects sit below the receiving member; fromServer names the
    sender. Sorted the way DFS-R chooses among duplicates (2.3.9)."""
    if sysvol:
        return _replication_connections(directory, receiver_dn, sender_dn)
    found = []
    for e in directory.search(receiver_dn, "one",
                              "(objectClass=msDFSR-Connection)",
                              ["objectGUID", "fromServer", "msDFSR-Enabled"]):
        if e.text("fromServer", "").lower() == sender_dn.lower():
            enabled = e.text("msDFSR-Enabled", "TRUE").upper() != "FALSE"
            found.append(Connection(guid(e), enabled, e.dn))
    return sorted(found, key=lambda c: str(c.guid))


def settings_dn(directory):
    return "CN=DFSR-GlobalSettings,CN=System," + directory.base_dn


def find_group(directory, name):
    groups = directory.search(
        settings_dn(directory), "one",
        "(&(objectClass=msDFSR-ReplicationGroup)(name=%s))" % escape_filter(name),
        ["objectGUID", "name", "msDFSR-ReplicationGroupType"])
    if len(groups) != 1:
        raise NotConfigured("replication group %r: %d matches"
                            % (name, len(groups)))
    return groups[0]


def _true(entry, name):
    return entry.text(name, "FALSE").upper() == "TRUE"


def subscriptions(directory, host):
    """The replicated folders this computer takes part in, and how."""
    groups = {guid(e): e for e in directory.search(
        settings_dn(directory), "one", "(objectClass=msDFSR-ReplicationGroup)",
        ["objectGUID", "name"])}
    found = []
    for e in directory.search(
            _computer_dn(directory, host), "sub",
            "(objectClass=msDFSR-Subscription)",
            ["msDFSR-ContentSetGuid", "msDFSR-ReplicationGroupGuid",
             "msDFSR-RootPath", "msDFSR-Enabled", "msDFSR-ReadOnly",
             "msDFSR-Options", "msDFSR-ConflictSizeInMb"]):
        try:
            group_guid, folder_guid = (
                UUID(bytes_le=e.raw(name) or b"") for name in
                ("msDFSR-ReplicationGroupGuid", "msDFSR-ContentSetGuid"))
            options = int(e.text("msDFSR-Options", "0"))
            size = e.text("msDFSR-ConflictSizeInMb")
            size = None if size is None else max(0, int(size))
        except ValueError:
            log.warning("ignored %s: invalid values", e.dn)
            continue
        group = groups.get(group_guid)
        names = [] if group is None else [
            f.text("name") for f in directory.search(
                group.dn, "sub", "(objectClass=msDFSR-ContentSet)",
                ["objectGUID", "name"]) if guid(f) == folder_guid]
        if names:  # otherwise what is left of a deleted folder
            found.append(Subscription(
                group.text("name"), names[0], folder_guid,
                e.text("msDFSR-RootPath"), _true(e, "msDFSR-Enabled"),
                _true(e, "msDFSR-ReadOnly"), bool(options & 1), size))
    return sorted(found, key=lambda s: str(s.folder_guid))


def partner_hosts(directory, group_name, own_host):
    """The names of all other members' computers."""
    group = find_group(directory, group_name)
    own = _computer_dn(directory, own_host).lower()
    hosts = []
    for e in directory.search(group.dn, "sub", "(objectClass=msDFSR-Member)",
                              ["msDFSR-ComputerReference"]):
        computer = e.text("msDFSR-ComputerReference", "")
        if computer and computer.lower() != own:
            found = directory.search(computer, "base", "(objectClass=computer)",
                                     ["dNSHostName"])
            host = found[0].text("dNSHostName") if found else None
            if not host:
                continue
            # A computer can change its own dNSHostName. Everything else is
            # looked up by this name, so it must lead back to the same account.
            try:
                same = _computer_dn(directory, host).lower() == computer.lower()
            except NotConfigured:
                same = False
            if same:
                hosts.append(host)
            else:
                log.warning("ignored member %s: its name %s does not belong to "
                            "this computer", computer, host)
    return sorted(hosts)


def read_partnership(directory, group_name, own_host, partner_host):
    """Everything needed to connect own_host to partner_host as a client."""
    group = find_group(directory, group_name)

    folders = [
        Folder(e.text("name"), guid(e), e.text("msDFSR-FileFilter", ""),
               e.text("msDFSR-DirectoryFilter", "")) for e in directory.search(
            group.dn, "sub", "(objectClass=msDFSR-ContentSet)",
            ["objectGUID", "name", "msDFSR-FileFilter",
             "msDFSR-DirectoryFilter"])]

    members = {}
    for e in directory.search(group.dn, "sub", "(objectClass=msDFSR-Member)",
                              ["msDFSR-ComputerReference"]):
        members[e.text("msDFSR-ComputerReference", "").lower()] = e.dn

    member_dns = []
    for host in (own_host, partner_host):
        dn = members.get(_computer_dn(directory, host).lower())
        if dn is None:
            raise NotConfigured("%s is not a member of group %r"
                                % (host, group_name))
        member_dns.append(dn)
    own_dn, partner_dn = member_dns

    return Partnership(
        group_name=group.text("name"),
        group_guid=guid(group),
        folders=sorted(folders, key=lambda f: f.name.lower()),
        inbound=connections(directory, own_dn, partner_dn, is_sysvol(group)),
        outbound=connections(directory, partner_dn, own_dn, is_sysvol(group)))
