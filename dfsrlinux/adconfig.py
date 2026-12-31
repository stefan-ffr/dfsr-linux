"""DFS-R configuration objects in Active Directory ([MS-FRS2] 2.3)."""

from collections import namedtuple
from uuid import UUID

from .directory import DirectoryError, escape_filter

Folder = namedtuple("Folder", "name guid")
Connection = namedtuple("Connection", "guid enabled dn", defaults=[None])
Partnership = namedtuple(
    "Partnership", "group_name group_guid folders inbound outbound")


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


def connections(directory, receiver_dn, sender_dn):
    """Connection objects sit below the receiving member; fromServer names the
    sender. Sorted the way DFS-R chooses among duplicates (2.3.9)."""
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


def read_partnership(directory, group_name, own_host, partner_host):
    """Everything needed to connect own_host to partner_host as a client."""
    group = find_group(directory, group_name)

    folders = [
        Folder(e.text("name"), guid(e)) for e in directory.search(
            group.dn, "sub", "(objectClass=msDFSR-ContentSet)",
            ["objectGUID", "name"])]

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
        inbound=connections(directory, own_dn, partner_dn),
        outbound=connections(directory, partner_dn, own_dn))
