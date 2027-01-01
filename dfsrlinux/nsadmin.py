"""Changes to namespaces in AD, for the servers that serve them.

Writes what Windows writes ([MS-DFSNM] 2.3.4), for namespaces in the format of
Windows Server 2008. Those of Windows 2000 can be served, but not managed.
"""

import logging
import re
import uuid
from collections import namedtuple
from datetime import datetime, timezone

from . import namespaces
from .directory import DirectoryError, escape_filter

ACCESS_DENIED, NOT_SUPPORTED, INVALID_PARAMETER = 5, 50, 87
FILE_NOT_FOUND, FILE_EXISTS, ALREADY_EXISTS, NOT_FOUND = 2, 80, 183, 1168
NET_NAME_NOT_FOUND = 2310

FORCE = 0x80000000
ADD_VOLUME, RESTORE_VOLUME = 1, 2
OKAY, OFFLINE, ONLINE = 1, 3, 4
RESYNCHRONIZE, FORCE_SYNC = 0x10, 0x40
STATES = {"state=okay": OKAY, "state=offline": OFFLINE, "state=online": ONLINE}
STATE_NAMES = {OFFLINE: "State=offline", ONLINE: "State=online"}
FLAGS = {1: "InsiteReferral=on", 2: "RootScalability=on",
         4: "ReferralSiteCosting=on", 8: "TargetFailback=on", 0x20: "ABDE=on"}
LINK_FLAGS = 1 | 8
ROOT_SCALABILITY = 2

# Who may create and delete below the anchor manages the namespace: domain
# administrators, the servers of the namespace, and whom they delegated it to.
MANAGE = 0x1 | 0x2
AUTHENTICATED_USERS = "S-1-5-11"

ATTRIBUTES = [
    "pKT", "msDFS-TargetListv2", "msDFS-Commentv2", "msDFS-Propertiesv2",
    "msDFS-Ttlv2", "msDFS-LinkPathv2", "msDFS-LinkIdentityGUIDv2",
    "msDFS-NamespaceIdentityGUIDv2", "msDFS-LinkSecurityDescriptorv2"]
DELETED_LINK_TTL = 86400
# Not possible in names, or not in XML
ILLEGAL = re.compile('[/:*?"<>|\x00-\x1f\ud800-\udfff\ufffe\uffff]')



def printable(text):
    """Without line breaks and control characters, for the log and terminals.
    Names and comments can come from anybody who manages some namespace."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(text))


log = logging.getLogger("dfs-management")
Item = namedtuple("Item", "path comment state timeout guid flags descriptor "
                          "targets root entry")


class Refused(Exception):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def split_path(path):
    """(server or domain, share or namespace, rest) of \\\\one\\two\\rest"""
    text = path or ""
    while text.startswith("\\") and len(path) - len(text) < 2:
        text = text[1:]  # the tools also send one of them, or none
    parts = text.split("\\")
    if (len(parts) < 2 or not all(parts) or text != text.strip()
            or ILLEGAL.search(text) or {".", ".."} & set(parts)):
        raise Refused(INVALID_PARAMETER, "unexpected path %r" % path)
    return parts[0], parts[1], "\\".join(parts[2:])


def _share(path):
    host, share, rest = split_path(path)
    if rest:
        raise Refused(INVALID_PARAMETER, "unexpected path %r" % path)
    return host, share


def _now():
    return datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S.0Z")


def _stamp():
    return {"msDFS-LastModifiedv2": _now(),
            "msDFS-GenerationGUIDv2": uuid.uuid4().bytes_le}


def may_manage(descriptor, sids):
    """Does the security descriptor of the anchor allow it?

    The groups below S-1-5-32 are those of this computer, in AD those of the
    domain controllers: an administrator here is not one there.
    """
    from samba import NTSTATUSError
    from samba.dcerpc import security
    from samba.ndr import ndr_unpack
    from samba.security import access_check

    token = security.token()
    usable = [security.dom_sid(s) for s in sorted(sids)
              if not s.startswith("S-1-5-32-")]
    token.num_sids = len(usable)  # not len(token.sids), which follows it
    token.sids = usable
    try:
        access_check(ndr_unpack(security.descriptor, descriptor), token, MANAGE)
    except NTSTATUSError:
        return False
    return True


class Management:
    """What this host does with the namespaces in AD for one caller."""

    def __init__(self, directory, realm, names, shares, sids):
        """names: of this host. shares: those with msdfs root = yes."""
        self.directory = directory
        self._realm = realm.lower()
        self._domains = {self._realm, self._realm.split(".")[0]}
        self._names = {n.lower() for n in names}
        self._shares = {s.lower() for s in shares}
        self._sids = sids
        self.notify = []  # (root, host) of the servers to tell about a change

    # --- finding ---------------------------------------------------------

    def _authorize(self, name):
        found = self.directory.search(
            namespaces.container(self.directory), "one",
            "(&(objectClass=msDFS-NamespaceAnchor)(name=%s))"
            % escape_filter(name), ["nTSecurityDescriptor"])
        if len(found) != 1:
            return None
        descriptor = found[0].raw("nTSecurityDescriptor")
        if descriptor is None:
            raise DirectoryError("cannot read the permissions of %s" % name)
        if not may_manage(descriptor, self._sids):
            raise Refused(ACCESS_DENIED, "no permission for %s" % name)
        return found[0]

    def _find(self, name):
        found = namespaces.find_entries(self.directory, name, ATTRIBUTES)
        if len(found) > 1:
            raise DirectoryError("%d namespaces %s" % (len(found), name))
        if not found:
            return None
        if found[0].raw("msDFS-TargetListv2") is None:
            raise Refused(NOT_SUPPORTED,
                          "%s has the format of Windows 2000" % name)
        return self._item("\\\\%s\\%s" % (self._realm, found[0].text("name")),
                          found[0], True)

    def _item(self, path, entry, root):
        properties = {v.decode("utf-8").lower()
                      for v in entry.values("msDFS-Propertiesv2")}
        guid = entry.raw("msDFS-NamespaceIdentityGUIDv2" if root
                         else "msDFS-LinkIdentityGUIDv2")
        return Item(
            path, entry.text("msDFS-Commentv2", "") or "",
            next((STATES[p] for p in properties if p in STATES), OKAY),
            int(entry.text("msDFS-Ttlv2", "300")) & 0xffffffff,
            uuid.UUID(bytes_le=guid or bytes(16)),
            sum(f for f, text in FLAGS.items() if text.lower() in properties),
            b"" if root else entry.raw("msDFS-LinkSecurityDescriptorv2") or b"",
            namespaces.parse_target_xml(entry.raw("msDFS-TargetListv2")),
            root, entry)

    def _links(self, root):
        links = [self._item(
            root.path + "\\" + e.text("msDFS-LinkPathv2", "").strip("/")
            .replace("/", "\\"), e, False)
            for e in self.directory.search(
                root.entry.dn, "one", "(objectClass=msDFS-Linkv2)", ATTRIBUTES)]
        return sorted(links, key=lambda link: link.path.lower())

    def _open(self, path):
        """(root, link or None, link path below it) served by this host"""
        host, name, rest = split_path(path)
        if host.lower() not in self._domains | self._names:
            raise Refused(NOT_FOUND, "%s is another domain" % host)
        root = self._find(name)
        if not root or not self._serves(name, root.targets):
            raise Refused(NOT_FOUND, "%s is not served here" % name)
        link = None
        if rest:
            wanted = (root.path + "\\" + rest).lower()
            link = next((i for i in self._links(root)
                         if i.path.lower() == wanted), None)
        return root, link, rest

    def _existing(self, path):
        root, link, rest = self._open(path)
        if rest and not link:
            raise Refused(NOT_FOUND, "no link %s" % path)
        return root, link or root

    def _for_change(self, path):
        opened = self._open(path)
        if not self._authorize(split_path(path)[1]):
            raise Refused(NOT_FOUND, "no anchor for %s" % path)
        return opened

    def _serves(self, name, targets):
        """In the share of the same name, as in dfsnd.find_maps"""
        return name.lower() in self._shares and any(
            host.lower() in self._names and share.lower() == name.lower()
            for host, share in (_share(t.path) for t in targets))

    def _same(self, one, other):
        """The same target? This host has a long and a short name."""
        (host, *share), (host2, *share2) = split_path(one), split_path(other)
        hosts = {host.lower(), host2.lower()}
        return ((len(hosts) == 1 or hosts <= self._names)
                and [s.lower() for s in share] == [s.lower() for s in share2])

    def _tell_others(self, root):
        if not root.flags & ROOT_SCALABILITY:
            self.notify += [(root.path, _share(t.path)[0]) for t in root.targets
                            if _share(t.path)[0].lower() not in self._names]

    # --- reading ---------------------------------------------------------

    def _reader(self):
        if AUTHENTICATED_USERS not in self._sids:
            raise Refused(ACCESS_DENIED, "anonymous")

    def get(self, path):
        self._reader()
        return self._existing(path)[1]

    def enumerate(self, path):
        """The namespace and all its links"""
        self._reader()
        root = self._existing(path)[0]
        return [root] + self._links(root)

    def roots(self):
        """\\domain\\namespace of everything this host serves"""
        self._reader()
        found = []
        for name in namespaces.list_namespaces(self.directory):
            try:
                root = namespaces.read_namespace(self.directory, name, False)
            except DirectoryError as e:
                log.error("cannot tell who serves %s: %s", name, e)
                continue
            if self._serves(root.name, root.targets):
                found.append("\\%s\\%s" % (self._realm, root.name))
        return found

    # --- servers of a namespace ------------------------------------------

    def add_root_target(self, path, target, version, comment, new, flags):
        domain, name = _share(path)
        host, share = _share(target)
        if domain.lower() not in self._domains:
            raise Refused(NOT_SUPPORTED, "only namespaces of the own domain")
        if host.lower() not in self._names:
            raise Refused(INVALID_PARAMETER, "%s is not this server" % host)
        if flags:
            raise Refused(INVALID_PARAMETER, "unexpected flags")
        if share.lower() != name.lower():
            raise Refused(INVALID_PARAMETER,
                          "the share must be called %s as well" % name)
        if version not in (0, 2) or new and version != 2:
            raise Refused(NOT_SUPPORTED, "version %d" % version)
        root = self._find(name)
        anchor = self._authorize(name)
        if not anchor or not new and not root:
            raise Refused(NOT_FOUND, "no namespace %s" % name)
        if share.lower() not in self._shares:
            raise Refused(NET_NAME_NOT_FOUND,
                          "no share %s with msdfs root = yes" % share)
        own = namespaces.Target(target, True, "siteCostNormal", 0)
        if new:
            if root:
                raise Refused(ALREADY_EXISTS, "%s exists" % name)
            self.directory.add(
                self.directory.child(anchor.dn, name), "msDFS-Namespacev2",
                {"msDFS-SchemaMajorVersion": "2",
                 "msDFS-SchemaMinorVersion": "0",
                 "msDFS-NamespaceIdentityGUIDv2": uuid.uuid4().bytes_le,
                 **self._new([own], comment)})
            return
        if any(self._same(t.path, target) for t in root.targets):
            raise Refused(ALREADY_EXISTS, "already a target of %s" % name)
        self._set_targets(root, root.targets + [own])
        self._tell_others(root)

    def remove_root_target(self, path, target, flags):
        domain, name = _share(path)
        host, _ = _share(target)
        if domain.lower() not in self._domains:
            raise Refused(NOT_SUPPORTED, "only namespaces of the own domain")
        # With FORCE, any server removes one that no longer exists.
        if flags & ~FORCE or not flags and host.lower() not in self._names:
            raise Refused(INVALID_PARAMETER, "%s is not this server" % host)
        root = self._find(name)
        if not root or not self._authorize(name):
            raise Refused(NOT_FOUND, "no namespace %s" % name)
        left = [t for t in root.targets if not self._same(t.path, target)]
        if len(left) == len(root.targets):
            raise Refused(NOT_FOUND, "not a target of %s" % name)
        if left:
            self._set_targets(root, left)
        else:  # without a server there is no namespace
            self.directory.delete_tree(root.entry.dn)
        self._tell_others(root._replace(targets=left))

    # --- links -----------------------------------------------------------

    def add(self, path, server, share, comment, flags):
        if flags & ~(ADD_VOLUME | RESTORE_VOLUME):
            raise Refused(INVALID_PARAMETER, "unexpected flags")
        target = "\\\\%s\\%s" % (server, (share or "").strip("\\"))
        split_path(target)
        root, link, rest = self._for_change(path)
        if not rest:
            raise Refused(INVALID_PARAMETER, "%s is no link" % path)
        interlink = server.lower() in self._domains
        new = namespaces.Target(target, True, "siteCostNormal", 0)
        if not link:
            self._check_free(root, rest)
            guid = uuid.uuid4()
            attrs = self._new([new], comment)
            if interlink:
                attrs["msDFS-Propertiesv2"] = ["State=okay", "Interlink=on"]
            self.directory.add(
                self.directory.child(root.entry.dn, "link-%s" % guid),
                "msDFS-Linkv2",
                {"msDFS-LinkPathv2": "/" + rest.replace("\\", "/"),
                 "msDFS-LinkIdentityGUIDv2": guid.bytes_le,
                 "msDFS-NamespaceIdentityGUIDv2": root.guid.bytes_le, **attrs})
        elif flags & ADD_VOLUME or any(
                self._same(t.path, target) for t in link.targets):
            raise Refused(FILE_EXISTS, "%s exists" % path)
        elif interlink or b"interlink=on" in {
                v.lower() for v in link.entry.values("msDFS-Propertiesv2")}:
            raise Refused(INVALID_PARAMETER,
                          "a link to a namespace has only one target")
        else:
            self._set_targets(link, link.targets + [new])
        self._tell_others(root)

    def _check_free(self, root, rest, moving=()):
        """No link may be inside another one."""
        new = (root.path + "\\" + rest).lower() + "\\"
        for link in self._links(root):
            old = link.path.lower() + "\\"
            if link.entry.dn not in moving and (
                    old.startswith(new) or new.startswith(old)):
                raise Refused(FILE_EXISTS, "%s is in the way" % link.path)

    def remove(self, path, server, share):
        if bool(server) != bool(share):
            raise Refused(INVALID_PARAMETER, "server or share is missing")
        root, link, _ = self._for_change(path)
        if not link:
            raise Refused(NOT_FOUND, "no link %s" % path)
        left = []
        if server:
            left = self._without(link, server, share)
        if left:
            self._set_targets(link, left)
        else:
            self._delete(root, link)
        self._tell_others(root)

    def _without(self, item, server, share):
        target = "\\\\%s\\%s" % (server, share.strip("\\"))
        left = [t for t in item.targets if not self._same(t.path, target)]
        if len(left) == len(item.targets):
            raise Refused(FILE_NOT_FOUND, "%s is no target" % target)
        return left

    def _delete(self, root, link):
        """Leaves a note for the other servers, which AD removes by itself.

        Servers may delete links, but not whole trees below the namespace.
        """
        attrs = {"msDFS-LinkPathv2": link.entry.text("msDFS-LinkPathv2"),
                 "msDFS-LinkIdentityGUIDv2": link.guid.bytes_le,
                 "msDFS-NamespaceIdentityGUIDv2": root.guid.bytes_le,
                 "msDFS-LastModifiedv2": _now(),
                 "entryTTL": str(DELETED_LINK_TTL)}
        if link.comment:
            attrs["msDFS-Commentv2"] = link.comment
        note = self.directory.child(root.entry.dn, "deletedlink-%s" % link.guid)
        try:
            self.directory.add(
                note, ["top", "dynamicObject", "msDFS-DeletedLinkv2"], attrs)
        except DirectoryError as e:
            log.info("no note about the deleted link: %s", e)
            note = None
        try:
            self.directory.delete(link.entry.dn)
        except DirectoryError:
            if note:
                self.directory.delete(note)
            raise

    def move(self, path, new_path, flags):
        if flags & ~1:
            raise Refused(INVALID_PARAMETER, "unexpected flags")
        root, _, rest = self._for_change(path)
        host, name, new_rest = split_path(new_path)
        if (not rest or not new_rest or "\\" + name.lower()
                != root.path[root.path.rindex("\\"):].lower()
                or host.lower() not in self._domains | self._names):
            raise Refused(INVALID_PARAMETER, "not within one namespace")
        old = (root.path + "\\" + rest).lower()
        links = self._links(root)
        moving = {link.entry.dn: new_rest + link.path[len(old):]
                  for link in links
                  if (link.path.lower() + "\\").startswith(old + "\\")}
        if not moving:
            raise Refused(NOT_FOUND, "no link %s" % path)
        replaced = []
        for target in moving.values():
            there = (root.path + "\\" + target).lower()
            replaced += [link for link in links if flags and
                         link.path.lower() == there
                         and link.entry.dn not in moving]
            self._check_free(root, target,
                             set(moving) | {r.entry.dn for r in replaced})
        for link in replaced:
            self._delete(root, link)
        for dn, target in moving.items():
            self.directory.change(dn, {
                "msDFS-LinkPathv2": "/" + target.replace("\\", "/"), **_stamp()})
        self._tell_others(root)

    # --- settings --------------------------------------------------------

    def set(self, path, server, share, settings):
        """settings: comment, state, timeout, flags=(mask, flags), descriptor
        of a namespace or link, or state, priority=(class, rank) of a target"""
        if bool(server) != bool(share):
            raise Refused(INVALID_PARAMETER, "server or share is missing")
        root, link, rest = self._for_change(path)
        item = link if rest else root
        if not item:
            raise Refused(NOT_FOUND, "no link %s" % path)
        if settings.get("state") in (RESYNCHRONIZE, FORCE_SYNC) and not rest:
            return  # the caller reads AD again after every call
        if server and "timeout" not in settings:
            self._set_target(item, server, share, settings)
        else:
            self._set_item(item, settings)
        self._tell_others(root)

    def _set_target(self, item, server, share, settings):
        if set(settings) - {"state", "priority"}:
            raise Refused(INVALID_PARAMETER, "not a setting of a target")
        left = self._without(item, server, share)
        targets = []
        for target in item.targets:
            if target not in left:
                if "state" in settings:
                    if settings["state"] not in (1, 2):
                        raise Refused(INVALID_PARAMETER, "unknown state")
                    target = target._replace(online=settings["state"] == 2)
                if "priority" in settings:
                    code, rank = settings["priority"]
                    if code not in namespaces.PRIORITY_CODES or rank > 31:
                        raise Refused(INVALID_PARAMETER, "unknown priority")
                    target = target._replace(
                        priority_class=namespaces.PRIORITY_CODES[code],
                        rank=rank)
            targets.append(target)
        self._set_targets(item, targets)

    def _set_item(self, item, settings):
        if "priority" in settings:
            raise Refused(INVALID_PARAMETER, "only targets have a priority")
        changes = {}
        if "comment" in settings:
            changes["msDFS-Commentv2"] = settings["comment"] or []
        if "timeout" in settings:
            # The attribute is signed, its meaning is not.
            value = settings["timeout"]
            changes["msDFS-Ttlv2"] = str(value - (1 << 32) * (value >> 31))
        if settings.get("descriptor") is not None:
            if item.root:
                raise Refused(NOT_SUPPORTED, "only links have a descriptor")
            changes["msDFS-LinkSecurityDescriptorv2"] = (
                _check_descriptor(settings["descriptor"]) or [])
        properties = [v.decode("utf-8")
                      for v in item.entry.values("msDFS-Propertiesv2")]
        before = list(properties)
        state = settings.get("state", 0)
        if state and not (item.root and state == OKAY):
            if item.root or state not in STATE_NAMES:
                raise Refused(INVALID_PARAMETER, "unknown state %d" % state)
            properties = [STATE_NAMES[state]] + [
                p for p in properties if p.lower() not in STATES]
        mask, flags = settings.get("flags", (0, 0))
        if mask & ~sum(FLAGS) or not item.root and mask & ~LINK_FLAGS:
            raise Refused(NOT_SUPPORTED if item.root else INVALID_PARAMETER,
                          "flags %#x" % mask)
        for flag, text in FLAGS.items():
            if flag & mask:
                properties = [p for p in properties
                              if p.lower() != text.lower()]
                if flag & flags:
                    properties.append(text)
        if properties != before:
            changes["msDFS-Propertiesv2"] = properties
        self.directory.change(item.entry.dn, {**changes, **_stamp()})

    # --- writing ---------------------------------------------------------

    def _new(self, targets, comment):
        attrs = {"msDFS-Ttlv2": "300", "msDFS-Propertiesv2": "State=okay",
                 "msDFS-TargetListv2": namespaces.build_target_xml(targets),
                 **_stamp()}
        if comment:
            attrs["msDFS-Commentv2"] = comment
        return attrs

    def _set_targets(self, item, targets):
        # Fails if another server has changed the list in the meantime.
        self.directory.exchange(
            item.entry.dn, "msDFS-TargetListv2",
            item.entry.raw("msDFS-TargetListv2"),
            namespaces.build_target_xml(targets), _stamp())


def _check_descriptor(data):
    from samba.dcerpc import security
    from samba.ndr import ndr_unpack

    if not data:
        return b""
    try:
        descriptor = ndr_unpack(security.descriptor, data)
    except RuntimeError as e:
        raise Refused(INVALID_PARAMETER, "no security descriptor") from e
    if descriptor.owner_sid or descriptor.group_sid or descriptor.sacl:
        raise Refused(INVALID_PARAMETER, "only a DACL is allowed")
    return data
