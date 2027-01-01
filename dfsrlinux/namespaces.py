"""Domain-based DFS namespaces in Active Directory ([MS-DFSNM] 2.3).

Two storage formats exist: "Windows 2000" (version 1) keeps the whole namespace
in one pKT blob, "Windows Server 2008" (version 2) uses one object per link and
an XML target list.
"""

import struct
import xml.etree.ElementTree as ET
from collections import namedtuple
from xml.sax.saxutils import escape

from .directory import DirectoryError, escape_filter

Target = namedtuple("Target", "path online priority_class rank")
Link = namedtuple("Link", "path online targets")
Namespace = namedtuple("Namespace", "name version targets links")

XML_NS = "{http://schemas.microsoft.com/dfs/2007/03}"

# [MS-DFSNM] 2.2.2.8, best first. Site costs are not evaluated.
PRIORITY_ORDER = ["globalHigh", "siteCostHigh", "siteCostNormal",
                  "siteCostLow", "globalLow"]
PRIORITY_CODES = {0: "siteCostNormal", 1: "globalHigh", 2: "siteCostHigh",
                  3: "siteCostLow", 4: "globalLow"}

LINK_STATE_OFFLINE = 3
TARGET_STATE_OFFLINE = 1
TYPE_ROOT = 0x80


class FormatError(ValueError):
    """The metadata does not follow the specification."""


def sorted_targets(targets):
    return sorted(targets, key=lambda t: (
        PRIORITY_ORDER.index(t.priority_class), t.rank))


# --- version 2 -------------------------------------------------------------

def parse_target_xml(data):
    """Parse msDFS-TargetListv2 (UTF-8 or UTF-16, with or without BOM)."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16")
    elif data[:2] == b"<\0":
        text = data.decode("utf-16-le")
    else:
        text = data.decode("utf-8-sig")
    text = text.rstrip("\0").lstrip()
    if "<!DOCTYPE" in text:
        raise FormatError("target list contains a DOCTYPE")
    if text.startswith("<?xml"):
        # The declared encoding no longer applies to decoded text.
        text = text[text.index("?>") + 2:]
    try:
        root = ET.fromstring(text)
    except ET.ParseError as e:
        raise FormatError("target list is not valid XML: %s" % e) from e
    if root.tag != XML_NS + "targets":
        raise FormatError("unexpected XML element %s" % root.tag)
    targets = []
    for e in root.findall(XML_NS + "target"):
        priority = e.get("priorityClass", "siteCostNormal")
        if priority not in PRIORITY_ORDER:
            raise FormatError("unknown priority class %r" % priority)
        targets.append(Target((e.text or "").strip(),
                              e.get("state", "online") == "online",
                              priority, int(e.get("priorityRank", "0"))))
    return targets


def build_target_xml(targets):
    """The opposite, as Windows writes it."""
    lines = ['<?xml version="1.0" encoding="utf-16"?>',
             '<targets majorVersion="2" minorVersion="0" targetCount="%d" '
             'totalStringLengthInBytes="%d" xmlns="%s">' % (
                 len(targets),
                 sum(len((t.path + "\0").encode("utf-16-le")) for t in targets),
                 XML_NS.strip("{}"))]
    lines += ['  <target state="%s" priorityClass="%s" priorityRank="%d">%s</target>'
              % ("online" if t.online else "offline", t.priority_class, t.rank,
                 escape(t.path)) for t in targets]
    return "\r\n".join(lines + ["</targets>"]).encode("utf-16")


def _read_v2(directory, entry, with_links):
    links = []
    for e in with_links and directory.search(
            entry.dn, "one", "(objectClass=msDFS-Linkv2)",
            ["msDFS-LinkPathv2", "msDFS-TargetListv2", "msDFS-Propertiesv2"]
            ) or ():
        properties = {v.decode("utf-8").lower()
                      for v in e.values("msDFS-Propertiesv2")}
        links.append(Link(
            e.text("msDFS-LinkPathv2", "").replace("\\", "/").strip("/"),
            "state=offline" not in properties,
            parse_target_xml(e.raw("msDFS-TargetListv2") or b"")))
    return Namespace(entry.text("name"), 2,
                     parse_target_xml(entry.raw("msDFS-TargetListv2") or b""),
                     links)


# --- version 1 -------------------------------------------------------------

class _Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, size):
        end = self.pos + size
        if end > len(self.data):
            raise FormatError("pKT ends early at offset %d" % self.pos)
        part = self.data[self.pos:end]
        self.pos = end
        return part

    def u16(self):
        return struct.unpack("<H", self.take(2))[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def string(self):
        return self.take(self.u16()).decode("utf-16-le")

    def sub(self):
        return _Reader(self.take(self.u32()))


def _parse_pkt_targets(reader):
    targets = []
    for _ in range(reader.u32()):
        entry = reader.sub()
        (stamp,) = struct.unpack("<Q", entry.take(8))
        # Without a real timestamp the low byte is 5 bits rank, 3 bits class.
        rank, code = (stamp & 0x1f, stamp >> 5) if stamp < 0x100 else (0, 0)
        if code not in PRIORITY_CODES:
            raise FormatError("unknown priority class %d" % code)
        state = entry.u32() & 0xf
        entry.u32()  # TargetType
        server, share = entry.string(), entry.string()
        targets.append(Target("\\\\%s\\%s" % (server, share),
                              state != TARGET_STATE_OFFLINE,
                              PRIORITY_CODES[code], rank))
    return targets


def parse_pkt(data):
    """Parse the pKT attribute. Returns (root targets, links)."""
    reader = _Reader(data)
    if reader.u32() != 0:
        raise FormatError("unknown pKT version")
    root_targets, links = None, []
    for _ in range(reader.u32()):
        name = reader.string()
        blob = reader.sub()
        if name.lower() == "\\siteroot":
            continue
        blob.take(16)  # GUID
        prefix = blob.string()
        blob.string()  # short prefix
        kind, state = blob.u32(), blob.u32() & 0xf
        blob.string()  # comment
        blob.take(3 * 8 + 4)  # three timestamps, version
        targets = _parse_pkt_targets(blob.sub())
        if kind & TYPE_ROOT:
            root_targets = targets
            continue
        # \domain\namespace\link...
        parts = prefix.strip("\\").split("\\", 2)
        if len(parts) != 3:
            raise FormatError("link prefix %r has no link part" % prefix)
        links.append(Link(parts[2].replace("\\", "/"),
                          state != LINK_STATE_OFFLINE, targets))
    if root_targets is None:
        raise FormatError("pKT has no root element")
    return root_targets, links


# --- both ------------------------------------------------------------------

def container(directory):
    return "CN=Dfs-Configuration,CN=System," + directory.base_dn


def find_entries(directory, name=None, attrs=()):
    """The entries of all namespaces, or those with this name.

    Only where they belong: version 1 in the container, version 2 in the anchor
    of the same name. Who manages one namespace may create any object below its
    anchor, also one with the name of another namespace.
    """
    base, attrs = container(directory), ["name", *attrs]

    def search(base, object_class, name, attrs):
        match = "(name=%s)" % escape_filter(name) if name else ""
        return directory.search(base, "one", "(&(objectClass=%s)%s)"
                                % (object_class, match), attrs)

    found = search(base, "fTDfs", name, attrs)
    for anchor in search(base, "msDFS-NamespaceAnchor", name, ["name"]):
        found += search(anchor.dn, "msDFS-Namespacev2", anchor.text("name"),
                        attrs)
    return found


def list_namespaces(directory):
    """The names of all namespaces of the domain."""
    return sorted({e.text("name") for e in find_entries(directory)})


def read_root_targets(directory, name):
    """Only the servers, so that a malformed link does not matter."""
    return read_namespace(directory, name, False).targets


def read_namespace(directory, name, with_links=True):
    """Read one namespace. Raises if it is missing or malformed."""
    found = find_entries(directory, name, ["pKT", "msDFS-TargetListv2"])
    if len(found) != 1:
        raise DirectoryError("namespace %r: %d matches" % (name, len(found)))
    entry = found[0]
    try:
        if entry.raw("pKT") is None:
            return _read_v2(directory, entry, with_links)
        targets, links = parse_pkt(entry.raw("pKT"))
    except (FormatError, UnicodeDecodeError, ValueError) as e:
        raise DirectoryError("namespace %s: %s" % (name, e)) from e
    return Namespace(entry.text("name"), 1, targets, links)
