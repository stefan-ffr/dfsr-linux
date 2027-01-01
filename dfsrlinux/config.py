"""The configuration file of dfsr-sync.

    [global]                        ; everything here is optional
    transfers = 8

    [data]                          ; one section per replicated folder
    group = RG
    folder = data
    path = /srv/dfsr/data
    share = data

    [sysvol]                        ; on a Samba domain controller
    sysvol = yes

With "base directory = /srv/dfsr" in [global], folders can also be set up with
the Windows tools alone: D:\\Data in AD is /srv/dfsr/Data here.
"""

import configparser
import hashlib
import os
import re
import socket
from collections import namedtuple

from . import adconfig, frstrans
from .directory import DirectoryError, load_smb_conf
from .receiver import STAGING

PATH = "/etc/dfsr-linux/dfsr-linux.conf"
STATE_DIRECTORY = "/var/lib/dfsr-linux"
CONFLICT_SIZE = 4096  # MB, the default of Windows

Folder = namedtuple("Folder", "name group folder path share state primary sysvol "
                    "conflict_size")
Settings = namedtuple("Settings", "dc partner host smb_conf keytab port "
                      "endpoint_mapper transfers scan_interval timeout folders "
                      "base", defaults=[None])
GLOBAL = ("dc", "partner", "host", "smb conf", "keytab", "port",
          "endpoint mapper", "transfers", "scan interval", "timeout",
          "base directory")
FOLDER = ("group", "folder", "path", "share", "state", "primary", "sysvol",
          "conflict size")


class ConfigError(DirectoryError):
    pass


def _number(section, name, default, low, high):
    text = section.get(name)
    if text is None:
        return default
    try:
        value = int(text)
    except ValueError:
        value = low - 1
    if not low <= value <= high:
        raise ConfigError("[%s] %s: %r is not a number from %d to %d"
                          % (section.name, name, text, low, high))
    return value


def _flag(section, name, default):
    try:
        return section.getboolean(name, default)
    except ValueError:
        raise ConfigError("[%s] %s: use yes or no" % (section.name, name)) from None


def _known(section, names):
    unknown = sorted(set(section) - set(names))
    if unknown:
        raise ConfigError("[%s] unknown setting: %s"
                          % (section.name, ", ".join(unknown)))


def parse(text, where="configuration"):
    parser = configparser.ConfigParser(
        interpolation=None, default_section="\0", delimiters=("=",),
        comment_prefixes=("#", ";"), inline_comment_prefixes=None)
    try:
        parser.read_string(text, where)
    except configparser.Error as e:
        raise ConfigError(" ".join(str(e).split())) from e
    if not parser.has_section("global"):
        parser.add_section("global")
    general = parser["global"]
    _known(general, GLOBAL)
    smb_conf = general.get("smb conf")
    folders = [_folder(parser[name], smb_conf) for name in parser.sections()
               if name != "global"]
    base = general.get("base directory")
    if base is not None and (not os.path.isabs(base)
                             or os.path.realpath(base) == "/"):
        raise ConfigError("[global] base directory must be an absolute path, "
                          "and not /")
    return settings(
        folders, base=base,
        dc=general.get("dc", "").split() or None,
        partner=general.get("partner", "").split() or None,
        host=general.get("host"), smb_conf=smb_conf,
        keytab=general.get("keytab"),
        port=_number(general, "port", 0, 0, 65535),
        endpoint_mapper=(None if "endpoint mapper" not in general
                         else _flag(general, "endpoint mapper", True)),
        transfers=_number(general, "transfers", 8, 1, 32),
        scan_interval=_number(general, "scan interval", 10, 1, 86400),
        timeout=_number(general, "timeout", 120, 5, 3600))


def read(path=PATH):
    try:
        with open(path, encoding="utf-8") as f:
            return parse(f.read(), path)
    except (OSError, UnicodeDecodeError) as e:
        raise ConfigError("cannot read %s: %s" % (path, e)) from e


def _folder(section, smb_conf):
    _known(section, FOLDER)
    name = section.name
    if not re.fullmatch(r"[\w][\w .-]{0,63}", name):
        raise ConfigError("[%s]: use letters, digits, space, . - _" % name)
    values = {k: section.get(k) for k in ("group", "folder", "path", "share",
                                          "state")}
    values["primary"] = _flag(section, "primary", False)
    values["conflict_size"] = _number(section, "conflict size", CONFLICT_SIZE,
                                      0, 10**9)
    return folder(name, _flag(section, "sysvol", False), smb_conf, **values)


def folder(name, sysvol=False, smb_conf=None, **values):
    """Fill in the defaults of one folder and check that nothing is missing."""
    if sysvol:
        for key, value in _sysvol(smb_conf).items():
            if values.get(key) is None:
                values[key] = value
    values.setdefault("conflict_size", CONFLICT_SIZE)
    values.setdefault("primary", False)
    if values.get("state") is None:
        values["state"] = os.path.join(STATE_DIRECTORY, name + ".db")
    missing = [k for k in ("group", "folder", "path", "share")
               if not values.get(k)]
    if missing:
        raise ConfigError("[%s] missing: %s" % (name, ", ".join(missing)))
    for key in ("path", "state"):
        if not os.path.isabs(values[key]):
            raise ConfigError("[%s] %s must be an absolute path" % (name, key))
    return Folder(name=name, sysvol=sysvol, **values)


def _sysvol(smb_conf):
    """What is the same on every Samba domain controller."""
    lp = load_smb_conf(smb_conf)
    if "sysvol" not in lp.services():
        raise ConfigError("this host has no share named sysvol")
    return {"group": adconfig.SYSVOL_GROUP, "folder": adconfig.SYSVOL_FOLDER,
            # Like on Windows, the root is the directory of the domain.
            "path": os.path.join(lp.get("path", "sysvol"),
                                 lp.get("realm").lower()),
            "share": "sysvol"}


def check_apart(folder, others):
    """Two folders must not have anything in common."""
    def below(path, root):
        return (os.path.realpath(path) + os.sep).startswith(
            os.path.realpath(root) + os.sep)

    if below(folder.state, folder.path):
        raise ConfigError("the state file of [%s] must be outside of it"
                          % folder.name)
    for other in others:
        if os.path.realpath(folder.state) == os.path.realpath(other.state):
            raise ConfigError("[%s] and [%s] have the same state file"
                              % (other.name, folder.name))
        if ((folder.group.lower(), folder.folder.lower())
                == (other.group.lower(), other.folder.lower())):
            raise ConfigError("[%s] and [%s] have the same group and folder"
                              % (other.name, folder.name))
        for inner, outer in ((folder, other), (other, folder)):
            if below(inner.path, outer.path):
                raise ConfigError("[%s] is inside of [%s]"
                                  % (inner.name, outer.name))
            if below(inner.state, outer.path):
                raise ConfigError("the state file of [%s] must be outside of "
                                  "[%s]" % (inner.name, outer.name))


def local_path(base, path):
    """Where a path of the Windows tools is on this server: below base.

    Whoever may configure DFS-R in AD must not choose any other directory."""
    drive, parts = path[:3], path[3:].rstrip("\\").split("\\")
    if not re.fullmatch(r"[A-Za-z]:\\", drive) or any(
            not part or part.endswith((".", " ")) or part == STAGING
            or re.search(r'[\x00-\x1f/:*?"<>|]', part) for part in parts):
        raise ConfigError("%r is not a path like D:\\Data" % path)
    base = os.path.realpath(base)
    found = os.path.join(base, *parts)
    if os.path.realpath(found) != found:
        raise ConfigError("%s leads through a link" % found)
    return found


def from_directory(subscription, base, smb_conf=None):
    """The Folder for an entry in AD."""
    # Windows tools cannot set a path for a Samba server, see docs/samba-findings.
    path = local_path(base, subscription.path or "D:\\%s\\%s" % (
        subscription.group, subscription.folder))
    lp = load_smb_conf(smb_conf)
    shares = []
    for share in lp.services():
        root = lp.get("path", share)
        if root and "%" not in root and os.path.isabs(root):
            root = os.path.realpath(root)
            if (path + os.sep).startswith(root.rstrip(os.sep) + os.sep):
                shares.append((len(root), share))
    if not shares:
        raise ConfigError("no share in smb.conf contains %s" % path)
    size = subscription.conflict_size
    # Another path is another copy, which starts from the beginning.
    state = "ad-%s-%s.db" % (subscription.folder_guid,
                             hashlib.sha256(os.fsencode(path)).hexdigest()[:12])
    return Folder(
        name="%s/%s" % (subscription.group, subscription.folder),
        group=subscription.group, folder=subscription.folder, path=path,
        share=max(shares)[1], state=os.path.join(STATE_DIRECTORY, state),
        primary=subscription.primary, sysvol=False,
        conflict_size=CONFLICT_SIZE if size is None else size)


def settings(folders, *, host=None, keytab=None, port=0, endpoint_mapper=None,
             smb_conf=None, **values):
    """Check the folders against each other and fill in global defaults."""
    if not folders and not values.get("base"):
        raise ConfigError("no folder is configured")
    for i, one in enumerate(folders):
        check_apart(one, folders[:i])
    if any(f.sysvol for f in folders):  # so this is a domain controller
        keytab = keytab or load_smb_conf(smb_conf).private_path("secrets.keytab")
        port = port or frstrans.DC_PORT
        if endpoint_mapper is None:
            endpoint_mapper = False  # Samba has one, but it refuses entries
    return Settings(folders=folders, host=host or socket.getfqdn(),
                    keytab=keytab or "/etc/krb5.keytab", port=port,
                    endpoint_mapper=endpoint_mapper is not False,
                    smb_conf=smb_conf, **values)
