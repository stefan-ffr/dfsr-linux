"""What one person who is logged in to dfsr-web does in Active Directory.

A process of its own, started by web.py: the Kerberos libraries are configured
with environment variables, and nobody can get hold of the ticket of somebody
else. It uses nothing but this ticket, so AD decides what is allowed. Requests
and answers are lines of JSON on stdin and stdout.
"""

import contextlib
import json
import os
import re
import sys
import tempfile
import uuid

from . import adconfig, namespaces, nsadmin
from .admin import Admin, check_name
from .directory import DirectoryError, DomainControllers, escape_filter
from .nscli import Admin as NamespaceAdmin, NamespaceDirectory

COMPUTERS = 500  # that are suggested at most
DENIED = ("the administration of DFS is only open to members of: %s")


class Rejected(Exception):
    """The answer is no. code: what the page shows in its own words."""

    def __init__(self, code, text=""):
        super().__init__(text or code)
        self.code = code


def principal(user, realm):
    """Accept user, DOMAIN\\user and user@realm."""
    name = user.strip().rpartition("\\")[2]
    name, _, other = name.partition("@")
    if other and other.lower() != realm.lower():
        raise Rejected("realm", "only accounts of %s" % realm)
    if not name or re.search(r'[\x00-\x20/"\[\]:;|=,+*?<>\\@]', name):
        raise Rejected("login")
    return name, "%s@%s" % (name, realm.upper())


def get_ticket(name, password, ccache):
    import gssapi

    try:
        found = gssapi.raw.acquire_cred_with_password(
            gssapi.Name(name, gssapi.NameType.kerberos_principal),
            password.encode("utf-8"), usage="initiate",
            mechs=[gssapi.MechType.kerberos])
        gssapi.raw.store_cred_into({b"ccache": ccache.encode()}, found.creds,
                                   usage="initiate", overwrite=True)
    except gssapi.exceptions.GSSError as e:
        raise Rejected("login", str(e)) from e


class Session:
    def __init__(self, controllers, lp, name, ccache, allowed):
        self._controllers, self._ccache = controllers, ccache
        self.realm = lp.get("realm").lower()
        self.connect()
        self.name = self._check(name, allowed)

    def connect(self):
        dc, lp, creds = self._controllers.login(None, self._ccache)
        self.dc = dc
        self.directory = NamespaceDirectory(dc, lp, creds)

    def _check(self, name, allowed):
        """Groups inside of groups count as well."""
        from samba.dcerpc import security
        from samba.ndr import ndr_unpack

        found = self.directory.search(
            self.directory.base_dn, "sub",
            "(&(objectClass=user)(sAMAccountName=%s))" % escape_filter(name),
            ["sAMAccountName", "displayName"])
        if len(found) != 1:
            raise Rejected("login")
        token = self.directory.search(found[0].dn, "base", "(objectClass=*)",
                                      ["tokenGroups"])
        groups = {str(ndr_unpack(security.dom_sid, sid))
                  for sid in token[0].values("tokenGroups")}
        for group in self.directory.search(
                self.directory.base_dn, "sub", "(&(objectClass=group)(|%s))"
                % "".join("(sAMAccountName=%s)" % escape_filter(g)
                          for g in allowed), ["objectSid"]):
            if str(ndr_unpack(security.dom_sid, group.raw("objectSid"))) in groups:
                return found[0].text("sAMAccountName")
        raise Rejected("group", DENIED % ", ".join(allowed))

    # --- answers ---------------------------------------------------------

    def call(self, name, arguments):
        function = COMMANDS.get(name)
        if function is None:
            raise Rejected("request", "unknown command")
        done = []
        try:
            try:
                result = function(self, done.append, **arguments)
            except DirectoryError:
                if name not in READING:
                    raise
                # The domain controller may be gone; there can be another one.
                self.connect()
                result = function(self, done.append, **arguments)
        except TypeError as e:
            raise Rejected("request", str(e)) from e
        return {"result": result, "done": done}

    def groups(self, log):
        """Everything about replication, in one answer."""
        d, admin = self.directory, Admin(self.directory, log)
        names, found = {}, []
        for computer in d.search(d.base_dn, "sub", "(objectClass=computer)",
                                 ["name", "dNSHostName", "operatingSystem"]):
            names[computer.dn.lower()] = {
                "name": computer.text("name"),
                "host": computer.text("dNSHostName", ""),
                "system": computer.text("operatingSystem", "")}
        for entry in d.search(adconfig.settings_dn(d), "one",
                              "(objectClass=msDFSR-ReplicationGroup)",
                              ["objectGUID", "name", "description",
                               "msDFSR-ReplicationGroupType"]):
            group = {"name": entry.text("name"), "sysvol": adconfig.is_sysvol(entry),
                     "description": entry.text("description", ""),
                     "folders": [], "members": [], "connections": []}
            folders = {}
            for folder in admin.folders(entry):
                folders[folder.raw("objectGUID")] = folder.text("name")
                group["folders"].append({
                    "name": folder.text("name"),
                    "files": folder.text("msDFSR-FileFilter", ""),
                    "directories": folder.text("msDFSR-DirectoryFilter", "")})
            members = admin.members(entry)
            computers = {}
            for member in members:
                reference = member.text("msDFSR-ComputerReference", "").lower()
                computer = names.get(reference) or {
                    "name": member.text("name"), "host": "", "system": "",
                    "missing": True}
                computers[member.dn.lower()] = computer["name"]
                group["members"].append({
                    **computer, "folders": [
                        self._membership(s, folders)
                        for s in admin._subscriptions(member)
                        if s.raw("msDFSR-ContentSetGuid") in folders]})
            for receiver in members:
                for sender in members:
                    if receiver is sender:
                        continue
                    group["connections"] += [{
                        "receiver": computers[receiver.dn.lower()],
                        "sender": computers[sender.dn.lower()],
                        "enabled": c.enabled} for c in adconfig.connections(
                            d, receiver.dn, sender.dn, group["sysvol"])]
            group["folders"].sort(key=lambda f: f["name"].lower())
            group["members"].sort(key=lambda m: m["name"].lower())
            group["connections"].sort(key=lambda c: (c["receiver"].lower(),
                                                     c["sender"].lower()))
            found.append(group)
        return sorted(found, key=lambda g: (g["sysvol"], g["name"].lower()))

    @staticmethod
    def _membership(entry, folders):
        def true(name):
            return entry.text(name, "").upper() == "TRUE"

        options = entry.text("msDFSR-Options", "0")
        return {"folder": folders[entry.raw("msDFSR-ContentSetGuid")],
                "path": entry.text("msDFSR-RootPath", ""),
                "enabled": true("msDFSR-Enabled"),
                "readOnly": true("msDFSR-ReadOnly"),
                "primary": options.isdecimal() and bool(int(options) & 1),
                "staging": entry.text("msDFSR-StagingSizeInMb", ""),
                "conflict": entry.text("msDFSR-ConflictSizeInMb", "")}

    def computers(self, log):
        """Servers first; workstations are rarely meant."""
        found = [(e.text("operatingSystem", ""), e.text("name"))
                 for e in self.directory.search(
                     self.directory.base_dn, "sub", "(objectClass=computer)",
                     ["name", "operatingSystem"])]
        found.sort(key=lambda c: (bool(re.match(r"Windows (?!.*Server)", c[0])),
                                  c[1].lower()))
        return [{"name": n, "system": s} for s, n in found[:COMPUTERS]]

    def _namespace_admin(self, log):
        return NamespaceAdmin(self.directory, self.realm, log)

    def namespaces(self, log):
        admin, found = self._namespace_admin(log), []
        for name in namespaces.list_namespaces(self.directory):
            try:
                items = admin._management(name).enumerate(admin._path(name))
            except (DirectoryError, nsadmin.Refused) as e:
                found.append({"name": name, "path": admin._path(name),
                              "problem": nsadmin.printable(e),
                              "old": getattr(e, "status", None)
                              == nsadmin.NOT_SUPPORTED})
                continue
            root, folders = items[0], items[1:]
            found.append({"name": name, **self._item(root), "folders": [
                {"folder": i.path[len(root.path) + 1:], **self._item(i)}
                for i in folders]})
        return sorted(found, key=lambda n: n["name"].lower())

    @staticmethod
    def _item(item):
        return {"path": item.path, "comment": item.comment,
                "online": item.state != nsadmin.OFFLINE, "ttl": item.timeout,
                "targets": [{"path": t.path, "online": t.online,
                             "priority": t.priority_class, "rank": t.rank}
                            for t in namespaces.sorted_targets(item.targets)]}

    def set_target(self, log, name, folder, target, online):
        admin = self._namespace_admin(log)
        host, share, rest = nsadmin.split_path(target)
        admin._management(name).set(
            admin._path(name, folder), host,
            share + ("\\" + rest if rest else ""),
            {"state": 2 if online else 1})

    def set_namespace(self, log, name, folder=None, comment=None, ttl=None,
                      online=None):
        settings = {}
        if comment is not None:
            settings["comment"] = str(comment)
        if ttl is not None:
            if type(ttl) is not int or not 0 <= ttl < 1 << 31:
                raise Rejected("request", "impossible time")
            settings["timeout"] = ttl
        if online is not None:
            settings["state"] = nsadmin.ONLINE if online else nsadmin.OFFLINE
        self._namespace_admin(log).set(name, folder, settings)

    def create_group(self, log, group, folders, members, primary=None):
        """The assistant: everything that a working group needs."""
        admin = Admin(self.directory, log)
        for name in [group, *folders]:
            check_name(name)
        if self.directory.search(
                adconfig.settings_dn(self.directory), "one",
                "(&(objectClass=msDFSR-ReplicationGroup)(name=%s))"
                % escape_filter(group), ["name"]):
            raise Rejected("exists", "%s exists" % group)
        for member in members:  # before anything is written
            adconfig.find_computer(self.directory, member["host"])
        admin.create_group(group)
        for folder in folders:
            admin.add_folder(group, folder)
        for member in members:
            admin.add_member(group, member["host"], {
                k: v for k, v in member.get("paths", {}).items() if v})
        if len(members) > 1:
            admin.connect(group)
        if primary:
            admin.set_primary(group, primary)

    def add_member(self, log, group, host, paths, connect=True):
        admin = Admin(self.directory, log)
        admin.add_member(group, host, {k: v for k, v in paths.items() if v})
        others = [names for names in (
            m.text("msDFSR-ComputerReference", "") for m in
            admin.members(admin.group(group))) if names]
        if connect and len(others) > 1:
            own = adconfig.find_computer(self.directory, host).dn.lower()
            for other in others:
                if other.lower() != own:
                    account = self.directory.search(
                        other, "base", "(objectClass=*)", ["sAMAccountName"])
                    if account:
                        admin.connect(group, [
                            host, account[0].text("sAMAccountName").rstrip("$")])


def _replication(method, *names):
    def call(self, log, **arguments):
        if set(arguments) - set(names):
            raise Rejected("request", "unknown argument")
        getattr(Admin(self.directory, log), method)(**{
            {"group": "group_name"}.get(k, k): v for k, v in arguments.items()})
    return call


def _namespace(method, *names):
    def call(self, log, **arguments):
        if set(arguments) - set(names):
            raise Rejected("request", "unknown argument")
        getattr(self._namespace_admin(log), method)(**arguments)
    return call


COMMANDS = {
    "groups": Session.groups,
    "computers": Session.computers,
    "namespaces": Session.namespaces,
    "create-group": Session.create_group,
    "add-member": Session.add_member,
    "add-folder": _replication("add_folder", "group", "name"),
    "set-filter": _replication("set_filter", "group", "name", "files",
                               "directories"),
    "set-primary": _replication("set_primary", "group", "host", "folder"),
    "set-read-only": _replication("set_read_only", "group", "host", "folder",
                                  "read_only"),
    "set-enabled": _replication("set_enabled", "group", "host", "folder",
                                "enabled"),
    "connect": _replication("connect", "group", "hosts"),
    "set-connection": _replication("set_connection", "group", "receiver",
                                   "sender", "enabled"),
    "disconnect": _replication("disconnect", "group", "receiver", "sender"),
    "remove-folder": _replication("remove_folder", "group", "folder"),
    "remove-member": _replication("remove_member", "group", "host"),
    "remove-group": _replication("remove_group", "group"),
    "create-namespace": _namespace("create", "name", "host", "comment"),
    "add-server": _namespace("add_server", "name", "host"),
    "remove-server": _namespace("remove_server", "name", "host"),
    "remove-namespace": _namespace("remove", "name"),
    "add-namespace-folder": _namespace("add_folder", "name", "folder", "target",
                                       "comment"),
    "remove-namespace-folder": _namespace("remove_folder", "name", "folder",
                                          "target"),
    "move-namespace-folder": _namespace("move_folder", "name", "folder", "new"),
    "set-namespace": Session.set_namespace,
    "set-target": Session.set_target,
}
READING = {"groups", "computers", "namespaces"}


def answer(function, *args):
    try:
        return function(*args)
    except Rejected as e:
        return {"error": e.code, "text": nsadmin.printable(e)}
    except (DirectoryError, nsadmin.Refused) as e:
        return {"error": "directory", "text": nsadmin.printable(e)}
    except Exception as e:  # one bad request must not end the session
        reference = uuid.uuid4().hex[:8]
        print("error %s: %r" % (reference, e), file=sys.stderr, flush=True)
        return {"error": "internal", "text": reference}


def login(request, ccache):
    """This process has no key to prove the KDC with. A false one could let
    somebody in who then sees status.json, but no real server accepts its
    tickets."""
    controllers = DomainControllers(request.get("dc"), writing=True)
    from .directory import load_smb_conf

    lp = load_smb_conf()
    name, full = principal(request["user"], lp.get("realm"))
    controllers.choose(lp)
    get_ticket(full, request["password"], ccache)
    return Session(controllers, lp, name, ccache, request["allowed"])


def main():
    # Samba and Kerberos may print something; stdout belongs to the answers.
    answers = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)

    def send(message):
        answers.write(json.dumps(message) + "\n")
        answers.flush()

    with tempfile.TemporaryDirectory(prefix="session-") as directory:
        session = None

        def first(request):
            nonlocal session
            session = login(request, "FILE:%s/ticket" % directory)
            return {"result": {"user": session.name, "domain": session.realm,
                               "dc": session.dc}}

        send(answer(first, json.loads(sys.stdin.readline())))
        if session is None:
            return 1
        with contextlib.suppress(KeyboardInterrupt):
            for line in sys.stdin:
                request = json.loads(line)
                send(answer(session.call, request["command"],
                            request["arguments"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
