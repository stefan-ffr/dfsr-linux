"""Read-only access to Active Directory through Samba's LDAP client."""

import contextlib
import os
import random
import shutil
import socket
import tempfile
import time
import weakref

PAGE_SIZE = 500
PROOF_LIFETIME = 3600
CONNECT_TIMEOUT = 5  # Samba itself waits two minutes for a dead server


class DirectoryError(Exception):
    pass


def escape_filter(value):
    """RFC 4515 escaping for a value inside a search filter."""
    return "".join("\\%02x" % b if b < 0x20 or b > 0x7e or chr(b) in "\\*()"
                   else chr(b) for b in value.encode("utf-8"))


class Entry:
    def __init__(self, dn, attrs):
        self.dn = dn
        self._attrs = {k.lower(): v for k, v in attrs.items()}

    def values(self, name):
        return self._attrs.get(name.lower(), [])

    def raw(self, name):
        values = self.values(name)
        return values[0] if values else None

    def text(self, name, default=None):
        value = self.raw(name)
        return default if value is None else value.decode("utf-8")


def load_smb_conf(path=None):
    from samba import param

    lp = param.LoadParm()
    if path:
        lp.load(path)
    else:
        lp.load_default()
    return lp


def credentials(smb_conf=None, ccache=None):
    """Return (lp, creds). Kerberos is mandatory, there is no NTLM fallback.

    Default is the machine account of the joined host (needs root to read
    Samba's secrets). With ccache an existing ticket cache is used instead.
    """
    from samba.credentials import (
        Credentials, MUST_USE_KERBEROS, SPECIFIED)

    lp = load_smb_conf(smb_conf)
    creds = Credentials()
    creds.guess(lp)
    if ccache:
        creds.set_named_ccache(ccache, SPECIFIED, lp)
    else:
        creds.set_machine_account(lp)
    creds.set_kerberos_state(MUST_USE_KERBEROS)
    return lp, creds


def _answers(server):
    try:
        socket.create_connection((server, 389), CONNECT_TIMEOUT).close()
        return True
    except OSError:
        return False


def _srv(name):
    """Host names from DNS, the preferred ones first."""
    import dns.exception
    import dns.resolver

    try:
        answer = dns.resolver.resolve(name, "SRV", lifetime=20)
    except dns.resolver.NXDOMAIN:
        return []
    except dns.exception.DNSException as e:
        raise DirectoryError("DNS query for %s: %s" % (name, e)) from e
    records = sorted(answer, key=lambda r: (r.priority, -r.weight * random.random()))
    return [str(r.target).rstrip(".") for r in records]


def _own_site(lp, server):
    """Only a domain controller knows which site this host belongs to."""
    from samba.credentials import Credentials
    from samba.dcerpc import nbt
    from samba.net import Net

    creds = Credentials()
    creds.guess(lp)
    try:
        found = Net(creds, lp).finddc(
            address=server, flags=nbt.NBT_SERVER_LDAP | nbt.NBT_SERVER_DS)
    except RuntimeError:
        return None
    return found.client_site or None


def _prove(server, realm, ccache):
    """Make sure that a name from DNS belongs to a domain controller.

    Any computer may register ldap/<own name>, so authentication alone does not
    tell. The name with the domain as third part is reserved for domain
    controllers, and only for them the KDC issues a ticket. A false KDC cannot:
    it does not know our key.
    """
    import gssapi

    name = "ldap/%s/%s@%s" % (server, realm.lower(), realm.upper())
    try:
        gssapi.SecurityContext(
            name=gssapi.Name(name, gssapi.NameType.kerberos_principal),
            creds=gssapi.Credentials(usage="initiate", store={"ccache": ccache}),
            mech=gssapi.MechType.kerberos, usage="initiate").step()
    except gssapi.exceptions.GSSError as e:
        raise DirectoryError("%s, named by DNS, is not proven to be a domain "
                             "controller: %s" % (server, e)) from e


class DomainControllers:
    """Finds a domain controller that answers, and keeps Kerberos on it.

    Without a fixed list they come from DNS, as Windows does it: those of the
    own site first. The Kerberos libraries would pick any one and may wait
    minutes for it, so a configuration in front of the system's own names the
    chosen one first.
    """

    def __init__(self, fixed=None, writing=False):
        """writing: always use the PDC emulator, as the Windows tools do. What
        was written to another one is not there yet when a command is repeated,
        and both would create the same object."""
        self._fixed = fixed
        self._writing = writing
        self._known = []
        self._proven = {}  # {server: until}
        self._system = os.environ.get("KRB5_CONFIG", "/etc/krb5.conf")
        self._directory = tempfile.mkdtemp(prefix="dfsr-krb5-")
        weakref.finalize(self, shutil.rmtree, self._directory, True)

    def _from_dns(self, lp, realm):
        try:
            if self._writing:
                servers = _srv("_ldap._tcp.pdc._msdcs." + realm)
                if not servers or not _answers(servers[0]):
                    raise DirectoryError(
                        "the PDC emulator of %s does not answer; name another "
                        "domain controller with --dc if it is lost" % realm)
                return servers[:1]
            servers = _srv("_ldap._tcp.dc._msdcs." + realm)
            if not servers:
                raise DirectoryError("no domain controllers of %s in DNS" % realm)
            first = next((s for s in servers if _answers(s)), None)
            site = _own_site(lp, first) if first else None
            if site:
                near = _srv("_ldap._tcp.%s._sites.dc._msdcs.%s" % (site, realm))
                servers = near + [s for s in servers if s not in near]
            self._known = servers
        except DirectoryError:
            if not self._known:
                raise
        return self._known

    def login(self, smb_conf=None, ccache=None):
        """Return (dc, lp, creds). In this order: Samba reads the Kerberos
        configuration when it loads the credentials."""
        lp = load_smb_conf(smb_conf)
        dc = self.choose(lp)
        if not self._fixed and time.monotonic() > self._proven.get(dc, 0):
            # Credentials of its own, because they stay with one ticket cache.
            lp, creds = credentials(smb_conf, ccache)
            with ticket_cache(lp, creds, ccache) as name:
                _prove(dc, lp.get("realm"), name)
            self._proven[dc] = time.monotonic() + PROOF_LIFETIME
        return dc, *credentials(smb_conf, ccache)

    def choose(self, lp):
        realm = lp.get("realm")
        servers = self._fixed or self._from_dns(lp, realm.lower())
        chosen = next((s for s in servers if _answers(s)), None)
        if chosen is None:
            raise DirectoryError("no domain controller answers: "
                                 + ", ".join(servers))
        path = os.path.join(self._directory, "krb5.conf")
        with open(path + ".new", "w") as f:
            f.write("[realms]\n%s = {\n%s}\n" % (realm.upper(), "".join(
                " kdc = %s\n" % s
                for s in [chosen] + [s for s in servers if s != chosen])))
        os.replace(path + ".new", path)
        os.environ["KRB5_CONFIG"] = path + ":" + self._system
        return chosen


@contextlib.contextmanager
def ticket_cache(lp, creds, ccache=None):
    """Yield a ccache name that GSSAPI can use for the same identity.

    Must be entered before creds are used for LDAP: Samba keeps the first
    ticket cache of a credentials object and ignores the name given later.
    """
    if ccache:
        yield ccache
        return
    with tempfile.TemporaryDirectory(prefix="dfsr-") as directory:
        path = os.path.join(directory, "ccache")
        name = "FILE:" + path
        creds.get_named_ccache(lp, name)
        if not os.path.exists(path):
            raise RuntimeError("credentials already have another ticket cache")
        yield name


class Directory:
    """A connection to one domain controller."""

    def __init__(self, server, lp, creds):
        import ldb
        from samba.samdb import SamDB

        self._ldb = ldb
        try:
            self._sam = SamDB(url="ldap://" + server, credentials=creds, lp=lp)
            self.base_dn = str(self._sam.get_default_basedn())
        except ldb.LdbError as e:
            raise DirectoryError("LDAP connection to %s: %s"
                                 % (server, e.args[-1])) from e

    def search(self, base, scope, expression, attrs):
        """Return all matching entries, or [] if the base does not exist."""
        scopes = {"base": self._ldb.SCOPE_BASE,
                  "one": self._ldb.SCOPE_ONELEVEL,
                  "sub": self._ldb.SCOPE_SUBTREE}
        # Without this, a security descriptor is missing for all who may not
        # read its SACL as well. 7: owner, group, DACL.
        controls = (["sd_flags:1:7"] if "nTSecurityDescriptor" in attrs else [])
        entries = []
        cookie = ""
        while True:
            control = "paged_results:1:%d" % PAGE_SIZE
            if cookie:
                control += ":" + cookie
            try:
                result = self._sam.search(
                    base=base, scope=scopes[scope], expression=expression,
                    attrs=attrs, controls=controls + [control])
            except self._ldb.LdbError as e:
                if e.args[0] == self._ldb.ERR_NO_SUCH_OBJECT:
                    return []
                raise DirectoryError("search below %s: %s"
                                     % (base, e.args[-1])) from e
            for msg in result:
                entries.append(Entry(str(msg.dn), {
                    name: [bytes(v) for v in msg[name]]
                    for name in msg.keys() if name != "dn"}))
            # Response format: "paged_results:<critical>[:<base64 cookie>]".
            # Never return a partial list: callers delete what is missing.
            pages = [str(c).split(":") for c in result.controls
                     if str(c).startswith("paged_results:")]
            if len(pages) != 1 or len(pages[0]) not in (2, 3):
                raise DirectoryError("server did not confirm paged results")
            cookie = pages[0][2] if len(pages[0]) == 3 else ""
            if not cookie:
                return entries
