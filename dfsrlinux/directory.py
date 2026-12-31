"""Read-only access to Active Directory through Samba's LDAP client."""

import contextlib
import os
import tempfile

PAGE_SIZE = 500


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


def credentials(smb_conf=None, ccache=None):
    """Return (lp, creds). Kerberos is mandatory, there is no NTLM fallback.

    Default is the machine account of the joined host (needs root to read
    Samba's secrets). With ccache an existing ticket cache is used instead.
    """
    from samba import param
    from samba.credentials import (
        Credentials, MUST_USE_KERBEROS, SPECIFIED)

    lp = param.LoadParm()
    if smb_conf:
        lp.load(smb_conf)
    else:
        lp.load_default()
    creds = Credentials()
    creds.guess(lp)
    if ccache:
        creds.set_named_ccache(ccache, SPECIFIED, lp)
    else:
        creds.set_machine_account(lp)
    creds.set_kerberos_state(MUST_USE_KERBEROS)
    return lp, creds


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

    @classmethod
    def open(cls, servers, lp, creds):
        """Connect to the first server that answers."""
        problems = []
        for server in servers:
            try:
                return cls(server, lp, creds)
            except DirectoryError as e:
                problems.append(str(e))
        raise DirectoryError("; ".join(problems))

    def search(self, base, scope, expression, attrs):
        """Return all matching entries, or [] if the base does not exist."""
        scopes = {"base": self._ldb.SCOPE_BASE,
                  "one": self._ldb.SCOPE_ONELEVEL,
                  "sub": self._ldb.SCOPE_SUBTREE}
        entries = []
        cookie = ""
        while True:
            control = "paged_results:1:%d" % PAGE_SIZE
            if cookie:
                control += ":" + cookie
            try:
                result = self._sam.search(
                    base=base, scope=scopes[scope], expression=expression,
                    attrs=attrs, controls=[control])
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
