"""dfsr-probe: can this host open a DFS-R session with a Windows partner?

Reads the configuration from AD, connects with Kerberos and packet privacy and
calls CheckConnectivity, EstablishConnection and EstablishSession. It transfers
no files and writes nothing to AD. If a real DFS-R client already uses the same
connection object, EstablishConnection replaces that client's connection.
"""

import argparse
import contextlib
import json
import socket
import sys
from uuid import UUID

from . import adconfig, frstrans
from .directory import (
    Directory, DirectoryError, DomainControllers, ticket_cache)


class Report:
    def __init__(self, as_json):
        self.as_json = as_json
        self.steps = []

    def add(self, step, ok, detail):
        self.steps.append({"step": step, "ok": ok, "detail": detail})
        if not self.as_json:
            print("[%s] %-20s %s" % (" ok " if ok else "FAIL", step, detail))
        return ok

    def finish(self):
        ok = bool(self.steps) and all(s["ok"] for s in self.steps)
        if self.as_json:
            print(json.dumps({"ok": ok, "steps": self.steps}, indent=2))
        return 0 if ok else 1


def _describe(error):
    """Samba raises NTSTATUSError(code, text) and similar pairs."""
    if len(error.args) == 2 and isinstance(error.args[0], int):
        return "0x%08x %s" % (error.args[0] & 0xffffffff, error.args[1])
    return str(error) or type(error).__name__


def run_calls(report, transport, partnership, connection, version):
    """The three RPC calls. Separate from main() so tests can drive it."""
    def attempt(step, call, describe):
        try:
            result = call()
        except (frstrans.FrsError, ValueError, RuntimeError) as e:
            return report.add(step, False, _describe(e))
        return report.add(step, True, describe(result))

    # A failed check does not stop the probe: EstablishConnection returns the
    # documented, more specific error codes.
    attempt("CheckConnectivity",
            lambda: transport.check_connectivity(
                partnership.group_guid, connection),
            lambda _: "partner is ready")

    def established(result):
        up_version, up_flags = result
        name = frstrans.PROTOCOL_VERSIONS.get(up_version, "unknown version")
        similarity = up_flags & frstrans.TRANSPORT_SUPPORTS_RDC_SIMILARITY
        return "partner speaks 0x%08x (%s), RDC similarity: %s" % (
            up_version, name, "yes" if similarity else "no")

    if not attempt("EstablishConnection",
                   lambda: transport.establish_connection(
                       partnership.group_guid, connection, version),
                   established):
        return
    if not partnership.folders:
        report.add("EstablishSession", False, "group has no replicated folder")
    for folder in partnership.folders:
        attempt("EstablishSession",
                lambda: transport.establish_session(connection, folder.guid),
                lambda _: "folder %s (%s)" % (folder.name, folder.guid))


def choose_connection(partnership, wanted=None):
    known = partnership.inbound + partnership.outbound
    if wanted:
        if wanted not in [c.guid for c in known]:
            raise DirectoryError("connection %s does not link these two members"
                                 % wanted)
        return wanted
    enabled = [c for c in partnership.inbound if c.enabled]
    if not enabled:
        raise DirectoryError(
            "no enabled connection from the partner to this host "
            "(disabled: %d, opposite direction: %d)"
            % (len(partnership.inbound), len(partnership.outbound)))
    return enabled[0].guid


def main(argv=None):
    p = argparse.ArgumentParser(prog="dfsr-probe", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dc", action="append",
                   help="use only this domain controller (FQDN, repeatable) "
                        "instead of those in DNS")
    p.add_argument("--partner", required=True,
                   help="DFS-R partner, FQDN as in its Kerberos principal")
    p.add_argument("--group", required=True, help="replication group name")
    p.add_argument("--host", default=socket.gethostname(),
                   help="own computer account (default: this host)")
    p.add_argument("--connection", type=UUID,
                   help="connection GUID, overrides the automatic choice")
    p.add_argument("--ccache", help="Kerberos ticket cache to use instead of "
                                    "the machine account in Samba's secrets")
    p.add_argument("--smb-conf", help="smb.conf (default: system)")
    p.add_argument("--target-principal",
                   help="service principal (default: host/<partner>)")
    p.add_argument("--protocol-version", type=lambda v: int(v, 0),
                   default=frstrans.DEFAULT_PROTOCOL_VERSION,
                   help="DFS-R version to announce (default: 0x%08x)"
                        % frstrans.DEFAULT_PROTOCOL_VERSION)
    p.add_argument("--timeout", type=int, default=30, help="seconds per call")
    p.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    report = Report(args.json)
    controllers = DomainControllers(args.dc)
    with contextlib.ExitStack() as stack:
        try:
            dc, lp, creds = controllers.login(args.smb_conf, args.ccache)
            report.add("Domain controller", True, dc)
            ccache = stack.enter_context(ticket_cache(lp, creds, args.ccache))
        except (DirectoryError, RuntimeError, OSError) as e:
            report.add("Credentials", False, _describe(e))
        else:
            probe(report, args, dc, lp, creds, ccache)
    return report.finish()


def probe(report, args, dc, lp, creds, ccache):
    try:
        partnership = adconfig.read_partnership(
            Directory(dc, lp, creds), args.group, args.host, args.partner)
        connection = choose_connection(partnership, args.connection)
    except (DirectoryError, RuntimeError) as e:
        report.add("AD configuration", False, _describe(e))
        return
    report.add("AD configuration", True, "group %s, connection %s, folders: %s" % (
        partnership.group_guid, connection,
        ", ".join(f.name for f in partnership.folders) or "none"))

    try:
        transport = frstrans.connect(
            args.partner, ccache, args.target_principal, args.timeout)
    except Exception as e:  # GSSAPI has its own exception tree
        report.add("RPC bind", False, _describe(e))
        return
    report.add("RPC bind", True, "Kerberos, packet privacy, header signing: %s"
               % ("yes" if transport.sign_header else "no"))

    with transport:
        run_calls(report, transport, partnership, connection,
                  args.protocol_version)


if __name__ == "__main__":
    sys.exit(main())
