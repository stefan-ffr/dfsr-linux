"""dfsr-receive: copy a Windows partner's replicated folder to this host.

Receive only. The target directory must not be used for anything else: local
changes to replicated files are overwritten and never sent to the partner.
"""

import argparse
import fcntl
import logging
import os
import socket
import sys

from . import adconfig, frstrans
from .directory import (
    Directory, DirectoryError, DomainControllers, ticket_cache)
from .filestore import SambaAcls
from .filters import Filter
from .probe import choose_connection
from .receiver import ReceiveError, Receiver, State

log = logging.getLogger("dfsr-receive")


def main(argv=None):
    p = argparse.ArgumentParser(prog="dfsr-receive", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dc", action="append",
                   help="use only this domain controller (FQDN, repeatable) "
                        "instead of those in DNS")
    p.add_argument("--partner", required=True, help="DFS-R partner (FQDN)")
    p.add_argument("--host", default=socket.getfqdn(), help="this host (FQDN)")
    p.add_argument("--group", required=True, help="replication group")
    p.add_argument("--folder", required=True, help="replicated folder")
    p.add_argument("--target", required=True, help="directory to write to")
    p.add_argument("--state", required=True,
                   help="state file, outside of the target directory")
    acl = p.add_mutually_exclusive_group(required=True)
    acl.add_argument("--share", help="Samba share whose settings are used to "
                                     "store NT ACLs")
    acl.add_argument("--no-acls", action="store_true",
                     help="do not store permissions; files are readable by "
                          "root only")
    p.add_argument("--smb-conf")
    p.add_argument("--ccache", help="use this ticket cache instead of the "
                                    "machine account")
    p.add_argument("--target-principal")
    p.add_argument("--watch", action="store_true",
                   help="keep the connection and wait for changes")
    p.add_argument("--timeout", type=int, default=120, help="seconds per call")
    p.add_argument("--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(format="%(levelname)s %(message)s", level=logging.INFO
                        if args.verbose else logging.WARNING)
    try:
        return run(args)
    except (DirectoryError, ReceiveError, frstrans.FrsError, RuntimeError,
            OSError, ValueError) as e:
        log.error("%s", e)
        return 1


def run(args):
    if not os.path.isdir(args.target):
        raise ReceiveError("%s is not a directory" % args.target)
    target = os.path.realpath(args.target)
    if os.path.realpath(args.state).startswith(target + os.sep):
        raise ReceiveError("the state file must be outside of the target")
    lock = os.open(args.state + ".lock", os.O_CREAT | os.O_RDWR | os.O_CLOEXEC,
                   0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise ReceiveError("another instance is running") from None

    controllers = DomainControllers(args.dc)
    dc, lp, creds = controllers.login(args.smb_conf, args.ccache)
    acls = SambaAcls(lp, args.share) if args.share else None
    with ticket_cache(lp, creds, args.ccache) as ccache:
        partnership = adconfig.read_partnership(
            Directory(dc, lp, creds), args.group, args.host, args.partner)
        connection = choose_connection(partnership)
        folder = next((f for f in partnership.folders
                       if f.name.lower() == args.folder.lower()), None)
        if folder is None:
            raise ReceiveError("no replicated folder named %s" % args.folder)
        transport = frstrans.connect(args.partner, ccache,
                                     args.target_principal, args.timeout)
    state = State(args.state)
    receiver = Receiver(target, state, folder.guid, acls)
    receiver.set_filter(Filter(folder.files, folder.directories))
    with transport:
        transport.establish_connection(partnership.group_guid, connection)
        transport.establish_session(connection, folder.guid)
        while True:
            result, generation = receiver.synchronize(transport, connection)
            if any(result) or not args.watch:
                print("stored %d, removed %d, skipped %d, failed %d" % result,
                      flush=True)
            if not args.watch:
                return 1 if result.failed else 0
            if result.failed:
                raise ReceiveError("incomplete, reconnect to try again")
            transport.wait_for_change(connection, folder.guid, generation)


if __name__ == "__main__":
    sys.exit(main())
