"""dfsnd: publish domain-based DFS namespaces from AD in a Samba share.

Each --map NAMESPACE=DIRECTORY mirrors one namespace into the directory of a
share that has "msdfs root = yes". If AD cannot be read, the existing links stay
as they are.
"""

import argparse
import logging
import os
import re
import signal
import socket
import sys
import threading

from .directory import Directory, DirectoryError, DomainControllers
from .linktree import LinkTree
from .namespaces import read_namespace

log = logging.getLogger("dfsnd")


def parse_map(value):
    name, sep, path = value.partition("=")
    if not sep or not name or not os.path.isabs(path):
        raise argparse.ArgumentTypeError(
            "expected NAMESPACE=/absolute/directory, got %r" % value)
    return name, path


def state_path(state_dir, name):
    safe = re.sub(r"[^a-z0-9._-]",
                  lambda m: "%%%x" % ord(m.group()), name.casefold())
    return os.path.join(state_dir, "ns-%s.json" % safe)


def is_root_target(namespace, host):
    short = host.split(".")[0].casefold()
    return any(t.path.strip("\\").split("\\")[0].split(".")[0].casefold() == short
               for t in namespace.targets)


def sync_once(directory, maps, state_dir, host, dry_run=False):
    """Sync all namespaces; one failure does not stop the others."""
    ok = True
    for name, root in maps:
        try:
            namespace = read_namespace(directory, name)
            if not is_root_target(namespace, host):
                log.warning("%s: this host is not a root target, clients will "
                            "not be referred here", name)
            result = LinkTree(root, state_path(state_dir, name),
                              dry_run).sync(namespace.links)
        except (DirectoryError, OSError, ValueError, RuntimeError) as e:
            log.error("%s: %s; links unchanged or incomplete", name, e)
            ok = False
            continue
        for w in result.warnings:
            log.warning("%s: %s", name, w)
        for what in ("created", "updated", "removed"):
            for path in getattr(result, what):
                log.info("%s: %s%s %s", name, "would be " if dry_run else "",
                         what, path)
        log.info("%s: version %d, %d links published%s", name,
                 namespace.version,
                 len(result.created) + len(result.updated)
                 + len(result.unchanged),
                 " (dry run)" if dry_run else "")
    return ok


def main(argv=None):
    p = argparse.ArgumentParser(prog="dfsnd", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dc", action="append",
                   help="use only this domain controller (FQDN, repeatable) "
                        "instead of those in DNS")
    p.add_argument("--map", required=True, action="append", type=parse_map,
                   metavar="NAMESPACE=DIR", dest="maps")
    p.add_argument("--state-dir", default="/var/lib/dfsnd")
    p.add_argument("--interval", type=int, default=60,
                   help="seconds between runs (default: 60)")
    p.add_argument("--once", action="store_true", help="run once and exit")
    p.add_argument("--dry-run", action="store_true",
                   help="only show changes, implies --once")
    p.add_argument("--host", default=socket.gethostname(), help="own host name")
    p.add_argument("--ccache", help="Kerberos ticket cache instead of the "
                                    "machine account")
    p.add_argument("--smb-conf", help="smb.conf (default: system)")
    args = p.parse_args(argv)
    if args.interval < 1:
        p.error("--interval must be at least 1")
    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)s %(message)s")
    if not args.dry_run:
        os.makedirs(args.state_dir, mode=0o750, exist_ok=True)

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    controllers = DomainControllers(args.dc)
    while True:
        # A new connection per run: tickets expire and DCs restart.
        try:
            dc, lp, creds = controllers.login(args.smb_conf, args.ccache)
            ok = sync_once(Directory(dc, lp, creds), args.maps,
                           args.state_dir, args.host, args.dry_run)
        except (DirectoryError, RuntimeError, OSError) as e:
            log.error("%s; links unchanged", e)
            ok = False
        if args.once or args.dry_run:
            return 0 if ok else 1
        if stop.wait(args.interval):
            return 0


if __name__ == "__main__":
    sys.exit(main())
