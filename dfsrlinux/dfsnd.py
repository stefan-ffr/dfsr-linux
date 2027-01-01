"""dfsnd: publish domain-based DFS namespaces from AD in a Samba share.

It serves the namespaces that have \\\\<this host>\\<share> as a target in AD, if
the share has "msdfs root = yes", or those given with --map NAMESPACE=DIRECTORY.
If AD cannot be read, the existing links stay as they are.

If smb.conf says "rpc start on demand helpers = no", it also serves the pipe
netdfs, so that the Windows tools can manage the namespaces here.
"""

import argparse
import contextlib
import json
import logging
import os
import queue
import re
import signal
import socket
import subprocess
import sys
import threading
import time

from . import dfsnm, nsadmin, pipeserver
from .admin import WritableDirectory
from .directory import (Directory, DirectoryError, DomainControllers,
                        load_smb_conf)
from .linktree import LinkTree
from .namespaces import list_namespaces, read_namespace, read_root_targets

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


def own_names(lp, host):
    short = host.split(".")[0]
    return {n.lower() for n in (
        short, "%s.%s" % (short, lp.get("realm").lower()),
        lp.get("netbios name"))}


def dfs_shares(lp):
    """{share: directory} of shares for namespaces"""
    return {name: lp.get("path", name) for name in lp.services()
            if name not in ("homes", "printers") and lp.get("msdfs root", name)
            and os.path.isabs(lp.get("path", name) or "")}


def find_maps(directory, lp, host, before=()):
    """[(namespace, directory)] for which AD names this host. before: the last
    answer, which stays for a namespace that cannot be read."""
    names = own_names(lp, host)
    shares = {name.lower(): path for name, path in dfs_shares(lp).items()}
    maps = []
    for name in list_namespaces(directory):
        # Only the share of the same name. Otherwise whoever manages another
        # namespace could put links into this one.
        path = shares.get(name.lower())
        if not path:
            continue
        try:
            targets = read_root_targets(directory, name)
        except DirectoryError as e:
            log.error("cannot tell who serves %s: %s", name, e)
            maps += [m for m in before if m == (name, path)]
            continue
        if any(server.lower() in names and share.lower() == name.lower()
               for server, _, share in (
                   t.path.strip("\\").partition("\\") for t in targets)):
            maps.append((name, path))
    return maps


def last_maps(state_dir):
    try:
        with open(os.path.join(state_dir, "maps.json"), encoding="utf-8") as f:
            return [tuple(m) for m in json.load(f)]
    except FileNotFoundError:
        return []


def clean_up(maps, state_dir):
    """Remove the links of namespaces that are no longer served."""
    path = os.path.join(state_dir, "maps.json")
    before = last_maps(state_dir)
    for name, root in before:
        if (name, root) not in maps:
            log.info("%s is no longer served", name)
            LinkTree(root, state_path(state_dir, name), False).sync([])
    if before != maps:
        with open(path + ".new", "w", encoding="utf-8") as f:
            json.dump(maps, f)
        os.replace(path + ".new", path)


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
    p.add_argument("--map", action="append", type=parse_map,
                   metavar="NAMESPACE=DIR", dest="maps",
                   help="default: all namespaces that name this host in AD")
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

    stop, wake = threading.Event(), threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        # In a thread, because this one may be waiting for the same event.
        signal.signal(sig, lambda *_: (stop.set(), threading.Thread(
            target=wake.set).start()))

    # As the servers of Windows do. Another domain controller may not have a
    # change yet that somebody has just announced.
    controllers = DomainControllers(args.dc, writing=True)
    pipe = None
    management = not (args.once or args.dry_run) and manageable(
        load_smb_conf(args.smb_conf))
    while True:
        if management and not (pipe and pipe.in_place()):
            try:
                pipe = serve_management(args, wake.set)
            except (OSError, RuntimeError) as e:
                log.error("cannot serve the pipe netdfs: %s", e)
        # A new connection per run: tickets expire and DCs restart.
        try:
            dc, lp, creds = controllers.login(args.smb_conf, args.ccache)
            directory = Directory(dc, lp, creds)
            maps = args.maps or find_maps(
                directory, lp, args.host, last_maps(args.state_dir))
            ok = sync_once(directory, maps, args.state_dir, args.host,
                           args.dry_run)
            if not args.maps and not args.dry_run:
                clean_up(maps, args.state_dir)
        except (DirectoryError, RuntimeError, OSError) as e:
            log.error("%s; links unchanged", e)
            ok = False
        if args.once or args.dry_run:
            return 0 if ok else 1
        wake.wait(args.interval)
        wake.clear()
        if stop.is_set():
            return 0


NOTIFY_TIMEOUT = 30
MANAGEMENT_LIFETIME = 60


def notify_others(smb_conf, targets):
    """Blocks for a while if a server does not answer."""
    for path, host in targets:
        try:
            done = subprocess.run(
                [sys.executable, "-m", "dfsrlinux.nsnotify", smb_conf or "",
                 path, host], timeout=NOTIFY_TIMEOUT, capture_output=True,
                text=True, cwd=os.path.dirname(os.path.dirname(
                    os.path.abspath(__file__))))
            error = done.stderr.strip() if done.returncode else ""
        except subprocess.TimeoutExpired:
            error = "%s does not answer" % host
        if error:
            log.info("%s: the change is seen there later: %s", path, error)


def manageable(lp):
    """Is the pipe netdfs free, because Samba's own RPC servers run without it
    in dfs-dcerpcd.service?"""
    return not lp.get("rpc start on demand helpers")


def serve_management(args, changed):
    # Like the Windows tools, write to the PDC emulator.
    controllers = DomainControllers(args.dc, writing=True)
    lock = threading.Lock()
    notices = queue.Queue()
    login = []  # directory, lp, until when

    @contextlib.contextmanager
    def management(sids):
        with lock:
            if not login or login[2] < time.monotonic():
                dc, lp, creds = controllers.login(args.smb_conf, args.ccache)
                login[:] = [WritableDirectory(dc, lp, creds), lp,
                            time.monotonic() + MANAGEMENT_LIFETIME]
            directory, lp, _ = login
            try:
                yield nsadmin.Management(
                    directory, lp.get("realm"), own_names(lp, args.host),
                    dfs_shares(lp), sids)
            except (DirectoryError, OSError, RuntimeError):
                login.clear()
                raise

    def notify():
        while True:
            notify_others(args.smb_conf, notices.get())

    def done(targets):
        changed()
        if targets:
            notices.put(targets)

    threading.Thread(target=notify, daemon=True).start()
    lp = load_smb_conf(args.smb_conf)
    return pipeserver.PipeServer(
        os.path.join(lp.get("ncalrpc dir"), "np", "netdfs"), dfsnm.INTERFACE,
        dfsnm.Handler(management, done))


if __name__ == "__main__":
    sys.exit(main())
