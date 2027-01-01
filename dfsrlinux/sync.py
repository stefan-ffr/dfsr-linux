"""dfsr-sync: keep a local directory and a replicated folder the same.

Works in both directions: fetches changes from the partners and offers local
changes to them. Runs until it is stopped, or ends with an error so that
systemd starts it again (for example after a change of the configuration).
"""

import argparse
import collections
import contextlib
import fcntl
import functools
import logging
import os
import queue
import resource
import signal
import socket
import sys
import threading
import time

from . import adconfig, dcerpc, frstrans, rpcserver, server
from .directory import (
    Directory, DirectoryError, DomainControllers, load_smb_conf,
    ticket_cache)
from .filestore import SambaAcls
from .receiver import ReceiveError, Receiver, State
from .replica import Replica
from .scanner import Scanner

RETRY = 10            # seconds between two attempts to reach a partner
CONFIG_INTERVAL = 300
CONFIG_LIFETIME = 4 * 3600  # how long a configuration counts without a DC
ERRORS = (DirectoryError, ReceiveError, frstrans.FrsError, RuntimeError,
          OSError, ValueError)

log = logging.getLogger("dfsr-sync")
Config = collections.namedtuple("Config", "group folder inbound partners")


def main(argv=None):
    p = argparse.ArgumentParser(prog="dfsr-sync", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dc", action="append",
                   help="use only this domain controller (FQDN, repeatable) "
                        "instead of those in DNS")
    p.add_argument("--partner", action="append",
                   help="only this DFS-R partner (FQDN, repeatable) instead of "
                        "all members with a connection")
    p.add_argument("--sysvol", action="store_true",
                   help="replicate SYSVOL on a Samba domain controller; sets "
                        "--group, --folder, --target, --state, --share, "
                        "--keytab and --port")
    p.add_argument("--host", default=socket.getfqdn(), help="this host (FQDN)")
    p.add_argument("--group", help="replication group")
    p.add_argument("--folder", help="replicated folder")
    p.add_argument("--target", help="local directory")
    p.add_argument("--state",
                   help="state file, outside of the local directory")
    p.add_argument("--share",
                   help="Samba share of the directory; its settings are used "
                        "to read and store NT ACLs")
    p.add_argument("--primary", action="store_true",
                   help="offer the existing files without waiting for a first "
                        "complete copy from a partner")
    p.add_argument("--keytab", help="default: /etc/krb5.keytab")
    p.add_argument("--port", type=int, default=0,
                   help="port for partners, default: any free one")
    p.add_argument("--no-endpoint-mapper", action="store_true",
                   help="do not listen on port 135")
    p.add_argument("--scan-interval", type=float, default=10,
                   help="seconds between searches for local changes")
    p.add_argument("--timeout", type=int, default=120, help="seconds per call")
    p.add_argument("--transfers", type=int, default=8,
                   help="files that are received at the same time")
    p.add_argument("--smb-conf")
    p.add_argument("--verbose", action="store_true")
    args = p.parse_args(argv)
    logging.basicConfig(format="%(levelname)s %(name)s: %(message)s",
                        level=logging.INFO if args.verbose else logging.WARNING)
    if args.sysvol:
        sysvol_defaults(args, load_smb_conf(args.smb_conf))
    for name in ("group", "folder", "target", "state", "share"):
        if getattr(args, name) is None:
            p.error("--%s is missing" % name)
    args.keytab = args.keytab or "/etc/krb5.keytab"
    try:
        return Service(args).run()
    except ERRORS as e:
        log.error("%s", e)
        return 1


def sysvol_defaults(args, lp):
    """Fill in what is the same on every Samba domain controller."""
    if "sysvol" not in lp.services():
        raise SystemExit("dfsr-sync: this host has no share named sysvol")
    for name, value in {
            "group": adconfig.SYSVOL_GROUP,
            "folder": adconfig.SYSVOL_FOLDER,
            # Like on Windows, the root is the directory of the domain.
            "target": os.path.join(lp.get("path", "sysvol"),
                                   lp.get("realm").lower()),
            "state": "/var/lib/dfsr-linux/sysvol.db",
            "share": "sysvol",
            "keytab": lp.private_path("secrets.keytab")}.items():
        if getattr(args, name) is None:
            setattr(args, name, value)
    args.port = args.port or frstrans.DC_PORT
    args.no_endpoint_mapper = True  # Samba has one, but it refuses entries


class Service:
    def __init__(self, args):
        self.args = args
        self._end = queue.SimpleQueue()  # the first entry ends the service
        self._directory_lock = threading.Lock()
        self._controllers = DomainControllers(args.dc) if args else None

    # --- Active Directory ---

    def _login(self):
        dc, lp, creds = self._controllers.login(self.args.smb_conf)
        return lp, ticket_cache(lp, creds), creds, dc

    def read_config(self):
        """inbound: {partner: connection}, partners: see server.Handler"""
        args = self.args
        with self._directory_lock:
            lp, tickets, creds, dc = self._login()
            realm = lp.get("realm").upper()
            inbound, partners, found = {}, {}, None
            with tickets:
                directory = Directory(dc, lp, creds)
                hosts = args.partner or adconfig.partner_hosts(
                    directory, args.group, args.host)
                for host in hosts:
                    try:
                        found = adconfig.read_partnership(
                            directory, args.group, args.host, host)
                        principal = "%s@%s" % (
                            adconfig.account(directory, host), realm)
                    except adconfig.NotConfigured as e:
                        log.warning("%s is no partner: %s", host, e)
                        continue
                    for connection in found.inbound:
                        if connection.enabled:
                            inbound.setdefault(host, connection.guid)
                    for connection in found.outbound:
                        if connection.enabled:
                            partners[connection.guid] = found.group_guid, principal
            if found is None:
                raise adconfig.NotConfigured("none of the partners is configured")
            folders = [f.guid for f in found.folders
                       if f.name.lower() == args.folder.lower()]
        if not folders:
            raise adconfig.NotConfigured("no replicated folder named %s" % args.folder)
        if not inbound and not partners:
            raise adconfig.NotConfigured(
                "no enabled connection with a partner")
        return Config(found.group_guid, folders[0], inbound, partners)

    # --- threads ---

    def _start(self, function, *args):
        def run():
            try:
                function(*args)
            except ERRORS as e:
                self._end.put(str(e))
            except Exception as e:
                log.exception("unexpected error")
                self._end.put(repr(e))
        threading.Thread(target=run, daemon=True).start()

    def _receive(self, receiver, host, connection):
        while True:
            try:
                self._receive_from(receiver, host, connection)
            except ERRORS as e:
                log.warning("%s: %s", host, e)
            time.sleep(RETRY)

    def _receive_from(self, receiver, host, connection):
        with self._tickets() as ccache:
            transport = frstrans.connect(host, ccache, timeout=self.args.timeout)
        folder = self.config.folder
        with transport:
            transport.establish_connection(self.config.group, connection)
            transport.establish_session(connection, folder)
            log.info("connected to %s", host)
            while True:
                with contextlib.ExitStack() as further:
                    result, generation = receiver.synchronize(
                        transport, connection,
                        lambda: self._further(host, connection, further))
                if any(result):
                    print("%s: stored %d, removed %d, skipped %d, failed %d"
                          % (host, *result), flush=True)
                if result.failed:
                    raise ReceiveError("incomplete, trying again")
                transport.wait_for_change(connection, folder, generation)

    @contextlib.contextmanager
    def _tickets(self):
        """A ticket cache. The lock is free again while it is used: a partner
        that does not answer must not hold up the others."""
        with contextlib.ExitStack() as stack:
            with self._directory_lock:
                _, tickets, _, _ = self._login()
                ccache = stack.enter_context(tickets)
            yield ccache

    def _further(self, host, connection, stack):
        """More connections to the partner, closed by stack."""
        downloads = []
        try:
            with self._tickets() as ccache:
                for _ in range(self.args.transfers - 1):
                    transport = stack.enter_context(frstrans.connect(
                        host, ccache, timeout=self.args.timeout))
                    # Establishing the connection again would replace it
                    # ([MS-FRS2] 3.2.4.1.2), together with its transfers.
                    downloads.append(
                        functools.partial(transport.download, connection))
        except ERRORS as e:
            log.warning("%s: only %d transfers at a time: %s",
                        host, len(downloads) + 1, e)
        return downloads

    def _scan(self, receiver):
        scanner = Scanner(receiver)
        waiting = False
        while True:
            with receiver.lock:  # the threads share one database connection
                ready = receiver.state.synchronized or self.args.primary
            if ready:
                try:
                    count = scanner.scan()
                except ReceiveError as e:
                    log.warning("no search for local changes: %s", e)
                else:
                    if count:
                        print("local changes: %d" % count, flush=True)
            elif not waiting:
                waiting = True
                log.warning("waiting for the first complete copy from a partner")
            time.sleep(self.args.scan_interval)

    def _watch_config(self):
        confirmed = time.monotonic()
        while True:
            time.sleep(CONFIG_INTERVAL)
            try:
                config = self.read_config()
            except adconfig.NotConfigured:
                raise
            except ERRORS as e:
                if time.monotonic() - confirmed > CONFIG_LIFETIME:
                    raise ReceiveError("configuration not confirmed for too "
                                       "long: %s" % e) from e
                log.warning("cannot read the configuration: %s", e)
                continue
            confirmed = time.monotonic()
            if config != self.config:
                raise ReceiveError("the configuration has changed")

    # --- service ---

    def run(self):
        args = self.args
        target = os.path.realpath(args.target)
        if not os.path.isdir(target):
            raise ReceiveError("%s is not a directory" % args.target)
        if os.path.realpath(args.state).startswith(target + os.sep):
            raise ReceiveError("the state file must be outside of the target")
        lock = os.open(args.state + ".lock",
                       os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ReceiveError("another instance is running") from None

        # Two descriptors per connection of a partner, one per open file.
        _, most = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))

        self.config = config = self.read_config()
        os.sync()  # new names of an interrupted run may not be on disk yet
        acls = SambaAcls(load_smb_conf(args.smb_conf), args.share)
        receiver = Receiver(target, State(args.state), config.folder, acls)
        handler = server.Handler(
            config.partners, {config.folder: (config.group, Replica(receiver))})
        if config.partners:
            own = rpcserver.Server(frstrans.INTERFACE, handler, port=args.port,
                                   keytab=args.keytab,
                                   allowed=handler.is_partner)
            log.info("partners can connect to port %d", own.port)
            if not args.no_endpoint_mapper:
                rpcserver.Server(dcerpc.EPMAPPER, rpcserver.EndpointMapper(
                    {frstrans.INTERFACE: own.port}), port=135)
        for host, connection in config.inbound.items():
            self._start(self._receive, receiver, host, connection)
        self._start(self._scan, receiver)
        self._start(self._watch_config)
        signal.signal(signal.SIGTERM, lambda *_: self._end.put(None))
        reason = self._end.get()
        # Finish what is being written, then leave the threads behind.
        if not receiver.lock.acquire(timeout=30):
            log.warning("stopped in the middle of a transfer")
        if reason is None:
            return 0
        raise ReceiveError(reason)


if __name__ == "__main__":
    sys.exit(main())
