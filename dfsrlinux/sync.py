"""dfsr-sync: keep a local directory and a replicated folder the same.

Works in both directions: fetches changes from the partners and offers local
changes to them. Runs until it is stopped, or ends with an error so that
systemd starts it again (for example after a change of the configuration).

Without options the folders come from the configuration file, see config.py.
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

from . import adconfig, config, dcerpc, frstrans, rpcserver, server
from .directory import (
    Directory, DirectoryError, DomainControllers, load_smb_conf,
    ticket_cache)
from .filestore import SambaAcls, to_filetime
from .filters import Filter
from .receiver import DIRECTORY_FLAGS, ReceiveError, Receiver, State
from .replica import Replica
from .readonly import Guard
from .scanner import SETTLE, Scanner
from .status import Status

RETRY = 10            # seconds between two attempts to reach a partner
CONFIG_INTERVAL = 300
WAITING_INTERVAL = 60  # as long as there is nothing to do
UNKNOWN_DELAY = 10  # from an unknown partner to a look into AD
SIGN_INTERVAL = 15 * 86400  # between two signs of life, as on Windows
CLEAN_INTERVAL = 600  # seconds between two looks at old conflicts
EXPIRE_INTERVAL = 86400
EVERYTHING = 600  # at least this long between two looks at everything
UNREADABLE = 60   # the same if something could not be read
SOON = 1, 2, 4, 8, 16  # seconds before asking again for what has failed
TOMBSTONE_LIFE = 60 * 86400  # how long deletions are remembered, as on Windows
MISSING_INTERVAL = 300  # before asking again for a folder the partner lacks
CONFIG_LIFETIME = 4 * 3600  # how long a configuration counts without a DC
ERRORS = (DirectoryError, ReceiveError, frstrans.FrsError, RuntimeError,
          OSError, ValueError)

RESTART = object()  # a reason to end: begin again with a new configuration

log = logging.getLogger("dfsr-sync")
# local: the config.Folder
Found = collections.namedtuple(
    "Found", "group folder inbound partners local filter read_only")


def main(argv=None):
    p = argparse.ArgumentParser(prog="dfsr-sync", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config", default=config.PATH,
                   help="configuration file, default: %(default)s")
    p.add_argument("--check", action="store_true",
                   help="only check the configuration and show what was found")
    p.add_argument("--verbose", action="store_true")
    one = p.add_argument_group("one folder without a configuration file")
    one.add_argument("--sysvol", action="store_true",
                     help="replicate SYSVOL on a Samba domain controller; "
                          "nothing else has to be given")
    one.add_argument("--group", help="replication group")
    one.add_argument("--folder", help="replicated folder")
    one.add_argument("--target", help="local directory")
    one.add_argument("--state", help="state file, outside of the local directory")
    one.add_argument("--share",
                     help="Samba share of the directory; its settings are used "
                          "to read and store NT ACLs")
    one.add_argument("--primary", action="store_true",
                     help="offer the existing files without waiting for a first "
                          "complete copy from a partner")
    one.add_argument("--dc", action="append",
                     help="use only this domain controller (FQDN, repeatable) "
                          "instead of those in DNS")
    one.add_argument("--partner", action="append",
                     help="only this DFS-R partner (FQDN, repeatable) instead of "
                          "all members with a connection")
    one.add_argument("--host", help="this host (FQDN)")
    one.add_argument("--keytab", help="default: /etc/krb5.keytab")
    one.add_argument("--port", type=int, default=0,
                     help="port for partners, default: any free one")
    one.add_argument("--no-endpoint-mapper", action="store_true",
                     help="do not listen on port 135")
    one.add_argument("--scan-interval", type=float, default=10,
                     help="seconds between searches for local changes")
    one.add_argument("--timeout", type=int, default=120, help="seconds per call")
    one.add_argument("--transfers", type=int, default=8,
                     help="files that are received at the same time")
    one.add_argument("--smb-conf")
    args = p.parse_args(argv)
    logging.basicConfig(format="%(levelname)s %(name)s: %(message)s",
                        level=logging.INFO if args.verbose else logging.WARNING)
    try:
        service = Service(_settings(args))
        return service.check() if args.check else service.run()
    except ERRORS as e:
        log.error("%s", e)
        return 1


def _settings(args):
    if not (args.sysvol or args.group):
        return config.read(args.config)
    folder = config.folder(
        "sysvol" if args.sysvol else args.folder or "", args.sysvol, args.smb_conf,
        group=args.group, folder=args.folder, path=args.target,
        share=args.share, state=args.state, primary=args.primary)
    return config.settings(
        [folder], dc=args.dc, partner=args.partner, host=args.host,
        smb_conf=args.smb_conf, keytab=args.keytab, port=args.port,
        endpoint_mapper=False if args.no_endpoint_mapper else None,
        transfers=args.transfers, scan_interval=args.scan_interval,
        timeout=args.timeout)


class Service:
    def __init__(self, settings):
        self.settings = settings
        self._end = queue.SimpleQueue()  # the first entry ends the service
        self._directory_lock = threading.Lock()
        self._controllers = (DomainControllers(settings.dc) if settings else None)
        self.receivers = {}  # {folder name: Receiver}
        self.status = Status(host=settings.host if settings else None)
        self._reload = threading.Event()  # do not wait for CONFIG_INTERVAL
        self._unknown = threading.Lock()  # held during UNKNOWN_DELAY

    # --- Active Directory ---

    def _login(self):
        dc, lp, creds = self._controllers.login(self.settings.smb_conf)
        return lp, ticket_cache(lp, creds), creds, dc

    def read_config(self):
        """{folder name: Found}, without folders that AD does not offer us."""
        with self._directory_lock:
            lp, tickets, creds, dc = self._login()
            with tickets:
                directory = Directory(dc, lp, creds)
                subscriptions = adconfig.subscriptions(
                    directory, self.settings.host)
                folders = list(self.settings.folders)
                found, problem = {}, None
                if self.settings.base:
                    folders += self._folders_from_directory(subscriptions)
                for folder in folders:
                    try:
                        found[folder.name] = self._read_folder(
                            directory, lp.get("realm").upper(), folder,
                            subscriptions)
                    except adconfig.NotConfigured as e:
                        problem = e
                        log.warning("not replicated: %s", e)
                if not found:
                    raise problem or adconfig.NotConfigured(
                        "no folder for this server in Active Directory")
                return found

    def _folders_from_directory(self, subscriptions):
        """What was set up with the Windows tools, below the base directory."""
        folders = []
        own = {(f.group.lower(), f.folder.lower()) for f in self.settings.folders}
        for s in subscriptions:
            if (s.group.lower(), s.folder.lower()) in own or not s.enabled:
                continue
            if s.group == adconfig.SYSVOL_GROUP:
                continue
            try:
                folder = config.from_directory(s, self.settings.base,
                                               self.settings.smb_conf)
                config.check_apart(folder, self.settings.folders + folders)
                folders.append(folder)
            except config.ConfigError as e:
                log.warning("not replicated: [%s/%s] %s", s.group, s.folder, e)
        return folders

    def _read_folder(self, directory, realm, folder, subscriptions):
        """inbound: {partner: connection}, partners: see server.Handler"""
        own = self.settings.host
        inbound, partners, found = {}, {}, None
        hosts = self.settings.partner or adconfig.partner_hosts(
            directory, folder.group, own)
        for host in hosts:
            try:
                found = adconfig.read_partnership(directory, folder.group, own, host)
                principal = "%s@%s" % (adconfig.account(directory, host), realm)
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
            raise adconfig.NotConfigured(
                "[%s] group %s has no other usable member" % (folder.name, folder.group))
        same = [f for f in found.folders
                if f.name.lower() == folder.folder.lower()]
        if not same:
            raise adconfig.NotConfigured("[%s] no replicated folder named %s"
                                         % (folder.name, folder.folder))
        guid = same[0].guid
        if not inbound and not partners:
            raise adconfig.NotConfigured("[%s] no enabled connection with a partner"
                                         % folder.name)
        for s in subscriptions:
            if s.folder_guid == guid and not s.enabled:
                raise adconfig.NotConfigured("[%s] is disabled for this server"
                                             % folder.name)
        read_only = any(s.read_only for s in subscriptions if s.folder_guid == guid)
        return Found(found.group_guid, guid, inbound, partners, folder,
                     Filter(same[0].files, same[0].directories), read_only)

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

    def _receive(self, host, group, connection, folders):
        while True:
            pause = RETRY
            for name, _ in folders.values():
                self.status.partner(name, host, "connecting")
            try:
                self._receive_from(host, group, connection, folders)
            except ERRORS as e:
                if getattr(e, "code", None) == server.CONTENTSET_READ_ONLY:
                    log.info("%s is read-only and has nothing for us", host)
                    pause = MISSING_INTERVAL
                    for name, _ in folders.values():
                        self.status.partner(name, host, "read-only")
                else:
                    log.warning("%s: %s", host, e)
                    for name, _ in folders.values():
                        self.status.partner(name, host, "error", error=str(e),
                                            failed=int(time.time()))
            time.sleep(pause)

    def _receive_from(self, host, group, connection, folders):
        """folders: {guid: (name, Receiver)}, all of them with one connection:
        a second one would replace the first ([MS-FRS2] 3.2.4.1.2)."""
        with self._tickets() as ccache:
            transport = frstrans.connect(host, ccache,
                                         timeout=self.settings.timeout)
        with transport:
            transport.establish_connection(group, connection)
            opened = {}
            for guid, (name, receiver) in folders.items():
                try:
                    transport.establish_session(connection, guid)
                    opened[guid] = name, receiver
                except frstrans.FrsError as e:
                    if len(folders) == 1:
                        raise
                    log.warning("%s: %s: %s", host, name, e)
            if not opened:
                raise ReceiveError("the partner offers none of the folders")
            log.info("connected to %s", host)
            waiting, failed = {}, None
            for guid in opened:
                try:
                    waiting[self._synchronize(host, transport, connection, guid,
                                              *opened[guid])] = guid
                except ReceiveError as e:  # the other folders still get their turn
                    failed = e
            if failed:
                raise failed
            while True:
                guid = waiting.pop(transport.next_change(
                    connection,
                    None if len(opened) == len(folders) else MISSING_INTERVAL), None)
                if guid:
                    waiting[self._synchronize(host, transport, connection, guid,
                                              *opened[guid])] = guid

    def _synchronize(self, host, transport, connection, guid, name, receiver):
        """Return the number of the request for the next change."""
        # Usually a file was renamed, deleted or opened at the partner in the
        # meantime. That must not hold up everything else for long.
        for pause in (*SOON, None):
            failed, generation = self._synchronize_once(
                host, transport, connection, name, receiver)
            if not failed or pause is None:
                break
            log.info("%s: %s: %d objects failed, trying again", host, name, failed)
            time.sleep(pause)
        if failed:
            raise ReceiveError("%s is incomplete, trying again" % name)
        self.status.partner(name, host, "current", last=int(time.time()),
                            error=None)
        return transport.notify(connection, guid, generation)

    def _synchronize_once(self, host, transport, connection, name, receiver):
        self.status.partner(name, host, "working")
        with contextlib.ExitStack() as further:
            result, generation = receiver.synchronize(
                transport, connection,
                lambda: self._further(host, connection, further))
        if any(result):
            print("%s: %s: stored %d, removed %d, skipped %d, failed %d"
                  % (name, host, *result), flush=True)
            self.status.partner(name, host, changed=int(time.time()),
                                stored=result.stored, removed=result.removed)
        return result.failed, generation

    @contextlib.contextmanager
    def _tickets(self):
        """A ticket cache. The lock is free again while it is used: a partner
        that does not answer must not hold up the others."""
        with contextlib.ExitStack() as stack:
            with self._directory_lock:
                _, tickets, _, _ = self._login()
                ccache = stack.enter_context(tickets)
            yield ccache

    def _further(self, host, connection, stack, count=None):
        """More connections to the partner, closed by stack."""
        downloads = []
        try:
            with self._tickets() as ccache:
                for _ in range(count or self.settings.transfers - 1):
                    transport = stack.enter_context(frstrans.connect(
                        host, ccache, timeout=self.settings.timeout))
                    # Establishing the connection again would replace it
                    # ([MS-FRS2] 3.2.4.1.2), together with its transfers.
                    downloads.append(
                        functools.partial(transport.download, connection))
        except ERRORS as e:
            log.warning("%s: only %d transfers at a time: %s",
                        host, len(downloads) + 1, e)
        return downloads

    def _guard(self, folder, receiver):
        """For read-only folders. Returns if it is not read-only any more and
        everything is as it should be."""
        guard = Guard(receiver)
        pause = self.settings.scan_interval
        while True:
            started = time.monotonic()
            with receiver.lock:
                ready = receiver.state.synchronized
            updates, failed = [], 0
            if ready:
                try:
                    updates = guard.check()
                    failed = len(updates) and self._repair(
                        folder, receiver, updates)
                except ERRORS as e:
                    log.warning("%s: %s", folder.name, e)
                    failed = 1
            if failed:
                pause = min(2 * pause, MISSING_INTERVAL)
            else:
                pause = self.settings.scan_interval
                with receiver.lock:
                    state = receiver.state
                    if (ready and not updates and not guard.more
                            and not state.former):
                        if state.mode == "new":
                            state.mode = "ro"
                        elif state.mode == "back":
                            state.mode, receiver.read_only = "", False
                            return
            time.sleep(max(time.monotonic() - started,
                           0.2 if guard.more else pause))

    def _repair(self, folder, receiver, updates):
        """Return how many are still missing."""
        for host, connection in self.config[folder.name].inbound.items():
            with contextlib.ExitStack() as stack:
                for download in self._further(host, connection, stack, 1):
                    result = receiver.repair(updates, download)
                    print("%s: %s: reverted %d, failed %d" % (
                        folder.name, host, result.stored + result.removed,
                        result.failed), flush=True)
            with receiver.lock:
                updates = receiver.state.spoiled()
            if not updates:
                break
        return len(updates)

    def _scan(self, folder, receiver):
        if receiver.read_only:
            self._guard(folder, receiver)
        scanner = Scanner(receiver)
        try:
            scanner.watch()
        except OSError as e:
            log.warning("%s: changes are only found by searching everything: %s",
                        folder.name, e)
        waiting, signed, complete = False, None, 0  # when to look at everything
        while True:
            with receiver.lock:  # the threads share one database connection
                ready = receiver.state.synchronized or folder.primary
            started = time.monotonic()
            failed = not ready
            if ready:
                try:
                    partly = scanner.watching and started < complete
                    count = scanner.scan(partly)
                    ended = time.monotonic()
                    if not partly:
                        complete = ended + max(EVERYTHING, 30 * (ended - started))
                    if scanner.failed:
                        complete = min(complete, ended + UNREADABLE)
                    self.status.folder(
                        folder.name, scanned=int(time.time()), waiting=False,
                        **({"changed": int(time.time())} if count else {}))
                except ReceiveError as e:
                    failed = True
                    log.warning("%s: no search for local changes: %s", folder.name, e)
                else:
                    if count:
                        print("%s: local changes: %d" % (folder.name, count),
                              flush=True)
                    if (signed is None
                            or time.monotonic() - signed > SIGN_INTERVAL):
                        with receiver.lock:
                            receiver.give_sign()
                        receiver.changed()
                        signed = time.monotonic()
            elif not waiting:
                waiting = True
                self.status.folder(folder.name, waiting=True)
                log.warning("%s: waiting for the first complete copy from a "
                            "partner", folder.name)
            # Nothing can be received during a search, so that gets its time, too.
            pause = time.monotonic() - started
            if scanner.more:
                time.sleep(max(pause, 0.2))
            elif failed or not scanner.watching:
                time.sleep(max(pause, self.settings.scan_interval))
            else:
                time.sleep(pause)
                while time.monotonic() < complete:
                    if scanner.wait(self.settings.scan_interval):
                        # Files are left alone until they are that old.
                        time.sleep(SETTLE / 10 ** 9 + .1)
                        break

    def _expire(self, folders):
        """Or the state and the searches would grow forever."""
        before = to_filetime(time.time_ns() - TOMBSTONE_LIFE * 10 ** 9)
        for folder in folders:
            receiver = self.receivers[folder.name]
            with receiver.lock:
                count = receiver.state.expire(before)
            if count:
                log.info("%s: %d old deletions forgotten", folder.name, count)

    def _clean(self, folders):
        expired = None
        while True:
            if expired is None or time.monotonic() - expired > EXPIRE_INTERVAL:
                expired = time.monotonic()
                try:
                    self._expire(folders)
                except ERRORS as e:
                    log.warning("cannot forget old deletions: %s", e)
            for folder in folders:
                try:
                    count = self.receivers[folder.name].clean_foreign(
                        folder.conflict_size << 20)
                except ERRORS as e:
                    log.warning("%s: cannot delete old conflicts: %s",
                                folder.name, e)
                else:
                    if count:
                        print("%s: old conflicts deleted: %d"
                              % (folder.name, count), flush=True)
            time.sleep(CLEAN_INTERVAL)

    def _watch_config(self):
        confirmed = time.monotonic()
        while True:
            self._reload.wait(CONFIG_INTERVAL)
            self._reload.clear()
            for name in set(self.config) - set(self.receivers):
                try:
                    self._open(self.config[name])
                except ERRORS as e:
                    log.error("[%s] is not replicated: %s", name, e)
                else:
                    log.info("[%s] can be used again", name)
                    return self._end.put(RESTART)
            try:
                found = self.read_config()
            except adconfig.NotConfigured:
                raise
            except ERRORS as e:
                if time.monotonic() - confirmed > CONFIG_LIFETIME:
                    raise ReceiveError("configuration not confirmed for too "
                                       "long: %s" % e) from e
                log.warning("cannot read the configuration: %s", e)
                continue
            confirmed = time.monotonic()
            if found != self.config:
                log.info("the configuration has changed")
                return self._end.put(RESTART)

    # --- service ---

    def _connections(self):
        """{(partner, group, connection): {folder: (name, Receiver)}}"""
        found = {}
        for name, entry in self.config.items():
            if name not in self.receivers:
                continue
            for host, connection in entry.inbound.items():
                found.setdefault((host, entry.group, connection), {})[
                    entry.folder] = name, self.receivers[name]
        return found

    def check(self):
        """Show what the configuration leads to, without changing anything."""
        services = load_smb_conf(self.settings.smb_conf).services()
        for folder in self.settings.folders:
            _check_paths(folder)
            if folder.share not in services:
                raise ReceiveError("[%s] share %s is not in smb.conf"
                                   % (folder.name, folder.share))
        configured = self.read_config()
        for name, found in configured.items():
            if found.local not in self.settings.folders:
                print("[%s] from AD: path %s, share %s"
                      % (name, found.local.path, found.local.share))
            print("[%s] not replicated: files %s; directories %s" % (
                name, *(", ".join(p) or "-" for p in
                        (found.filter.files, found.filter.directories))))
            if found.read_only:
                print("[%s] read-only: local changes are reverted" % name)
            print("[%s] receives from: %s" % (
                name, ", ".join(sorted(found.inbound)) or "nobody"))
            print("[%s] sends to: %s" % (name, ", ".join(sorted(
                {p.split("$")[0].lower() for _, p in found.partners.values()}))
                or "nobody"))
        return 0 if all(f.name in configured for f in self.settings.folders) else 1

    def _open(self, found):
        """The Receiver of one folder."""
        folder = found.local
        with contextlib.ExitStack() as stack:
            root = None
            if folder not in self.settings.folders:
                # New in AD. Later, a missing directory is a missing mount.
                root = open_below(self.settings.base, folder.path,
                                  create=not os.path.exists(folder.state))
                stack.callback(os.close, root)
            _check_paths(folder)
            lock = os.open(folder.state + ".lock",
                           os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
            stack.callback(os.close, lock)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ReceiveError("another instance is running") from None
            acls = SambaAcls(load_smb_conf(self.settings.smb_conf), folder.share)
            state = stack.enter_context(contextlib.closing(State(folder.state)))
            path = folder.path if root is not None else os.path.realpath(folder.path)
            receiver = Receiver(path, state, found.folder, acls, root)
            receiver.set_filter(found.filter)
            receiver.set_read_only(found.read_only)
            stack.pop_all()  # open until the end of the process
        return receiver

    def _look_again(self):
        """The partner seems to know more than we do. Not more often than once
        in UNKNOWN_DELAY, because every computer of the domain can ask."""
        def look():
            self._unknown.release()
            self._reload.set()

        if self._unknown.acquire(blocking=False):
            timer = threading.Timer(UNKNOWN_DELAY, look)
            timer.daemon = True
            timer.start()

    def _wait_for_config(self):
        """With a base directory, an empty configuration is not an error."""
        while True:
            try:
                return self.read_config()
            except adconfig.NotConfigured as e:
                if not self.settings.base:
                    raise
                log.warning("%s; looking again in %d seconds", e,
                            WAITING_INTERVAL)
                self.status.set(problem=str(e))
            self._reload.wait(WAITING_INTERVAL)
            self._reload.clear()

    def run(self):
        settings = self.settings
        # In a thread, because this one may be waiting for the same event.
        signal.signal(signal.SIGHUP, lambda *_: threading.Thread(
            target=self._reload.set).start())

        # Two descriptors per connection of a partner, one per open file.
        _, most = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))

        self.status.start()
        self.config = self._wait_for_config()
        self.status.set(problem=None)
        os.sync()  # new names of an interrupted run may not be on disk yet
        partners, offered, folders = {}, {}, []
        for name, found in self.config.items():
            self.status.folder(
                name, group=found.local.group, folder=found.local.folder,
                path=found.local.path, readOnly=found.read_only, error=None,
                sends=sorted({p.split("$")[0].lower()
                              for _, p in found.partners.values()}))
            try:
                receiver = self._open(found)
            except ERRORS as e:
                log.error("[%s] is not replicated: %s", name, e)
                self.status.folder(name, error=str(e))
                continue
            folders.append(found.local)
            self.receivers[name] = receiver
            partners.update(found.partners)
            offered[found.folder] = found.group, Replica(receiver)
            offered[found.folder][1].read_only = found.read_only
        if not folders:
            raise ReceiveError("no folder can be used")
        if partners:
            handler = server.Handler(partners, offered,
                                     unknown=self._look_again)
            own = rpcserver.Server(frstrans.INTERFACE, handler, port=settings.port,
                                   keytab=settings.keytab,
                                   allowed=handler.is_partner)
            log.info("partners can connect to port %d", own.port)
            if settings.endpoint_mapper:
                rpcserver.Server(dcerpc.EPMAPPER, rpcserver.EndpointMapper(
                    {frstrans.INTERFACE: own.port}), port=135)
        for (host, group, connection), shared in self._connections().items():
            self._start(self._receive, host, group, connection, shared)
        for folder in folders:
            self._start(self._scan, folder, self.receivers[folder.name])
        self._start(self._watch_config)
        self._start(self._clean, folders)
        signal.signal(signal.SIGTERM, lambda *_: self._end.put(None))
        reason = self._end.get()
        # Finish what is being written, then leave the threads behind.
        end = time.monotonic() + 30
        for receiver in self.receivers.values():
            if not receiver.lock.acquire(timeout=max(0, end - time.monotonic())):
                log.warning("stopped in the middle of a transfer")
        if reason is None:
            sys.stdout.flush()
            os._exit(0)  # Python would complain about threads that are printing
        if reason is RESTART:  # locks and connections end with this program
            sys.stdout.flush()
            os.execv(sys.executable, [sys.executable, *sys.orig_argv[1:]])
        raise ReceiveError(reason)


def open_below(base, path, create=False):
    """Open the directory path, which AD has chosen, without following links:
    users may be able to put some below base."""
    base = os.path.realpath(base)
    fd = os.open(base, DIRECTORY_FLAGS)
    for name in os.path.relpath(path, base).split(os.sep):
        above = fd
        try:
            if name in ("", ".", ".."):
                raise ReceiveError("%s is not below %s" % (path, base))
            if create:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(name, 0o755, dir_fd=above)
            fd = os.open(name, DIRECTORY_FLAGS, dir_fd=above)
        finally:
            os.close(above)
    return fd


def _check_paths(folder):
    if not os.path.isdir(folder.path):
        raise ReceiveError("%s is not a directory" % folder.path)
    if not os.path.isdir(os.path.dirname(folder.state)):
        raise ReceiveError("%s does not exist" % os.path.dirname(folder.state))


if __name__ == "__main__":
    sys.exit(main())
