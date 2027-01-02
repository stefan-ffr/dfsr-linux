"""What dfsr-sync is doing, in a file for dfsr-web."""

import contextlib
import grp
import json
import os
import socket
import threading
import time

from . import __version__

PATH = "/run/dfsr-linux/status.json"
GROUP = "dfsr-web"  # may read it: it contains paths and names of servers
INTERVAL = 2


class Status:
    """Everything is optional: replication never fails because of this."""

    def __init__(self, path=PATH, host=None):
        self.path = path
        self._lock = threading.Lock()
        self._changed = threading.Event()
        self._content = {"version": __version__, "pid": os.getpid(),
                         "host": host or socket.getfqdn(),
                         "started": int(time.time()), "problem": None,
                         "folders": {}}

    def set(self, **values):
        with self._lock:
            self._content.update(values)
        self._changed.set()

    def folder(self, name, **values):
        with self._lock:
            self._content["folders"].setdefault(
                name, {"partners": {}}).update(values)
        self._changed.set()

    def partner(self, name, host, state=None, **values):
        """state: connecting, working, current or error"""
        with self._lock:
            partner = self._content["folders"].setdefault(
                name, {"partners": {}})["partners"].setdefault(host, {})
            if state and partner.get("state") != state:
                partner.update(state=state, since=int(time.time()))
            partner.update(values)
        self._changed.set()

    def write(self):
        with self._lock:
            text = json.dumps({**self._content, "written": int(time.time())})
        new = self.path + ".new"
        fd = os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                     0o600)
        with open(fd, "w", encoding="utf-8") as f:
            f.write(text)
            with contextlib.suppress(KeyError, PermissionError):
                os.fchown(fd, -1, grp.getgrnam(GROUP).gr_gid)
                os.fchmod(fd, 0o640)
        os.replace(new, self.path)

    def start(self):
        """Keep the file up to date. Without the directory, as for a service of
        somebody else, nothing happens."""
        if not os.path.isdir(os.path.dirname(self.path)):
            return

        def run():
            while True:
                self._changed.wait(30)  # also a sign of life
                self._changed.clear()
                with contextlib.suppress(OSError):
                    self.write()
                time.sleep(INTERVAL)
        threading.Thread(target=run, daemon=True).start()
