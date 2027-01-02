"""Read-only members: revert what is changed here.

Windows refuses every access that would change a read-only replicated folder.
Without a file system driver this is only possible for clients, with
"read only = yes" for the Samba share. Everything else is found like in
scanner.py, but instead of a new version the object gets its old state back:

- What is not replicated is put aside, like the losers of conflicts.
- What was moved goes back to its place.
- What was changed or deleted is fetched from a partner again. The state
  remembers it until that has worked.
"""

import logging
import os
import time

from .receiver import INCOMPLETE, key
from .scanner import PORTION, Changed, Later, Scanner

log = logging.getLogger("dfsr-readonly")


class Guard(Scanner):
    def check(self):
        """Revert what is possible here, return the updates to fetch: give them
        to Receiver.repair(). If self.more is set, call it again at once."""
        with self._receiver.lock:
            return self._check()

    def _check(self):
        receiver, state = self._receiver, self._state
        started = time.monotonic()
        entries, blocked, known, _, missing = self._compare()
        now = time.monotonic()
        self._deadline = now + max(PORTION, 2 * (now - started))
        self._read, self.more = 0, False
        wanted, away = set(), []
        for entry in entries:
            parent = entry.parent.uid if entry.parent else receiver.root_uid
            record = known.get(entry.uid)
            if record is None or (record.parent, record.name) != (parent,
                                                                  entry.name):
                away.append(entry)
                continue
            if record.order == INCOMPLETE:
                continue
            try:
                fields, seen = self._examine(entry, record)
            except Later:
                self.more = True
                continue
            except (Changed, FileNotFoundError):
                continue  # somebody is writing, the next search will find it
            except (OSError, RuntimeError) as e:
                log.warning("%s: %s", entry.name, e)
                continue
            if fields:
                log.warning("read-only: %s was changed here", entry.name)
                wanted.add(entry.uid)
            elif seen != record.seen:
                state.see(entry.uid, seen)
        hidden = {e.uid for e in blocked}
        for uid, record in missing.items():
            if not self._below(uid, hidden, known) and record.order != INCOMPLETE:
                log.warning("read-only: %s was deleted here", record.name)
                wanted.add(uid)
        # First what is inside, so that nothing known goes away with a new
        # directory.
        moved = [e for e in reversed(away) if self._put_away(e)]
        for entry in reversed([e for e in moved if e.uid]):  # parents first
            if not receiver.put_back(entry.uid):
                wanted.add(entry.uid)
        if moved:
            self.more = True  # their content was not compared
        if wanted:
            state.spoil(wanted)
        return [] if state.former else state.spoiled()

    def _put_away(self, entry):
        receiver = self._receiver
        try:
            os.close(self._open(entry))  # is it still the same?
            parent = (self._open(entry.parent) if entry.parent
                      else os.dup(receiver._root_fd))
        except (OSError, Changed):
            return False
        try:
            if entry.uid is None:
                receiver._keep_foreign(entry.name, parent)
            else:
                log.warning("read-only: %s was moved here", entry.name)
                os.rename(entry.name, key(entry.uid), src_dir_fd=parent,
                          dst_dir_fd=receiver._staging_fd)
        except OSError as e:
            log.warning("%s: %s", entry.name, e)
            return False
        finally:
            os.close(parent)
        return True
