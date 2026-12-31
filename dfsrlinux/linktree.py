"""Mirror namespace links as Samba "msdfs:" symlinks.

Link paths come from AD and are treated as untrusted: every directory is opened
relative to its parent with O_NOFOLLOW, so no path can leave the root. Only
symlinks and directories recorded in the state file are ever changed or
removed; anything else in the way is reported and left alone.
"""

import errno
import json
import os
from collections import namedtuple

from .namespaces import sorted_targets

MAX_TARGETS = 256   # MAX_REFERRAL_COUNT in Samba
MAX_CONTENT = 4000  # below PATH_MAX, the limit for a symlink

Result = namedtuple("Result", "created updated removed unchanged warnings")


def link_content(targets):
    """Return the symlink content, or None if no target is usable."""
    usable = []
    for t in sorted_targets(targets):
        path = t.path.strip("\\")
        # ',' separates targets in Samba's format and cannot be escaped.
        if not t.online or "\\" not in path or any(
                c in ",/" or ord(c) < 0x20 for c in path):
            continue
        usable.append(path)
    if not usable:
        return None
    content = "msdfs:" + ",".join(usable[:MAX_TARGETS])
    while len(content.encode("utf-8")) > MAX_CONTENT:
        content = content.rpartition(",")[0]
    return content or None


def _split(path):
    parts = path.split("/")
    for part in parts:
        if part in ("", ".", "..") or "\\" in part or any(
                ord(c) < 0x20 for c in part) or len(part.encode("utf-8")) > 255:
            return None
    return parts


def plan(links):
    """Return ({path: symlink content}, warnings).

    SMB names are case-insensitive, so directories that differ only in case are
    merged under the first spelling.
    """
    wanted, warnings, spelling, taken = {}, [], {}, {}
    # Shorter paths first: a link hides everything below it.
    for link in sorted(links, key=lambda k: (k.path.count("/"), k.path)):
        parts = _split(link.path)
        if parts is None:
            warnings.append("%r: invalid link path, skipped" % link.path)
            continue
        folded = [p.casefold() for p in parts]
        prefixes = [tuple(folded[:i]) for i in range(1, len(folded) + 1)]
        clash = next((taken[p] for p in prefixes if p in taken), None)
        if clash:
            warnings.append("%s: hidden by link %s, skipped" % (link.path, clash))
            continue
        content = link_content(link.targets) if link.online else None
        if content is None:
            warnings.append("%s: offline or no usable target, not published"
                            % link.path)
            continue
        for i, prefix in enumerate(prefixes):
            spelling.setdefault(prefix, parts[i])
        path = "/".join(spelling[p] for p in prefixes)
        taken[prefixes[-1]] = path
        wanted[path] = content
    return wanted, warnings


class LinkTree:
    def __init__(self, root, state_file, dry_run=False):
        self.root = root
        self.state_file = state_file
        self.dry_run = dry_run
        self.state = {"root": os.path.realpath(root), "links": {}, "dirs": []}
        try:
            with open(state_file, encoding="utf-8") as f:
                loaded = json.load(f)
        except FileNotFoundError:
            return
        if loaded.get("root") != self.state["root"]:
            raise ValueError("%s belongs to %s, not to %s" % (
                state_file, loaded.get("root"), self.state["root"]))
        self.state = loaded

    def _save(self):
        if self.dry_run:
            return
        tmp = self.state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.state, f, indent=1, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.state_file)

    def _open_parent(self, path, create=False):
        """Return (fd of the parent directory, last component)."""
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
        *parents, name = path.split("/")
        fd = os.open(self.root, flags)
        try:
            for i, part in enumerate(parents):
                try:
                    child = os.open(part, flags | os.O_NOFOLLOW, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    where = "/".join(parents[:i + 1])
                    if where not in self.state["dirs"]:
                        self.state["dirs"].append(where)
                    self._save()  # recorded first: never lose track of it
                    os.mkdir(part, 0o755, dir_fd=fd)
                    child = os.open(part, flags | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
        except BaseException:
            os.close(fd)
            raise
        return fd, name

    @staticmethod
    def _current(fd, name):
        """Symlink content, None if missing, False if it is something else."""
        try:
            return os.readlink(name, dir_fd=fd)
        except FileNotFoundError:
            return None
        except OSError as e:
            if e.errno == errno.EINVAL:
                return False
            raise

    def _read(self, path):
        try:
            fd, name = self._open_parent(path)
        except FileNotFoundError:
            return None
        except OSError as e:
            if e.errno in (errno.ENOTDIR, errno.ELOOP):
                return False
            raise
        try:
            return self._current(fd, name)
        finally:
            os.close(fd)

    def _write(self, path, content):
        fd, name = self._open_parent(path, create=True)
        tmp = ".dfsnd-tmp"
        try:
            self.state["links"][path] = content
            self._save()
            try:
                os.unlink(tmp, dir_fd=fd)
            except FileNotFoundError:
                pass
            os.symlink(content, tmp, dir_fd=fd)
            os.rename(tmp, name, src_dir_fd=fd, dst_dir_fd=fd)
        finally:
            os.close(fd)

    def _remove(self, path):
        fd, name = self._open_parent(path)
        try:
            os.unlink(name, dir_fd=fd)
        finally:
            os.close(fd)

    def _remove_empty_dirs(self):
        for path in sorted(self.state["dirs"], key=lambda d: -d.count("/")):
            if any(p.startswith(path + "/") for p in self.state["links"]):
                continue
            try:
                fd, name = self._open_parent(path)
                try:
                    os.rmdir(name, dir_fd=fd)
                finally:
                    os.close(fd)
            except FileNotFoundError:
                pass
            except OSError as e:
                if e.errno in (errno.ENOTEMPTY, errno.EEXIST):
                    continue  # someone put a file there; keep it
                if e.errno not in (errno.ENOTDIR, errno.ELOOP):
                    raise
            self.state["dirs"].remove(path)

    def sync(self, links):
        wanted, warnings = plan(links)
        result = Result([], [], [], [], warnings)
        owned = self.state["links"]

        for path in sorted(set(owned) - set(wanted)):
            current = self._read(path)
            if current is None or current == owned[path]:
                if current is not None:
                    result.removed.append(path)
                    if not self.dry_run:
                        self._remove(path)
            else:
                warnings.append("%s: changed by someone else, not removed" % path)
            if not self.dry_run:
                del owned[path]

        if not self.dry_run:
            # Before creating: a link may take the place of a directory.
            self._remove_empty_dirs()

        for path, content in sorted(wanted.items()):
            current = self._read(path)
            if current == content:
                result.unchanged.append(path)
                owned[path] = content
                continue
            if current is not None and current != owned.get(path):
                warnings.append("%s: not created by dfsnd, left alone" % path)
                continue
            (result.created if current is None else result.updated).append(path)
            if not self.dry_run:
                self._write(path, content)

        self._save()
        return result
