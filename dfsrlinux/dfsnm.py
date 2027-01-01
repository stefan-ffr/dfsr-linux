"""Namespace management as the Windows tools expect it ([MS-DFSNM]).

The DFS console, the cmdlets and dfsutil ask a server of the namespace for
everything, on the pipe netdfs. It writes to AD with its machine account, for
which the tools grant access to the namespace when they add a server.
"""

import logging
import uuid

from . import ndr
from .dcerpc import RpcFault
from .directory import DirectoryError
from .namespaces import PRIORITY_CODES
from .nsadmin import (ACCESS_DENIED, FORCE_SYNC, INVALID_PARAMETER,
                      NOT_SUPPORTED, RESYNCHRONIZE, Refused)
from .rpcserver import FAULT_OP_RANGE

INTERFACE = (uuid.UUID("4fc742e0-4a10-11cf-8273-00aa004ae673"), 3)
VERSION = 6  # Windows Server 2008 and later
OK, INTERNAL_ERROR, NO_MORE_ITEMS = 0, 1359, 259
ABDE = 1
FLAVOR_AD = 0x200
MAX_PATH, MAX_DESCRIPTOR = 32768, 65536
GET_LEVELS = {1, 2, 3, 4, 5, 6, 7, 8, 9, 50, 100, 150}
ENUM_LEVELS = {1, 2, 3, 4, 5, 6, 8, 9}
PRIORITIES = {name: code for code, name in PRIORITY_CODES.items()}

log = logging.getLogger("dfs-management")


class _Writer(ndr.Writer):
    """What pointers point to follows after the structure itself."""

    def __init__(self):
        super().__init__()
        self._next = 0x20000

    def pointer(self, present=True):
        if not present:
            return self.u32(0)
        self.u32(self._next)
        self._next += 4
        return self

    def text(self, value):
        self.u32(len(value.encode("utf-16-le", "surrogatepass")) // 2 + 1)
        return self.string(value)


def _write_item(w, level, item):
    """One DFS_INFO_n. Returns a function for what its pointers point to."""
    w.pointer()
    if level > 1:
        w.pointer()
        w.u32(item.state | (FLAVOR_AD if item.root else 0))
    if level > 3:
        w.u32(item.timeout).guid(item.guid)
    if level > 4:
        w.u32(item.flags).u32(0)  # no size of the metadata, as Windows
    if level > 7:
        w.u32(len(item.descriptor)).pointer(bool(item.descriptor))
    if level > 1:
        w.u32(len(item.targets))
    with_targets = level in (3, 4, 6, 9)
    if with_targets:
        w.pointer()

    def rest():
        w.text(item.path)
        if level > 1:
            w.text(item.comment)
        if level > 7 and item.descriptor:
            w.u32(len(item.descriptor)).bytes(item.descriptor)
        if with_targets:
            w.u32(len(item.targets))
            for t in item.targets:
                w.u32(2 if t.online else 1).pointer().pointer()
                if level > 4:
                    w.u32(PRIORITIES[t.priority_class]).u16(t.rank).u16(0)
            for t in item.targets:
                server, _, share = t.path.strip("\\").partition("\\")
                w.text(server).text(share)
    return rest


def _read_settings(reader, level):
    """DFS_INFO_100 to 107 and 150 as arguments of Management.set"""
    if reader.u32() != level or not reader.u32():
        raise Refused(INVALID_PARAMETER, "no data")
    if level == 100:
        return {"comment": _text(reader, reader.u32()) or ""}
    if level == 101:
        return {"state": reader.u32()}
    if level == 102:
        return {"timeout": reader.u32()}
    if level == 103:
        return {"flags": (reader.u32(), reader.u32())}
    if level in (104, 106):
        settings = {"state": reader.u32()} if level == 106 else {}
        settings["priority"] = (reader.u32(), reader.u16())
        reader.u16()
        return settings
    if level in (105, 107):
        comment = reader.u32()
        settings = {"state": reader.u32(), "timeout": reader.u32(),
                    "flags": (reader.u32(), reader.u32())}
        size, pointer = (reader.u32(), reader.u32()) if level == 107 else (0, 0)
        # No comment: leave it alone. An empty one removes it.
        text = _text(reader, comment)
        if text is not None:
            settings["comment"] = text
        if pointer:
            settings["descriptor"] = _blob(reader, size)
        return settings
    if level == 150:
        size, pointer = reader.u32(), reader.u32()
        return {"descriptor": _blob(reader, size) if pointer else b""}
    raise Refused(INVALID_PARAMETER, "level %d" % level)


def _text(reader, pointer):
    return reader.conformant_string(MAX_PATH) if pointer else None


def _blob(reader, size):
    if reader.u32() != size or size > MAX_DESCRIPTOR:
        raise ndr.NdrError("invalid array bounds")
    return reader.bytes(size)


def _printable(text):
    """Nobody writes lines of their own into the log."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in str(text))


class Handler:
    def __init__(self, management, changed=lambda notify: None):
        """management(sids) is a context manager that gives a Management.
        changed is called with its list of servers to notify."""
        self._management, self._changed = management, changed
        self._operations = {
            0: self._version, 1: self._add, 2: self._remove, 3: self._set,
            4: self._get, 5: self._enum, 6: self._move, 21: self._enum_ex,
            23: self._add_root_target, 24: self._remove_root_target,
            25: self._supported}

    def handle(self, call):
        operation = self._operations.get(call.opnum)
        if not operation:
            log.info("operation %d is not supported", call.opnum)
            raise RpcFault(FAULT_OP_RANGE)
        writer = _Writer()
        operation(call.peer, ndr.Reader(call.stub), writer)
        call.reply(writer.data())

    def _try(self, identity, what, function):
        """(status, result)"""
        try:
            with self._management(identity.sids) as management:
                return OK, function(management)
        except Refused as e:
            log.log(logging.WARNING if e.status == ACCESS_DENIED
                    else logging.INFO, "%s: %s: refused: %s",
                    *map(_printable, (identity.account, what, e)))
            return e.status, None
        except (DirectoryError, OSError, RuntimeError, ValueError) as e:
            log.error("%s: %s: %s",
                      *map(_printable, (identity.account, what, e)))
            return INTERNAL_ERROR, None

    def _change(self, identity, writer, what, function):
        def run(management):
            function(management)
            return management.notify

        status, notify = self._try(identity, what, run)
        if status == OK:
            log.warning("%s: %s", *map(_printable, (identity.account, what)))
            self._changed(notify)
        writer.u32(status)

    def _version(self, identity, reader, writer):
        writer.u32(VERSION)

    def _supported(self, identity, reader, writer):
        origin = reader.u16()
        writer.u32(2).u32(0).u64(ABDE)
        # Windows names version 1 for its own, stand-alone namespaces. There
        # are none here.
        writer.u32(0).u32(0).u64(0)
        writer.u32(OK if origin in (1, 2) else INVALID_PARAMETER)

    # --- changes ---------------------------------------------------------

    def _add(self, identity, reader, writer):
        path = reader.conformant_string(MAX_PATH)
        server = reader.conformant_string(MAX_PATH)
        share = reader.unique_string(MAX_PATH)
        comment, flags = reader.unique_string(MAX_PATH), reader.u32()
        self._change(identity, writer,
                     "add \\\\%s\\%s to %s" % (server, share, path),
                     lambda m: m.add(path, server, share, comment, flags))

    def _remove(self, identity, reader, writer):
        path = reader.conformant_string(MAX_PATH)
        server = reader.unique_string(MAX_PATH)
        share = reader.unique_string(MAX_PATH)
        what = "remove %s" % path if not server else (
            "remove \\\\%s\\%s from %s" % (server, share, path))
        self._change(identity, writer, what,
                     lambda m: m.remove(path, server, share))

    def _move(self, identity, reader, writer):
        path = reader.conformant_string(MAX_PATH)
        new, flags = reader.conformant_string(MAX_PATH), reader.u32()
        self._change(identity, writer, "move %s to %s" % (path, new),
                     lambda m: m.move(path, new, flags))

    def _set(self, identity, reader, writer):
        path = reader.conformant_string(MAX_PATH)
        server = reader.unique_string(MAX_PATH)
        share = reader.unique_string(MAX_PATH)
        try:
            settings = _read_settings(reader, reader.u32())
        except Refused as e:
            log.info("%s: change %s: %s",
                     *map(_printable, (identity.account, path, e)))
            writer.u32(e.status)
            return
        shown = {k: "..." if k == "descriptor" else v
                 for k, v in settings.items()}
        if settings.get("state") in (RESYNCHRONIZE, FORCE_SYNC):
            # Another server has changed something, or somebody is impatient.
            status, _ = self._try(identity, "read %s again" % path,
                                  lambda m: m.set(path, server, share, settings))
            if status == OK:
                self._changed([])
            writer.u32(status)
            return
        self._change(identity, writer, "change %s%s: %s" % (
            path, " at \\\\%s\\%s" % (server, share) if server else "", shown),
            lambda m: m.set(path, server, share, settings))

    def _add_root_target(self, identity, reader, writer):
        path = reader.unique_string(MAX_PATH)
        target = reader.unique_string(MAX_PATH)
        version, comment = reader.u32(), reader.unique_string(MAX_PATH)
        new, flags = bool(reader.u8()), reader.u32()
        self._change(identity, writer, "make %s a server of %s" % (target, path),
                     lambda m: m.add_root_target(
                         path, target, version, comment, new, flags))

    def _remove_root_target(self, identity, reader, writer):
        path = reader.unique_string(MAX_PATH)
        target, flags = reader.unique_string(MAX_PATH), reader.u32()
        self._change(identity, writer,
                     "%s no longer serves %s" % (target, path),
                     lambda m: m.remove_root_target(path, target, flags))

    # --- reading ---------------------------------------------------------

    def _get(self, identity, reader, writer):
        path = reader.conformant_string(MAX_PATH)
        reader.unique_string(MAX_PATH)
        reader.unique_string(MAX_PATH)
        level = reader.u32()
        status, item = INVALID_PARAMETER, None
        if level in GET_LEVELS:
            status, item = self._try(identity, "read %s" % path,
                                     lambda m: m.get(path))
        if item and not item.root and level in (7, 50):
            status, item = INVALID_PARAMETER, None
        if item and item.root and level == 150:
            status, item = NOT_SUPPORTED, None
        writer.u32(level).pointer(bool(item))
        if item:
            if level < 10 and level != 7:
                _write_item(writer, level, item)()
            elif level == 7:
                writer.guid(uuid.UUID(int=0))  # as Windows does
            elif level == 50:
                writer.align(8).u32(2).u32(0).u64(ABDE)
            elif level == 100:
                writer.pointer().text(item.comment)
            else:
                writer.u32(len(item.descriptor))
                writer.pointer(bool(item.descriptor))
                if item.descriptor:
                    writer.u32(len(item.descriptor)).bytes(item.descriptor)
        writer.u32(status)

    def _enum(self, identity, reader, writer):
        level = reader.u32()
        reader.u32()
        # Windows refuses this for namespaces in AD as well.
        self._write_list(writer, reader, level, NOT_SUPPORTED, [])

    def _enum_ex(self, identity, reader, writer):
        path, level = reader.conformant_string(MAX_PATH), reader.u32()
        reader.u32()  # the preferred size; everything is returned at once
        status, items = INVALID_PARAMETER, []
        if level in ENUM_LEVELS:
            status, items = self._try(identity, "list %s" % path,
                                      lambda m: m.enumerate(path))
        elif level == 300:
            status, items = self._try(identity, "list namespaces",
                                      lambda m: m.roots())
        self._write_list(writer, reader, level, status, items or [])

    def _write_list(self, writer, reader, level, status, items):
        """The rest of the arguments is both input and output."""
        structure = bool(reader.u32())
        if structure:
            if (reader.u32(), reader.u32()) != (level, level):
                raise ndr.NdrError("contradictory levels")
            if reader.u32() and (reader.u32() or reader.u32()):
                raise ndr.NdrError("unexpected entries")
        resume = reader.u32() if reader.u32() else None
        if status == OK and (resume or not items):
            status, items = NO_MORE_ITEMS, []
        writer.pointer(structure)
        if structure:
            writer.u32(level).u32(level).pointer()
            writer.u32(len(items)).pointer(bool(items))
            if items:
                writer.u32(len(items))
                if level == 300:
                    for _ in items:
                        writer.u32(FLAVOR_AD).pointer()
                    for item in items:
                        writer.text(item)
                else:
                    for rest in [_write_item(writer, level, i) for i in items]:
                        rest()
        writer.pointer(resume is not None)
        if resume is not None:
            writer.u32(len(items))
        writer.u32(status)
