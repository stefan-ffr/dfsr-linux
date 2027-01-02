"""Read and write one file with everything Samba needs to serve it.

Everything is applied to the opened object, never to a path: users of the share
can rename directories at any time.
"""

import concurrent.futures
import ctypes
import errno
import functools
import hashlib
import os
import stat
import struct

from . import marshal

DIRECTORY, SPARSE, REPARSE_POINT = 0x10, 0x200, 0x400
# readonly, hidden, system, archive, not content indexed
KEPT_ATTRIBUTES = 0x1 | 0x2 | 0x4 | 0x20 | 0x2000
EPOCH = 116444736000000000  # 1970 as FILETIME
SELF_RELATIVE = 0x8000


def listing(fd):
    """The names in an open directory, as of now. Btrfs shows what was there
    when the descriptor was opened, so a new one is needed each time."""
    fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=fd)
    try:
        return os.listdir(fd)
    finally:
        os.close(fd)


class Unsupported(Exception):
    """This object cannot be stored here; retrying does not help."""


def to_ns(filetime):
    """FILETIME covers a larger range than the signed 64 bits used here."""
    return max(-2 ** 63, min(2 ** 63 - 1, (filetime - EPOCH) * 100))


def dos_attributes(attributes, created):
    """Samba's user.DOSATTRIB, version 5 (librpc/idl/xattr.idl)."""
    return struct.pack("<2xHIIIQ", 5, 5, 0x11, attributes, created)


def _own_working_directory():
    """From now on chdir() affects the calling thread only."""
    clone_fs = 0x200
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.unshare(clone_fs):
        raise OSError(ctypes.get_errno(), "unshare")


@functools.cache
def _acl_thread():
    return concurrent.futures.ThreadPoolExecutor(1, "acl", _own_working_directory)


class SambaAcls:
    """Reads and sets NT ACLs through the VFS modules of a configured share.

    All calls for all shares run in one thread: Samba's functions are not made
    for several, and reading needs a working directory of its own.
    """

    def __init__(self, lp, share):
        from samba.auth_util import system_session_unix
        if share not in lp.services():
            raise ValueError("share %s is not in smb.conf" % share)
        # smbd's functions use source3's own copy of the configuration
        from samba.samba3 import param as s3param
        s3param.get_context().load(lp.configfile)
        self._share = share
        self._session = system_session_unix()

    def apply(self, path, descriptor, control):
        _acl_thread().submit(self._apply, path, descriptor, control).result()

    def _apply(self, path, descriptor, control):
        from samba.dcerpc import security
        from samba.ndr import ndr_unpack
        from samba.samba3 import smbd
        sd = ndr_unpack(security.descriptor, descriptor)
        sd.type = control | SELF_RELATIVE
        info = (security.SECINFO_OWNER | security.SECINFO_GROUP
                | security.SECINFO_DACL)
        if sd.sacl is not None:
            info |= security.SECINFO_SACL
        else:
            sd.type &= ~(security.SEC_DESC_SACL_PRESENT
                         | security.SEC_DESC_SACL_AUTO_INHERITED)
        smbd.set_nt_acl(path, info, sd, self._session, service=self._share)


    def read(self, fd):
        """Return (self-relative descriptor, control bits)."""
        return _acl_thread().submit(self._read, fd).result()

    def _read(self, fd):
        # Samba does not read through /proc/self/fd, only by name. Make sure
        # that the name stands for the opened file.
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            os.fchdir(fd)
            name = "."
        else:
            directory, name = os.path.split(os.readlink("/proc/self/fd/%d" % fd))
            os.chdir(directory)

        def check():
            if not os.path.samestat(os.stat(name, follow_symlinks=False), info):
                raise FileNotFoundError(errno.ENOENT, "file was moved", name)

        try:
            check()
            result = self._read_name(name)
            check()
            return result
        except FileNotFoundError:
            check()  # raises again if the file is really gone
            raise RuntimeError("Samba cannot read the ACL of %s" % name) from None
        finally:
            os.chdir("/")

    def _read_name(self, name):
        from samba.dcerpc import security
        from samba.ndr import ndr_pack
        from samba.samba3 import smbd
        sd = smbd.get_nt_acl(
            name, security.SECINFO_OWNER | security.SECINFO_GROUP
            | security.SECINFO_DACL | security.SECINFO_SACL,
            self._session, service=self._share)
        sd.type |= SELF_RELATIVE
        return ndr_pack(sd), sd.type


def to_filetime(ns):
    return max(0, ns // 100 + EPOCH)


def read_dos_attributes(fd):
    """(attributes, creation time or None) from user.DOSATTRIB."""
    try:
        data = os.getxattr(fd, "user.DOSATTRIB")
    except OSError:
        return 0, None
    if len(data) >= 28:
        version, _, valid, attributes = struct.unpack_from("<2xHIII", data)
        offset = {4: 24, 5: 16}.get(version)
        if offset and len(data) >= offset + 8:
            created, = struct.unpack_from("<Q", data, offset)
            return (attributes if valid & 1 else 0,
                    created if valid & 0x10 and created else None)
    return 0, None


def metadata_digest(fd):
    """Changes with permissions, attributes and alternate data streams."""
    info = os.fstat(fd)
    digest = hashlib.sha1(b"%o %d %d" % (info.st_mode, info.st_uid, info.st_gid))
    for name in sorted(os.listxattr(fd)):
        if name == "security.selinux":
            continue
        try:
            value = os.getxattr(fd, name)
        except OSError as e:
            if e.errno != errno.ENODATA:
                raise
            continue
        digest.update(b"\0%s\0%d\0" % (os.fsencode(name), len(value)) + value)
    return digest.hexdigest()


class ObjectReader:
    """One local file or directory as DFS-R transfers it."""

    def __init__(self, fd, acls=None):
        self._fd, self._acls = fd, acls
        info = os.fstat(fd)
        self._info = info
        self._directory = stat.S_ISDIR(info.st_mode)
        attributes, created = read_dos_attributes(fd)
        attributes &= KEPT_ATTRIBUTES
        if self._directory:
            attributes |= DIRECTORY
        self.attributes = attributes or 0x80  # FILE_ATTRIBUTE_NORMAL
        self.created = created or to_filetime(min(info.st_mtime_ns,
                                                  info.st_ctime_ns))
        self._digest = hashlib.sha1()

    @property
    def hash(self):
        """Valid after chunks() has ended."""
        return self._digest.digest()

    def chunks(self):
        """The marshaled file. fd has to be opened for reading."""
        descriptor, control = b"", SELF_RELATIVE
        if self._acls:
            descriptor, control = self._acls.read(self._fd)
        info = self._info
        self._digest = hashlib.sha1()
        size = 0 if self._directory else info.st_size
        meta = marshal.Metadata(
            self.created, to_filetime(info.st_atime_ns),
            to_filetime(info.st_mtime_ns), to_filetime(info.st_ctime_ns),
            self.attributes, control, size)
        return marshal.build(meta, descriptor, self._streams(size), self._digest)

    def _streams(self, size):
        if size:
            yield None, size, self._content(size)
        for name in sorted(os.listxattr(self._fd)):
            if name.startswith("user.DosStream.") and name.endswith(":$DATA"):
                # vfs_streams_xattr stores a trailing NUL
                data = os.getxattr(self._fd, name)[:-1]
                yield ":" + name[len("user.DosStream."):], len(data), [data]

    def _content(self, size):
        offset = 0
        while offset < size:
            data = os.pread(self._fd, min(1 << 20, size - offset), offset)
            if not data:
                return
            offset += len(data)
            yield data


class ObjectWriter:
    """Sink for marshal.parse()."""

    def __init__(self, path, is_directory, acls=None, dir_fd=None):
        self._acls = acls
        self._directory = is_directory
        self._meta = self._descriptor = None
        self._stream = None      # name of the open alternate stream
        self._content = b""      # its data
        self._offset = 0
        self._received = False   # main content
        flags = os.O_CLOEXEC | os.O_NOFOLLOW
        if is_directory:
            self._fd = os.open(path, flags | os.O_RDONLY | os.O_DIRECTORY,
                               dir_fd=dir_fd)
        else:
            self._fd = os.open(path, flags | os.O_RDWR | os.O_CREAT | os.O_EXCL,
                               0o600, dir_fd=dir_fd)

    def close(self):
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None

    # --- marshal sink ---

    def metadata(self, meta):
        if bool(meta.attributes & DIRECTORY) != self._directory:
            raise ValueError("file type differs from the update")
        self._meta = meta

    def compression(self, data):
        pass  # NTFS compression has no meaning here

    def reparse(self, data):
        raise Unsupported("reparse point")

    def security(self, data):
        self._descriptor = data

    def stream(self, name, attributes, size):
        self._finish_stream()
        if name is None:
            if self._directory:
                raise ValueError("directory with file content")
            if self._received:
                raise ValueError("file content was sent twice")
            self._received = True
            return
        parts = name.split(":")
        if len(parts) != 3 or parts[0] or not parts[1] or parts[2] != "$DATA":
            raise Unsupported("stream %r" % name)
        if size > 65536:
            raise Unsupported("stream %r is larger than an xattr can be" % name)
        self._stream = parts[1]

    def sparse(self, offset):
        if self._stream is not None:
            raise Unsupported("sparse alternate stream")
        self._offset = offset

    def data(self, data):
        if self._stream is not None:
            self._content += data
            return
        view = memoryview(data)
        while view:
            count = os.pwrite(self._fd, view, self._offset)
            self._offset += count
            view = view[count:]

    def _finish_stream(self):
        if self._stream is not None:
            # vfs_streams_xattr stores a trailing NUL
            self._xattr("user.DosStream.%s:$DATA" % self._stream,
                        self._content + b"\0")
        self._stream, self._content = None, b""

    def _xattr(self, name, value):
        try:
            os.setxattr(self._fd, name, value)
        except (OSError, UnicodeEncodeError) as e:
            if getattr(e, "errno", None) in (errno.EIO, errno.EDQUOT):
                raise
            raise Unsupported("%s: %s" % (name, e)) from e

    # --- after everything was received ---

    def finish(self, durable=True):
        """Without durable the caller has to take care of it, see
        Receiver._settle()."""
        self._finish_stream()
        meta = self._meta
        if meta is None:
            raise ValueError("no metadata received")
        # The hash of the partner can be outdated, so it proves nothing.
        if not self._directory:
            # A sparse file ends with a block that only has the offset.
            if self._offset != meta.size:
                raise ValueError("received %d of %d bytes"
                                 % (self._offset, meta.size))
            os.ftruncate(self._fd, meta.size)
        if self._acls:
            if not self._descriptor:
                raise ValueError("no permissions received")
            self._acls.apply("/proc/self/fd/%d" % self._fd, self._descriptor,
                             meta.sd_control)
        attributes = meta.attributes & KEPT_ATTRIBUTES
        attributes |= DIRECTORY if self._directory else 0
        self._xattr("user.DOSATTRIB", dos_attributes(attributes, meta.created))
        os.utime(self._fd, ns=self.times)
        if durable:
            os.fsync(self._fd)

    @property
    def identity(self):
        """Inode, size and modification time."""
        info = os.fstat(self._fd)
        return [info.st_ino, info.st_size, info.st_mtime_ns]

    @property
    def times(self):
        return to_ns(self._meta.accessed), to_ns(self._meta.written)
