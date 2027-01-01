"""The parts of NDR32 ([C706] chapter 14) that FrsTransport needs."""

import struct
from uuid import UUID


class NdrError(ValueError):
    pass


class Reader:
    def __init__(self, data):
        self._data = data
        self._offset = 0

    def align(self, size):
        self._offset += -self._offset % size

    def bytes(self, count):
        end = self._offset + count
        if end > len(self._data):
            raise NdrError("message too short")
        value = self._data[self._offset:end]
        self._offset = end
        return value

    def _number(self, size, code):
        self.align(size)
        return struct.unpack("<" + code, self.bytes(size))[0]

    def u8(self):
        return self._number(1, "B")

    def u16(self):
        return self._number(2, "H")

    def u32(self):
        return self._number(4, "I")

    def u64(self):
        return self._number(8, "Q")

    def filetime(self):
        """Two DWORDs, therefore aligned to 4 only."""
        self.align(4)
        return struct.unpack("<Q", self.bytes(8))[0]

    def guid(self):
        self.align(4)
        return UUID(bytes_le=self.bytes(16))

    def varying(self, limit):
        """Offset and actual count of a varying array."""
        offset, count = self.u32(), self.u32()
        if offset or count > limit:
            raise NdrError("invalid array bounds")
        return count

    def string(self, limit):
        """[string] WCHAR name[limit]"""
        count = self.varying(limit)
        raw = self.bytes(2 * count)
        if not count or raw[-2:] != b"\0\0":
            raise NdrError("string is not terminated")
        return raw[:-2].decode("utf-16-le", "surrogatepass")

    def unique_string(self, limit):
        """[unique, string] wchar_t *, or None"""
        return self.conformant_string(limit) if self.u32() else None

    def conformant_string(self, limit):
        """[string] wchar_t *"""
        size = self.u32()
        value = self.string(limit)
        if size < len(value.encode("utf-16-le", "surrogatepass")) // 2 + 1:
            raise NdrError("invalid array bounds")
        return value

    def rest(self):
        return self._data[self._offset:]

    def finish(self):
        if self._offset != len(self._data):
            raise NdrError("%d unexpected bytes at the end"
                           % (len(self._data) - self._offset))


class Writer:
    def __init__(self):
        self._data = bytearray()

    def align(self, size):
        self._data += b"\0" * (-len(self._data) % size)
        return self

    def bytes(self, data):
        self._data += data
        return self

    def _number(self, size, code, value):
        self.align(size)
        return self.bytes(struct.pack("<" + code, value))

    def u8(self, value):
        return self._number(1, "B", value)

    def u16(self, value):
        return self._number(2, "H", value)

    def u32(self, value):
        return self._number(4, "I", value)

    def u64(self, value):
        return self._number(8, "Q", value)

    def filetime(self, value):
        return self.align(4).bytes(struct.pack("<Q", value))

    def guid(self, value):
        return self.align(4).bytes(value.bytes_le)

    def string(self, value):
        raw = value.encode("utf-16-le", "surrogatepass") + b"\0\0"
        self.u32(0).u32(len(raw) // 2)
        return self.bytes(raw)

    def data(self):
        return bytes(self._data)
