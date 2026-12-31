"""Client side of the FrsTransport RPC interface ([MS-FRS2] 3.2.4.1).

Only the three calls that open a connection exist so far. Their arguments are
plain GUIDs and DWORDs, so the NDR encoding is written by hand.
"""

import struct
from uuid import UUID

from . import dcerpc

INTERFACE = (UUID("897e2e5f-93f3-4376-9c9c-fd2277495c27"), 1)
# [MS-FRS2] 2.1, DFSR_ENDPOINT_GUID: object UUID for the endpoint mapper.
ENDPOINT_GUID = UUID("5bc1ed07-f5f5-485f-9dfd-6fd0acf9a23c")

OP_CHECK_CONNECTIVITY = 0
OP_ESTABLISH_CONNECTION = 1
OP_ESTABLISH_SESSION = 2

# [MS-FRS2] 2.2.1.1.1 and appendix B <3>
PROTOCOL_VERSIONS = {
    0x00050000: "Windows Server 2003 R2",
    0x00050002: "Windows Server 2008 / 2008 R2",
    0x00050003: "Windows Server 2012",
    0x00050004: "Windows Server 2012 R2 or later",
}
DEFAULT_PROTOCOL_VERSION = 0x00050002

TRANSPORT_SUPPORTS_RDC_SIMILARITY = 0x1

ERRORS = {
    0x00000005: "ERROR_ACCESS_DENIED",
    0x00002342: "FRS_ERROR_CONNECTION_INVALID",
    0x0000235A: "FRS_ERROR_INCOMPATIBLE_VERSION",
    0x00002375: "FRS_ERROR_CONTENTSET_READ_ONLY",
}


def error_name(code):
    return "0x%08x (%s)" % (code, ERRORS.get(code, "not documented in MS-FRS2"))


class FrsError(Exception):
    """The server answered, but with a non-zero return value."""

    def __init__(self, call, code):
        super().__init__("%s failed: %s" % (call, error_name(code)))
        self.call = call
        self.code = code


def _guids(*guids):
    return b"".join(UUID(str(g)).bytes_le for g in guids)


def _dwords(call, data, count):
    if len(data) != 4 * count:
        raise ValueError("%s: expected %d response bytes, got %d"
                         % (call, 4 * count, len(data)))
    return struct.unpack("<%dI" % count, data)


def connect(host, ccache, principal=None, timeout=30, port=None):
    """Connect to a partner with Kerberos and packet privacy.

    [MS-FRS2] 2.1 also permits NTLM. It is deliberately not offered.
    """
    security = dcerpc.KerberosSecurity.client(principal or "host/" + host, ccache)
    if port is None:
        port = dcerpc.resolve_port(host, INTERFACE, ENDPOINT_GUID, timeout)
    return FrsTransport(dcerpc.Connection(host, port, INTERFACE, security,
                                          ENDPOINT_GUID, timeout))


class FrsTransport:
    """Wraps anything that has request(opnum, data) -> bytes."""

    def __init__(self, conn):
        self._conn = conn

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self._conn.close()

    @property
    def sign_header(self):
        return self._conn.sign_header

    def check_connectivity(self, replica_set, connection):
        data = self._conn.request(OP_CHECK_CONNECTIVITY,
                                  _guids(replica_set, connection))
        (status,) = _dwords("CheckConnectivity", data, 1)
        if status:
            raise FrsError("CheckConnectivity", status)

    def establish_connection(self, replica_set, connection,
                             version=DEFAULT_PROTOCOL_VERSION, flags=0):
        """Return (upstream version, upstream flags)."""
        data = self._conn.request(
            OP_ESTABLISH_CONNECTION,
            _guids(replica_set, connection) + struct.pack("<II", version, flags))
        up_version, up_flags, status = _dwords("EstablishConnection", data, 3)
        if status:
            raise FrsError("EstablishConnection", status)
        return up_version, up_flags

    def establish_session(self, connection, content_set):
        data = self._conn.request(OP_ESTABLISH_SESSION,
                                  _guids(connection, content_set))
        (status,) = _dwords("EstablishSession", data, 1)
        if status:
            raise FrsError("EstablishSession", status)
