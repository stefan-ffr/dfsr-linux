"""Tell the other servers of a namespace to read it again.

They would notice a change by themselves only after an hour. Runs as a process
of its own, because Samba's libraries stop all threads while they wait for a
server that does not answer. Arguments: smb.conf, \\\\domain\\namespace, host.
"""

import sys

from . import dfsnm, ndr
from .nsadmin import RESYNCHRONIZE


def request(path):
    """NetrDfsSetInfo(path, NULL, NULL, 101, DFS_VOLUME_STATE_RESYNCHRONIZE)"""
    writer = ndr.Writer()
    writer.u32(len(path.encode("utf-16-le")) // 2 + 1).string(path)
    writer.u32(0).u32(0).u32(101).u32(101).u32(0x20000).u32(RESYNCHRONIZE)
    return writer.data()


def main(smb_conf, path, host):
    from samba.credentials import Credentials
    from samba.dcerpc import base

    from .directory import load_smb_conf

    lp = load_smb_conf(smb_conf or None)
    creds = Credentials()
    creds.guess(lp)
    creds.set_machine_account(lp)
    interface, version = dfsnm.INTERFACE
    connection = base.ClientConnection(
        "ncacn_np:%s[\\pipe\\netdfs]" % host, (str(interface), version),
        lp, creds)
    status = int.from_bytes(connection.request(3, request(path)), "little")
    if status:
        sys.exit("%s refuses: error %d" % (host, status))


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, RuntimeError) as e:
        sys.exit("%s: %s" % (sys.argv[3], e))
