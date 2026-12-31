# dfsr-linux

Real DFS Replication and domain-based DFS namespaces for Linux and Samba.

The goals:

1. **Compatible with Windows.** A Linux server is a full partner of Windows
   servers in a DFS-R replication group. Windows is the reference, not merely
   another Linux server running this software.
2. **Usable in a Samba AD.** The same functions work when the domain controllers
   run Samba: namespace referrals, replication groups managed without Windows
   tools, and SYSVOL replication.

This is an independent implementation from Microsoft's open specifications
([MS-FRS2], [MS-RDC], [MS-DFSNM], [MS-DFSC], [MS-BKUP], [MS-XCA]). It is not
affiliated with Microsoft or the Samba team.

> **Status: early development. It does not replicate files yet.** Nothing here
> has been tested against Windows so far. Do not use it in production.

## What exists

| Part | Purpose | Tested |
|---|---|---|
| `dfsr-probe` | Opens a DFS-R connection to a partner: Kerberos, then CheckConnectivity, EstablishConnection, EstablishSession | against a simulated partner, with tickets from a real Samba AD |
| `dfsnd` | Publishes namespaces from AD as `msdfs:` links in a Samba share | reads both storage formats from a real Samba AD; not yet with clients |
| `dfsrlinux/dcerpc.py` | DCE/RPC with Kerberos encryption and header signing | against Samba's RPC service |
| `lab/` | Scripts for a Windows test lab (German) | syntax only |

What Samba itself is missing: [docs/samba-findings.md](docs/samba-findings.md).

## Roadmap

1. Namespaces: `dfsnd` with real clients
2. Connection and version vector with a Windows partner. **This step decides
   whether the rest is feasible.**
3. Receive only: files, ACLs, alternate data streams
4. Send, conflicts, deletions
5. Remote Differential Compression
6. Samba AD: create groups and namespaces without Windows tools, root referrals
   from Samba DCs, SYSVOL replication

## Usage

Requires Python 3.11, and on Debian `python3-samba` and `python3-gssapi`. The
host must be joined to the domain; run as root to use its machine account, or
pass `--ccache` with an existing Kerberos ticket.

```sh
python3 -m dfsrlinux.probe --dc dc1.example.test --partner fs1.example.test --group RG
python3 -m dfsrlinux.dfsnd --dc dc1.example.test --map public=/srv/dfsroots/public --dry-run
```

`dfsnd` only changes links and directories it created itself. If AD cannot be
read completely, it changes nothing. A systemd unit is in `systemd/`.

## Tests

```sh
python3 -m unittest discover -t . -s tests   # no dependencies
tests/integration/run.sh                     # starts a throw-away Samba AD
```

The integration tests need `samba-ad-dc`, `samba-ad-provision`, `python3-samba`,
`python3-gssapi`, `krb5-user` and `gcc`. They run in private user and network
namespaces, without root.

## License

GPL-3.0-or-later
