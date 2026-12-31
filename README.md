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

> **Status: early development.** Replication in both directions with Windows
> Server 2022 works in the lab, including simple conflicts. Do not use it in production.

## What exists

| Part | Purpose | Tested |
|---|---|---|
| `dfsr-probe` | Opens a DFS-R connection to a partner: Kerberos, then CheckConnectivity, EstablishConnection, EstablishSession | against Windows Server 2022 in a Windows domain, and a simulated partner in a Samba AD |
| `dfsr-receive` | Copies a partner's replicated folder and follows its changes: content, alternate data streams, NT ACLs, attributes, renames, deletions | against Windows Server 2022: about 1,800 objects compared from Windows, including after kills during the transfer |
| `dfsnd` | Publishes namespaces from AD as `msdfs:` links in a Samba share | reads both storage formats from Windows and Samba AD; Windows Server 2022 as client works, one deviation is open |
| `dfsrlinux/dcerpc.py` | DCE/RPC with Kerberos encryption and header signing | against Windows Server 2022 and Samba |
| `dfsr-sync` | Replicates in both directions: finds local changes, offers them to the partners, receives theirs, resolves conflicts | with two Windows Server 2022 in a full mesh: create, change, rename, move, delete, conflicts on all three servers, also while the service is killed repeatedly |
| `dfsr-admin` | Creates and removes replication groups, folders, members and connections in AD without Windows tools | against Samba AD; not yet used for a group with Windows members |
| `lab/` | Scripts for a Windows test lab (German) | on Windows Server 2022 |

What Samba itself is missing: [docs/samba-findings.md](docs/samba-findings.md).
What was observed on Windows: [docs/windows-findings.md](docs/windows-findings.md).

## Roadmap

1. Namespaces: `dfsnd` with real clients (works, one deviation open)
2. Connection and version vector with a Windows partner (works)
3. Receive only: files, ACLs, alternate data streams (works, see limits)
4. Send, detect local changes, conflicts, deletions (works with two partners)
5. Remote Differential Compression
6. Samba AD: replication groups without Windows tools (works), namespaces without
   Windows tools, root referrals from Samba DCs, SYSVOL replication

## Usage

Requires Python 3.11, and on Debian `python3-samba`, `samba-dsdb-modules`
(Samba's LDAP client) and `python3-gssapi`. The host must be joined to the
domain; run as root to use its machine account, or pass `--ccache` with an existing Kerberos ticket.

```sh
python3 -m dfsrlinux.probe --dc dc1.example.test --partner fs1.example.test --group RG
python3 -m dfsrlinux.dfsnd --dc dc1.example.test --map public=/srv/dfsroots/public --dry-run
```

`dfsr-receive` writes into a directory that a Samba share serves:

```sh
python3 -m dfsrlinux.receive --dc dc1.example.test --partner fs1.example.test \
    --group RG --folder data --target /srv/dfsr/data \
    --state /var/lib/dfsr-linux/data.db --share data --watch
```

```ini
[data]
    path = /srv/dfsr/data
    vfs objects = acl_xattr streams_xattr
    veto files = /.dfsr-staging/
    oplocks = no
    level2 oplocks = no
```

The share must not allow clients to cache (`oplocks = no`, and globally
`smb3 directory leases = no`): files are replaced below Samba, which cannot tell
clients to drop their copy. Without these lines Windows clients were seen reading
old content for as long as the test ran.

`dfsr-sync` takes the same arguments without `--watch` (`--partner` can be
repeated) and replaces
`dfsr-receive`; it needs `--share`, root, port 135 and a keytab with the
`host/` principals of the machine account (`sync machine password to keytab` in
`smb.conf`). It continues with an existing state file. A first run copies from a
partner before local files are looked at; files that are already there but not on
the partner are then sent, others with the same name are moved to
`.dfsr-staging/foreign`. The same happens to the losing side of a conflict.

All commands accept `--dc` more than once and use the first domain controller that
answers.

`dfsr-admin` sets up the group in AD, with the ticket of a domain administrator:

```sh
kinit Administrator
dfsr-admin --dc dc1.example.test create-group RG --folder data
dfsr-admin --dc dc1.example.test add-member RG linux1
dfsr-admin --dc dc1.example.test add-member RG fs1 --path 'data=D:\Data'   # Windows
dfsr-admin --dc dc1.example.test connect RG       # everyone with everyone
dfsr-admin --dc dc1.example.test show RG
```

Commands can be repeated; they only add what is missing. In a new group exactly
one server starts with existing data: `dfsr-sync --primary`.

Limits of `dfsr-sync`:

- Local changes are found by looking through the directory every 10 seconds.
- A change that keeps size and modification time of a file is not noticed.
- Names that Windows does not allow, names that differ only in case, links and
  special files are not replicated. Renaming a file to such a name deletes it on
  the partners.
- Files created directly on Linux have Unix owners that Windows cannot resolve.
  Files created through Samba are not affected.
- `.dfsr-staging/foreign` is never emptied.
- Tested with little data and for hours, not weeks. Do not use it for data you need.

Limits of `dfsr-receive`:

- One direction. Local changes to replicated files are overwritten, and Windows
  logs event 5008 because it cannot connect back.
- The file system must hold NT ACLs and alternate data streams in extended
  attributes. On ext4 that is about 4 KB per file. Files that do not fit, reparse
  points and names longer than 255 bytes in UTF-8 are skipped with a warning.
- Files are always downloaded completely, without RDC.
- Files it does not know are never deleted. If one is in the way, it is moved to
  `.dfsr-staging/foreign`.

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
