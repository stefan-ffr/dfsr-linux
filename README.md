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

> **Status: beta.** Replication in both directions with Windows Server 2022, and
> between Samba servers alone, works in the lab. Try it with data that you have a
> backup of, and read the [known limits](#known-limits) first.

## What exists

| Part | Purpose | Tested |
|---|---|---|
| `dfsr-probe` | Opens a DFS-R connection to a partner: Kerberos, then CheckConnectivity, EstablishConnection, EstablishSession | against Windows Server 2022 in a Windows domain, and a simulated partner in a Samba AD |
| `dfsr-receive` | Copies a partner's replicated folder and follows its changes: content, alternate data streams, NT ACLs, attributes, renames, deletions | against Windows Server 2022: about 1,800 objects compared from Windows, including after kills during the transfer |
| `dfsnd` | Publishes namespaces from AD as `msdfs:` links in a Samba share | reads both storage formats from Windows and Samba AD; Windows Server 2022 as client works, one deviation is open. On a member server the Windows cmdlets and `dfsutil` create, change and remove namespaces, folders and targets |
| `dfsrlinux/dcerpc.py` | DCE/RPC with Kerberos encryption and header signing | against Windows Server 2022 and Samba |
| `dfsr-sync` | Replicates in both directions: finds local changes, offers them to the partners, receives theirs, resolves conflicts | with two Windows Server 2022 in a full mesh: create, change, rename, move, delete, conflicts on all three servers, also while the service is killed repeatedly |
| `dfsr-admin` | Creates and removes replication groups, folders, members and connections in AD without Windows tools | against Samba AD and a Windows domain |
| `dfsn-admin` | Creates and changes namespaces in AD without Windows tools | in a Samba AD with two Linux servers |
| `dfsr-web` | The same in the browser, with an own account of the domain; shows what the replication of this server is doing | against a Windows domain and Samba AD |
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
   Windows tools (works), root referrals from Samba DCs, SYSVOL replication (works
   between Samba DCs)

## Usage

On Debian 13, install the package from the
[releases](https://github.com/stefan-ffr/dfsr-linux/releases), or build it:

```sh
sudo apt install build-essential debhelper dh-python
dpkg-buildpackage -us -uc -b
sudo apt install ../dfsr-linux_*_all.deb
```

The host must be joined to the domain. Nothing runs until
`/etc/dfsr-linux/dfsr-linux.conf` exists; then start it with
`systemctl start dfsr-sync`. Installing a newer package restarts the service, and
it continues where it was. State files and replicated data stay when the package
is removed or purged.

Run the commands as root to use the machine account, or pass `--ccache` with an
existing Kerberos ticket. Without the package, `dfsr-sync` is
`python3 -m dfsrlinux.sync`, and so on.

```sh
dfsr-probe --partner fs1.example.test --group RG
dfsnd --map public=/srv/dfsroots/public --dry-run
```

`dfsr-receive` writes into a directory that a Samba share serves:

```sh
dfsr-receive --partner fs1.example.test \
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

`dfsr-sync` replaces `dfsr-receive`. Its folders are in a configuration file, see
[etc/dfsr-linux.conf.example](etc/dfsr-linux.conf.example):

```sh
dfsr-sync --check
systemctl start dfsr-sync     # or: dfsr-sync --verbose
```

#### Setting up folders in AD only

With `base directory = /srv/dfsr` in `[global]`, a new member needs no section of
its own. The service looks at its membership in AD every five minutes, a few
seconds after a partner has asked for a connection it does not know yet, or at
once after `systemctl reload dfsr-sync`. It creates the directory and starts:

```powershell
New-DfsReplicationGroup RG; New-DfsReplicatedFolder -GroupName RG -FolderName data
Add-DfsrMember RG -ComputerName fs1, linux1
Add-DfsrConnection RG -SourceComputerName fs1 -DestinationComputerName linux1
Set-DfsrMembership RG -FolderName data -ComputerName fs1 -ContentPath D:\Data -PrimaryMember $true
Set-DfsrMembership RG -FolderName data -ComputerName linux1 -ContentPath D:\Data
```

`D:\Data` on Linux is `/srv/dfsr/Data`; without the last line it is
`/srv/dfsr/RG/data`. Nobody can choose a directory outside of the base directory
in AD. A Samba share must contain it. `Set-DfsrMembership` accepts a path only if
the server has the administrative share of the drive. So this is needed, too, on
a member server (not on a DC):

```ini
[global]
    rpc start on demand helpers = no
[D$]
    path = /srv/dfsr
    administrative share = yes
    read only = no
    valid users = "@EXAMPLE\Domain Admins"
    admin users = "@EXAMPLE\Domain Admins"
    vfs objects = acl_xattr streams_xattr
```

followed by `systemctl restart dfs-dcerpcd smbd` (more about it
[below](#with-the-windows-tools)). Without it, `dfsr-admin add-member --path
'data=D:\Data'` can set the path.

A member can be read-only: `Set-DfsrMembership -ReadOnly $true` or `dfsr-admin
set-read-only RG linux1`. Nobody receives from it. Windows blocks every change in
such a folder with a file system driver; here, changes are found by the next
search and reverted: what was changed, moved or deleted comes back from a partner,
and new files are moved to `.dfsr-staging/preexisting`. Set `read only = yes` for
the Samba share, so that users get an error instead. As on Windows, changes that
no partner has received yet are reverted when a member becomes read-only, and also
when it becomes writable again.

`--check` changes nothing; it looks for each folder in AD and prints its partners.
One process serves all folders. For a single
folder, the arguments of `dfsr-receive` still work, without `--watch`.

It needs root, port 135 and a keytab with the
`host/` principals of the machine account (`sync machine password to keytab` in
`smb.conf`). It continues with an existing state file. A first run copies from a
partner before local files are looked at; files that are already there but not on
the partner are then sent, others with the same name are moved to
`.dfsr-staging/preexisting`, which is never emptied. The losing side of a later
conflict is kept in `.dfsr-staging/foreign` until that needs more than 4 GB
(`conflict size`); then the oldest are deleted.

The domain controllers come from DNS, those of the own site first, and the first
one that answers is used. `--dc` (repeatable) replaces the list.

`dfsr-admin` sets up the group in AD, with the ticket of a domain administrator:

```sh
kinit Administrator
dfsr-admin create-group RG --folder data
dfsr-admin add-member RG linux1
dfsr-admin add-member RG fs1 --path 'data=D:\Data'   # Windows
dfsr-admin connect RG       # everyone with everyone
dfsr-admin set-filter RG data --files '~*, *.bak, *.tmp' --directories 'cache*'
dfsr-admin show RG
```

Commands can be repeated; they only add what is missing. In a new group exactly
one server starts with existing data: the one with `primary = yes`.

File and directory filters work as on Windows, no matter which tool has set them:
what matches is not replicated, and a replicated file that is renamed to such a
name is deleted on the partners. A new filter deletes nothing; files that match
stay on every server, but changes are not replicated any more. Without the filter
they are replicated again like new files. If the versions differ by then, the
older ones are kept in `.dfsr-staging`.

### SYSVOL between Samba domain controllers

Samba does not replicate SYSVOL, so group policies and logon scripts only exist
on the DC where they were created. `dfsr-sync` keeps them the same:

1. Make a backup of `/var/lib/samba/sysvol` on every DC.
2. Add `veto files = /.dfsr-staging/`, `oplocks = no` and `level2 oplocks = no`
   to `[sysvol]` and `[netlogon]` in `smb.conf` and reload Samba.
3. Once, with the ticket of a domain administrator: `dfsr-admin init-sysvol`.
   Repeat it after joining another DC.
4. Write `[sysvol]` and `sysvol = yes` into the configuration file of every DC, and
   `primary = yes` on the one with the correct files. Start that one first, then
   the others. Different files that are already there are moved to
   `.dfsr-staging/preexisting`. `primary` only has an effect the first time.

Replication follows the connections of the AD replication. The service listens
on TCP 5722, the fixed port of Windows Server 2008: Samba's endpoint mapper owns
port 135 and accepts no entries. For this reason Windows DCs in the same domain
cannot fetch from a Samba DC yet.

The permissions of SYSVOL's top directory itself are not replicated;
`samba-tool ntacl sysvolreset` sets them.

Limits of `dfsr-sync`:

- While many files arrive at once, newer changes come first, but only after a
  file that is being received at the moment.
- Local changes are found by looking through the directory every 10 seconds.
- A change that keeps size and modification time of a file is not noticed.
- Names that Windows does not allow, names that differ only in case, links and
  special files are not replicated. Renaming a file to such a name deletes it on
  the partners.
- Files created directly on Linux have Unix owners that Windows cannot resolve.
  Files created through Samba are not affected.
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

### Namespaces

Make a share for the namespace, with the same name, and restart `dfsnd`:

```ini
[public]
    path = /srv/dfsroots/public
    msdfs root = yes
```

`dfsnd` serves every namespace that has `\\<this host>\<share>` as a target in AD.
It only changes links and directories it created itself. If AD cannot be read
completely, it changes nothing. `DFSND_ARGS="--map public=/srv/dfsroots/public"` in
`/etc/default/dfsnd` names them instead.

#### Without Windows

`dfsn-admin` writes namespaces into AD, with the ticket of a domain administrator:

```sh
dfsn-admin create public linux1
dfsn-admin add-server public linux2
dfsn-admin add-folder public 'Sales/Plans' '\\linux1.example.test\plans'
dfsn-admin show public
```

#### With the Windows tools

The Windows tools manage a namespace through its servers, on the pipe `netdfs`.
Samba answers there itself, but knows only the functions of Windows NT 4. To give
the pipe to `dfsnd`, on a member server (not on a DC):

```ini
[global]
    rpc start on demand helpers = no
```

```sh
systemctl restart dfs-dcerpcd dfsnd smbd
```

`dfs-dcerpcd` then runs Samba's other RPC services. Remove the line before you
remove this package, or shares can no longer be listed. Now this works as on
Windows, from any Windows computer with the DFS management tools:

```powershell
New-DfsnRoot -Path \\example.test\public -TargetPath \\linux1.example.test\public -Type DomainV2
New-DfsnRootTarget -Path \\example.test\public -TargetPath \\fs1.example.test\public
New-DfsnFolder -Path \\example.test\public\data -TargetPath \\fs1.example.test\data
```

As on Windows, whoever may change the namespace in AD may do this: domain
administrators and those to whom it was delegated. To be a local administrator of
the Linux server is not enough. Every change is logged with the account. The
servers of a namespace tell each other about changes.

- The share must have the name of the namespace, unless `--map` says otherwise.
- Only domain-based namespaces in the format of Windows Server 2008. Those of
  Windows 2000 are served, but not managed. There are no stand-alone namespaces.
- Permissions on folders (`Grant-DfsnAccess`), access-based enumeration, site
  costs and in-site referrals are stored for the Windows servers, but Samba does
  not act on them.
- The console (DFS Management) works, too: wizards for namespaces and replication
  groups, folders, servers, delegation. The share of a new namespace must exist in
  `smb.conf` first (`msdfs root = yes`). The wizard cannot suggest its path, enter
  it under *Edit Settings* as `C:\srv\dfsroots\public`. When you delete a
  namespace, a warning says that the share stays. Diagnostic reports need WMI and
  do not work.
- `Get-Service`, `sc` and the Services console show and control `dfsr-sync` as
  *DFSR* and `dfsnd` as *Dfs*, for local administrators of the server. The services
  that Samba lists otherwise (Spooler, Netlogon and others) are not shown.

### In the browser

`dfsr-web` manages namespaces and replication groups, in English and German:

![Members of a replication group](docs/web.png)

```sh
cp /usr/share/doc/dfsr-linux/examples/web.conf.example /etc/dfsr-linux/web.conf
systemctl start dfsr-web
journalctl -u dfsr-web       # shows the address and the fingerprint
```

It answers on `https://<this host>:8447/`. One server of the domain is enough, it
does not have to replicate anything itself. Until you give it a certificate in
`web.conf`, it uses one of its own and the browser warns; compare the fingerprint.

Everybody logs in with an own account. By default only domain administrators may;
`allow` names other groups, for example one to which a namespace was delegated.
AD decides what an account can change. The service runs without any rights, as the
user `dfsr-web`: the password gets a Kerberos ticket and is not stored, and the
ticket is deleted at the end of the session, after 30 minutes without use, or after
nine hours. Every change is in the system log with the account.

*This server* shows the state of each partner. Other servers are not asked; run
`dfsr-web` there, too, if you want to see theirs.

## File systems

| File system | |
|---|---|
| ext4, XFS, Btrfs, ZFS (`xattr=sa`, `acltype=posix`) | works, the tests run on each of them |
| NFS, SMB, FUSE and others | not supported: extended attributes and reliable change times are needed |

A replicated folder must be on one file system, including its `.dfsr-staging`.
Nested mounts and Btrfs subvolumes in it are skipped with a warning.

## Known limits

- Local changes are replicated about two seconds after the file was closed. The
  kernel tells which directories have changed; every ten minutes or less often
  everything is searched, for what it does not tell (`mmap`). One watch for each
  directory is needed (`fs.inotify.max_user_watches`). If there are not enough,
  the folder is searched every few seconds (`scan interval`) instead.
- Files are always transferred completely; there is no Remote Differential
  Compression yet. Over slow lines that matters for large files that change often.
- The Samba share needs `oplocks = no`, see above. That makes some programs slower.
- Changes in a read-only folder are reverted after the next search, not prevented.
- Schedules and bandwidth limits that were set on Windows are ignored.
- Permissions of the root directory of SYSVOL are not replicated.
- A Windows domain controller cannot receive SYSVOL from a Samba one.
- The Windows tools manage namespaces only on member servers, not on a Samba DC.
- Only tested on Debian 13 with Samba 4.22 and Windows Server 2022.
- Diagnostic reports, and DFS-R functions that use WMI, do not work for a Linux
  server. Use `dfsr-web` or `journalctl -u dfsr-sync`.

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
