# Observed on Windows

Windows Server 2022 (build 20348), DFS-R group of two Windows members plus one
Debian 13 host joined with Samba 4.22.11.

## DFS-R

- **A Linux host can open a DFS-R session.** `fs1` logs
  `SERVER_EstablishSession Established a replicated folder session` in
  `C:\Windows\debug\Dfsr*.log`.
- `Add-DfsrMember` and `Add-DfsrConnection` accept a computer without the DFS-R
  service. A member without a folder (membership) can still open a session.
- The connection object lies below the *receiving* member, `fromServer` names
  the sender.
- The service principal `host/<partner>` is accepted. Windows registers
  `Dfsr-12F9A27C-BF97-4787-9364-D31B6C55EB04/<fqdn>` as well.
- The server announces 0x00050004. It also accepts a client that announces
  0x00050000 (Windows Server 2003 R2).
- After a connection from the Linux host, `fs1` immediately tries to connect
  back, first with the DNS name, then with the short name. This fails with event
  5008 as long as there is no server side.

- The version vector can be fetched without a second outstanding call: Windows
  keeps the answer of RequestVersionVector until AsyncPoll asks for it.
- RequestUpdates returns the replicated folder itself as an update (UID version
  1), with its own ACL.
- With `hashRequested` the SHA-1 hash in every update matched what
  [MS-FRS2] 3.2.4.1.14.1 describes, for all files tested. Enumerations are 16
  bits wide on the wire.
- When there are more than 256 updates, all live files are listed again after
  the tombstones, as the state machine in 3.3.4.6.1 implies.
- A change reached the Linux host after 0.1 to 5 seconds.
- The security descriptor of a file is sent as stored. `Get-Acl` may display
  inherited entries that are not stored; `smbcacls` shows the stored form.

### Windows as the client

- A Windows Server 2022 partner opens connection, session and version vector
  requests against `dfsrlinux/server.py`, which announces 0x00050000. It finds
  the port through our endpoint mapper.
- It authenticates with SPNEGO and appends a mechListMIC to the last token. MIT
  Kerberos' own SPNEGO acceptor does not count that MIC; the first request then
  fails with "An expected per-message token was not received". `spnego.py`
  verifies it.
- The first request carries a verification trailer ([MS-RPCE] 2.2.2.13) after
  its parameters.
- It asks for the version vector with CHANGE_NOTIFY and generation 0 first and
  expects an immediate answer, then asks with CHANGE_ALL, then waits.
- It installed a directory and files of 17 bytes and 2 MiB that a simulated
  replicated folder offered. SHA-1, alternate data stream and security
  descriptor were the same on Windows. Uncompressed `XBLO` blocks are accepted.
- Windows does not offer a partner the files it got from that same partner: its
  version vector lists the partner's database, but RequestUpdates returns nothing
  for it. Files from a third server are offered. The likely reason is that the
  partner's own version vector already contains them. So a server must never
  announce versions that its receiving side does not have, and both sides need
  one common state.

- Windows gives new and changed files the fence 3. Files from the initial
  synchronization of a second Windows server had 2.
- Create, change, rename, move and delete arrived within one scan interval plus a
  few seconds. When the same directory was created on both sides, both sides
  ended with one directory that has the files of both. When the same file was
  changed on both sides, both kept the version that is higher in the order of
  [MS-FRS2] 3.3.4.6.2.

### Under load and with interruptions

Both sides changed files at random for 100 seconds, three times, while the
service on Linux was killed about ten times, connections were cut and the DFSR
service was restarted twice. Both sides had the same files afterwards (up to 875
objects compared by SHA-1). This needed two corrections:

- Windows opens a connection for each concurrent call, more than 32 while it
  catches up. If one is refused, it drops all of them and starts again.
- After a rename on Windows the update still has the hash that the Linux server
  announced, but the security descriptor that Windows sends can differ (it removes
  duplicate ACEs). The hash does not match then. `dfsr-sync` accepts such files,
  but checks that size, content and permissions are complete.

### Three servers

Two Windows servers and one Linux server, each connected to both others, changed
the same directory at the same time with the same interruptions: 427 objects,
identical on all three. A file written on all three within two seconds ended with
the same content everywhere.

A disabled connection is noticed within five minutes. The service then restarts
and refuses that partner.

### Deletions

- Tombstones of entries must have lower versions than the one of their directory.
  Otherwise Windows reports "Live child, known to upstream, under tombstone" and
  asks for each entry with InitializeFileTransferAsync.
- The specification lets the server fail that call for deleted files. Windows
  answers with success instead: its update with `present` 0, no data, an empty
  context and `isEndOfFile` 0. With an error the client only tries again later
  and directories stay for minutes. For an unknown UID it returns 0x2363.

After many failures Windows waits several minutes before it connects again.

### Deleted here, changed there

Observed between two servers with Windows Server 2022 whose connection was
suspended. `C:\Windows\debug\Dfsr*.log` names the reasons.

- A partner keeps an object if the server that deletes it does not know its last
  version ("Local uidRelated has a version unknown to upstream"), no matter which
  change was later. It gets a new version and comes back on the other server. The
  same is true for renamed files and directories.
- A new or changed file in a deleted directory keeps the directories above it,
  too. Everything else in there is deleted.
- If something new arrives for a directory that the receiver has deleted, it
  fetches the directory again ("Re-animation race: parent directory should be
  re-animated before child can be replicated") and gives it a new version.
- What counts is the version vector at that moment. Whoever deletes a file that
  has just arrived has to announce its version before or with the deletion.

Two directories with the same name that were created at the same time are **not**
merged: the files of the loser go to `ConflictAndDeleted`. A server that gets the
entries of such a directory answers with tombstones that have `nameConflict` set,
so they cannot come back.

### Signs of life ("version vector tombstones")

- When its service starts, Windows Server 2022 sends an update named
  `VersionVectorTombstone`: uid = GUID of the folder XOR GUID of its database,
  version 2, `present` 1, all times 0, no parent. There is no file behind it.
  The specification adds: again every 15 days, and a member that was quiet for
  60 days is forgotten, announced by the same update with `present` 0.
- Partners that are only connected through others have to hear of it, too.

### File and directory filters

Two members with Windows Server 2022, filters changed with
`Set-DfsReplicatedFolder`.

- Case does not matter. The console and PowerShell write the default
  `~*, *.bak, *.tmp` into `msDFSR-FileFilter`.
- Renaming a replicated file to a filtered name deletes it on the partner. The
  file itself stays. Renamed back, it is a new file. Moving something into and
  out of a filtered directory does the same.
- If the partner deletes a directory, the filtered files in it are deleted, too.
- **New filter:** every server silently forgets what matches. Nothing is deleted,
  and later changes and deletions stay local. A forgotten file that is renamed to
  an allowed name arrives at the partner as another file, next to the old one.
- **Filter removed:** every matching file that still exists is new, so files that
  were deleted on one server in the meantime come back.

### Read-only members

`Set-DfsrMembership -ReadOnly`, seen with Windows Server 2022.

- Switching it on or off starts an initial copy, with the events 4102 and 4104,
  next to 4620 (read-only) and 4622 (writable). Files that exist only there are
  moved to `PreExisting`; changed and deleted files come back. Filtered files
  stay.
- Afterwards every change is refused with "Access is denied", also for
  administrators, for filtered names and for attributes.
- `EstablishSession` for the folder of such a member fails with
  `FRS_ERROR_CONTENTSET_READ_ONLY` (0x2375), according to the specification. A
  partner must not take that for a broken connection.

## DFS namespaces

- `dfsnd` reads both formats (`DomainV2`, `DomainV1`) as written by Windows.
- A Windows client follows the links in `\\<linux host>\<namespace>`.
- `New-DfsnRootTarget` refuses a server with Samba's own `netdfs` ("The requested
  object could not be found"): it asks for the version (operation 0) and then
  calls NetrDfsAddRootTarget (23), which Samba does not know. With `dfsnd` on the
  pipe it works. `totalStringLengthInBytes` in `msDFS-TargetListv2` is the sum of
  `2 * (length + 1)` over all targets.
- With that entry, clients use the Samba host through `\\<domain>\<namespace>`,
  also after the referrals expire. One deviation is open, see
  [samba-findings.md](samba-findings.md).

### Managing namespaces ([MS-DFSNM])

Answers of Windows Server 2022 were recorded and compared byte by byte with those
of `dfsnd`. They only differ in the numbers of pointers.

- Before it calls NetrDfsAddRootTarget, the tool grants the computer account of
  the new server access to the anchor of the namespace in AD. The server then
  writes to AD with its own account.
- The server does not ask whether the caller is a local administrator. A computer
  account with access to the anchor, but without any rights on the server, can
  change the namespace. An account without access cannot.
- Servers can delete links in AD, but not with the "tree delete" control.
- The tools send paths with two, one or no backslash at the beginning.
- NetrDfsGetSupportedNamespaceVersion returns version 2 with the capability
  ABDE for the domain, and version 1 in addition for stand-alone namespaces if
  asked about the server.
- NetrDfsEnum returns ERROR_NOT_SUPPORTED, only NetrDfsEnumEx works. Level 7 of
  NetrDfsGetInfo returns a GUID of zeros. The size of the metadata is 0.
- A removed link leaves a dynamic object `deletedlink-<GUID>`. A link that is
  moved keeps its object. A link to another namespace gets `Interlink=on`.
- Servers of a namespace read it from the PDC emulator, unless root scalability is
  on. `dfsnd` always does.
- After a change, the server calls NetrDfsSetInfo with
  DFS_VOLUME_STATE_RESYNCHRONIZE on the others, with the path
  `\\<server>\<namespace>`. Windows accepts the same from `dfsnd` and shows the
  change within seconds.
- `Get-DfsnRoot -Path` failed in the lab also for namespaces that only Windows
  serves; `-Domain` and `-ComputerName` work.

## Remote Differential Compression

Observed as a client of Windows Server 2022, with a file of 20 MB:

- Signatures have two levels: hash window 48 and horizon 1024, then 2 and 128.
  [MS-FRS2] <35> names 256 for the second one.
- `RdcGetSignatures`, `RdcPushSourceNeeds` and `RdcGetFileData` work as described.
  After 500 bytes were inserted and one was changed, 44 KB of data and 190 KB of
  signatures were enough instead of 20 MB.
- A cut is a hash that is greater than all others *less than* horizon bytes away.
  [MS-RDC] 3.1.5.1.2 includes those exactly horizon bytes away. Windows never
  cuts less than horizon bytes before the end. With both rules the signature
  files of both levels are the same as on Windows, byte by byte.
