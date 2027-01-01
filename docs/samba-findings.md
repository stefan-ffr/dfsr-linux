# What Samba lacks for DFS-R and DFS-N

Checked in the source of Samba 4.22.11 (Debian 13) unless noted otherwise.

## A Samba DC does not refer clients to domain-based namespaces

`dfs_server_ad_get_referrals()` in `dfs_server/dfs_server_ad.c` answers domain,
DC, `sysvol` and `netlogon` referrals. Any other name ends in
`NT_STATUS_NOT_FOUND` ("By default until all the case are handled"). The AD
schema for both namespace formats is present, so the missing piece is a root
referral built from the objects below `CN=Dfs-Configuration,CN=System`. The
parser in `dfsrlinux/namespaces.py` documents both formats.

## A Samba member rejects link referrals that use the domain name

`parse_dfs_path_strict()` in `source3/smbd/msdfs.c` accepts only its own host
name (`is_myname_or_ipaddr()`).

- First access: [MS-DFSC] 3.1.5.1 has the client ask with the path of the failed
  I/O, `\server\share\link`. Samba accepts that.
- Expired link: [MS-DFSC] 3.1.4.1 step 9 has the client ask the root target with
  the original path. If that is `\domain\namespace\link`, Samba answers
  "Hostname ... is not ours".

Expected symptom: access works, then fails once the link's lifetime (600 s in
Samba) is over.

**Not confirmed in the lab.** With a Samba host as the only active root target,
Windows Server 2022 as the client kept working for 14 minutes and renewed the
link after about 10. Its cache holds the link as `\\server\share\link`, so it
never asked with the domain name. Other clients have not been tried.

## A link is sometimes shown as itself instead of its target

Seen with Windows Server 2022 as the client: list the namespace root, flush the
client's DFS cache (`dfsutil cache referral|domain|provider flush`), then
`dir \\server\public\data`. Samba's link appears as an item with only the
`ReparsePoint` attribute instead of the target's content. `dir ...\data\` works
and also clears the condition. The same sequence against a Windows namespace
server works. `smb3 directory leases = no` does not help. It did not occur
during the 14 minutes without flushing. The cause is unknown.

## Windows tools cannot set the path of a DFS-R member

`Set-DfsrMembership -ContentPath 'D:\Data'` for a Samba server fails: "No
administrative shared folder (D$) is available". It asks `NetrShareEnum` at level
502 for a share `D$`. Windows lists such shares with the type 0x80000000 and the
path `D:\`. Samba always answers type 0 for disk shares, also with `administrative
share = yes`, and the path `C:\` followed by the Unix path. A share `C$` for `/`
has the right path and is refused as well, so the type matters. Adding the member
and its connections works.

`dfsrlinux/rpchost.py` therefore stands between smbd and Samba's pipe `srvsvc` and
corrects type and path of the one share that stands for the base directory. With
that, `Set-DfsrMembership` accepts the path.

## Samba's service control manager and Windows

DFS Management asks for the service `dfsr` before it adds a member. Samba can offer
a script under that name (`svcctl list = dfsr`), but Windows cannot use the answers
(4.22.11, seen with Windows Server 2022):

- `EnumServicesStatusW` puts the names right behind the entries. The client turns
  the entries into larger ones in the same buffer and overwrites the first names.
  Windows puts the names at the end of the buffer.
- `GetServiceDisplayNameW` ends in "The stub received bad data" (1783).
- `QueryServiceStatus` for such a script is refused with "Access is denied".

So `dfsrlinux/scmr.py` serves the pipe `svcctl` itself.

## Every msdfs root counts as a namespace

`NetrShareGetInfo` at level 1005 returns the flags `DFS` and `DFS_ROOT` for each
share with `msdfs root = yes`. DFS Management then refuses to create a namespace
there: "The server you specified already hosts a namespace with this name."
`dfsrlinux/rpchost.py` removes the flags until the namespace exists.

## Python: authenticated generic RPC connections crash

`samba.dcerpc.ClientConnection(binding, (uuid, version), lp, creds)` segfaults
with Kerberos. `dcerpc_interface_new()` in `source4/librpc/rpc/pyrpc.c` leaves
`dummy_table.authservices` NULL, and `dcerpc_util.c` dereferences
`table->authservices->names[0]`. Reproduced with 4.22.11; the code in master is
the same. `dfsrlinux/dcerpc.py` avoids the function.

## DFS-R

`librpc/idl/frstrans.idl` describes most of the interface; RequestRecords,
UpdateCancel, RawGetFileData, RdcGetSignatures, RdcPushSourceNeeds and
RdcGetFileData are marked `[todo]`. No service implements it. The AD schema
contains all msDFSR classes, and the integration tests create them in a Samba AD.

## The endpoint mapper of a DC accepts no entries

Port 135 belongs to Samba, and its `ept_insert` is not implemented, so a further
RPC service cannot announce its port. Partners of `dfsr-sync` on a DC try TCP
5722 if the endpoint mapper does not know DFS-R. Windows would not.

## `samba-tool ntacl sysvolcheck` fails after `samba-tool gpo create`

Without any replication: the ACL of the new `GPT.INI` differs from the one
expected from the AD object. `samba-tool ntacl sysvolreset` corrects it, and the
correction is replicated.

## Reading NT ACLs from Python

`smbd.set_nt_acl()` accepts `/proc/self/fd/<n>`, `smbd.get_nt_acl()` answers
ENOENT for it (Samba 4.22). It works with a name relative to the working
directory. `dfsrlinux/filestore.py` therefore calls it in a thread with a working
directory of its own and checks before and after that the name still stands for
the opened file.

## The pipe `netdfs`

Samba's `netdfs` says that it is Windows NT 4 and has no operation above 22. It
is part of `rpcd_classic`, together with `srvsvc`, and cannot be switched off. But
`samba-dcerpcd` can run as a service of its own (`rpc start on demand helpers =
no`), and asks each `rpcd_*` program for its interfaces with
`--list-interfaces`. A wrapper around these programs leaves `netdfs` out. smbd
then connects to whatever listens on `<ncalrpc dir>/np/netdfs` and hands over the
identity of the client ("named pipe auth", level 8 in Samba 4.22). This protocol
is internal to Samba and can change.

## No self-deleting objects

Windows leaves a dynamic object with `entryTTL` in AD for a deleted folder of a
namespace. A Samba DC refuses the attribute ("is constructed"). `dfsnd` then
deletes without this note. Linux servers do not need it, they always read the
whole namespace.

## Smaller traps in the Python bindings

- `nTSecurityDescriptor` is missing without any error if the account may not read
  the SACL. The control `sd_flags:1:7` asks for the rest.
- `security.token`: `len(token.sids)` is `num_sids`, also right after assigning a
  longer list. `num_sids` has to be set first.
