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
Samba) is over. **This follows from reading specification and source. It has not
been observed yet**; `lab/README.md` contains the test.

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
