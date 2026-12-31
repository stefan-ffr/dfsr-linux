# Observed on Windows

Windows Server 2022 (build 20348), DFS-R group of two Windows members plus one
Debian 13 host joined with Samba 4.22.11.

## DFS-R

- **A Linux host can open a DFS-R session.** `fs1` logs
  `SERVER_EstablishSession Established a replicated folder session` in
  `C:\Windows\debug\Dfsr*.log`. No file data has been transferred yet.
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

## DFS namespaces

- `dfsnd` reads both formats (`DomainV2`, `DomainV1`) as written by Windows.
- A Windows client follows the links in `\\<linux host>\<namespace>`.
- `New-DfsnRootTarget` refuses a Samba server ("The requested object could not
  be found"). Adding the target to `msDFS-TargetListv2` in AD directly works;
  Windows then lists it as a root target. `totalStringLengthInBytes` is the sum
  of `2 * (length + 1)` over all targets.
- With that entry, clients use the Samba host through `\\<domain>\<namespace>`,
  also after the referrals expire. One deviation is open, see
  [samba-findings.md](samba-findings.md).
