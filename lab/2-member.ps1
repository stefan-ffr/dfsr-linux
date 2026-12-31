<#
.SYNOPSIS
  Nimmt fs1 oder fs2 in die Labordomaene auf und installiert die DFS-Rollen.
.NOTES
  Auf fs1 und fs2 als lokaler Administrator ausfuehren. Rechnername und
  IP-Adresse muessen gesetzt sein. Startet am Ende neu.
#>
#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory)][string[]]$DcAddress,
    [string]$DomainName = 'dfsrlab.test',
    [pscredential]$Credential
)
$ErrorActionPreference = 'Stop'

if ($env:COMPUTERNAME -notin 'fs1', 'fs2') { throw 'Der Rechner muss fs1 oder fs2 heissen.' }
if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
    throw 'Dieser Rechner ist bereits in einer Domaene. Abbruch.'
}

Install-WindowsFeature FS-FileServer, FS-DFS-Replication, FS-DFS-Namespace, `
    RSAT-DFS-Mgmt-Con, RSAT-AD-PowerShell | Out-Null
Get-NetAdapter -Physical | Where-Object Status -eq 'Up' |
    Set-DnsClientServerAddress -ServerAddresses $DcAddress
if (-not $Credential) { $Credential = Get-Credential "$DomainName\Administrator" }
Add-Computer -DomainName $DomainName -Credential $Credential -Restart
