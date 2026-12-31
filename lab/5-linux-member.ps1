<#
.SYNOPSIS
  Traegt deb1 als Mitglied der Replikationsgruppe ein, verbunden mit fs1.
.NOTES
  Auf fs1 als Domaenen-Administrator ausfuehren, nachdem deb1 der Domaene
  beigetreten ist. deb1 bekommt bewusst noch keinen Ordner (Membership):
  fuer die drei Aufrufe von dfsr-probe genuegen Mitglied und Verbindung.
  Ungeprueft: ob Add-DfsrMember einen Rechner ohne DFS-R-Dienst annimmt.
#>
#Requires -RunAsAdministrator
param(
    [string]$DomainName = 'dfsrlab.test',
    [string]$GroupName = 'lab-rg',
    [string]$LinuxHost = 'deb1'
)
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\Lab.psm1", DFSR, ActiveDirectory -Force
Assert-LabDomain $DomainName
Get-ADComputer $LinuxHost | Out-Null

if (-not (Get-DfsrMember -GroupName $GroupName | Where-Object ComputerName -eq $LinuxHost)) {
    Add-DfsrMember -GroupName $GroupName -ComputerName $LinuxHost | Out-Null
}
if (-not (Get-DfsrConnection -GroupName $GroupName | Where-Object {
            $_.SourceComputerName -eq 'fs1' -and $_.DestinationComputerName -eq $LinuxHost })) {
    Add-DfsrConnection -GroupName $GroupName -SourceComputerName fs1 `
        -DestinationComputerName $LinuxHost | Out-Null
}
Update-DfsrConfigurationFromAD -ComputerName fs1

# Kontrolle direkt im AD: Wo liegen die Verbindungen, und wohin zeigt fromServer?
$base = "CN=Topology,CN=$GroupName,CN=DFSR-GlobalSettings,CN=System,$((Get-ADDomain).DistinguishedName)"
Get-ADObject -SearchBase $base -LDAPFilter '(objectClass=msDFSR-Connection)' -Properties fromServer |
    Format-List DistinguishedName, ObjectGUID, fromServer
setspn -L fs1
