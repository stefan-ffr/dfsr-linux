<#
.SYNOPSIS
  Macht aus einem frischen Windows Server den Domaenencontroller des Labors.
.NOTES
  Auf dc1 als lokaler Administrator ausfuehren. Der Rechner muss bereits "dc1"
  heissen und eine feste IP-Adresse haben. Startet am Ende neu.
#>
#Requires -RunAsAdministrator
param(
    [string]$DomainName = 'dfsrlab.test',
    [string]$NetbiosName = 'DFSRLAB',
    # Ohne Angabe wird das Kennwort fuer die AD-Wiederherstellung abgefragt.
    [securestring]$SafeModePassword
)
$ErrorActionPreference = 'Stop'

if ((Get-CimInstance Win32_ComputerSystem).PartOfDomain) {
    throw 'Dieser Rechner ist bereits in einer Domaene. Abbruch.'
}
if ($env:COMPUTERNAME -ne 'dc1') { throw 'Der Rechner muss dc1 heissen.' }

Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
if (-not $SafeModePassword) {
    $SafeModePassword = Read-Host -AsSecureString 'Kennwort fuer die AD-Wiederherstellung'
}
Install-ADDSForest -DomainName $DomainName -DomainNetbiosName $NetbiosName `
    -InstallDns -SafeModeAdministratorPassword $SafeModePassword -Force
