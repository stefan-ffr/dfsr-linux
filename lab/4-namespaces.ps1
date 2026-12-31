<#
.SYNOPSIS
  Legt zwei domaenenbasierte Namespaces an: "public" (Windows-2008-Modus) und
  "legacy" (Windows-2000-Modus). dfsnd muss beide Formate lesen.
.NOTES
  Auf fs1 als Domaenen-Administrator ausfuehren, nach 3-replication.ps1.
#>
#Requires -RunAsAdministrator
param(
    [string]$DomainName = 'dfsrlab.test',
    [string]$ContentPath = 'C:\dfsr\data'
)
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\Lab.psm1", DFSN -Force
Assert-LabDomain $DomainName
if ($env:COMPUTERNAME -ne 'fs1') { throw 'Bitte auf fs1 ausfuehren.' }

Invoke-Command -ComputerName fs1, fs2 {
    foreach ($name in 'public', 'legacy') {
        $path = "C:\DFSRoots\$name"
        New-Item -ItemType Directory -Force $path | Out-Null
        if (-not (Get-SmbShare $name -ErrorAction SilentlyContinue)) {
            New-SmbShare -Name $name -Path $path -ReadAccess 'Authenticated Users' | Out-Null
        }
    }
    if (-not (Get-SmbShare 'data' -ErrorAction SilentlyContinue)) {
        New-SmbShare -Name 'data' -Path $using:ContentPath `
            -ChangeAccess 'Authenticated Users' | Out-Null
    }
}

foreach ($root in @{ Name = 'public'; Type = 'DomainV2' }, @{ Name = 'legacy'; Type = 'DomainV1' }) {
    $path = "\\$DomainName\$($root.Name)"
    if (Get-DfsnRoot -Path $path -ErrorAction SilentlyContinue) { continue }
    New-DfsnRoot -Path $path -Type $root.Type -TargetPath "\\fs1.$DomainName\$($root.Name)" | Out-Null
    New-DfsnRootTarget -Path $path -TargetPath "\\fs2.$DomainName\$($root.Name)" | Out-Null

    # ein Link mit zwei Zielen und Vorrang, ein verschachtelter, ein abgeschalteter
    New-DfsnFolder -Path "$path\data" -TargetPath "\\fs1.$DomainName\data" `
        -ReferralPriorityClass GlobalHigh | Out-Null
    New-DfsnFolderTarget -Path "$path\data" -TargetPath "\\fs2.$DomainName\data" | Out-Null
    New-DfsnFolder -Path "$path\Abteilung\Büro" -TargetPath "\\fs2.$DomainName\data" | Out-Null
    New-DfsnFolder -Path "$path\offline" -TargetPath "\\fs2.$DomainName\data" -State Offline | Out-Null
}
Get-DfsnFolder -Path "\\$DomainName\public\*" | Format-Table Path, State
