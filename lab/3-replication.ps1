<#
.SYNOPSIS
  Richtet die Replikationsgruppe zwischen fs1 und fs2 ein und prueft sie.
.NOTES
  Auf fs1 als Domaenen-Administrator ausfuehren. Der Verkehr zwischen fs1 und
  fs2 ist danach die Referenz fuer dfsr-linux. Fuer den Mitschnitt vorher auf
  dem Hypervisor tcpdump starten.
#>
#Requires -RunAsAdministrator
param(
    [string]$DomainName = 'dfsrlab.test',
    [string]$GroupName = 'lab-rg',
    [string]$FolderName = 'data',
    [string]$ContentPath = 'C:\dfsr\data'
)
$ErrorActionPreference = 'Stop'
Import-Module "$PSScriptRoot\Lab.psm1", DFSR -Force
Assert-LabDomain $DomainName
if ($env:COMPUTERNAME -ne 'fs1') { throw 'Bitte auf fs1 ausfuehren.' }

$members = 'fs1', 'fs2'
Invoke-Command -ComputerName $members {
    New-Item -ItemType Directory -Force -Path $using:ContentPath | Out-Null
}

# Testdaten: Umlaute, leere Datei, ACL, alternativer Datenstrom, grosse Datei
Push-Location $ContentPath
try {
    New-Item -ItemType Directory -Force 'Ordner Ä\tief' | Out-Null
    Set-Content 'Ordner Ä\tief\grüsse.txt' 'Hallo aus dem Labor' -Encoding UTF8
    New-Item -ItemType File -Force 'leer.txt' | Out-Null
    Set-Content 'acl.txt' 'eigene Berechtigung'
    icacls 'acl.txt' /grant 'Guests:(R)' | Out-Null
    if ($LASTEXITCODE) { throw 'icacls ist fehlgeschlagen.' }
    Set-Content 'strom.txt' 'Hauptstrom'
    Set-Content 'strom.txt' -Stream 'zusatz' 'zweiter Datenstrom'
    $bytes = New-Object byte[] (5MB)
    (New-Object Random 42).NextBytes($bytes)
    [IO.File]::WriteAllBytes("$ContentPath\gross.bin", $bytes)
}
finally { Pop-Location }

if (-not (Get-DfsReplicationGroup | Where-Object GroupName -eq $GroupName)) {
    New-DfsReplicationGroup -GroupName $GroupName | Out-Null
    New-DfsReplicatedFolder -GroupName $GroupName -FolderName $FolderName | Out-Null
    Add-DfsrMember -GroupName $GroupName -ComputerName $members | Out-Null
    # legt beide Richtungen an
    Add-DfsrConnection -GroupName $GroupName -SourceComputerName fs1 `
        -DestinationComputerName fs2 | Out-Null
    Set-DfsrMembership -GroupName $GroupName -FolderName $FolderName -ComputerName fs1 `
        -ContentPath $ContentPath -PrimaryMember $true -Force | Out-Null
    Set-DfsrMembership -GroupName $GroupName -FolderName $FolderName -ComputerName fs2 `
        -ContentPath $ContentPath -Force | Out-Null
}
Update-DfsrConfigurationFromAD -ComputerName $members

$remote = "\\fs2\$($ContentPath -replace ':', '$')\gross.bin"
$local = (Get-FileHash "$ContentPath\gross.bin").Hash
Wait-Until -What 'gross.bin auf fs2' {
    (Test-Path $remote) -and (Get-FileHash $remote).Hash -eq $local
}
Write-Host 'fs1 und fs2 replizieren.'
Get-DfsrConnection -GroupName $GroupName |
    Format-Table SourceComputerName, DestinationComputerName, Identifier, Enabled
