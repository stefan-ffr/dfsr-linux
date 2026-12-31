# Gemeinsame Pruefungen. Alle Skripte brechen ausserhalb der Labordomaene ab.
Set-StrictMode -Version Latest

function Assert-LabDomain {
    param([Parameter(Mandatory)][string]$DomainName)
    $system = Get-CimInstance Win32_ComputerSystem
    if (-not $system.PartOfDomain -or $system.Domain -ne $DomainName) {
        throw "Dieser Rechner gehoert zu '$($system.Domain)', nicht zur Labordomaene '$DomainName'. Abbruch."
    }
}

function Wait-Until {
    param(
        [Parameter(Mandatory)][scriptblock]$Condition,
        [Parameter(Mandatory)][string]$What,
        [int]$TimeoutSec = 600
    )
    $end = (Get-Date).AddSeconds($TimeoutSec)
    while (-not (& $Condition)) {
        if ((Get-Date) -gt $end) { throw "Zeit abgelaufen: $What" }
        Write-Host "warte: $What"
        Start-Sleep -Seconds 10
    }
}

Export-ModuleMember -Function Assert-LabDomain, Wait-Until
