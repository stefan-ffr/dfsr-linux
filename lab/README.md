# Labor

Vier VMs in einem Netz ohne Verbindung nach aussen. Nur Testkonten und Testdaten.

| VM | System | Aufgabe |
|---|---|---|
| `dc1` | Windows Server | AD, DNS |
| `fs1`, `fs2` | Windows Server | DFS-R und Namespaces, Referenz |
| `deb1` | Debian 13 | Samba-Mitglied, dfsr-linux |

Eine isolierte Bridge auf Proxmox ist eine Bridge ohne Port in
`/etc/network/interfaces` (`bridge-ports none`). Snapshots nur von allen VMs
gemeinsam und ausgeschaltet zurücksetzen: Ein einzeln zurückgesetzter DC oder
DFS-R-Server verfälscht die Ergebnisse. Alle Uhren nach `dc1` richten, Kerberos
erlaubt höchstens fünf Minuten Abweichung.

## Reihenfolge

Die Skripte brechen ausserhalb der Labordomäne `dfsrlab.test` ab. Sie sind
auf Windows Server 2022 (englisch) gelaufen. Kennwörter fragen sie ab, oder man
übergibt sie mit `-SafeModePassword` und `-Credential`.

1. `dc1`: `.\1-dc1.ps1`
2. `fs1`, `fs2`: `.\2-member.ps1 -DcAddress <IP von dc1>`
3. Mitschnitt starten, dann auf `fs1`: `.\3-replication.ps1`
4. `fs1`: `.\4-namespaces.ps1`
5. `deb1` beitreten lassen (unten), dann auf `fs1`: `.\5-linux-member.ps1`

Mitschnitt auf dem Hypervisor: `tcpdump -i <bridge> -s0 -w referenz.pcap`. Der
Inhalt ist verschlüsselt. Mit einer Keytab der Laborkonten kann Wireshark ihn
entschlüsseln. Keytabs und Mitschnitte gehören nicht ins Repository.

## deb1

```sh
apt install samba winbind python3-samba samba-dsdb-modules python3-gssapi krb5-user
```

`/etc/samba/smb.conf`:

```ini
[global]
    security = ads
    realm = DFSRLAB.TEST
    workgroup = DFSRLAB
    idmap config * : backend = tdb
    idmap config * : range = 3000-7999
    idmap config DFSRLAB : backend = rid
    idmap config DFSRLAB : range = 10000-999999
    host msdfs = yes

[public]
    path = /srv/dfsroots/public
    msdfs root = yes
    read only = yes
```

```sh
mkdir -p /srv/dfsroots/public
net ads join -U Administrator
systemctl restart smbd winbind
```

## Prüfung 1: DFS-R-Verbindung

```sh
python3 -m dfsrlinux.probe --dc dc1.dfsrlab.test \
    --partner fs1.dfsrlab.test --group lab-rg
```

Erfolg sind fünfmal `ok`. Bei `FRS_ERROR_CONNECTION_INVALID` kennt `fs1` die
Verbindung nicht oder sieht `deb1` nicht als deren Empfänger. Dann die Ausgabe
von Skript 5 mit der Verbindung vergleichen, die `dfsr-probe` nennt.

## Prüfung 2: Namespace

```sh
python3 -m dfsrlinux.dfsnd --dc dc1.dfsrlab.test \
    --map public=/srv/dfsroots/public --dry-run
```

Danach ohne `--dry-run` und mit `--once`. Von einem Windows-Rechner aus prüfen:

1. `dir \\deb1\public\data` (Links ohne AD-Verweis)
2. `deb1` als Root-Ziel eintragen:
   `New-DfsnRootTarget -Path \\dfsrlab.test\public -TargetPath \\deb1.dfsrlab.test\public`.
   Windows lehnt das ab. Der Umweg über das AD steht in
   [docs/windows-findings.md](../docs/windows-findings.md).
3. `fs1` und `fs2` als Root-Ziele abschalten, dann `dir \\dfsrlab.test\public\data`
4. **Länger als die Lebensdauer des Links warten** (Samba meldet 600 Sekunden)
   und wiederholen. Mit Windows Server 2022 als Client funktioniert das.
