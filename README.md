# NetzwerkScan

Desktop-Werkzeug für ein **autorisiertes** Sicherheits-Audit des eigenen Firmennetzes.
Es findet alle Geräte in frei eingegebenen Teilnetzen, erkennt Dienste und Versionen, bewertet
sie mit konkreten Hardening-Empfehlungen, gleicht bekannte Schwachstellen (CVE) ab, vergleicht mit
dem letzten Scan und exportiert einen eigenständigen HTML-Bericht.

> Nur in Netzen verwenden, für die eine Berechtigung zum Scannen vorliegt.
> Das Werkzeug ist rein defensiv: Es führt keine Exploits aus und nutzt nur nmap-Skripte der
> Kategorie „safe“.

## Was die App macht

| Bereich | Inhalt |
|---|---|
| Eingabe | Beliebige Teilnetze (`10.0.0.0/21`), einzelne IPs und Bereiche (`10.0.1.10-10.0.1.80`), Ausnahmenliste, Live-Prüfung der Eingabe |
| Scan | 1. Geräte-Erkennung (`nmap -sn`), 2. Dienst-Scan in Paketen à 32 Geräten (`-sV`, OS-Erkennung, sichere NSE-Skripte), 3. optional kurzer UDP-Scan (NetBIOS, SNMP, UPnP, mDNS). Ergebnisse erscheinen live |
| Geräteinfos | Genaue Windows-Version aus der Build-Nummer (z. B. „Windows 11 24H2“), Computername und Domäne, Linux-Distribution aus dem SSH-Banner (z. B. „Ubuntu 22.04“), macOS-Version, Modell und Firmware von Druckern, Switches, NAS, TVs (SNMP, UPnP, mDNS), angemeldeter Benutzer und MAC-Adresse per NetBIOS (auch über Router hinweg), Gerätetyp laut nmap, TTL-Schätzung. Bei jeder Angabe steht, woher sie stammt. |
| Schonend | Timing `-T3`, max. 2 Wiederholungen, Host-Timeout, optional max. 100 Pakete/s |
| Profile | Schnell (Top 100 Ports), Standard (ca. 1.100 wichtige Ports inkl. Drucker, Datenbanken, OT), Gründlich (alle Ports) |
| Bewertung | Rolle je Gerät (Domain Controller, Windows-Server, Drucker, OT …) und Befunde mit To-do-Liste, z. B. SMBv1, fehlende SMB-Signierung, Telnet/FTP, offenes RDP/VNC, veraltetes PHP/IIS/Apache, Windows ohne Support (auch veraltete Windows-11-Versionen), Linux-Distributionen ohne Support, SNMP mit Community „public“, NetBIOS, UPnP, abgelaufene Zertifikate, schwache SSH-Verfahren, Drucker-Ports, Modbus/S7, offene Datenbanken |
| CVE | Abgleich der erkannten Software-Versionen mit der NVD (optional, sendet nur die Software-Kennung, keine IPs), 7 Tage Cache |
| Vergleich | Neue, veränderte und verschwundene Geräte gegenüber dem letzten Scan; frühere nmap-XML-Dateien lassen sich als Vergleichsbasis importieren |
| Traffic | Optional: PCAP-Datei auswerten oder kurz live mithören (Klartext-Protokolle, Klartext-Logins, ARP-Spoofing-Hinweise, DNS-Fehler, LLMNR/NBT-NS, verdächtige Ports). Zugangsdaten werden nie angezeigt. |
| Export | HTML-Bericht als einzelne Datei (Dark/Light-Mode, Diagramme, Suche, Filter, lädt nichts aus dem Internet), öffnet sich nach dem Speichern direkt im Browser. Dazu eine CSV-Tabelle für Excel. |
| Bedienung | IP, MAC und Hostname per Klick kopieren, alle angezeigten IPs auf einmal kopieren, Web-Oberflächen gefundener Geräte direkt im Browser öffnen, Strg+F für die Suche |

## Installation auf dem Admin-PC

1. **nmap installieren** (einmalig): Fehlt nmap, zeigt die App einen Knopf „Mit winget installieren“
   (startet `winget install Insecure.Nmap` mit dem normalen Installer) und einen Link zur Download-Seite
   <https://nmap.org/download>. Npcap wird dabei mit installiert, bitte den Haken drin lassen. Die App
   erkennt nmap danach von selbst, ein Neustart ist nicht nötig.
2. **NetzwerkScan.exe** aus den GitHub-Releases (oder dem Artefakt des letzten Builds unter „Actions“)
   herunterladen und starten. Die App fragt nach Administratorrechten; diese sind nötig für
   Betriebssystem-Erkennung, MAC-Adressen und das Live-Mithören.

Die Oberfläche nutzt Microsoft Edge WebView2, das auf Windows 10/11 bereits vorhanden ist.

Hinweise:
- Die .exe ist nicht signiert. Windows SmartScreen zeigt beim ersten Start eine Warnung
  („Weitere Informationen“ → „Trotzdem ausführen“). Die SHA-256-Prüfsumme liegt jedem Build bei.
- Einstellungen, Scan-Verlauf, CVE-Cache und das Fehlerprotokoll `netzwerkscan.log` liegen unter
  `%APPDATA%\NetzwerkScan`.
- MAC-Adressen und Hersteller sieht nmap nur im eigenen Netzsegment. In gerouteten Teilnetzen liefert
  sie die erweiterte Geräte-Erkennung über NetBIOS, sofern das Gerät antwortet (meist Windows).
- Die erweiterte Geräte-Erkennung (Schalter in den Scan-Optionen, standardmäßig an) braucht
  Administratorrechte und verlängert den Scan pro 32 Geräte um etwa 10–60 Sekunden. SNMP wird nur mit
  der Standard-Community „public“ abgefragt; antwortet ein Gerät darauf, erscheint das als Befund.

## Entwicklung

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements-dev.txt
python start.py            # App aus dem Quellcode starten
python -m pytest           # Tests
pyinstaller NetzwerkScan.spec   # erzeugt dist\NetzwerkScan.exe
```

Bei jedem Push baut GitHub Actions (`.github/workflows/build.yml`) die Tests unter Windows und Linux
sowie die `.exe`. Ein Tag wie `v0.1.0` erzeugt automatisch ein Release mit der `.exe`.

### Aufbau

```
start.py                    Einstiegspunkt
netzwerkscan/app.py         Fenster (pywebview) und Schnittstelle zur Oberfläche
netzwerkscan/ui/            Oberfläche (HTML/CSS/JS, offline, ohne Fremdbibliotheken)
netzwerkscan/core/
  subnets.py                Prüfung der eingegebenen Teilnetze
  nmap_finder.py            Sucht nmap/Npcap
  scanner.py                Scan-Ablauf im Hintergrund
  nmap_parser.py            Liest nmap-XML (defusedxml)
  geraeteinfo.py            Genauere Geräte- und OS-Infos (Windows-Build, Distribution, SNMP, UPnP, mDNS, NetBIOS)
  regeln.py                 Rollen-Erkennung und Hardening-Regeln
  cve.py                    CVE-Abgleich über die NVD-API
  speicher.py               Scan-Verlauf und Vergleich
  bericht.py                HTML-Bericht (Jinja2)
  export.py                 CSV-Export (mit Schutz vor Formel-Injection in Excel)
  traffic.py                Passive Traffic-Analyse (scapy)
```

Neue Prüfregeln kommen in `regeln.py`: eine Funktion `_regel_*` schreiben und in `REGELN` eintragen.

## Sicherheit des Werkzeugs selbst

- Alle Eingaben werden als IP-Adressen geprüft, nmap wird ohne Shell mit Argumentliste gestartet.
- Inhalte aus dem Netz (Hostnamen, Banner) werden in App und Bericht immer maskiert dargestellt.
- nmap wird unter Windows zuerst in den Programmordnern gesucht, nie im aktuellen Verzeichnis.
- XML wird mit `defusedxml` gelesen, Scan-Kennungen sind gegen Pfadmanipulation geschützt.
- Der optionale NVD-API-Schlüssel liegt im Klartext in `%APPDATA%\NetzwerkScan\einstellungen.json`.
