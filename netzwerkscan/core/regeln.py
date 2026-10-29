"""
Bewertungs- und Remediation-Engine.

Ordnet jedem Gerät eine Rolle zu (z. B. "Windows-Server", "Drucker") und erzeugt Befunde mit
konkreten Hardening-Maßnahmen. Alles basiert ausschließlich auf den passiv gelesenen Versionen,
Bannern und den Ausgaben der sicheren NSE-Skripte – es wird nichts ausgenutzt.

Neue Regeln: einfach eine Funktion `_regel_*` schreiben, die (host) -> list[Fund] liefert,
und sie in REGELN eintragen.
"""

from __future__ import annotations

import logging
import re
from datetime import date, datetime

from netzwerkscan.core import geraeteinfo
from netzwerkscan.core.modell import Fund, Host, Port

_log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Wissensbasis
# ---------------------------------------------------------------------------

# Ende des Sicherheits-Supports je PHP-Version (Quelle: php.net/supported-versions).
PHP_SUPPORT_ENDE = {
    "5.6": "2018-12-31", "7.0": "2019-01-10", "7.1": "2019-12-01", "7.2": "2020-11-30",
    "7.3": "2021-12-06", "7.4": "2022-11-28", "8.0": "2023-11-26", "8.1": "2025-12-31",
    "8.2": "2026-12-31", "8.3": "2027-12-31", "8.4": "2028-12-31",
}

# Windows-Versionen ohne Sicherheitsupdates (ohne kostenpflichtigen Extended Security Update).
WINDOWS_EOL_MUSTER = [
    (re.compile(r"windows\s+(xp|vista|2000|nt)\b", re.I), "Windows XP/Vista/2000"),
    (re.compile(r"windows\s+server\s+200[038]", re.I), "Windows Server 2000/2003/2008"),
    (re.compile(r"windows\s+server\s+2012", re.I), "Windows Server 2012 / 2012 R2"),
    (re.compile(r"windows\s+(7|8|8\.1)\b", re.I), "Windows 7/8/8.1"),
    (re.compile(r"windows\s+10\b", re.I), "Windows 10 (Support-Ende 14.10.2025)"),
]

# IIS-Versionen gehören fest zu einer Windows-Server-Version.
IIS_EOL = {"6.0": "Server 2003", "7.0": "Server 2008", "7.5": "Server 2008 R2", "8.0": "Server 2012", "8.5": "Server 2012 R2"}

# Windows-Build (aus rdp-ntlm-info "Product_Version") -> Bezeichnung, nur eindeutige EOL-Builds.
WINDOWS_EOL_BUILDS = {
    "6.0": "Windows Vista / Server 2008",
    "6.1": "Windows 7 / Server 2008 R2",
    "6.2": "Windows 8 / Server 2012",
    "6.3": "Windows 8.1 / Server 2012 R2",
}
# Windows-10-Client-Builds (Server 2016/2019 teilen sich 14393/17763 und sind daher nicht enthalten).
WINDOWS10_BUILDS = {"10240", "10586", "15063", "16299", "17134", "18362", "18363", "19041", "19042", "19043", "19044", "19045"}

HERSTELLER_NETZWERK = re.compile(
    r"cisco|juniper|aruba|hewlett packard enterprise|ubiquiti|mikrotik|fortinet|lancom|zyxel|"
    r"netgear|tp-link|palo alto|sophos|extreme networks|ruckus|draytek|avm", re.I
)

DRUCKER_PORTS = {515, 631, 9100}
OT_PORTS = {102: "Siemens S7", 502: "Modbus/TCP", 20000: "DNP3", 44818: "EtherNet/IP"}
DATENBANK_PORTS = {
    1433: "Microsoft SQL Server", 1521: "Oracle", 3306: "MySQL/MariaDB", 5432: "PostgreSQL",
    6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}
# Datenbanken, die in der Standardkonfiguration oft ohne Passwort laufen.
DATENBANK_OHNE_AUTH = {6379, 9200, 11211, 27017}

SSH_SCHWACH = re.compile(
    r"diffie-hellman-group1-sha1|diffie-hellman-group-exchange-sha1|ssh-dss|arcfour\w*|3des-cbc|"
    r"aes\d+-cbc|blowfish-cbc|hmac-md5\S*|hmac-sha1-96",
    re.I,
)


def _ports(host: Host) -> dict[int, Port]:
    return {p.port: p for p in host.ports if p.protokoll == "tcp"}


WEB_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8088, 8443, 8888, 9443}


def _ist_web(p: Port) -> bool:
    return p.dienst.startswith("http") or (not p.dienst and p.port in WEB_PORTS)


def _ist_https(p: Port) -> bool:
    return _ist_web(p) and (p.tunnel == "ssl" or p.dienst in ("https", "https-alt") or p.port in (443, 8443, 9443))


def _ist_http(p: Port) -> bool:
    """Webdienst ohne TLS."""
    return _ist_web(p) and not _ist_https(p)


def _alle_skripte(host: Host) -> str:
    teile = list(host.host_skripte.values())
    for p in host.ports:
        teile.extend(p.skripte.values())
    return "\n".join(teile)


def _windows_beschreibung(host: Host) -> str:
    """Sammelt alle Hinweise auf das Betriebssystem (nmap -O, SMB, Dienst-Erkennung)."""
    return " ".join([host.os, host.os_nmap, host.host_skripte.get("smb-os-discovery", "")])


def _windows_build(host: Host) -> tuple[str, str] | None:
    """Liest (Version, Build) aus rdp-ntlm-info, z. B. ("10.0", "19045")."""
    for p in host.ports:
        ausgabe = p.skripte.get("rdp-ntlm-info", "")
        treffer = re.search(r"Product_Version:\s*(\d+\.\d+)\.(\d+)", ausgabe)
        if treffer:
            return treffer.group(1), treffer.group(2)
    return None


# ---------------------------------------------------------------------------
# Rollen-Erkennung
# ---------------------------------------------------------------------------


def rolle_erkennen(host: Host) -> str:
    ports = _ports(host)
    nummern = set(ports)
    os_text = _windows_beschreibung(host).lower()
    ist_windows = "windows" in os_text or bool({135, 445} & nummern and 3389 in nummern)

    if {88, 389} <= nummern and (ist_windows or 445 in nummern):
        return "Domain Controller"
    if nummern & set(OT_PORTS):
        return "Industrie-Steuerung (OT)"
    if nummern & DRUCKER_PORTS:
        return "Windows-Printserver" if ist_windows else "Drucker / Printserver"
    if ist_windows:
        if " oder " in host.os:  # Build-Nummer passt zu Client und Server
            return "Windows-Gerät"
        if "server" in os_text:
            return "Windows-Server"
        if re.search(r"windows (7|8|10|11|xp|vista)", os_text):
            return "Windows-Client"
        return "Windows-Gerät"
    aus_details = geraeteinfo.rolle_aus_details(host)
    if aus_details:
        return aus_details
    if HERSTELLER_NETZWERK.search(host.hersteller) or re.search(r"switch|router|firewall|ios\b", os_text):
        return "Netzwerkgerät"
    if 5060 in nummern or 5061 in nummern:
        return "VoIP / Telefonie"
    if 554 in nummern:
        return "Kamera / Videosystem"
    if nummern & set(DATENBANK_PORTS):
        return "Datenbankserver"
    if any(_ist_web(p) for p in ports.values()):
        return "Webserver / Web-Oberfläche"
    if 22 in nummern or host.details.get("Linux-Distribution"):
        return "Linux/Unix-Server"
    if "macos" in os_text or "mac os" in os_text:
        return "Mac (macOS)"
    if re.search(r"android|ios\b|iphone", os_text):
        return "Smartphone / Tablet"
    return "Unbekannt"


# ---------------------------------------------------------------------------
# Regeln
# ---------------------------------------------------------------------------


def _regel_klartext_protokolle(host: Host) -> list[Fund]:
    ports = _ports(host)
    funde = []
    if 23 in ports:
        funde.append(Fund(
            "telnet", "hoch", "Telnet aktiv (unverschlüsselte Fernwartung)",
            "Zugangsdaten und Befehle werden im Klartext übertragen und können im Netz mitgelesen werden.",
            ["Telnet auf dem Gerät deaktivieren und SSH verwenden.",
             "Falls das Gerät kein SSH kann: Zugriff per ACL/Firewall auf ein Admin-VLAN beschränken."],
            23,
        ))
    for nummer in (512, 513, 514):
        if nummer in ports and ports[nummer].dienst in ("exec", "login", "shell", "rsh", "rlogin", "rexec"):
            funde.append(Fund(
                "r-dienste", "hoch", f"Veralteter r-Dienst aktiv ({ports[nummer].dienst}, Port {nummer})",
                "rsh/rlogin/rexec übertragen alles im Klartext und vertrauen oft allein auf die IP-Adresse.",
                ["r-Dienste deaktivieren (inetd/xinetd) und durch SSH ersetzen."], nummer,
            ))
    if 21 in ports and ports[21].tunnel != "ssl":
        anonym = "Anonymous FTP login allowed" in ports[21].skripte.get("ftp-anon", "")
        if anonym:
            funde.append(Fund(
                "ftp-anonym", "hoch", "FTP erlaubt anonymen Zugriff",
                "Jeder im Netz kann sich ohne Passwort anmelden und Dateien lesen (ggf. auch schreiben).",
                ["Anonymen Zugang im FTP-Server deaktivieren (z. B. vsftpd: anonymous_enable=NO).",
                 "FTP durch SFTP oder FTPS ersetzen."], 21,
            ))
        else:
            funde.append(Fund(
                "ftp", "mittel", "FTP ohne Verschlüsselung",
                "Benutzername und Passwort werden bei FTP im Klartext übertragen.",
                ["Auf SFTP (über SSH) oder FTPS umstellen.", "FTP-Dienst abschalten, wenn er nicht gebraucht wird."], 21,
            ))
    for nummer, name in ((110, "POP3"), (143, "IMAP")):
        if nummer in ports:
            funde.append(Fund(
                f"mail-{name.lower()}", "niedrig", f"{name} ohne TLS erreichbar",
                f"Über Port {nummer} können E-Mail-Zugangsdaten unverschlüsselt übertragen werden.",
                [f"Nur die verschlüsselten Varianten anbieten ({name}S, Port {995 if nummer == 110 else 993})."], nummer,
            ))
    if 1883 in ports:
        funde.append(Fund(
            "mqtt", "mittel", "MQTT ohne TLS (Port 1883)",
            "IoT-Nachrichten und ggf. Zugangsdaten laufen unverschlüsselt; oft ist auch kein Login nötig.",
            ["MQTT über TLS (Port 8883) betreiben und anonyme Verbindungen im Broker verbieten."], 1883,
        ))
    return funde


def _regel_smb(host: Host) -> list[Fund]:
    funde = []
    protokolle = host.host_skripte.get("smb-protocols", "")
    if "SMBv1" in protokolle or "NT LM 0.12" in protokolle:
        funde.append(Fund(
            "smbv1", "hoch", "SMBv1 ist aktiviert",
            "SMBv1 ist veraltet und war Einfallstor für WannaCry/NotPetya (EternalBlue).",
            ["Server: Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force",
             "Windows-Feature entfernen: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol",
             "Bei NAS/Druckern: SMB-Mindestversion in der Weboberfläche auf SMB2/SMB3 setzen."],
            445,
        ))
    signierung = host.host_skripte.get("smb2-security-mode", "")
    if "not required" in signierung:
        funde.append(Fund(
            "smb-signing", "mittel", "SMB-Signierung wird nicht erzwungen",
            "Ohne erzwungene Signierung sind NTLM-Relay-Angriffe im lokalen Netz möglich.",
            ["Per GPO aktivieren: 'Microsoft-Netzwerk (Server): Kommunikation digital signieren (immer)'.",
             "PowerShell: Set-SmbServerConfiguration -RequireSecuritySignature $true -Force"],
            445,
        ))
    return funde


def _regel_fernwartung(host: Host) -> list[Fund]:
    ports = _ports(host)
    funde = []
    if 3389 in ports:
        funde.append(Fund(
            "rdp", "mittel", "Remotedesktop (RDP) erreichbar",
            "RDP ist ein häufiges Ziel für Passwort-Angriffe und Ransomware-Gruppen.",
            ["Netzwerkebenen-Authentifizierung (NLA) erzwingen.",
             "RDP per Windows-Firewall nur aus dem Admin-Netz bzw. über ein RD-Gateway/VPN erlauben.",
             "Kontosperrrichtlinie aktivieren, um Passwort-Raten zu bremsen."],
            3389,
        ))
    for nummer in sorted(n for n in ports if 5900 <= n <= 5903):
        info = ports[nummer].skripte.get("vnc-info", "")
        if re.search(r"None \(1\)", info):
            funde.append(Fund(
                "vnc-ohne-passwort", "kritisch", f"VNC ohne Passwort (Port {nummer})",
                "Jeder im Netz kann den Bildschirm sehen und steuern.",
                ["Sofort ein starkes VNC-Passwort setzen oder VNC deaktivieren.",
                 "Fernwartung über ein Werkzeug mit Benutzeranmeldung und Verschlüsselung abwickeln."], nummer,
            ))
        else:
            funde.append(Fund(
                "vnc", "mittel", f"VNC erreichbar (Port {nummer})",
                "VNC verschlüsselt oft nicht und nutzt nur kurze Passwörter.",
                ["VNC nur über SSH-Tunnel/VPN zugänglich machen oder durch eine sichere Lösung ersetzen."], nummer,
            ))
    if 5985 in ports:
        funde.append(Fund(
            "winrm-http", "niedrig", "WinRM über HTTP (Port 5985)",
            "Die Verbindung ist zwar Kerberos-geschützt, aber nicht per TLS abgesichert und netzweit erreichbar.",
            ["WinRM per Firewall auf Admin-Systeme beschränken oder auf HTTPS (5986) umstellen."], 5985,
        ))
    if 4786 in ports:
        funde.append(Fund(
            "cisco-smart-install", "hoch", "Cisco Smart Install aktiv (Port 4786)",
            "Smart Install erlaubt ohne Anmeldung das Auslesen und Ändern der Switch-Konfiguration.",
            ["Auf dem Switch deaktivieren: 'no vstack'."], 4786,
        ))
    if 2375 in ports:
        funde.append(Fund(
            "docker-api", "kritisch", "Docker-API ohne TLS (Port 2375)",
            "Wer diesen Port erreicht, kann Container starten und damit den Host vollständig übernehmen.",
            ["Den TCP-Socket deaktivieren oder nur mit TLS-Client-Zertifikaten (Port 2376) betreiben."], 2375,
        ))
    return funde


def _regel_drucker_ot_datenbanken(host: Host) -> list[Fund]:
    ports = _ports(host)
    funde = []
    drucker = sorted(ports.keys() & DRUCKER_PORTS)
    if drucker:
        funde.append(Fund(
            "drucker-ports", "mittel", "Druckdienste netzweit erreichbar (" + ", ".join(map(str, drucker)) + ")",
            "Raw-Printing (9100), LPD und IPP erlauben oft ohne Anmeldung Druckaufträge, teils auch Zugriff auf "
            "Druckerspeicher und Konfiguration (PJL/PostScript).",
            ["Drucker in ein eigenes VLAN verschieben und nur den Printserver darauf zugreifen lassen.",
             "Nicht genutzte Protokolle (LPD, Raw-9100, FTP, Telnet) in der Drucker-Weboberfläche abschalten.",
             "Firmware des Druckers aktualisieren und Admin-Passwort setzen."],
            drucker[0],
        ))
    for nummer, name in OT_PORTS.items():
        if nummer in ports:
            funde.append(Fund(
                f"ot-{nummer}", "hoch", f"Industrie-Protokoll erreichbar: {name} (Port {nummer})",
                "OT-Protokolle haben meist keine Authentifizierung; wer das Gerät erreicht, kann es steuern.",
                ["OT-Geräte strikt vom Büronetz trennen (eigenes VLAN/Zone, Firewall mit Whitelist).",
                 "Zugriff nur von definierten Engineering-Stationen erlauben."], nummer,
            ))
    for nummer, name in DATENBANK_PORTS.items():
        if nummer in ports:
            ohne_auth = nummer in DATENBANK_OHNE_AUTH
            funde.append(Fund(
                f"db-{nummer}", "hoch" if ohne_auth else "mittel", f"Datenbank direkt erreichbar: {name} (Port {nummer})",
                "Datenbanken sollten nur von den Anwendungsservern erreichbar sein."
                + (" Dieser Dienst läuft in der Standardkonfiguration ohne Passwort." if ohne_auth else ""),
                ["Port per Host-Firewall auf die berechtigten Anwendungsserver beschränken.",
                 "Authentifizierung aktivieren und Standardkonten/-passwörter ändern."], nummer,
            ))
    if 2049 in ports:
        funde.append(Fund(
            "nfs", "mittel", "NFS-Freigaben erreichbar (Port 2049)",
            "NFS prüft Berechtigungen häufig nur anhand der IP-Adresse des Clients.",
            ["Exports auf konkrete Hosts beschränken (/etc/exports) und root_squash verwenden."], 2049,
        ))
    return funde


def _regel_web(host: Host) -> list[Fund]:
    funde = []
    ports = _ports(host)
    heute = date.today()
    for p in ports.values():
        if not _ist_web(p):
            continue
        header = p.skripte.get("http-headers", "") + "\n" + p.skripte.get("http-server-header", "")
        php = re.search(r"PHP/(\d{1,4})\.(\d{1,4})(?:\.(\d{1,4}))?", header) or re.search(r"PHP/(\d{1,4})\.(\d{1,4})", p.version + p.zusatz)
        if php:
            haupt = f"{php.group(1)}.{php.group(2)}"
            voll = php.group(0).split("/", 1)[1]
            ende = PHP_SUPPORT_ENDE.get(haupt)
            # Unbekannte Versionen gelten als veraltet, wenn sie älter als PHP 8 sind (z. B. 5.4, 4.x).
            veraltet = date.fromisoformat(ende) < heute if ende else int(php.group(1)) < 8
            if veraltet:
                funde.append(Fund(
                    f"php-eol-{p.port}", "hoch", f"Veraltete PHP-Version {voll} (Port {p.port})",
                    f"PHP {haupt} erhält seit "
                    + (date.fromisoformat(ende).strftime("%d.%m.%Y") if ende else "Jahren")
                    + " keine Sicherheitsupdates mehr.",
                    ["PHP auf eine unterstützte Version aktualisieren (siehe php.net/supported-versions).",
                     "In der php.ini 'expose_php = Off' setzen, damit die Version nicht mehr verraten wird."],
                    p.port,
                ))
            else:
                funde.append(Fund(
                    f"php-header-{p.port}", "niedrig", f"Webserver verrät PHP-Version {voll} (Port {p.port})",
                    "Der Header X-Powered-By erleichtert Angreifern die Suche nach passenden Schwachstellen.",
                    ["In der php.ini 'expose_php = Off' setzen."], p.port,
                ))
        iis = re.search(r"Microsoft-IIS/(\d+\.\d+)", header + " " + p.software)
        if iis and iis.group(1) in IIS_EOL:
            funde.append(Fund(
                f"iis-eol-{p.port}", "hoch", f"IIS {iis.group(1)} auf Windows {IIS_EOL[iis.group(1)]} (Port {p.port})",
                "Diese IIS-Version läuft nur auf einem Windows ohne Sicherheitsupdates.",
                ["Server auf ein unterstütztes Windows Server migrieren."], p.port,
            ))
        apache = re.search(r"Apache/(\d{1,4})\.(\d{1,4})", header + " " + p.software)
        if apache and (int(apache.group(1)), int(apache.group(2))) < (2, 4):
            funde.append(Fund(
                f"apache-eol-{p.port}", "hoch", f"Veralteter Apache {apache.group(0)} (Port {p.port})",
                "Apache-Versionen vor 2.4 werden seit 2018 nicht mehr gepflegt.",
                ["Auf Apache 2.4 (aktueller Patchstand) aktualisieren."], p.port,
            ))

    http_ohne_tls = [p.port for p in ports.values() if _ist_http(p)]
    if http_ohne_tls and not any(_ist_https(p) for p in ports.values()):
        funde.append(Fund(
            "http-ohne-tls", "niedrig", "Web-Oberfläche nur ohne HTTPS (" + ", ".join(map(str, http_ohne_tls)) + ")",
            "Anmeldedaten für die Weboberfläche werden unverschlüsselt übertragen.",
            ["HTTPS aktivieren (Zertifikat der internen CA) und HTTP auf HTTPS umleiten."], http_ohne_tls[0],
        ))
    return funde


def _regel_tls_zertifikat(host: Host) -> list[Fund]:
    funde = []
    for p in host.ports:
        ausgabe = p.skripte.get("ssl-cert", "")
        if not ausgabe:
            continue
        ablauf = re.search(r"Not valid after:\s*(\d{4}-\d{2}-\d{2})", ausgabe)
        if ablauf and datetime.strptime(ablauf.group(1), "%Y-%m-%d").date() < date.today():
            funde.append(Fund(
                f"zertifikat-abgelaufen-{p.port}", "mittel", f"TLS-Zertifikat abgelaufen (Port {p.port})",
                f"Das Zertifikat ist seit {ablauf.group(1)} ungültig. Nutzer gewöhnen sich so an Warnmeldungen.",
                ["Neues Zertifikat (z. B. von der internen CA) ausstellen und einspielen."], p.port,
            ))
        subjekt = re.search(r"Subject:\s*(.+)", ausgabe)
        aussteller = re.search(r"Issuer:\s*(.+)", ausgabe)
        if subjekt and aussteller and subjekt.group(1).strip() == aussteller.group(1).strip():
            funde.append(Fund(
                f"zertifikat-selbstsigniert-{p.port}", "niedrig", f"Selbstsigniertes Zertifikat (Port {p.port})",
                "Clients können die Echtheit des Dienstes nicht prüfen; Man-in-the-Middle bleibt unbemerkt.",
                ["Zertifikat der internen CA verwenden (z. B. Active Directory Certificate Services)."], p.port,
            ))
    return funde


def _regel_ssh(host: Host) -> list[Fund]:
    funde = []
    for p in host.ports:
        ausgabe = p.skripte.get("ssh2-enum-algos", "")
        schwach = sorted(set(m.group(0).lower() for m in SSH_SCHWACH.finditer(ausgabe)))
        if schwach:
            funde.append(Fund(
                f"ssh-schwach-{p.port}", "mittel", f"SSH bietet schwache Verfahren an (Port {p.port})",
                "Angeboten werden u. a.: " + ", ".join(schwach[:6]) + ("…" if len(schwach) > 6 else ""),
                ["In der sshd_config nur moderne Verfahren erlauben (KexAlgorithms, Ciphers, MACs), "
                 "z. B. curve25519-sha256, aes256-gcm@openssh.com, hmac-sha2-256-etm@openssh.com.",
                 "Bei Netzwerkgeräten: Firmware aktualisieren und 'ip ssh server algorithm' entsprechend setzen."],
                p.port,
            ))
    return funde


def _regel_betriebssystem(host: Host) -> list[Fund]:
    beschreibung = _windows_beschreibung(host)
    build = _windows_build(host)
    erkannt = None
    if build and build[0] in WINDOWS_EOL_BUILDS:
        erkannt = f"{WINDOWS_EOL_BUILDS[build[0]]} (Build {build[0]}.{build[1]})"
    elif build and build[0] == "10.0" and build[1] in WINDOWS10_BUILDS:
        erkannt = f"Windows 10 (Build {build[1]}, Support-Ende 14.10.2025)"
        if build[1] == "19044":
            erkannt += ", außer Enterprise LTSC 2021"
    elif build and build[0] == "10.0":
        # Die Build-Nummer ist eindeutiger als jede Schätzung. 14393 gibt es als Windows 10 1607
        # (auch LTSB 2016, Support-Ende 13.10.2026) und als Server 2016 – nur eindeutige Fälle melden.
        if build[1] == "14393" and " oder " not in host.os and "server" not in host.os.lower():
            erkannt = "Windows 10 1607 / LTSB 2016 (Build 14393, Support-Ende 13.10.2026)"
    else:
        for muster, name in WINDOWS_EOL_MUSTER:
            if muster.search(beschreibung):
                erkannt = name
                break
    if not erkannt:
        return []
    sicher = build is not None or "smb-os-discovery" in host.host_skripte or host.os_genauigkeit >= 95
    return [Fund(
        "os-eol", "hoch", f"Betriebssystem ohne Sicherheitsupdates: {erkannt}",
        "Für dieses System erscheinen keine regulären Sicherheitsupdates mehr."
        + ("" if sicher else " Hinweis: Die Erkennung ist eine Schätzung von nmap, bitte am Gerät prüfen."),
        ["System auf eine unterstützte Version aktualisieren oder ersetzen.",
         "Bis dahin: vom restlichen Netz isolieren, nur nötige Ports freigeben, ggf. ESU-Updates beziehen."],
    )]


def _regel_windows_feature_update(host: Host) -> list[Fund]:
    """Windows 11 bekommt je Feature-Update nur 24 (Home/Pro) bzw. 36 Monate (Enterprise) Updates."""
    build = geraeteinfo.windows_build(host)
    if not build or build not in geraeteinfo.WINDOWS11_SUPPORT_ENDE:
        return []
    if " oder " in host.os or "server" in host.os.lower():
        return []  # z. B. Build 26100 ohne Hinweis, ob Windows 11 oder Server 2025
    pro, enterprise = (date.fromisoformat(d) for d in geraeteinfo.WINDOWS11_SUPPORT_ENDE[build])
    heute = date.today()
    version = host.os.split(" (Build")[0]
    massnahmen = ["Auf das aktuelle Feature-Update aktualisieren (Windows Update, WSUS/Intune-Ring oder "
                  "Installationsassistent).",
                  "Prüfen, warum das Gerät nicht automatisch aktualisiert wurde (Zurückstellung per GPO, "
                  "Speicherplatz, Treiber-Sperre)."]
    if heute > enterprise:
        return [Fund("windows-feature-update", "hoch", f"{version}: keine Sicherheitsupdates mehr",
                     f"Für dieses Feature-Update gibt es seit {enterprise:%d.%m.%Y} in keiner Edition mehr Updates.",
                     massnahmen)]
    if heute > pro:
        return [Fund("windows-feature-update", "mittel", f"{version}: Support für Home/Pro beendet",
                     f"Home- und Pro-Editionen erhalten seit {pro:%d.%m.%Y} keine Sicherheitsupdates mehr. "
                     f"Enterprise/Education noch bis {enterprise:%d.%m.%Y}. Die Edition ist im Scan nicht "
                     "sichtbar, bitte am Gerät prüfen (winver).", massnahmen)]
    return []


def _regel_linux_distribution(host: Host) -> list[Fund]:
    distribution = geraeteinfo.linux_distribution(host)
    if not distribution or not distribution[1]:
        return []
    ende = geraeteinfo.support_ende(distribution[1])
    if not ende or ende >= date.today():
        return []
    ubuntu = distribution[1].startswith("Ubuntu")
    return [Fund(
        "linux-eol", "mittel" if ubuntu else "hoch", f"Linux-Distribution ohne Sicherheitsupdates: {distribution[0]}",
        f"Der reguläre Support endete am {ende:%d.%m.%Y}. Erkannt über das SSH-Banner."
        + (" Ausnahme: Das System ist über Ubuntu Pro (ESM) abgedeckt." if ubuntu else ""),
        ["Auf eine unterstützte Version aktualisieren (Ubuntu: do-release-upgrade, Debian: Release-Upgrade "
         "laut Release Notes).",
         "Falls das nicht sofort geht: Ubuntu Pro/ESM bzw. Debian ELTS nutzen und das System abschotten."],
        next((p.port for p in host.ports if p.produkt == "OpenSSH"), None),
    )]


def _regel_udp_dienste(host: Host) -> list[Fund]:
    funde = []
    snmp = next((p for p in host.ports if p.protokoll == "udp" and "snmp-sysdescr" in p.skripte), None)
    if snmp:
        funde.append(Fund(
            "snmp-public", "hoch", "SNMP mit Standard-Community „public“ lesbar",
            "Jeder im Netz kann per SNMP die Gerätekonfiguration auslesen (Schnittstellen, ARP- und Routing-Tabellen, "
            "teils Benutzer und Software). SNMP v1/v2c überträgt alles im Klartext.",
            ["Community „public“ entfernen bzw. durch einen langen, zufälligen Wert ersetzen.",
             "Besser: auf SNMPv3 mit Authentifizierung und Verschlüsselung (authPriv) umstellen.",
             "SNMP-Zugriff per ACL nur vom Monitoring-Server erlauben, nicht genutztes SNMP abschalten."],
            snmp.port,
        ))
    if "nbstat" in host.host_skripte:
        funde.append(Fund(
            "netbios", "niedrig", "NetBIOS-Namensdienst aktiv (UDP 137)",
            "NetBIOS gibt Rechnername, Arbeitsgruppe und teils den angemeldeten Benutzer preis. Zusammen mit "
            "LLMNR ist NBT-NS ein beliebter Weg, im lokalen Netz Anmeldedaten abzufangen (Responder).",
            ["NetBIOS über TCP/IP deaktivieren: per DHCP-Option 001 (Microsoft) „NetBIOS deaktivieren“ oder "
             "in den Adaptereinstellungen (WINS-Reiter).",
             "LLMNR per GPO abschalten: Computerkonfiguration > Administrative Vorlagen > Netzwerk > DNS-Client > "
             "„Multicastnamensauflösung deaktivieren“."],
            137,
        ))
    upnp = next((p for p in host.ports if p.protokoll == "udp" and "upnp-info" in p.skripte), None)
    if upnp:
        funde.append(Fund(
            "upnp", "niedrig", "UPnP antwortet (UDP 1900)",
            "UPnP verrät Modell und Firmware und erlaubt bei Routern teils, ohne Anmeldung Portweiterleitungen "
            "einzurichten. In Firmennetzen wird es selten gebraucht.",
            ["UPnP in der Geräteoberfläche deaktivieren, sofern es nicht gebraucht wird.",
             "Windows-Clients: Dienst „SSDP-Suche“ per GPO deaktivieren, wenn keine UPnP-Geräte genutzt werden."],
            upnp.port,
        ))
    return funde


REGELN = [
    _regel_klartext_protokolle,
    _regel_smb,
    _regel_fernwartung,
    _regel_drucker_ot_datenbanken,
    _regel_web,
    _regel_tls_zertifikat,
    _regel_ssh,
    _regel_betriebssystem,
    _regel_windows_feature_update,
    _regel_linux_distribution,
    _regel_udp_dienste,
]


def host_bewerten(host: Host) -> Host:
    """Setzt Geräteinfos, Rolle und Befunde eines Hosts (vorhandene CVEs bleiben erhalten)."""
    # Alle Eingaben stammen von den Geräten selbst. Eine unerwartete Antwort darf nur die betroffene
    # Regel ausfallen lassen, nicht den ganzen Scan beenden (nach Stunden ohne gespeichertes Ergebnis).
    try:
        geraeteinfo.anreichern(host)
    except Exception:
        _log.exception("Geräteinfos für %s nicht auswertbar", host.ip)
    try:
        host.rolle = rolle_erkennen(host)
    except Exception:
        _log.exception("Rolle für %s nicht erkennbar", host.ip)
        host.rolle = host.rolle or "Unbekannt"
    funde: list[Fund] = []
    for regel in REGELN:
        try:
            funde.extend(regel(host))
        except Exception:
            _log.exception("Regel %s für %s fehlgeschlagen", regel.__name__, host.ip)
    host.funde = funde
    return host
