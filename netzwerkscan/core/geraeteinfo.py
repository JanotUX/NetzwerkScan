"""
Genauere Geräte- und Betriebssystem-Infos aus allem, was der Scan liefert.

Quellen (von zuverlässig nach grob):
  - Windows-Build aus RDP (rdp-ntlm-info) bzw. SMB (smb-os-discovery) -> z. B. "Windows 11 24H2"
  - Linux-Distribution aus dem SSH-Banner, z. B. "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6" -> Ubuntu 22.04
  - NetBIOS (nbstat): Rechnername, Benutzer, MAC-Adresse – funktioniert auch über Router hinweg
  - SNMP (snmp-sysdescr, Community "public"), UPnP (upnp-info), mDNS (dns-service-discovery):
    Modell, Hersteller, Firmware von Druckern, Switches, NAS, TVs, Apple-Geräten …
  - nmap-Betriebssystemerkennung (-O) inklusive Gerätetyp (Drucker, Telefon, Access Point …)
  - TTL der Antworten als letzte Schätzung (Windows 128, Linux/macOS 64, Netzwerkgeräte 255)

Das Ergebnis landet in host.os / host.os_quelle und als Schlüssel/Wert-Paare in host.details.
"""

from __future__ import annotations

import re
from datetime import date

from netzwerkscan.core.modell import Host

# ---------------------------------------------------------------------------
# Windows
# ---------------------------------------------------------------------------

# Build-Nummer -> (Client-Bezeichnung, Server-Bezeichnung). None = gibt es so nicht.
WINDOWS_BUILDS: dict[int, tuple[str | None, str | None]] = {
    2600: ("Windows XP", None),
    3790: ("Windows XP x64", "Windows Server 2003"),
    6001: ("Windows Vista SP1", "Windows Server 2008"),
    6002: ("Windows Vista SP2", "Windows Server 2008 SP2"),
    7600: ("Windows 7", "Windows Server 2008 R2"),
    7601: ("Windows 7 SP1", "Windows Server 2008 R2 SP1"),
    9200: ("Windows 8", "Windows Server 2012"),
    9600: ("Windows 8.1", "Windows Server 2012 R2"),
    10240: ("Windows 10 1507", None),
    10586: ("Windows 10 1511", None),
    14393: ("Windows 10 1607", "Windows Server 2016"),
    15063: ("Windows 10 1703", None),
    16299: ("Windows 10 1709", None),
    17134: ("Windows 10 1803", None),
    17763: ("Windows 10 1809", "Windows Server 2019"),
    18362: ("Windows 10 1903", None),
    18363: ("Windows 10 1909", None),
    19041: ("Windows 10 2004", None),
    19042: ("Windows 10 20H2", None),
    19043: ("Windows 10 21H1", None),
    19044: ("Windows 10 21H2", None),
    19045: ("Windows 10 22H2", None),
    20348: (None, "Windows Server 2022"),
    22000: ("Windows 11 21H2", None),
    22621: ("Windows 11 22H2", None),
    22631: ("Windows 11 23H2", None),
    26100: ("Windows 11 24H2", "Windows Server 2025"),
    26200: ("Windows 11 25H2", None),
}


# Ende der Updates je Windows-11-Feature-Update: (Home/Pro, Enterprise/Education).
# Quelle: Microsoft Lifecycle (24 bzw. 36 Monate nach Erscheinen).
WINDOWS11_SUPPORT_ENDE = {
    22000: ("2023-10-10", "2024-10-08"),  # 21H2
    22621: ("2024-10-08", "2025-10-14"),  # 22H2
    22631: ("2025-11-11", "2026-11-10"),  # 23H2
    26100: ("2026-10-13", "2027-10-12"),  # 24H2
    26200: ("2027-10-12", "2028-10-10"),  # 25H2
}


def windows_name(build: int, hinweis_server: bool | None) -> str | None:
    """
    Bezeichnung zu einer Build-Nummer. hinweis_server: True/False, wenn bekannt ist, ob es ein
    Server ist (z. B. aus der nmap-Erkennung), sonst None – dann werden beide Varianten genannt.
    """
    if build not in WINDOWS_BUILDS:
        return None
    client, server = WINDOWS_BUILDS[build]
    if client and server:
        if hinweis_server is True:
            return server
        if hinweis_server is False:
            return client
        return f"{client} oder {server}"
    return client or server


def windows_build(host: Host) -> int | None:
    """Build-Nummer aus rdp-ntlm-info (z. B. 19045), sonst None."""
    for p in host.ports:
        treffer = re.search(r"Product_Version:\s*\d+\.\d+\.(\d{1,9})\b", p.skripte.get("rdp-ntlm-info", ""))
        if treffer:
            return int(treffer.group(1))
    return None


def _schluesselwerte(text: str) -> dict[str, str]:
    """Liest 'Schlüssel: Wert'-Zeilen aus einer NSE-Ausgabe."""
    werte: dict[str, str] = {}
    for zeile in text.splitlines():
        if ":" in zeile:
            schluessel, _, wert = zeile.strip().partition(":")
            if schluessel and wert.strip() and schluessel not in werte:
                werte[schluessel.strip()] = wert.strip()
    return werte


# ---------------------------------------------------------------------------
# Linux-Distribution aus dem SSH-Banner
# ---------------------------------------------------------------------------

# Ubuntu liefert pro Release eine feste OpenSSH-Version aus.
UBUNTU_NACH_OPENSSH = {
    "7.2p2": "16.04", "7.6p1": "18.04", "8.2p1": "20.04", "8.9p1": "22.04",
    "9.3p1": "23.10", "9.6p1": "24.04", "9.7p1": "24.10", "9.9p1": "25.04", "10.0p1": "25.10",
}
# Fallback, wenn das Banner noch kein Sicherheitsupdate trägt (z. B. "Debian-2" statt "Debian-2+deb12u3").
DEBIAN_NACH_OPENSSH = {"7.4p1": "9", "7.9p1": "10", "8.4p1": "11", "9.2p1": "12", "10.0p1": "13"}
DEBIAN_NAMEN = {"9": "9 (Stretch)", "10": "10 (Buster)", "11": "11 (Bullseye)", "12": "12 (Bookworm)",
                "13": "13 (Trixie)"}

# Ende des (Standard-)Supports. Ubuntu: ohne Ubuntu Pro/ESM; Debian: inklusive LTS.
SUPPORT_ENDE = {
    "Ubuntu 16.04": "2021-04-30", "Ubuntu 18.04": "2023-05-31", "Ubuntu 20.04": "2025-05-31",
    "Ubuntu 22.04": "2027-04-30", "Ubuntu 23.10": "2024-07-11", "Ubuntu 24.04": "2029-04-30",
    "Ubuntu 24.10": "2025-07-10", "Ubuntu 25.04": "2026-01-15", "Ubuntu 25.10": "2026-07-09",
    "Debian 9": "2022-06-30", "Debian 10": "2024-06-30", "Debian 11": "2026-08-31",
    "Debian 12": "2028-06-30", "Debian 13": "2030-06-30",
}


def linux_distribution(host: Host) -> tuple[str, str] | None:
    """(Anzeige, Schlüssel für SUPPORT_ENDE), z. B. ("Ubuntu 22.04", "Ubuntu 22.04")."""
    for p in host.ports:
        if p.produkt != "OpenSSH":
            continue
        version = p.version
        upstream = version.split(" ", 1)[0]
        if "Ubuntu" in version or "Ubuntu" in p.zusatz:
            release = UBUNTU_NACH_OPENSSH.get(upstream)
            return (f"Ubuntu {release}", f"Ubuntu {release}") if release else ("Ubuntu (Version unbekannt)", "")
        deb = re.search(r"deb(\d+)u", version)
        release = deb.group(1) if deb else DEBIAN_NACH_OPENSSH.get(upstream)
        if "Raspbian" in version:
            return (f"Raspberry Pi OS (Debian {release})" if release else "Raspberry Pi OS",
                    f"Debian {release}" if release else "")
        if "Debian" in version or "Debian" in p.zusatz:
            if release:
                return f"Debian {DEBIAN_NAMEN.get(release, release)}", f"Debian {release}"
            return "Debian (Version unbekannt)", ""
        if "FreeBSD" in version or "FreeBSD" in p.zusatz:
            return "FreeBSD", ""
    return None


def support_ende(schluessel: str) -> date | None:
    ende = SUPPORT_ENDE.get(schluessel)
    return date.fromisoformat(ende) if ende else None


# ---------------------------------------------------------------------------
# NetBIOS, SNMP, UPnP, mDNS
# ---------------------------------------------------------------------------


def netbios(host: Host) -> dict[str, str]:
    """nbstat: 'NetBIOS name: PC01, NetBIOS user: <unknown>, NetBIOS MAC: 00:11:.. (Dell)'"""
    ausgabe = host.host_skripte.get("nbstat", "")
    werte: dict[str, str] = {}
    if name := re.search(r"NetBIOS name:\s*([^,\s]+)", ausgabe):
        werte["name"] = name.group(1)
    if benutzer := re.search(r"NetBIOS user:\s*([^,]+)", ausgabe):
        if "unknown" not in benutzer.group(1):
            werte["benutzer"] = benutzer.group(1).strip()
    if mac := re.search(r"NetBIOS MAC:\s*([0-9a-fA-F:]{17})(?:\s*\(([^)]*)\))?", ausgabe):
        # 00:00:00:00:00:00 liefern z. B. Samba-Server, das ist keine echte Adresse
        if mac.group(1) != "00:00:00:00:00:00":
            werte["mac"] = mac.group(1).upper()
            if mac.group(2) and mac.group(2).lower() != "unknown":
                werte["hersteller"] = mac.group(2)
    if gruppe := re.search(r"^\s*(\S+)<00>\s+Flags:\s*<group>", ausgabe, re.M):
        werte["arbeitsgruppe"] = gruppe.group(1)
    return werte


def _port_skript(host: Host, skript: str) -> str:
    for p in host.ports:
        if skript in p.skripte:
            return p.skripte[skript]
    return host.host_skripte.get(skript, "")


def snmp_beschreibung(host: Host) -> tuple[str, str]:
    """(Systembeschreibung, Laufzeit) aus snmp-sysdescr."""
    zeilen = [z.strip() for z in _port_skript(host, "snmp-sysdescr").strip().splitlines() if z.strip()]
    if not zeilen:
        return "", ""
    laufzeit = next((z.split(":", 1)[1].strip() for z in zeilen[1:] if z.startswith("System uptime:")), "")
    return zeilen[0], re.sub(r"\s*\(\d+ timeticks\)", "", laufzeit)


def upnp(host: Host) -> dict[str, str]:
    werte = _schluesselwerte(_port_skript(host, "upnp-info"))
    return {k: v for k, v in werte.items() if k in ("Server", "Name", "Manufacturer", "Model Name", "Model Descr",
                                                      "Model Version")}


# Darwin-Hauptversion (osxvers im mDNS-Eintrag device-info) -> macOS-Version
MACOS_VERSIONEN = {
    19: "macOS 10.15 (Catalina)", 20: "macOS 11 (Big Sur)", 21: "macOS 12 (Monterey)", 22: "macOS 13 (Ventura)",
    23: "macOS 14 (Sonoma)", 24: "macOS 15 (Sequoia)", 25: "macOS 26 (Tahoe)",
}


def mdns(host: Host) -> tuple[list[str], str, str]:
    """(Dienstnamen, Modell, macOS-Version) aus dns-service-discovery."""
    ausgabe = _port_skript(host, "dns-service-discovery")
    dienste = sorted({m.group(1) for m in re.finditer(r"^\s*\d+/(?:tcp|udp)\s+(\S+)", ausgabe, re.M)})
    # model= (Apple), ty= (Drucker), md= (Chromecast & Co.)
    modell = re.search(r"^\s*(?:model|ty|md)=(.+)$", ausgabe, re.M)
    darwin = re.search(r"^\s*osxvers=(\d{1,4})\b", ausgabe, re.M)
    macos = MACOS_VERSIONEN.get(int(darwin.group(1)), f"macOS (Darwin {darwin.group(1)})") if darwin else ""
    return ([d for d in dienste if d != "device-info"], modell.group(1).strip()[:80] if modell else "", macos)


def ist_apple_modell(modell: str) -> str:
    """'mac', 'ios' oder '' anhand der Apple-Modellkennung (z. B. MacBookPro18,3, iPhone14,2)."""
    if re.match(r"(MacBook|iMac|Macmini|MacPro|Mac\d)", modell):
        return "mac"
    if re.match(r"(iPhone|iPad|iPod)", modell):
        return "ios"
    return ""


def zertifikat_name(host: Host) -> str:
    for p in host.ports:
        if treffer := re.search(r"Subject:\s*commonName=([^/\s,]+)", p.skripte.get("ssl-cert", "")):
            return treffer.group(1)
    return ""


def web_titel(host: Host) -> str:
    """Titel der Weboberfläche – bei Druckern, Switches, Kameras steht dort oft das Modell."""
    for p in host.ports:
        titel = p.skripte.get("http-title", "").strip().splitlines()
        if titel and not re.match(r"(Did not follow redirect|Site doesn't have a title|Request failed)", titel[0]):
            return titel[0][:120]
    return ""


def ttl_schaetzung(ttl: int) -> str:
    """Startwert der TTL ergibt die Betriebssystemfamilie (jeder Router zieht 1 ab)."""
    if not ttl:
        return ""
    if ttl <= 64:
        return "Linux/Unix, macOS, Android oder iOS"
    if ttl <= 128:
        return "Windows"
    return "Netzwerkgeräte wie Cisco-Switches oder Drucker"


# ---------------------------------------------------------------------------
# Zusammenführen
# ---------------------------------------------------------------------------


def anreichern(host: Host) -> Host:
    """Setzt host.os, host.os_quelle und host.details anhand aller vorhandenen Daten neu."""
    if not host.os_nmap and host.os and host.os_quelle in ("", "nmap"):
        host.os_nmap = host.os  # ältere gespeicherte Scans
    details: dict[str, str] = {}
    os_text, quelle = host.os_nmap, "nmap" if host.os_nmap else ""

    smb = _schluesselwerte(host.host_skripte.get("smb-os-discovery", ""))
    rdp: dict[str, str] = {}
    for p in host.ports:
        if "rdp-ntlm-info" in p.skripte:
            rdp = _schluesselwerte(p.skripte["rdp-ntlm-info"])

    # Windows: exakte Version aus der Build-Nummer
    build = windows_build(host)
    if build:
        hinweis = " ".join([host.os_nmap, smb.get("OS", "")]).lower()
        tcp_ports = {p.port for p in host.ports if p.protokoll == "tcp"}
        if "server" in hinweis or {88, 389} <= tcp_ports:  # Kerberos + LDAP = Domain Controller
            ist_server: bool | None = True
        elif re.search(r"windows (7|8|10|11)\b", hinweis):
            ist_server = False
        else:
            ist_server = None
        name = windows_name(build, ist_server)
        if name:
            os_text, quelle = f"{name} (Build {build})", "RDP"
            details["Windows-Version"] = os_text
    elif smb.get("OS"):
        os_text, quelle = smb["OS"], "SMB"
        details["Windows-Version"] = smb["OS"]
    computer = rdp.get("DNS_Computer_Name") or smb.get("FQDN") or smb.get("Computer name")
    if computer:
        details["Computername"] = computer
    domaene = rdp.get("DNS_Domain_Name") or smb.get("Domain name")
    if domaene:
        details["Domäne"] = domaene

    nb = netbios(host)
    if nb.get("name"):
        details["NetBIOS-Name"] = nb["name"]
    if nb.get("arbeitsgruppe") and "Domäne" not in details:
        details["Arbeitsgruppe/Domäne"] = nb["arbeitsgruppe"]
    if nb.get("benutzer"):
        details["Angemeldeter Benutzer"] = nb["benutzer"]
    if nb.get("mac") and (not host.mac or host.details.get("MAC-Quelle") == "NetBIOS"):
        # Über Router hinweg sieht nmap keine MAC-Adresse – NetBIOS liefert sie trotzdem.
        host.mac = nb["mac"]
        host.hersteller = host.hersteller or nb.get("hersteller", "")
        details["MAC-Quelle"] = "NetBIOS"

    distribution = linux_distribution(host)
    if distribution:
        details["Linux-Distribution"] = distribution[0]
        if quelle in ("", "nmap") or "linux" in (host.os_nmap or "").lower():
            os_text, quelle = distribution[0], "SSH-Banner"

    snmp, laufzeit = snmp_beschreibung(host)
    if snmp:
        details["SNMP-Systembeschreibung"] = snmp[:200]
        if not os_text:
            os_text, quelle = snmp[:80], "SNMP"
    if laufzeit:
        details["Laufzeit seit Neustart (SNMP)"] = laufzeit

    u = upnp(host)
    hersteller, modellname = u.get("Manufacturer", ""), u.get("Model Name") or u.get("Model Descr", "")
    if hersteller and modellname.lower().startswith(hersteller.lower()):
        hersteller = ""  # "HP" + "HP LaserJet …" nicht doppelt
    modell = " ".join(t for t in (hersteller, modellname) if t)
    dienste, mdns_modell, macos = mdns(host)
    if modell:
        details["Modell (UPnP)"] = modell
    if u.get("Model Version") and modell:
        details["Modellversion (UPnP)"] = u["Model Version"]
    if u.get("Name"):
        details["Gerätename (UPnP)"] = u["Name"]
    if u.get("Server"):
        details["UPnP-Server"] = u["Server"]
    if mdns_modell:
        details["Modell (mDNS)"] = mdns_modell
    if dienste:
        details["mDNS-Dienste"] = ", ".join(dienste[:15])
    apple = ist_apple_modell(mdns_modell)
    if apple and quelle in ("", "nmap"):
        # Apple meldet sich per mDNS genauer als jede TTL- oder Fingerprint-Schätzung.
        os_text = macos or ("macOS" if apple == "mac" else "iOS / iPadOS")
        quelle = "mDNS"
    elif macos:
        details["macOS-Version"] = macos

    if name := zertifikat_name(host):
        details["Name im TLS-Zertifikat"] = name
    if titel := web_titel(host):
        details["Titel der Weboberfläche"] = titel

    if host.os_klasse:
        k = host.os_klasse
        system = " ".join(t for t in (k.get("familie", ""), k.get("generation", "")) if t)
        hersteller = k.get("hersteller", "") if k.get("hersteller") != k.get("familie") else ""
        details["Gerätetyp laut nmap"] = " · ".join(
            t for t in (NMAP_TYP_NAMEN.get(k.get("typ", ""), k.get("typ", "")), hersteller, system) if t)
    if host.os_nmap and quelle != "nmap":
        details["nmap-Schätzung"] = host.os_nmap + (f" ({host.os_genauigkeit} %)" if host.os_genauigkeit else "")

    if host.ttl:
        details["TTL"] = f"{host.ttl} (typisch für {ttl_schaetzung(host.ttl)})"
        if not os_text:
            os_text, quelle = f"{ttl_schaetzung(host.ttl)} (Schätzung über TTL)", "TTL"

    host.os, host.os_quelle, host.details = os_text, quelle, details
    return host


NMAP_TYP_NAMEN = {
    "general purpose": "PC/Server", "printer": "Drucker", "print server": "Printserver", "router": "Router",
    "broadband router": "Router", "switch": "Switch", "firewall": "Firewall", "WAP": "WLAN-Access-Point",
    "bridge": "Bridge", "hub": "Hub", "load balancer": "Load Balancer", "proxy server": "Proxy",
    "phone": "Telefon/Smartphone", "PDA": "Mobilgerät", "VoIP phone": "VoIP-Telefon", "VoIP adapter": "VoIP-Adapter",
    "PBX": "Telefonanlage", "media device": "Mediengerät", "game console": "Spielkonsole", "webcam": "Kamera",
    "storage-misc": "Speichersystem", "power-device": "Stromversorgung", "remote management": "Fernwartungsmodul",
    "specialized": "Spezialgerät", "terminal": "Terminal", "terminal server": "Terminalserver",
    "security-misc": "Sicherheitsgerät", "telecom-misc": "Telekommunikation",
}

# Gerätetyp laut nmap -O -> Rolle in der App
NMAP_TYP_ROLLE = {
    "printer": "Drucker / Printserver", "print server": "Drucker / Printserver",
    "phone": "Smartphone / Tablet", "PDA": "Smartphone / Tablet",
    "VoIP phone": "VoIP / Telefonie", "VoIP adapter": "VoIP / Telefonie", "PBX": "VoIP / Telefonie",
    "media device": "Multimedia (TV, Streaming)", "game console": "Multimedia (TV, Streaming)",
    "webcam": "Kamera / Videosystem",
    "WAP": "WLAN-Access-Point",
    "router": "Netzwerkgerät", "broadband router": "Netzwerkgerät", "switch": "Netzwerkgerät",
    "firewall": "Netzwerkgerät", "bridge": "Netzwerkgerät", "hub": "Netzwerkgerät", "load balancer": "Netzwerkgerät",
    "storage-misc": "NAS / Speicher",
    "power-device": "USV / Stromversorgung",
    "remote management": "Fernwartungsmodul (iLO, iDRAC, IPMI)",
}


def kurzbeschreibung(host: Host) -> str:
    """Eine Zeile für die Übersicht: Modell, wenn das Betriebssystem nur geschätzt ist, sonst das Betriebssystem."""
    modell = host.details.get("Modell (UPnP)") or host.details.get("Modell (mDNS)", "")
    if modell and (not host.os or host.os_quelle in ("SNMP", "TTL")):
        return modell
    return host.os


def rolle_aus_details(host: Host) -> str | None:
    """Gerätetyp aus SNMP, mDNS, UPnP und nmap -O (None, wenn nichts Eindeutiges vorliegt)."""
    snmp = host.details.get("SNMP-Systembeschreibung", "").lower()
    mdns_dienste = host.details.get("mDNS-Dienste", "").lower()
    modell = " ".join([host.details.get("Modell (mDNS)", ""), host.details.get("Modell (UPnP)", ""),
                       host.details.get("Gerätename (UPnP)", "")]).lower()

    if re.search(r"jetdirect|printer|laserjet|kyocera|lexmark|ricoh|brother|xerox|konica|canon", snmp):
        return "Drucker / Printserver"
    if re.search(r"\bipp\b|printer|pdl-datastream", mdns_dienste):
        return "Drucker / Printserver"
    if re.search(r"synology|qnap|diskstation|readynas|truenas", snmp + " " + modell):
        return "NAS / Speicher"
    if re.search(r"\bapc\b|ups|smart-ups|eaton", snmp):
        return "USV / Stromversorgung"
    if re.search(r"cisco ios|cisco nx-os|procurve|aruba|routeros|junos|fortigate|switch|edgeos|unifi", snmp):
        return "Netzwerkgerät"
    if re.search(r"iphone|ipad", modell):
        return "Smartphone / Tablet"
    if re.search(r"macbook|imac|macmini|macpro|mac\d", modell):
        return "Mac (macOS)"
    if re.search(r"googlecast|airplay|raop|spotify", mdns_dienste) or re.search(r"mediarenderer|\btv\b|bravia|roku",
                                                                                 modell):
        return "Multimedia (TV, Streaming)"
    typ = host.os_klasse.get("typ", "")
    if typ in NMAP_TYP_ROLLE:
        return NMAP_TYP_ROLLE[typ]
    return None
