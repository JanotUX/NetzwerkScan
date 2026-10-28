from datetime import date
from pathlib import Path

from netzwerkscan.core import geraeteinfo, nmap_parser, regeln
from netzwerkscan.core.modell import Host, Port

DATEN = Path(__file__).parent / "daten"


def _hosts():
    hosts, _ = nmap_parser.xml_datei_lesen(str(DATEN / "geraete.xml"))
    return {h.ip: regeln.host_bewerten(h) for h in hosts}


def _ids(host):
    return {f.id for f in host.funde}


def test_windows_version_aus_build_und_netbios():
    pc = _hosts()["10.0.0.50"]
    assert pc.os == "Windows 11 24H2 (Build 26100)" and pc.os_quelle == "RDP"
    assert pc.os_nmap == "Microsoft Windows 11 21H2"  # nmap lag daneben, die Build-Nummer nicht
    assert pc.rolle == "Windows-Client"
    assert pc.details["Computername"] == "pc-050.firma.local"
    assert pc.details["Domäne"] == "firma.local"
    assert pc.details["NetBIOS-Name"] == "PC-050"
    assert "Angemeldeter Benutzer" not in pc.details  # <unknown> wird nicht angezeigt
    # Geroutetes Netz: keine MAC von nmap, aber über NetBIOS
    assert pc.mac == "00:11:22:33:44:55" and pc.hersteller == "Dell"
    assert pc.ttl == 127 and "Windows" in pc.details["TTL"]
    assert "netbios" in _ids(pc)
    ende_pro, ende_enterprise = geraeteinfo.WINDOWS11_SUPPORT_ENDE[26100]
    if date.today() > date.fromisoformat(ende_pro):
        assert "windows-feature-update" in _ids(pc)


def test_linux_distribution_aus_ssh_banner():
    server = _hosts()["10.0.0.60"]
    assert server.os == "Ubuntu 20.04" and server.os_quelle == "SSH-Banner"
    assert server.details["nmap-Schätzung"] == "Linux 4.15 - 5.19 (96 %)"
    assert server.details["Gerätetyp laut nmap"] == "PC/Server · Linux 5.X"
    assert server.rolle == "Linux/Unix-Server"
    eol = next(f for f in server.funde if f.id == "linux-eol")
    assert eol.schwere == "mittel" and "Ubuntu Pro" in eol.beschreibung and eol.port == 22


def test_drucker_ueber_snmp_und_upnp():
    drucker = _hosts()["10.0.0.70"]
    assert drucker.rolle == "Drucker / Printserver"  # ohne Port 9100, nur über SNMP erkannt
    assert drucker.os.startswith("HP ETHERNET MULTI-ENVIRONMENT") and drucker.os_quelle == "SNMP"
    assert drucker.details["Modell (UPnP)"] == "HP LaserJet MFP M426fdn"
    assert geraeteinfo.kurzbeschreibung(drucker) == "HP LaserJet MFP M426fdn"
    assert drucker.details["Titel der Weboberfläche"] == "HP LaserJet MFP M426fdn"
    assert drucker.details["Laufzeit seit Neustart (SNMP)"] == "12 days, 3:04:05.06"
    assert {"snmp-public", "upnp"} <= _ids(drucker)
    # UDP-Ports ohne Antwort (5353 open|filtered ohne Skriptausgabe) werden nicht als offen geführt
    assert {(p.port, p.protokoll) for p in drucker.ports} == {(80, "tcp"), (161, "udp"), (1900, "udp")}


def test_mac_ueber_mdns():
    mac = _hosts()["10.0.0.80"]
    assert mac.rolle == "Mac (macOS)"
    assert mac.os == "macOS 14 (Sonoma)" and mac.os_quelle == "mDNS"
    assert mac.details["Modell (mDNS)"] == "MacBookPro18,3"
    assert mac.details["mDNS-Dienste"] == "smb, ssh"
    assert "Linux-Distribution" not in mac.details


def test_nur_ttl():
    unbekannt = _hosts()["10.0.0.90"]
    assert unbekannt.os_quelle == "TTL" and unbekannt.os.startswith("Windows")
    assert not unbekannt.funde


def test_mehrdeutiger_build_ohne_hinweis():
    h = Host(ip="10.0.0.1", ports=[
        Port(port=3389, dienst="ms-wbt-server", skripte={"rdp-ntlm-info": "Product_Version: 10.0.17763"}),
        Port(port=445, dienst="microsoft-ds"), Port(port=135, dienst="msrpc"),
    ])
    regeln.host_bewerten(h)
    assert h.os == "Windows 10 1809 oder Windows Server 2019 (Build 17763)"
    assert h.rolle == "Windows-Gerät"
    assert "os-eol" not in _ids(h)  # könnte ein unterstützter Server 2019 sein


def test_domain_controller_ist_server():
    h = Host(ip="10.0.0.2", ports=[Port(port=p) for p in (88, 389, 445)] + [
        Port(port=3389, skripte={"rdp-ntlm-info": "Product_Version: 10.0.26100"})])
    regeln.host_bewerten(h)
    assert h.os == "Windows Server 2025 (Build 26100)"
    assert h.rolle == "Domain Controller"
    assert "windows-feature-update" not in _ids(h)


def test_windows10_wird_als_eol_erkannt():
    h = Host(ip="10.0.0.3", ports=[Port(port=3389, skripte={"rdp-ntlm-info": "Product_Version: 10.0.19045"})])
    regeln.host_bewerten(h)
    assert h.os == "Windows 10 22H2 (Build 19045)"
    assert "os-eol" in _ids(h)


def test_debian_und_raspberry():
    def distribution(version, zusatz="protocol 2.0"):
        return geraeteinfo.linux_distribution(Host(ip="1.1.1.1", ports=[
            Port(port=22, produkt="OpenSSH", version=version, zusatz=zusatz)]))

    assert distribution("9.2p1 Debian 2+deb12u3") == ("Debian 12 (Bookworm)", "Debian 12")
    assert distribution("9.2p1 Debian 2") == ("Debian 12 (Bookworm)", "Debian 12")
    assert distribution("7.9p1 Raspbian 10+deb10u2") == ("Raspberry Pi OS (Debian 10)", "Debian 10")
    assert distribution("8.9p1 Ubuntu 3ubuntu0.6", "Ubuntu Linux; protocol 2.0") == ("Ubuntu 22.04", "Ubuntu 22.04")
    assert distribution("9.6") is None
    # Debian 10 ist aus dem Support -> Befund "hoch"
    h = Host(ip="10.0.0.4", ports=[Port(port=22, produkt="OpenSSH", version="7.9p1 Debian 10+deb10u2")])
    regeln.host_bewerten(h)
    assert next(f for f in h.funde if f.id == "linux-eol").schwere == "hoch"


def test_geraetetyp_aus_nmap_osclass():
    h = Host(ip="10.0.0.5", os="HP LaserJet printer", os_nmap="HP LaserJet printer",
             os_klasse={"typ": "printer", "hersteller": "HP"})
    regeln.host_bewerten(h)
    assert h.rolle == "Drucker / Printserver"
    assert h.details["Gerätetyp laut nmap"] == "Drucker · HP"


def test_anreichern_ist_wiederholbar():
    hosts = _hosts()
    pc = hosts["10.0.0.50"]
    vorher = (pc.os, dict(pc.details), pc.mac)
    regeln.host_bewerten(pc)  # z. B. beim erneuten Laden
    assert (pc.os, pc.details, pc.mac) == vorher


def test_alter_scan_ohne_neue_felder():
    # Scans aus v0.2.0 kennen os_nmap nicht – die nmap-Angabe bleibt erhalten
    h = Host.aus_dict({"ip": "10.0.0.6", "os": "Linux 5.4", "os_genauigkeit": 90})
    regeln.host_bewerten(h)
    assert h.os == "Linux 5.4" and h.os_quelle == "nmap"
