from pathlib import Path

import pytest

from netzwerkscan.core import nmap_parser, regeln

DATEN = Path(__file__).parent / "daten"


def _hosts(name):
    hosts, meta = nmap_parser.xml_datei_lesen(str(DATEN / name))
    return {h.ip: regeln.host_bewerten(h) for h in hosts}, meta


def test_parser_liest_hosts_ports_und_skripte():
    hosts, meta = _hosts("windows.xml")
    assert set(hosts) == {"10.0.0.20", "10.0.0.30"}  # 10.0.0.40 ist "down"
    assert meta["nmap_version"] == "7.95"
    win = hosts["10.0.0.20"]
    assert win.mac == "00:15:5D:01:02:03" and win.hersteller == "Microsoft"
    assert win.hostname == "altserver.firma.local"
    assert win.os_nmap == "Microsoft Windows Server 2008 R2 SP1" and win.os_genauigkeit == 98
    # Die Build-Nummer aus RDP ist genauer als die nmap-Schätzung
    assert win.os == "Windows Server 2008 R2 SP1 (Build 7601)" and win.os_quelle == "RDP"
    assert win.details["Computername"] == "altserver.firma.local"
    assert 139 not in {p.port for p in win.ports}  # geschlossene Ports werden ignoriert
    assert "smb-protocols" in win.host_skripte


def test_windows_befunde():
    hosts, _ = _hosts("windows.xml")
    win = hosts["10.0.0.20"]
    ids = {f.id for f in win.funde}
    assert {"smbv1", "smb-signing", "rdp", "vnc-ohne-passwort", "os-eol", "iis-eol-80",
            "zertifikat-abgelaufen-3389", "zertifikat-selbstsigniert-3389", "http-ohne-tls"} <= ids
    assert win.rolle == "Windows-Server"
    assert win.risiko == "kritisch"
    os_fund = next(f for f in win.funde if f.id == "os-eol")
    assert "7601" in os_fund.titel  # Build aus rdp-ntlm-info


def test_linux_ssh_und_ot():
    hosts, _ = _hosts("windows.xml")
    linux = hosts["10.0.0.30"]
    ids = {f.id for f in linux.funde}
    assert "ssh-schwach-22" in ids and "ot-502" in ids
    assert linux.rolle == "Industrie-Steuerung (OT)"
    ssh = next(f for f in linux.funde if f.id == "ssh-schwach-22")
    assert "diffie-hellman-group1-sha1" in ssh.beschreibung and "aes128-cbc" in ssh.beschreibung


def test_echter_nmap_lauf_localhost():
    hosts, meta = _hosts("localhost.xml")
    h = hosts["127.0.0.1"]
    ids = {f.id for f in h.funde}
    assert {"telnet", "ftp", "drucker-ports", "db-6379", "php-eol-8080"} <= ids
    assert meta["nmap_version"].startswith("7.")


def test_ungueltiges_xml():
    with pytest.raises(nmap_parser.NmapXmlFehler):
        nmap_parser.xml_lesen("<keinnmap/>")
    with pytest.raises(nmap_parser.NmapXmlFehler):
        nmap_parser.xml_lesen("kaputt <")


def test_xml_bombe_wird_abgewiesen():
    bombe = """<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
    <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">]><nmaprun>&c;</nmaprun>"""
    with pytest.raises(nmap_parser.NmapXmlFehler):
        nmap_parser.xml_lesen(bombe)


def test_php_unterstuetzt_nur_hinweis():
    from netzwerkscan.core.modell import Host, Port

    h = Host(ip="10.0.0.1", ports=[Port(port=443, dienst="https", tunnel="ssl",
                                        skripte={"http-headers": "X-Powered-By: PHP/8.4.1"})])
    regeln.host_bewerten(h)
    assert [f.id for f in h.funde] == ["php-header-443"]
