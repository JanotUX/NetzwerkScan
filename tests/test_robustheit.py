"""Manipulierte Antworten von Geräten oder importierten Dateien dürfen den Scan nicht zum Absturz bringen."""

import base64
import hashlib
import re
import time

import pytest

from netzwerkscan.core import bericht, nmap_parser, regeln, scanner
from netzwerkscan.core.modell import Host, Port, ScanErgebnis

LANG = "9" * 5000  # mehr Ziffern, als Python mit int() umwandelt (Grenze 4300)


@pytest.mark.parametrize("port", [
    Port(port=80, dienst="http", skripte={"http-headers": f"Server: Apache/{LANG}.1"}),
    Port(port=80, dienst="http", skripte={"http-headers": f"X-Powered-By: PHP/{LANG}.1"}),
    Port(port=3389, dienst="ms-wbt-server", skripte={"rdp-ntlm-info": f"Product_Version: 10.0.{LANG}"}),
    Port(port=5353, protokoll="udp", dienst="mdns", skripte={"dns-service-discovery": f"  osxvers={LANG}"}),
])
def test_ueberlange_zahlen_aus_dem_netz(port):
    host = regeln.host_bewerten(Host(ip="10.0.0.5", ports=[port]))
    assert host.rolle


def test_fehlerhafte_regel_kostet_nur_diese_regel(monkeypatch):
    def kaputt(host):
        raise RuntimeError("unerwartet")

    monkeypatch.setattr(regeln, "REGELN", [kaputt, *regeln.REGELN])
    host = regeln.host_bewerten(Host(ip="10.0.0.5", ports=[Port(port=23, dienst="telnet")]))
    assert host.funde  # die übrigen Regeln liefen weiter


def test_import_ignoriert_ungueltige_adressen_und_ports():
    xml = """<nmaprun version="7.95">
      <host><status state="up"/><address addr="evil.example/x" addrtype="ipv4"/></host>
      <host><status state="up"/><address addr="10.0.0.7" addrtype="ipv4"/>
        <ports><port protocol="tcp" portid="abc"><state state="open"/></port>
               <port protocol="tcp" portid="99999"><state state="open"/></port>
               <port protocol="tcp" portid="22"><state state="open" reason_ttl="x"/></port></ports>
        <os><osmatch name="Linux" accuracy="kaputt"/></os></host>
    </nmaprun>"""
    hosts, _ = nmap_parser.xml_lesen(xml)
    assert [h.ip for h in hosts] == ["10.0.0.7"]
    assert [p.port for p in hosts[0].ports] == [22]


def test_bericht_hat_csp_mit_passendem_skript_hash():
    html = bericht.html_erzeugen(ScanErgebnis(id="x", gestartet="2026-10-29T10:00:00", hosts=[Host(ip="10.0.0.1")]))
    skript = re.search(r"<script>(.*?)</script>", html, re.S).group(1)
    erwartet = base64.b64encode(hashlib.sha256(skript.encode()).digest()).decode()
    assert f"script-src 'sha256-{erwartet}'" in html
    assert "default-src 'none'" in html


def _warten(s):
    for _ in range(100):
        if not s.laeuft:
            return
        time.sleep(0.1)


def test_fehler_im_scan_speichert_teilergebnis(tmp_path, monkeypatch):
    s = scanner.Scanner("nmap", tmp_path)
    monkeypatch.setattr(s, "_discovery", lambda *a: ["10.0.0.1", "10.0.0.2"])

    def dienste(*a):
        s.ergebnis.hosts.append(Host(ip="10.0.0.1"))  # erstes Paket fertig, dann Fehler
        raise RuntimeError("nmap meldet einen Fehler")

    monkeypatch.setattr(s, "_dienste", dienste)
    gesichert = []
    s.starten(["10.0.0.0/24"], [], "schnell", True, nachbearbeitung=lambda erg, f: gesichert.append(erg))
    _warten(s)
    assert "nmap meldet einen Fehler" in s.status()["fehler"]
    # gespeichert, aber als unvollständig markiert (keine Vergleichsbasis)
    assert len(gesichert) == 1 and gesichert[0].abgebrochen and len(gesichert[0].hosts) == 1


def test_abbruch_waehrend_der_auswertung(tmp_path, monkeypatch):
    s = scanner.Scanner("nmap", tmp_path)
    monkeypatch.setattr(s, "_discovery", lambda *a: ["10.0.0.1"])
    monkeypatch.setattr(s, "_dienste", lambda *a: s.ergebnis.hosts.append(Host(ip="10.0.0.1")))
    aufrufe = []

    def nachbearbeitung(erg, fortschritt):
        aufrufe.append(erg.abgebrochen)
        if not erg.abgebrochen:
            s.abbrechen()
            fortschritt("CVE-Abgleich", 0.5)  # muss den Abbruch auslösen
            raise AssertionError("Abbruch wurde ignoriert")

    s.starten(["10.0.0.1"], [], "schnell", True, nachbearbeitung=nachbearbeitung)
    _warten(s)
    assert aufrufe == [False, True]
    assert s.ergebnis.abgebrochen and s.status()["meldung"] == "Scan abgebrochen."
