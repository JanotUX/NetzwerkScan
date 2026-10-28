from netzwerkscan.core import bericht
from netzwerkscan.core.modell import Cve, Fund, Host, Port, ScanErgebnis
from netzwerkscan.core.speicher import Speicher, vergleichen


def _scan(scan_id, hosts, profil="Standard"):
    return ScanErgebnis(id=scan_id, gestartet="2026-10-26T10:00:00", ziele=["10.0.0.0/24"], profil=profil, hosts=hosts)


def test_bericht_maskiert_fremde_inhalte():
    boese = '<img src=x onerror="alert(1)">'
    h = Host(ip="10.0.0.5", hostname=boese, hersteller=boese, os=boese,
             ports=[Port(port=80, dienst="http", produkt=boese, version="</script><script>alert(2)</script>")],
             funde=[Fund("x", "hoch", boese, boese, [boese])],
             cves=[Cve("CVE-2020-0001", 9.8, "kritisch", boese, "https://nvd.nist.gov/vuln/detail/CVE-2020-0001", boese, 80)])
    html = bericht.html_erzeugen(_scan("2026-10-26_100000", [h]), traffic={
        "pakete": 1, "dauer_sekunden": 1, "hosts": 1, "funde": [], "klartext": [], "ungewoehnliche_ports": [],
        "dns_fehler": [{"name": boese, "anzahl": 1}], "namensdienste": {}})
    assert "<img src=x" not in html
    assert "<script>alert(2)" not in html
    assert "&lt;img src=x" in html
    assert "https://" not in html.replace("https://nvd.nist.gov/", "")  # keine externen Ressourcen
    assert "Kritisch" in html


def test_bericht_ohne_hosts():
    html = bericht.html_erzeugen(_scan("2026-10-26_100000", []))
    assert "keine aktiven Geräte" in html


def test_speicher_und_vergleich(tmp_path):
    sp = Speicher(tmp_path)
    alt = _scan("2026-10-20_090000", [
        Host(ip="10.0.0.1", mac="AA:AA:AA:AA:AA:01", ports=[Port(port=22, produkt="OpenSSH", version="7.4")]),
        Host(ip="10.0.0.2", mac="AA:AA:AA:AA:AA:02", ports=[Port(port=80)]),
        Host(ip="10.0.0.3", ports=[Port(port=443)]),
    ])
    sp.speichern(alt)
    neu = _scan("2026-10-26_100000", [
        Host(ip="10.0.0.1", mac="aa:aa:aa:aa:aa:01", ports=[Port(port=22, produkt="OpenSSH", version="9.6"), Port(port=3389)]),
        Host(ip="10.0.0.9", mac="AA:AA:AA:AA:AA:02", ports=[Port(port=80)]),  # gleiches Gerät, neue IP
        Host(ip="10.0.0.50", ports=[Port(port=445)]),
    ])
    vorher = sp.vorheriger(neu.id)
    assert vorher.id == alt.id
    vergleichen(neu, vorher)
    a, b, c = neu.hosts
    assert a.status_vergleich == "veraendert"
    assert "Neu geöffnete Ports: 3389" in a.aenderungen
    assert "Port 22: OpenSSH 7.4 → OpenSSH 9.6" in a.aenderungen
    assert b.status_vergleich == "veraendert" and "IP-Adresse geändert" in b.aenderungen[0]
    assert c.status_vergleich == "neu"
    assert [v["ip"] for v in neu.verschwunden] == ["10.0.0.3"]
    sp.speichern(neu)
    assert [s["id"] for s in sp.liste()] == [neu.id, alt.id]
    geladen = sp.laden(neu.id)
    assert geladen.hosts[0].ports[1].port == 3389


def test_speicher_verhindert_pfadmanipulation(tmp_path):
    sp = Speicher(tmp_path)
    import pytest

    for boese in ("../../windows/system32/x", "..\\x", "a/b", ""):
        with pytest.raises(ValueError):
            sp.laden(boese)
        with pytest.raises(ValueError):
            sp.loeschen(boese)


def test_xml_import(tmp_path):
    from pathlib import Path

    sp = Speicher(tmp_path)
    erg = sp.xml_importieren(str(Path(__file__).parent / "daten" / "windows.xml"))
    assert erg.id.endswith("_import")
    assert len(erg.hosts) == 2
    assert sp.liste()[0]["id"] == erg.id


def test_udp_ports_nur_vergleichen_wenn_beide_scans_sie_haben():
    alt = _scan("2026-10-20_090000", [Host(ip="10.0.0.1", ports=[Port(port=22)])])
    neu = _scan("2026-10-28_090000", [Host(ip="10.0.0.1", ports=[Port(port=22), Port(port=161, protokoll="udp")])])
    vergleichen(neu, alt)  # alter Scan ohne erweiterte Erkennung -> kein Unterschied
    assert neu.hosts[0].status_vergleich == ""
    noch_neuer = _scan("2026-10-29_090000", [Host(ip="10.0.0.1", ports=[Port(port=22), Port(port=1900, protokoll="udp")])])
    vergleichen(noch_neuer, neu)
    assert noch_neuer.hosts[0].aenderungen == ["Neu geöffnete Ports: 1900/udp", "Geschlossene Ports: 161/udp"]
