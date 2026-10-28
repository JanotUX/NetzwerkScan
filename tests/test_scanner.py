import sys
import time
from pathlib import Path

import pytest

from netzwerkscan.core import scanner


def test_befehle_enthalten_nur_erwartete_optionen():
    b = scanner.discovery_befehl("nmap", "ziele.txt", "aus.txt", "x.xml", schonend=True)
    assert b[:3] == ["nmap", "-sn", "-T3"]
    assert ["--excludefile", "aus.txt"] == b[b.index("--excludefile"):b.index("--excludefile") + 2]
    assert "--max-rate" in b
    d = scanner.dienst_befehl("nmap", "z.txt", "x.xml", "standard", schonend=False, admin=False)
    assert "-O" not in d and "--max-rate" not in d and "-T3" in d
    skripte = d[d.index("--script") + 1].split(",")
    # Nur bekannte, nicht-invasive Skripte – niemals Kategorien wie "vuln", "exploit", "brute" oder "intrusive"
    assert not any(k in s for s in skripte for k in ("vuln", "exploit", "brute", "intrusive", "dos"))
    assert "-O" in scanner.dienst_befehl("nmap", "z.txt", "x.xml", "schnell", schonend=True, admin=True)
    erweitert = scanner.dienst_befehl("nmap", "z.txt", "x.xml", "schnell", schonend=True, admin=True, erweitert=True)
    assert "--osscan-guess" in erweitert and "--osscan-limit" not in erweitert
    u = scanner.udp_befehl("nmap", "z.txt", "u.xml", schonend=True)
    assert u[:3] == ["nmap", "-sU", "-Pn"] and "--max-rate" in u
    assert u[u.index("-p") + 1] == "137,161,1900,5353"
    for skript in u[u.index("--script") + 1].split(","):
        assert not any(k in skript for k in ("vuln", "exploit", "brute", "intrusive", "dos"))


def test_unbekanntes_profil(tmp_path):
    s = scanner.Scanner("nmap", tmp_path)
    with pytest.raises(ValueError):
        s.starten(["10.0.0.0/24"], [], "aggressiv", True)


FAKE_NMAP = """#!{python}
import shutil, sys
args = sys.argv[1:]
xml = args[args.index("-oX") + 1]
quelle = {udp!r} if "-sU" in args else {quelle!r}
print("Stats: 0:00:01 elapsed; Service scan Timing: About 50.00% done", flush=True)
shutil.copy(quelle, xml)
"""


@pytest.mark.skipif(sys.platform == "win32", reason="Fake-nmap als Shell-Skript nur unter Unix")
def test_kompletter_ablauf_mit_fake_nmap(tmp_path):
    fixture = Path(__file__).parent / "daten" / "windows.xml"
    fake = tmp_path / "nmap"
    fake.write_text(FAKE_NMAP.format(python=sys.executable, quelle=str(fixture),
                                     udp=str(fixture.parent / "udp.xml")))
    fake.chmod(0o755)
    gesehen = []
    s = scanner.Scanner(str(fake), tmp_path)
    s.starten(["10.0.0.0/24"], ["10.0.0.1"], "schnell", True, nachbearbeitung=lambda erg, f: gesehen.append(erg.id))
    for _ in range(100):
        if not s.laeuft:
            break
        time.sleep(0.1)
    status = s.status()
    assert not status["laeuft"] and not status["fehler"], status
    assert status["anzahl_hosts"] == 2
    assert gesehen == [status["ergebnis_id"]]
    assert {h["ip"] for h in status["hosts"]} == {"10.0.0.20", "10.0.0.30"}
    assert all(h["rolle"] for h in status["hosts"])
    hosts = {h["ip"]: h for h in status["hosts"]}
    if scanner.ist_admin():  # Der UDP-Schritt läuft nur mit Administratorrechten
        assert hosts["10.0.0.20"]["details"]["NetBIOS-Name"] == "ALTSERVER"
        assert {(p["port"], p["protokoll"]) for p in hosts["10.0.0.30"]["ports"]} >= {(161, "udp"), (22, "tcp")}
        assert "snmp-public" in {f["id"] for f in hosts["10.0.0.30"]["funde"]}
    # Temporäre Dateien wurden aufgeräumt
    assert not [p for p in tmp_path.iterdir() if p.is_dir()]


@pytest.mark.skipif(sys.platform == "win32", reason="Fake-nmap als Shell-Skript nur unter Unix")
def test_fehler_im_udp_schritt_bricht_scan_nicht_ab(tmp_path, monkeypatch):
    fixture = Path(__file__).parent / "daten" / "windows.xml"
    fake = tmp_path / "nmap"
    fake.write_text(FAKE_NMAP.format(python=sys.executable, quelle=str(fixture), udp=str(fixture))
                    + 'if "-sU" in args:\n    print("UDP scan failed", flush=True)\n    sys.exit(1)\n')
    fake.chmod(0o755)
    monkeypatch.setattr(scanner, "ist_admin", lambda: True)
    s = scanner.Scanner(str(fake), tmp_path)
    s.starten(["10.0.0.0/24"], [], "schnell", True)
    for _ in range(100):
        if not s.laeuft:
            break
        time.sleep(0.1)
    status = s.status()
    assert not status["fehler"] and status["anzahl_hosts"] == 2
    assert any("UDP-Geräteinfos" in h for h in s.ergebnis.hinweise)
