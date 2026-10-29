"""
Ablaufsteuerung des Scans. Läuft in einem Hintergrund-Thread, damit das Fenster bedienbar bleibt.

Ablauf:
  1. Geräte-Erkennung (Ping-Scan, nmap -sn) über alle eingegebenen Teilnetze.
  2. Dienst-Scan der gefundenen Geräte in kleinen Paketen (nmap -sV, -O, sichere NSE-Skripte).
     Mit "Erweiterter Geräte-Erkennung" pro Paket zusätzlich ein kurzer UDP-Scan auf NetBIOS, SNMP,
     UPnP und mDNS – darüber verraten Drucker, Switches, NAS, Apple-Geräte & Co. Modell und Firmware.
     Jedes fertige Paket erscheint sofort in der Oberfläche.
  3. Bewertung (Regeln + Hardening-Empfehlungen), optional CVE-Abgleich, Vergleich mit dem letzten Scan.

Schonendes Vorgehen: Timing -T3, begrenzte Wiederholungen, Host-Timeout und auf Wunsch eine
maximale Paketrate. Es werden nur NSE-Skripte der Kategorie "safe" verwendet, keine Exploits.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import sys
import tempfile
import threading
from datetime import datetime
from pathlib import Path
from typing import Callable

from netzwerkscan.core import nmap_parser, regeln
from netzwerkscan.core.modell import Host, ScanErgebnis
from netzwerkscan.core.nmap_finder import OHNE_KONSOLE

_log = logging.getLogger(__name__)

# Wie viele Geräte pro nmap-Aufruf im Dienst-Scan geprüft werden.
PAKETGROESSE = 32

# Wichtige TCP-Ports für das Standard-Profil: alle Well-known-Ports plus typische Dienste darüber
# (Datenbanken, Fernwartung, Web-Admin-Oberflächen, Drucker, Industrie-Protokolle).
STANDARD_PORTS = (
    "1-1024,1080,1433,1521,1883,2049,2375,2376,3000,3268,3269,3306,3389,4786,5000,5060,5061,"
    "5432,5601,5900-5903,5985,5986,6379,6443,7001,8000,8008,8080,8081,8088,8443,8888,9000,"
    "9090,9100,9200,9443,10000,11211,20000,27017,44818,50000"
)

PROFILE = {
    "schnell": {"name": "Schnell (Top 100 Ports)", "ports": ["--top-ports", "100"], "host_timeout": "10m"},
    "standard": {"name": "Standard (ca. 1.100 wichtige Ports)", "ports": ["-p", STANDARD_PORTS], "host_timeout": "20m"},
    "gruendlich": {"name": "Gründlich (alle 65.535 Ports)", "ports": ["-p-"], "host_timeout": "60m"},
}

# Nur nicht-invasive Skripte (NSE-Kategorie "safe"/"discovery"). ftp-anon prüft, ob ein anonymer
# FTP-Login möglich ist – das ist eine Konfigurationsprüfung, es werden keine Daten übertragen.
NSE_SKRIPTE = ",".join(
    [
        "smb-protocols",
        "smb2-security-mode",
        "smb-os-discovery",
        "rdp-ntlm-info",
        "ssl-cert",
        "http-headers",
        "http-title",
        "http-server-header",
        "ssh2-enum-algos",
        "ftp-anon",
        "vnc-info",
        "nbstat",  # NetBIOS-Name, angemeldeter Benutzer, MAC – läuft nur bei Geräten mit Port 135/139/445
    ]
)

# UDP-Dienste, die bereitwillig Auskunft über das Gerät geben. Alle Skripte sind "safe":
# nbstat fragt den NetBIOS-Namen ab, snmp-sysdescr liest die Systembeschreibung mit der
# Standard-Community "public", upnp-info und dns-service-discovery lesen die Geräteangaben.
UDP_PORTS = "137,161,1900,5353"
UDP_SKRIPTE = "nbstat,snmp-sysdescr,upnp-info,dns-service-discovery"

DISCOVERY_PROBES = ["-PE", "-PP", "-PS21,22,23,25,80,135,139,443,445,3389,8080,9100", "-PA80,443"]

_FORTSCHRITT = re.compile(r"About ([\d.]+)% done")


def ist_admin() -> bool:
    """Prüft, ob die App mit Administrator- bzw. Root-Rechten läuft (nötig für OS-Erkennung und MACs)."""
    if sys.platform == "win32":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def discovery_befehl(nmap: str, zielliste: str, ausnahmeliste: str | None, xml: str, schonend: bool,
                     admin: bool = True) -> list[str]:
    # ICMP-Pings (-PE/-PP) brauchen Rohzugriff aufs Netz, also Admin-Rechte; sonst nur TCP-Pings.
    proben = DISCOVERY_PROBES if admin else [p for p in DISCOVERY_PROBES if p.startswith(("-PS", "-PA"))]
    befehl = [nmap, "-sn", "-T3", *proben, "--max-retries", "2", "-iL", zielliste, "-oX", xml]
    befehl += ["--stats-every", "3s"]
    if ausnahmeliste:
        befehl += ["--excludefile", ausnahmeliste]
    if schonend:
        befehl += ["--max-rate", "100"]
    return befehl


def dienst_befehl(nmap: str, zielliste: str, xml: str, profil: str, schonend: bool, admin: bool,
                  erweitert: bool = False) -> list[str]:
    p = PROFILE[profil]
    befehl = [nmap, "-Pn", "-sV", "-T3", *p["ports"], "--max-retries", "2", "--host-timeout", p["host_timeout"]]
    befehl += ["--script", NSE_SKRIPTE, "--script-timeout", "60s", "-iL", zielliste, "-oX", xml, "--stats-every", "3s"]
    if admin:
        # Erweitert: OS-Erkennung auch bei Geräten ohne geschlossenen Port versuchen und die beste
        # Schätzung ausgeben, statt bei unsicheren Treffern gar nichts zu melden.
        befehl += ["-O", "--osscan-guess"] if erweitert else ["-O", "--osscan-limit"]
    if schonend:
        befehl += ["--max-rate", "100", "--max-parallelism", "16"]
    return befehl


def udp_befehl(nmap: str, zielliste: str, xml: str, schonend: bool) -> list[str]:
    """Kurzer UDP-Scan auf vier Ports (braucht Administratorrechte)."""
    befehl = [nmap, "-sU", "-Pn", "-T3", "-p", UDP_PORTS, "--max-retries", "1", "--host-timeout", "5m",
              "--script", UDP_SKRIPTE, "--script-timeout", "30s", "-iL", zielliste, "-oX", xml, "--stats-every", "3s"]
    if schonend:
        befehl += ["--max-rate", "100"]
    return befehl


def udp_zusammenfuehren(host: Host, udp: Host | None) -> None:
    """Übernimmt die Ergebnisse des UDP-Scans in den Host aus dem TCP-Scan."""
    if udp is None:
        return
    vorhanden = {(p.port, p.protokoll) for p in host.ports}
    host.ports.extend(p for p in udp.ports if (p.port, p.protokoll) not in vorhanden)
    for skript, ausgabe in udp.host_skripte.items():
        host.host_skripte.setdefault(skript, ausgabe)
    host.mac = host.mac or udp.mac
    host.hersteller = host.hersteller or udp.hersteller
    host.ttl = host.ttl or udp.ttl


class ScanAbgebrochen(Exception):
    pass


class Scanner:
    """Führt einen Scan im Hintergrund aus und stellt den Fortschritt für die Oberfläche bereit."""

    def __init__(self, nmap_pfad: str, arbeitsordner: Path):
        self.nmap = nmap_pfad
        self.arbeitsordner = arbeitsordner
        self._sperre = threading.Lock()
        self._abbruch = threading.Event()
        self._prozess: subprocess.Popen | None = None
        self._thread: threading.Thread | None = None
        self._zustand: dict = {"laeuft": False}
        self.ergebnis: ScanErgebnis | None = None

    # ---------- Steuerung ----------

    def starten(
        self,
        ziele: list[str],
        ausnahmen: list[str],
        profil: str,
        schonend: bool,
        nachbearbeitung: Callable[[ScanErgebnis, Callable[[str, float], None]], None] | None = None,
        erweitert: bool = True,
    ) -> None:
        if self.laeuft:
            raise RuntimeError("Es läuft bereits ein Scan.")
        if profil not in PROFILE:
            raise ValueError(f"Unbekanntes Profil: {profil}")
        self._abbruch.clear()
        jetzt = datetime.now()
        self.ergebnis = ScanErgebnis(
            id=jetzt.strftime("%Y-%m-%d_%H%M%S"),
            gestartet=jetzt.isoformat(timespec="seconds"),
            ziele=ziele,
            ausnahmen=ausnahmen,
            profil=PROFILE[profil]["name"],
        )
        self._setzen(laeuft=True, phase="Vorbereitung", fortschritt=0.0, meldung="Scan wird gestartet …",
                     fehler="", gefunden=0, fertig=0)
        self._thread = threading.Thread(
            target=self._ausfuehren, args=(profil, schonend, nachbearbeitung, erweitert), daemon=True
        )
        self._thread.start()

    def abbrechen(self) -> None:
        self._abbruch.set()
        with self._sperre:
            prozess = self._prozess
        if prozess and prozess.poll() is None:
            prozess.terminate()

    @property
    def laeuft(self) -> bool:
        return bool(self._zustand.get("laeuft"))

    def status(self, seit: int = 0) -> dict:
        """Aktueller Stand plus alle Hosts ab Index `seit` (für die Live-Anzeige)."""
        with self._sperre:
            zustand = dict(self._zustand)
            hosts = list(self.ergebnis.hosts[seit:]) if self.ergebnis else []
        zustand["hosts"] = [h.als_dict() for h in hosts]
        zustand["anzahl_hosts"] = seit + len(hosts)
        return zustand

    # ---------- intern ----------

    def _setzen(self, **werte) -> None:
        with self._sperre:
            self._zustand.update(werte)

    def _nmap_ausfuehren(self, befehl: list[str], fortschritt: Callable[[float], None]) -> None:
        """Startet nmap, liest den Fortschritt aus der Konsolenausgabe und wartet auf das Ende."""
        prozess = subprocess.Popen(
            befehl,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=OHNE_KONSOLE,
        )
        with self._sperre:
            self._prozess = prozess
        letzte_zeilen: list[str] = []
        assert prozess.stdout is not None
        for zeile in prozess.stdout:
            letzte_zeilen = (letzte_zeilen + [zeile.rstrip()])[-15:]
            treffer = _FORTSCHRITT.search(zeile)
            if treffer:
                fortschritt(min(float(treffer.group(1)) / 100, 1.0))
        rueckgabe = prozess.wait()
        with self._sperre:
            self._prozess = None
        if self._abbruch.is_set():
            raise ScanAbgebrochen()
        if rueckgabe != 0:
            raise RuntimeError("nmap meldet einen Fehler:\n" + "\n".join(letzte_zeilen))

    def _ausfuehren(self, profil: str, schonend: bool, nachbearbeitung, erweitert: bool = True) -> None:
        ergebnis = self.ergebnis
        assert ergebnis is not None
        admin = ist_admin()
        if not admin:
            ergebnis.hinweise.append(
                "Ohne Administratorrechte: keine Betriebssystem-Erkennung, kein UDP-Scan (SNMP, UPnP, mDNS), "
                "eingeschränkte MAC-Erkennung."
            )
        try:
            with tempfile.TemporaryDirectory(dir=self.arbeitsordner) as tmp:
                tmp_pfad = Path(tmp)
                gefunden = self._discovery(tmp_pfad, schonend, admin)
                if not gefunden:
                    self._setzen(meldung="Keine aktiven Geräte gefunden.")
                else:
                    self._dienste(tmp_pfad, gefunden, profil, schonend, admin, erweitert)
            if nachbearbeitung:
                self._setzen(phase="Auswertung", meldung="Ergebnisse werden ausgewertet …")
                nachbearbeitung(ergebnis, self._auswertung_fortschritt)
            self._setzen(meldung=f"Fertig: {len(ergebnis.hosts)} Geräte gescannt.")
        except ScanAbgebrochen:
            ergebnis.abgebrochen = True
            ergebnis.hinweise.append("Der Scan wurde abgebrochen, die Ergebnisse sind unvollständig.")
            self._teilergebnis_sichern(nachbearbeitung)
            self._setzen(meldung="Scan abgebrochen.")
        except Exception as fehler:  # Fehler sichtbar machen statt den Thread still sterben zu lassen
            _log.exception("Scan mit Fehler beendet")
            # Unvollständig wie ein abgebrochener Scan: nicht als Vergleichsbasis verwenden.
            ergebnis.abgebrochen = True
            ergebnis.hinweise.append(f"Fehler: {fehler}")
            self._teilergebnis_sichern(nachbearbeitung)
            self._setzen(fehler=str(fehler), meldung="Der Scan ist mit einem Fehler beendet worden.")
        finally:
            ergebnis.beendet = datetime.now().isoformat(timespec="seconds")
            self._setzen(laeuft=False, phase="Fertig", fortschritt=1.0, ergebnis_id=ergebnis.id)

    def _auswertung_fortschritt(self, text: str, anteil: float) -> None:
        # Wird bei jedem Schritt des CVE-Abgleichs aufgerufen; so lässt sich auch diese Phase abbrechen.
        if self._abbruch.is_set():
            raise ScanAbgebrochen()
        self._setzen(meldung=text, fortschritt=0.95 + 0.05 * anteil)

    def _teilergebnis_sichern(self, nachbearbeitung) -> None:
        """Speichert die bis dahin gescannten Geräte (ohne CVE-Abgleich), damit nichts verloren geht."""
        ergebnis = self.ergebnis
        if not (nachbearbeitung and ergebnis.hosts):
            return
        try:
            nachbearbeitung(ergebnis, lambda *_: None)
        except Exception as fehler:
            _log.exception("Teilergebnis konnte nicht gespeichert werden")
            ergebnis.hinweise.append(f"Teilergebnis nicht gespeichert: {fehler}")

    def _discovery(self, tmp: Path, schonend: bool, admin: bool) -> list[str]:
        ergebnis = self.ergebnis
        zielliste = tmp / "ziele.txt"
        zielliste.write_text("\n".join(ergebnis.ziele), encoding="utf-8")
        ausnahmeliste = None
        if ergebnis.ausnahmen:
            ausnahmeliste = tmp / "ausnahmen.txt"
            ausnahmeliste.write_text("\n".join(ergebnis.ausnahmen), encoding="utf-8")
        xml = tmp / "discovery.xml"
        self._setzen(phase="Geräte-Erkennung", meldung="Suche aktive Geräte in den Teilnetzen …")
        befehl = discovery_befehl(self.nmap, str(zielliste), str(ausnahmeliste) if ausnahmeliste else None,
                                  str(xml), schonend, admin)
        self._nmap_ausfuehren(befehl, lambda anteil: self._setzen(fortschritt=0.1 * anteil))
        hosts, meta = nmap_parser.xml_datei_lesen(str(xml))
        ergebnis.nmap_version = meta.get("nmap_version", "")
        self._discovery_hosts = {h.ip: h for h in hosts}
        ips = sorted(self._discovery_hosts, key=lambda ip: tuple(int(t) for t in ip.split(".")))
        self._setzen(gefunden=len(ips), fortschritt=0.1, meldung=f"{len(ips)} aktive Geräte gefunden.")
        return ips

    def _dienste(self, tmp: Path, ips: list[str], profil: str, schonend: bool, admin: bool,
                 erweitert: bool = True) -> None:
        pakete = [ips[i : i + PAKETGROESSE] for i in range(0, len(ips), PAKETGROESSE)]
        mit_udp = erweitert and admin
        anteil_tcp = 0.8 if mit_udp else 1.0
        schritt = 0.85 / len(pakete)
        for nummer, paket in enumerate(pakete):
            if self._abbruch.is_set():
                raise ScanAbgebrochen()
            zielliste = tmp / f"paket_{nummer}.txt"
            zielliste.write_text("\n".join(paket), encoding="utf-8")
            xml = tmp / f"paket_{nummer}.xml"
            basis = 0.1 + schritt * nummer
            bereich = f"Paket {nummer + 1} von {len(pakete)} ({paket[0]} – {paket[-1]})"
            self._setzen(phase="Dienst-Scan", fortschritt=basis, meldung=f"Prüfe Dienste: {bereich}")
            befehl = dienst_befehl(self.nmap, str(zielliste), str(xml), profil, schonend, admin, erweitert)
            self._nmap_ausfuehren(
                befehl, lambda anteil, b=basis: self._setzen(fortschritt=b + schritt * anteil_tcp * anteil)
            )
            hosts, _ = nmap_parser.xml_datei_lesen(str(xml))
            gescannt = {h.ip: h for h in hosts}
            udp_hosts: dict[str, Host] = {}
            if mit_udp:
                udp_xml = tmp / f"paket_{nummer}_udp.xml"
                self._setzen(meldung=f"Lese Geräteinfos (NetBIOS, SNMP, UPnP, mDNS): {bereich}")
                b = basis + schritt * anteil_tcp
                try:
                    self._nmap_ausfuehren(
                        udp_befehl(self.nmap, str(zielliste), str(udp_xml), schonend),
                        lambda anteil, b=b: self._setzen(fortschritt=b + schritt * (1 - anteil_tcp) * anteil),
                    )
                    udp_hosts = {h.ip: h for h in nmap_parser.xml_datei_lesen(str(udp_xml))[0]}
                except (RuntimeError, OSError, nmap_parser.NmapXmlFehler) as fehler:
                    # Die Zusatzinfos sind verzichtbar – der Scan läuft ohne sie weiter.
                    meldung = str(fehler).splitlines()[0] if str(fehler) else type(fehler).__name__
                    self.ergebnis.hinweise.append(f"UDP-Geräteinfos für {bereich} nicht verfügbar: {meldung}")
            neue: list[Host] = []
            for ip in paket:
                # Ein Gerät, das im Dienst-Scan nicht antwortet, wird trotzdem mit den Discovery-Daten geführt.
                host = gescannt.get(ip) or self._discovery_hosts[ip]
                vorher = self._discovery_hosts[ip]
                host.mac = host.mac or vorher.mac
                host.hersteller = host.hersteller or vorher.hersteller
                host.hostname = host.hostname or vorher.hostname
                # Die TTL aus dem Ping ist am aussagekräftigsten (direkte Antwort des Geräts).
                host.ttl = vorher.ttl or host.ttl
                udp_zusammenfuehren(host, udp_hosts.get(ip))
                regeln.host_bewerten(host)
                neue.append(host)
            with self._sperre:
                self.ergebnis.hosts.extend(neue)
                self._zustand["fertig"] = len(self.ergebnis.hosts)
