"""
Startpunkt der NetzwerkScan-Anwendung.

Die Oberfläche ist eine lokale HTML-Seite (Ordner ui/), die über pywebview in einem
eigenen Fenster läuft. Unter Windows nutzt pywebview dafür Edge WebView2, das auf
Windows 10/11 bereits vorhanden ist. Die Klasse `Api` stellt der Oberfläche die
Python-Funktionen zur Verfügung (Aufruf in JavaScript über window.pywebview.api.*).
"""

from __future__ import annotations

import logging
import logging.handlers
import os
import subprocess
import sys
import threading
import webbrowser
from pathlib import Path

import webview

from netzwerkscan import __version__
from netzwerkscan.core import bericht, einstellungen, export, nmap_finder, subnets, traffic
from netzwerkscan.core.cve import CveAbfrage
from netzwerkscan.core.modell import ScanErgebnis
from netzwerkscan.core.scanner import PROFILE, Scanner, ist_admin
from netzwerkscan.core.speicher import Speicher, vergleichen


def ressourcen_pfad(relativ: str) -> Path:
    """Pfad zu mitgelieferten Dateien, funktioniert auch in der gepackten .exe (PyInstaller)."""
    basis = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return basis / "netzwerkscan" / relativ


# Dateifilter für die Dialoge. pywebview erlaubt in der Beschreibung nur Buchstaben, Ziffern und
# Leerzeichen (kein Bindestrich!), sonst bricht der Dialog mit einem Fehler ab.
FILTER_HTML = "HTML Bericht (*.html)"
FILTER_CSV = "CSV Tabelle (*.csv)"
FILTER_XML = "nmap XML (*.xml)"
FILTER_PCAP = "Mitschnitte (*.pcap;*.pcapng;*.cap)"
FILTER_ALLE = "Alle Dateien (*.*)"


def datei_anzeigen(pfad: Path) -> None:
    """
    Öffnet eine erzeugte Datei mit dem Standardprogramm.
    Unter Windows über explorer.exe: Die App läuft als Admin, der Browser soll aber mit normalen
    Rechten starten. Explorer übergibt den Aufruf an die bereits laufende Benutzer-Instanz.
    """
    if sys.platform == "win32":
        windir = os.environ.get("SystemRoot", r"C:\Windows")
        subprocess.Popen([os.path.join(windir, "explorer.exe"), str(pfad)])
    else:
        webbrowser.open(pfad.as_uri())


def _dialog(name: str):
    """Dialog-Konstanten: pywebview >= 5.1 nutzt webview.FileDialog, ältere Versionen Einzelkonstanten."""
    neu = getattr(webview, "FileDialog", None)
    return getattr(neu, name) if neu else getattr(webview, f"{name}_DIALOG")


class Api:
    """
    Alle Funktionen, die die Oberfläche aufrufen darf. Rückgaben sind immer JSON-fähig.

    pywebview stellt jedes öffentliche Attribut dieser Klasse für JavaScript bereit. Interne
    Objekte (Speicher, Scanner, Fenster) beginnen deshalb mit "_" und bleiben unsichtbar.
    """

    def __init__(self):
        self._datenordner = einstellungen.datenordner()
        self._speicher = Speicher(self._datenordner)
        self._scanner: Scanner | None = None
        self._fenster: webview.Window | None = None
        self._traffic_zustand: dict = {"laeuft": False}
        self._traffic_abbruch = threading.Event()
        self._traffic_ergebnis: dict | None = None

    # ---------- Start & Einstellungen ----------

    def start_info(self) -> dict:
        """Wird beim Öffnen des Fensters geladen: Version, nmap-Status, letzte Eingaben, Scan-Liste."""
        return {
            "version": __version__,
            "nmap": nmap_finder.nmap_status().als_dict(),
            "admin": ist_admin(),
            "einstellungen": einstellungen.laden(),
            "profile": {k: v["name"] for k, v in PROFILE.items()},
            "scans": self._speicher.liste(),
            "datenordner": str(self._datenordner),
            "winget": nmap_finder.winget_suchen() is not None,
        }

    def ziele_pruefen(self, ziele: str, ausnahmen: str) -> dict:
        """Live-Prüfung der Eingabefelder während des Tippens."""
        return {
            "ziele": subnets.eingabe_pruefen(ziele).als_dict(),
            "ausnahmen": subnets.eingabe_pruefen(ausnahmen).als_dict(),
        }

    def einstellungen_speichern(self, werte: dict) -> None:
        einstellungen.speichern(werte)

    # ---------- Scan ----------

    def scan_starten(self, ziele: str, ausnahmen: str, optionen: dict) -> dict:
        status = nmap_finder.nmap_status()
        if not status.gefunden:
            return {"ok": False, "meldung": status.hinweis}
        try:
            ziel_liste, ausnahme_liste = subnets.nmap_argumente(ziele, ausnahmen)
        except ValueError as fehler:
            return {"ok": False, "meldung": str(fehler)}
        profil = optionen.get("profil", "standard")
        if profil not in PROFILE:
            return {"ok": False, "meldung": "Unbekanntes Scan-Profil."}
        schonend = bool(optionen.get("schonend", True))
        mit_cve = bool(optionen.get("cve", True))
        erweitert = bool(optionen.get("erweitert", True))
        einstellungen.speichern({"ziele": ziele, "ausnahmen": ausnahmen, "profil": profil,
                                 "schonend": schonend, "cve": mit_cve, "erweitert": erweitert})

        if self._scanner and self._scanner.laeuft:
            return {"ok": False, "meldung": "Es läuft bereits ein Scan."}
        self._scanner = Scanner(status.pfad, self._datenordner)
        self._scanner.starten(ziel_liste, ausnahme_liste, profil, schonend,
                             nachbearbeitung=lambda erg, fortschritt: self._nachbearbeiten(erg, fortschritt, mit_cve),
                             erweitert=erweitert)
        return {"ok": True, "meldung": "Scan läuft …"}

    def _nachbearbeiten(self, ergebnis: ScanErgebnis, fortschritt, mit_cve: bool) -> None:
        """Nach dem Scan: CVE-Abgleich, Vergleich mit dem letzten Scan, Speichern."""
        # Nach Abbruch oder Fehler wird nur gespeichert: Der CVE-Abgleich kann viele Minuten dauern.
        if mit_cve and ergebnis.hosts and not ergebnis.abgebrochen:
            abfrage = CveAbfrage(self._datenordner / "cve_cache.json", einstellungen.laden().get("nvd_schluessel", ""))
            ergebnis.hinweise.extend(abfrage.hosts_anreichern(ergebnis.hosts, fortschritt))
        vorher = self._speicher.vorheriger(ergebnis.id)
        if vorher:
            vergleichen(ergebnis, vorher)
        self._speicher.speichern(ergebnis)

    def scan_status(self, seit: int = 0) -> dict:
        if not self._scanner:
            return {"laeuft": False, "hosts": [], "anzahl_hosts": 0}
        return self._scanner.status(seit)

    def scan_abbrechen(self) -> None:
        if self._scanner:
            self._scanner.abbrechen()

    # ---------- Gespeicherte Scans ----------

    def scans_liste(self) -> list[dict]:
        return self._speicher.liste()

    def scan_laden(self, scan_id: str) -> dict:
        ergebnis = self._speicher.laden(scan_id)
        daten = ergebnis.als_dict()
        daten["statistik"] = ergebnis.statistik()
        return daten

    def scan_loeschen(self, scan_id: str) -> list[dict]:
        self._speicher.loeschen(scan_id)
        return self._speicher.liste()

    def xml_importieren(self) -> dict:
        """Importiert einen früheren nmap-Scan (XML) als Vergleichsbasis."""
        auswahl = self._fenster.create_file_dialog(
            _dialog("OPEN"), file_types=(FILTER_XML, FILTER_ALLE)
        )
        if not auswahl:
            return {"ok": False, "meldung": ""}
        try:
            ergebnis = self._speicher.xml_importieren(auswahl[0])
        except (OSError, ValueError) as fehler:
            return {"ok": False, "meldung": str(fehler)}
        return {"ok": True, "meldung": f"{len(ergebnis.hosts)} Geräte importiert.", "scans": self._speicher.liste(),
                "id": ergebnis.id}

    def _speicherort_waehlen(self, vorschlag: str, dateifilter: str, endung: str) -> Path | None:
        """Speichern-Dialog; ergänzt die Dateiendung, falls sie fehlt."""
        ziel = self._fenster.create_file_dialog(
            _dialog("SAVE"), directory=str(Path.home() / "Documents"), save_filename=vorschlag,
            file_types=(dateifilter,),
        )
        if not ziel:
            return None
        pfad = Path(ziel if isinstance(ziel, str) else ziel[0])
        return pfad if pfad.suffix.lower() == endung else pfad.with_name(pfad.name + endung)

    def html_exportieren(self, scan_id: str, mit_traffic: bool = False) -> dict:
        ergebnis = self._speicher.laden(scan_id)
        pfad = self._speicherort_waehlen(f"Netzwerk-Audit_{scan_id}.html", FILTER_HTML, ".html")
        if not pfad:
            return {"ok": False, "meldung": ""}
        html = bericht.html_erzeugen(ergebnis, self._traffic_ergebnis if mit_traffic else None)
        pfad.write_text(html, encoding="utf-8")
        datei_anzeigen(pfad)
        return {"ok": True, "meldung": f"Bericht gespeichert und geöffnet: {pfad}"}

    def csv_exportieren(self, scan_id: str) -> dict:
        """Geräteliste als CSV (Semikolon, UTF-8 mit BOM), öffnet sich direkt in Excel."""
        ergebnis = self._speicher.laden(scan_id)
        pfad = self._speicherort_waehlen(f"Netzwerk-Audit_{scan_id}.csv", FILTER_CSV, ".csv")
        if not pfad:
            return {"ok": False, "meldung": ""}
        pfad.write_text(export.csv_erzeugen(ergebnis), encoding="utf-8-sig", newline="")
        return {"ok": True, "meldung": f"Tabelle gespeichert: {pfad}"}

    # ---------- nmap ----------

    def nmap_pruefen(self) -> dict:
        """Erneute Prüfung, z. B. nachdem nmap während die App läuft installiert wurde."""
        return nmap_finder.nmap_status().als_dict()

    def nmap_installieren(self) -> dict:
        """Startet die nmap-Installation über winget in einem eigenen Fenster."""
        try:
            nmap_finder.nmap_installieren()
        except (OSError, RuntimeError) as fehler:
            return {"ok": False, "meldung": str(fehler)}
        return {"ok": True, "meldung": "Die nmap-Installation läuft in einem eigenen Fenster. Bitte dort Npcap "
                                       "mit installieren. Die App erkennt nmap danach automatisch."}

    # ---------- Traffic-Analyse ----------

    def traffic_info(self) -> dict:
        ok, meldung = traffic.scapy_verfuegbar()
        if not ok:
            return {"verfuegbar": False, "meldung": meldung, "schnittstellen": []}
        try:
            liste = traffic.schnittstellen()
        except Exception as fehler:  # z. B. Npcap fehlt
            return {"verfuegbar": True, "meldung": f"Netzwerkkarten nicht lesbar: {fehler}", "schnittstellen": []}
        return {"verfuegbar": True, "meldung": "", "schnittstellen": liste, "admin": ist_admin()}

    def traffic_pcap(self) -> dict:
        auswahl = self._fenster.create_file_dialog(
            _dialog("OPEN"), file_types=(FILTER_PCAP, FILTER_ALLE)
        )
        if not auswahl:
            return {"ok": False, "meldung": ""}
        return self._traffic_job(lambda fortschritt: traffic.pcap_analysieren(auswahl[0], fortschritt),
                                 f"Analysiere {Path(auswahl[0]).name} …")

    def traffic_live(self, schnittstelle: str, sekunden: int) -> dict:
        sekunden = max(5, min(int(sekunden), 3600))
        return self._traffic_job(
            lambda fortschritt: traffic.live_mitschneiden(schnittstelle, sekunden, self._traffic_abbruch.is_set,
                                                          fortschritt),
            f"Höre {sekunden} Sekunden mit …",
        )

    def _traffic_job(self, aufgabe, meldung: str) -> dict:
        if self._traffic_zustand.get("laeuft"):
            return {"ok": False, "meldung": "Es läuft bereits eine Traffic-Analyse."}
        self._traffic_abbruch.clear()
        self._traffic_zustand = {"laeuft": True, "meldung": meldung, "pakete": 0}

        def ausfuehren():
            try:
                self._traffic_ergebnis = aufgabe(lambda n: self._traffic_zustand.update(pakete=n))
                self._traffic_zustand.update(laeuft=False, meldung="Analyse abgeschlossen.", fehler="")
            except Exception as fehler:
                self._traffic_zustand.update(laeuft=False, meldung="", fehler=str(fehler))

        threading.Thread(target=ausfuehren, daemon=True).start()
        return {"ok": True, "meldung": meldung}

    def traffic_status(self) -> dict:
        zustand = dict(self._traffic_zustand)
        zustand["ergebnis"] = self._traffic_ergebnis if not zustand.get("laeuft") else None
        return zustand

    def traffic_abbrechen(self) -> None:
        self._traffic_abbruch.set()


def protokoll_einrichten(ordner: Path) -> None:
    """Fehler (auch die von pywebview) landen in %APPDATA%\\NetzwerkScan\\netzwerkscan.log – die .exe hat keine Konsole."""
    handler = logging.handlers.RotatingFileHandler(ordner / "netzwerkscan.log", maxBytes=500_000, backupCount=1,
                                                   encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.getLogger().addHandler(handler)
    logging.getLogger().setLevel(logging.WARNING)
    logging.getLogger("netzwerkscan").setLevel(logging.INFO)
    logging.getLogger("netzwerkscan").info("NetzwerkScan %s startet", __version__)


def main() -> None:
    protokoll_einrichten(einstellungen.datenordner())
    api = Api()
    api._fenster = webview.create_window(
        title=f"NetzwerkScan {__version__}",
        url=str(ressourcen_pfad("ui/index.html")),
        js_api=api,
        width=1320,
        height=860,
        min_size=(980, 620),
        text_select=True,  # Texte wie IP-Adressen markieren und mit Strg+C kopieren
    )
    webview.start()


if __name__ == "__main__":
    main()
