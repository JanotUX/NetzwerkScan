"""
Ablage der Scan-Ergebnisse als JSON und Vergleich mit dem vorherigen Scan.

Jeder Scan landet als eigene Datei in <Datenordner>/scans/. Alte nmap-XML-Dateien
(z. B. frühere manuelle Scans) können importiert werden und dienen dann als Vergleichsbasis.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

from netzwerkscan.core import nmap_parser, regeln
from netzwerkscan.core.modell import ScanErgebnis

_ID_MUSTER = re.compile(r"^[\w\-]+$")


class Speicher:
    def __init__(self, datenordner: Path):
        self.ordner = datenordner / "scans"
        self.ordner.mkdir(parents=True, exist_ok=True)

    def _pfad(self, scan_id: str) -> Path:
        # Schutz vor Pfadmanipulation: nur einfache Kennungen zulassen.
        if not _ID_MUSTER.fullmatch(scan_id):
            raise ValueError("Ungültige Scan-Kennung.")
        return self.ordner / f"{scan_id}.json"

    def speichern(self, ergebnis: ScanErgebnis) -> None:
        self._pfad(ergebnis.id).write_text(json.dumps(ergebnis.als_dict(), ensure_ascii=False), encoding="utf-8")

    def laden(self, scan_id: str) -> ScanErgebnis:
        return ScanErgebnis.aus_dict(json.loads(self._pfad(scan_id).read_text(encoding="utf-8")))

    def loeschen(self, scan_id: str) -> None:
        self._pfad(scan_id).unlink(missing_ok=True)

    def liste(self) -> list[dict]:
        """Alle gespeicherten Scans, neueste zuerst (nur Kopfdaten für die Auswahlliste)."""
        eintraege = []
        for datei in sorted(self.ordner.glob("*.json"), reverse=True):
            try:
                daten = json.loads(datei.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(daten, dict):
                continue
            eintraege.append({
                "id": daten.get("id", datei.stem),
                "gestartet": daten.get("gestartet", ""),
                "ziele": daten.get("ziele", []),
                "hosts": len(daten.get("hosts", [])),
                "profil": daten.get("profil", ""),
                "abgebrochen": daten.get("abgebrochen", False),
            })
        return eintraege

    def vorheriger(self, aktuelle_id: str) -> ScanErgebnis | None:
        """Der jüngste vollständige Scan vor dem angegebenen."""
        for eintrag in self.liste():
            if eintrag["id"] < aktuelle_id and not eintrag["abgebrochen"]:
                try:
                    return self.laden(eintrag["id"])
                except (OSError, ValueError):
                    continue
        return None

    def xml_importieren(self, pfad: str) -> ScanErgebnis:
        """Importiert eine vorhandene nmap-XML-Datei als gespeicherten Scan."""
        hosts, meta = nmap_parser.xml_datei_lesen(pfad)
        try:
            zeitpunkt = datetime.fromtimestamp(int(meta["start"]))
        except (KeyError, ValueError, OSError):
            zeitpunkt = datetime.fromtimestamp(Path(pfad).stat().st_mtime)
        for host in hosts:
            regeln.host_bewerten(host)
        ergebnis = ScanErgebnis(
            id=zeitpunkt.strftime("%Y-%m-%d_%H%M%S") + "_import",
            gestartet=zeitpunkt.isoformat(timespec="seconds"),
            beendet=zeitpunkt.isoformat(timespec="seconds"),
            profil=f"Import: {Path(pfad).name}",
            nmap_version=meta.get("nmap_version", ""),
            hosts=hosts,
            hinweise=[f"Importiert aus {Path(pfad).name} (nmap-Aufruf: {meta.get('argumente', '')})"],
        )
        self.speichern(ergebnis)
        return ergebnis


def vergleichen(aktuell: ScanErgebnis, vorher: ScanErgebnis) -> None:
    """
    Markiert neue und veränderte Geräte im aktuellen Scan und listet verschwundene Geräte.
    Zuordnung über die MAC-Adresse (falls bekannt), sonst über die IP-Adresse.
    """

    def schluessel(host) -> str:
        return host.mac.lower() if host.mac else host.ip

    alt = {schluessel(h): h for h in vorher.hosts}
    alt_ip = {h.ip: h for h in vorher.hosts}
    gesehen: set[str] = set()
    aktuell.vergleich_mit = vorher.id
    # Port-Änderungen nur melden, wenn der alte Scan überhaupt Ports enthielt (kein reiner Ping-Scan).
    vorher_mit_ports = any(h.ports for h in vorher.hosts)
    # UDP-Ports nur vergleichen, wenn beide Scans die erweiterte Geräte-Erkennung hatten.
    mit_udp = all(any(p.protokoll == "udp" for h in scan.hosts for p in h.ports) for scan in (vorher, aktuell))

    def port_namen(h) -> set[str]:
        return {str(p.port) if p.protokoll == "tcp" else f"{p.port}/{p.protokoll}"
                for p in h.ports if p.protokoll == "tcp" or mit_udp}
    if vorher_mit_ports and vorher.profil != aktuell.profil:
        aktuell.hinweise.append(
            f"Der Vergleichsscan nutzte ein anderes Profil ({vorher.profil}). Geänderte Ports können daher "
            "auch am unterschiedlichen Port-Umfang liegen."
        )

    for host in aktuell.hosts:
        vorheriger = alt.get(schluessel(host)) or alt_ip.get(host.ip)
        if not vorheriger:
            host.status_vergleich = "neu"
            host.aenderungen = ["Gerät war beim letzten Scan nicht im Netz."]
            continue
        gesehen.add(schluessel(vorheriger))
        aenderungen = []
        if vorheriger.ip != host.ip:
            aenderungen.append(f"IP-Adresse geändert: {vorheriger.ip} → {host.ip}")
        if vorheriger.mac and host.mac and vorheriger.mac.lower() != host.mac.lower():
            aenderungen.append(f"Andere MAC-Adresse unter dieser IP: {vorheriger.mac} → {host.mac}")
        alte_ports = port_namen(vorheriger)
        neue_ports = port_namen(host)
        sortierung = lambda name: (int(name.split("/")[0]), name)  # noqa: E731
        if vorher_mit_ports:
            if neu := sorted(neue_ports - alte_ports, key=sortierung):
                aenderungen.append("Neu geöffnete Ports: " + ", ".join(neu))
            if weg := sorted(alte_ports - neue_ports, key=sortierung):
                aenderungen.append("Geschlossene Ports: " + ", ".join(weg))
        alte_versionen = {p.port: p.software for p in vorheriger.ports if p.software and p.protokoll == "tcp"}
        for p in host.ports:
            if p.protokoll == "tcp" and p.port in alte_versionen and p.software and alte_versionen[p.port] != p.software:
                aenderungen.append(f"Port {p.port}: {alte_versionen[p.port]} → {p.software}")
        if aenderungen:
            host.status_vergleich = "veraendert"
            host.aenderungen = aenderungen

    aktuell.verschwunden = [
        {"ip": h.ip, "mac": h.mac, "hostname": h.hostname, "rolle": h.rolle}
        for k, h in alt.items()
        if k not in gesehen
    ]
