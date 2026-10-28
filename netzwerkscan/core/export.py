"""
Export der Geräteliste als CSV-Tabelle (z. B. für Excel oder ein Inventar).

Sicherheit: Hostnamen, Banner usw. stammen von den Geräten selbst. Beginnt ein Wert mit =, +, -, @
(oder Tab/Zeilenumbruch), würde Excel ihn als Formel ausführen ("CSV-Injection"). Solche Werte
bekommen deshalb ein vorangestelltes Hochkomma.
"""

from __future__ import annotations

import csv
import io

from netzwerkscan.core.modell import ScanErgebnis

SPALTEN = [
    "IP-Adresse", "Hostname", "MAC-Adresse", "Hersteller", "Rolle", "Betriebssystem", "Risiko",
    "Offene Ports", "Software", "Befunde", "CVEs", "Vergleich", "Änderungen",
    "Quelle Betriebssystem", "Computername", "Modell", "Geräteinfos",
]

_FORMEL_ZEICHEN = ("=", "+", "-", "@", "\t", "\r", "\n")


def zelle(wert: object) -> str:
    text = "" if wert is None else str(wert)
    return "'" + text if text.startswith(_FORMEL_ZEICHEN) else text


def csv_erzeugen(scan: ScanErgebnis) -> str:
    """Eine Zeile pro Gerät, Semikolon als Trennzeichen (deutsches Excel)."""
    puffer = io.StringIO()
    schreiber = csv.writer(puffer, delimiter=";", lineterminator="\r\n")
    schreiber.writerow(SPALTEN)
    for h in sorted(scan.hosts, key=lambda h: tuple(int(t) for t in h.ip.split("."))):
        schreiber.writerow([zelle(w) for w in (
            h.ip,
            h.hostname,
            h.mac,
            h.hersteller,
            h.rolle,
            h.os,
            h.risiko,
            ", ".join(f"{p.port}/{p.protokoll}" for p in h.ports),
            " | ".join(f"{p.port}: {p.software}" for p in h.ports if p.software),
            " | ".join(f"[{f.schwere}] {f.titel}" for f in h.funde),
            ", ".join(c.id for c in h.cves),
            {"neu": "neu", "veraendert": "verändert"}.get(h.status_vergleich, ""),
            " | ".join(h.aenderungen),
            h.os_quelle,
            h.details.get("Computername") or h.details.get("NetBIOS-Name", ""),
            h.details.get("Modell (UPnP)") or h.details.get("Modell (mDNS)", ""),
            " | ".join(f"{name}: {wert}" for name, wert in h.details.items()),
        )])
    return puffer.getvalue()
