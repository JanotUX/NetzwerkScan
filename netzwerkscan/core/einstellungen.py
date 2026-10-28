"""
Speichert die zuletzt eingegebenen Teilnetze und Ausnahmen, damit sie beim nächsten Start
wieder im Fenster stehen. Ablage unter %APPDATA%\\NetzwerkScan (Windows) bzw. ~/.netzwerkscan.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

STANDARD = {
    "ziele": "",
    "ausnahmen": "",
    "theme": "auto",
    "profil": "standard",
    "schonend": True,
    "cve": True,
    "erweitert": True,  # zusätzlicher UDP-Scan (NetBIOS, SNMP, UPnP, mDNS) und OS-Schätzung
    "nvd_schluessel": "",  # optionaler, kostenloser NVD-API-Schlüssel (beschleunigt den CVE-Abgleich)
}


def datenordner() -> Path:
    """Ordner für Einstellungen und spätere Scan-Ergebnisse."""
    basis = os.environ.get("APPDATA")
    ordner = Path(basis) / "NetzwerkScan" if basis else Path.home() / ".netzwerkscan"
    ordner.mkdir(parents=True, exist_ok=True)
    return ordner


def _datei() -> Path:
    return datenordner() / "einstellungen.json"


def laden() -> dict:
    try:
        daten = json.loads(_datei().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return dict(STANDARD)
    return {**STANDARD, **{k: v for k, v in daten.items() if k in STANDARD}}


def speichern(werte: dict) -> None:
    daten = {**laden(), **{k: v for k, v in werte.items() if k in STANDARD}}
    _datei().write_text(json.dumps(daten, ensure_ascii=False, indent=2), encoding="utf-8")
