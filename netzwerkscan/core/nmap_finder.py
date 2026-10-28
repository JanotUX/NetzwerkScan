"""
Sucht die nmap-Installation auf dem Rechner und liest die Version aus.

nmap lässt sich nicht sinnvoll in die .exe einbetten (es braucht den Npcap-Treiber),
deshalb muss es einmalig von https://nmap.org/download installiert werden.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass

# Übliche Installationsorte unter Windows, falls nmap nicht im PATH liegt.
_WINDOWS_PFADE = [
    os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "Nmap", "nmap.exe"),
    os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Nmap", "nmap.exe"),
]

# Unter Windows soll beim Aufruf von nmap kein schwarzes Konsolenfenster aufblitzen.
OHNE_KONSOLE = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0


@dataclass
class NmapStatus:
    gefunden: bool
    pfad: str | None = None
    version: str | None = None
    npcap: bool | None = None  # nur unter Windows relevant
    hinweis: str = ""

    def als_dict(self) -> dict:
        return self.__dict__.copy()


def nmap_suchen() -> str | None:
    """
    Gibt den Pfad zu nmap zurück oder None, wenn es nicht installiert ist.

    Sicherheit: Die App läuft mit Administratorrechten. Unter Windows werden deshalb zuerst die
    Programmordner geprüft (nur von Admins beschreibbar). Erst danach kommt der PATH, und zwar ohne
    das aktuelle Verzeichnis – sonst könnte eine untergeschobene nmap.exe z. B. im Download-Ordner
    mit Admin-Rechten starten.
    """
    if sys.platform == "win32":
        for kandidat in _WINDOWS_PFADE:
            if os.path.isfile(kandidat):
                return kandidat
        os.environ.setdefault("NoDefaultCurrentDirectoryInExePath", "1")
        pfad = shutil.which("nmap")
        if pfad and os.path.dirname(os.path.abspath(pfad)) == os.path.abspath(os.getcwd()):
            return None
        return pfad
    return shutil.which("nmap")


def nmap_status() -> NmapStatus:
    """Prüft, ob nmap vorhanden und lauffähig ist."""
    pfad = nmap_suchen()
    if not pfad:
        return NmapStatus(
            gefunden=False,
            hinweis="nmap wurde nicht gefunden. Bitte von nmap.org/download installieren "
            "(der Windows-Installer bringt Npcap mit) und die App neu starten.",
        )
    try:
        ausgabe = subprocess.run(
            [pfad, "--version"], capture_output=True, text=True, timeout=15, creationflags=OHNE_KONSOLE
        ).stdout
    except (OSError, subprocess.TimeoutExpired) as fehler:
        return NmapStatus(gefunden=False, pfad=pfad, hinweis=f"nmap gefunden, aber nicht startbar: {fehler}")

    treffer = re.search(r"Nmap version ([\w.]+)", ausgabe)
    status = NmapStatus(gefunden=True, pfad=pfad, version=treffer.group(1) if treffer else "unbekannt")
    if sys.platform == "win32":
        status.npcap = "npcap" in ausgabe.lower()
        if not status.npcap:
            status.hinweis = "Npcap fehlt. MAC-Adressen und Betriebssystem-Erkennung sind dann eingeschränkt."
    return status
