"""
Einlesen und Prüfen der vom Admin eingegebenen Scan-Ziele.

Erlaubte Schreibweisen (getrennt durch Komma, Semikolon, Leerzeichen oder Zeilenumbruch):
  - Teilnetz in CIDR-Schreibweise:  10.0.0.0/21
  - Einzelne IP-Adresse:            10.0.0.15
  - IP-Bereich:                     10.0.0.10-10.0.0.50
Zeilen, die mit '#' beginnen, gelten als Kommentar.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

# Ab dieser Größe (Anzahl Adressen) wird eine Warnung angezeigt, weil der Scan sehr lange dauert.
GROSSES_NETZ_SCHWELLE = 65_536  # entspricht einem /16

_TRENNER = re.compile(r"[,;\s]+")


@dataclass
class Ziel:
    """Ein einzelner Eintrag aus der Eingabe (Netz, Einzel-IP oder Bereich)."""

    eingabe: str
    nmap_ziel: str  # Schreibweise, die nmap direkt versteht
    anzahl: int  # Anzahl der enthaltenen Adressen
    art: str  # "netz", "ip" oder "bereich"


@dataclass
class Pruefergebnis:
    """Ergebnis der Prüfung einer kompletten Eingabe."""

    ziele: list[Ziel] = field(default_factory=list)
    fehler: list[str] = field(default_factory=list)
    warnungen: list[str] = field(default_factory=list)

    @property
    def anzahl_adressen(self) -> int:
        return sum(z.anzahl for z in self.ziele)

    @property
    def ok(self) -> bool:
        return not self.fehler and bool(self.ziele)

    def als_dict(self) -> dict:
        return {
            "ok": self.ok,
            "ziele": [z.__dict__ for z in self.ziele],
            "fehler": self.fehler,
            "warnungen": self.warnungen,
            "anzahl_adressen": self.anzahl_adressen,
        }


def _bereich_zu_nmap(start: ipaddress.IPv4Address, ende: ipaddress.IPv4Address) -> list[str]:
    """Wandelt einen beliebigen IP-Bereich in eine Liste von CIDR-Blöcken für nmap um."""
    return [str(n) for n in ipaddress.summarize_address_range(start, ende)]


def eintrag_pruefen(text: str) -> Ziel:
    """Prüft einen einzelnen Eintrag. Wirft ValueError mit verständlicher Meldung bei Fehlern."""
    text = text.strip()

    if "-" in text:
        teile = text.split("-")
        if len(teile) != 2:
            raise ValueError(f"„{text}“: Ein Bereich braucht genau einen Bindestrich.")
        try:
            start = ipaddress.IPv4Address(teile[0].strip())
            ende = ipaddress.IPv4Address(teile[1].strip())
        except ipaddress.AddressValueError:
            raise ValueError(f"„{text}“: Bereich muss aus zwei IPv4-Adressen bestehen.") from None
        if int(ende) < int(start):
            raise ValueError(f"„{text}“: Die End-Adresse liegt vor der Start-Adresse.")
        blocks = _bereich_zu_nmap(start, ende)
        return Ziel(text, " ".join(blocks), int(ende) - int(start) + 1, "bereich")

    if "/" in text:
        try:
            netz = ipaddress.IPv4Network(text, strict=False)
        except ValueError:
            raise ValueError(f"„{text}“: Kein gültiges IPv4-Teilnetz.") from None
        # strict=False erlaubt z. B. 10.0.3.7/21; wir zeigen die korrekte Netzadresse an.
        return Ziel(text, str(netz), netz.num_addresses, "netz")

    try:
        ip = ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError:
        raise ValueError(f"„{text}“: Weder IP-Adresse, Teilnetz noch Bereich.") from None
    return Ziel(text, str(ip), 1, "ip")


def eingabe_aufteilen(text: str) -> list[str]:
    """Zerlegt den Freitext in einzelne Einträge und entfernt Kommentare."""
    eintraege: list[str] = []
    for zeile in text.splitlines():
        zeile = zeile.split("#", 1)[0]
        # Leerzeichen rund um Bindestriche zusammenziehen, damit "a - b" als Bereich erkannt wird.
        zeile = re.sub(r"\s*-\s*", "-", zeile)
        eintraege.extend(e for e in _TRENNER.split(zeile) if e)
    return eintraege


def eingabe_pruefen(text: str) -> Pruefergebnis:
    """Prüft die komplette Ziel-Eingabe und sammelt Fehler und Warnungen."""
    ergebnis = Pruefergebnis()
    gesehen: set[str] = set()

    for eintrag in eingabe_aufteilen(text):
        try:
            ziel = eintrag_pruefen(eintrag)
        except ValueError as fehler:
            ergebnis.fehler.append(str(fehler))
            continue
        if ziel.nmap_ziel in gesehen:
            ergebnis.warnungen.append(f"„{eintrag}“ ist doppelt eingetragen und wird nur einmal gescannt.")
            continue
        gesehen.add(ziel.nmap_ziel)
        if ziel.art == "netz" and ziel.nmap_ziel != eintrag:
            ergebnis.warnungen.append(f"„{eintrag}“ wird als Teilnetz {ziel.nmap_ziel} gescannt.")
        if ziel.anzahl > GROSSES_NETZ_SCHWELLE:
            ergebnis.warnungen.append(
                f"„{eintrag}“ umfasst {ziel.anzahl:,} Adressen. Der Scan kann sehr lange dauern.".replace(",", ".")
            )
        ergebnis.ziele.append(ziel)

    _ueberlappungen_pruefen(ergebnis)
    return ergebnis


def _ueberlappungen_pruefen(ergebnis: Pruefergebnis) -> None:
    """Warnt, wenn sich Teilnetze überschneiden (z. B. 10.0.0.0/21 und 10.0.4.0/24)."""
    netze = []
    for z in ergebnis.ziele:
        for teil in z.nmap_ziel.split():
            netze.append((z.eingabe, ipaddress.IPv4Network(teil)))
    for i, (name_a, a) in enumerate(netze):
        for name_b, b in netze[i + 1 :]:
            if name_a != name_b and a.overlaps(b):
                ergebnis.warnungen.append(f"„{name_a}“ und „{name_b}“ überschneiden sich.")


def nmap_argumente(ziele_text: str, ausnahmen_text: str) -> tuple[list[str], list[str]]:
    """
    Liefert (Ziele, Ausnahmen) als Listen in nmap-Schreibweise.
    Die Ausnahmen werden später als --exclude an nmap übergeben.
    Wirft ValueError, wenn die Eingabe ungültig ist.
    """
    ziele = eingabe_pruefen(ziele_text)
    if not ziele.ok:
        raise ValueError("; ".join(ziele.fehler) or "Keine Scan-Ziele angegeben.")
    ausnahmen = eingabe_pruefen(ausnahmen_text) if ausnahmen_text.strip() else Pruefergebnis()
    if ausnahmen.fehler:
        raise ValueError("Ausnahmen: " + "; ".join(ausnahmen.fehler))
    ziel_liste = [t for z in ziele.ziele for t in z.nmap_ziel.split()]
    ausnahme_liste = [t for z in ausnahmen.ziele for t in z.nmap_ziel.split()]
    return ziel_liste, ausnahme_liste
