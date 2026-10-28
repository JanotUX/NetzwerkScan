"""
Datenmodell für Scan-Ergebnisse. Alles lässt sich verlustfrei in JSON umwandeln,
damit Scans gespeichert, verglichen und an die Oberfläche übergeben werden können.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

# Reihenfolge der Schweregrade, vom harmlosesten zum schlimmsten.
SCHWEREGRADE = ["info", "niedrig", "mittel", "hoch", "kritisch"]


def schwere_rang(schwere: str) -> int:
    return SCHWEREGRADE.index(schwere) if schwere in SCHWEREGRADE else 0


def schwere_aus_cvss(cvss: float | None) -> str:
    """Einstufung nach CVSS v3 (NVD-Grenzen)."""
    if cvss is None:
        return "info"
    if cvss >= 9.0:
        return "kritisch"
    if cvss >= 7.0:
        return "hoch"
    if cvss >= 4.0:
        return "mittel"
    if cvss > 0:
        return "niedrig"
    return "info"


@dataclass
class Cve:
    id: str
    cvss: float | None
    schwere: str
    beschreibung: str = ""
    link: str = ""
    produkt: str = ""  # zu welcher Software (CPE) der Treffer gehört
    port: int | None = None


@dataclass
class Fund:
    """Ein Sicherheitsbefund mit konkreten Gegenmaßnahmen."""

    id: str  # stabile Kennung der Regel, z. B. "smbv1"
    schwere: str
    titel: str
    beschreibung: str
    massnahmen: list[str] = field(default_factory=list)
    port: int | None = None


@dataclass
class Port:
    port: int
    protokoll: str = "tcp"
    zustand: str = "open"
    dienst: str = ""
    produkt: str = ""
    version: str = ""
    zusatz: str = ""
    tunnel: str = ""  # "ssl", wenn der Dienst über TLS läuft
    cpe: list[str] = field(default_factory=list)
    skripte: dict[str, str] = field(default_factory=dict)

    @property
    def software(self) -> str:
        return " ".join(t for t in (self.produkt, self.version) if t)


@dataclass
class Host:
    ip: str
    mac: str = ""
    hersteller: str = ""
    hostname: str = ""
    os: str = ""
    os_genauigkeit: int = 0
    rolle: str = ""
    ports: list[Port] = field(default_factory=list)
    host_skripte: dict[str, str] = field(default_factory=dict)
    funde: list[Fund] = field(default_factory=list)
    cves: list[Cve] = field(default_factory=list)
    status_vergleich: str = ""  # "neu", "veraendert" oder "" nach dem Abgleich mit dem letzten Scan
    aenderungen: list[str] = field(default_factory=list)
    ttl: int = 0  # beobachtete TTL der Antworten (Hinweis auf das Betriebssystem)
    os_nmap: str = ""  # unveränderte Schätzung von nmap -O bzw. der Dienst-Erkennung
    os_klasse: dict[str, str] = field(default_factory=dict)  # Gerätetyp, Hersteller, Familie laut nmap
    os_quelle: str = ""  # woher die Angabe in `os` stammt (z. B. "RDP", "SSH-Banner", "TTL")
    details: dict[str, str] = field(default_factory=dict)  # weitere Geräteinfos für die Anzeige

    @property
    def risiko(self) -> str:
        raenge = [schwere_rang(f.schwere) for f in self.funde] + [schwere_rang(c.schwere) for c in self.cves]
        return SCHWEREGRADE[max(raenge)] if raenge else "info"

    def als_dict(self) -> dict:
        daten = asdict(self)
        daten["risiko"] = self.risiko
        return daten

    @classmethod
    def aus_dict(cls, daten: dict) -> Host:
        daten = {k: v for k, v in daten.items() if k in cls.__dataclass_fields__}
        daten["ports"] = [Port(**p) for p in daten.get("ports", [])]
        daten["funde"] = [Fund(**f) for f in daten.get("funde", [])]
        daten["cves"] = [Cve(**c) for c in daten.get("cves", [])]
        return cls(**daten)


@dataclass
class ScanErgebnis:
    id: str  # Zeitstempel, z. B. "2026-10-26_134501"
    gestartet: str
    beendet: str = ""
    ziele: list[str] = field(default_factory=list)
    ausnahmen: list[str] = field(default_factory=list)
    profil: str = ""
    nmap_version: str = ""
    hosts: list[Host] = field(default_factory=list)
    verschwunden: list[dict] = field(default_factory=list)  # Hosts, die beim letzten Scan noch da waren
    vergleich_mit: str = ""  # id des Scans, mit dem verglichen wurde
    hinweise: list[str] = field(default_factory=list)
    abgebrochen: bool = False

    def als_dict(self) -> dict:
        daten = asdict(self)
        daten["hosts"] = [h.als_dict() for h in self.hosts]
        return daten

    @classmethod
    def aus_dict(cls, daten: dict) -> ScanErgebnis:
        daten = {k: v for k, v in daten.items() if k in cls.__dataclass_fields__}
        daten["hosts"] = [Host.aus_dict(h) for h in daten.get("hosts", [])]
        return cls(**daten)

    def statistik(self) -> dict:
        verteilung = {s: 0 for s in SCHWEREGRADE}
        for host in self.hosts:
            verteilung[host.risiko] += 1
        port_zaehler: dict[str, int] = {}
        for host in self.hosts:
            for p in host.ports:
                schluessel = f"{p.port}/{p.dienst or p.protokoll}"
                port_zaehler[schluessel] = port_zaehler.get(schluessel, 0) + 1
        top_ports = sorted(port_zaehler.items(), key=lambda e: e[1], reverse=True)[:10]
        return {
            "hosts": len(self.hosts),
            "offene_ports": sum(len(h.ports) for h in self.hosts),
            "kritisch_hoch": verteilung["kritisch"] + verteilung["hoch"],
            "neu": sum(1 for h in self.hosts if h.status_vergleich == "neu"),
            "verschwunden": len(self.verschwunden),
            "cves": sum(len(h.cves) for h in self.hosts),
            "risiko_verteilung": verteilung,
            "top_ports": top_ports,
        }
