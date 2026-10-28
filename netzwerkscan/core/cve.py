"""
CVE-Abgleich über die öffentliche NVD-API (National Vulnerability Database, NIST).

Es werden ausschließlich die von nmap erkannten Software-Kennungen (CPE, z. B.
"cpe:/a:apache:http_server:2.4.29") übertragen – keine IP-Adressen oder Hostnamen.

Wichtig für die Bewertung: Der Abgleich erfolgt nur über die Versionsnummer. Linux-Distributionen
spielen Sicherheitskorrekturen oft ein, ohne die Versionsnummer zu ändern (Backports). Treffer sind
daher Hinweise, die am System geprüft werden sollten, kein Beweis für eine Lücke.

Ohne API-Schlüssel erlaubt die NVD 5 Anfragen pro 30 Sekunden. Mit einem kostenlosen Schlüssel
(https://nvd.nist.gov/developers/request-an-api-key) sind es 50. Ergebnisse werden 7 Tage
zwischengespeichert.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Callable

from netzwerkscan.core.modell import Cve, Host, schwere_aus_cvss

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_GUELTIG_SEKUNDEN = 7 * 24 * 3600
MAX_CVES_PRO_PRODUKT = 50
_ESCAPE = re.compile(r"([^A-Za-z0-9_.\-])")


def cpe22_zu_cpe23(cpe: str) -> str | None:
    """
    Wandelt die von nmap gelieferte CPE-2.2-Form in CPE 2.3 um.
    Nur Einträge mit Versionsangabe sind für den Abgleich sinnvoll, sonst wird None geliefert.
      cpe:/a:openbsd:openssh:8.2p1  ->  cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*
    """
    if not cpe.startswith("cpe:/"):
        return None
    teile = cpe[5:].split(":")
    if len(teile) < 4 or not teile[3]:
        return None
    teil, hersteller, produkt, version = teile[:4]
    update = teile[4] if len(teile) > 4 and teile[4] else "*"
    # OpenSSH & Co.: "8.2p1" wird in der NVD als Version 8.2 mit Update p1 geführt.
    treffer = re.fullmatch(r"(\d+(?:\.\d+)*)(p\d+)", version)
    if treffer and update == "*":
        version, update = treffer.group(1), treffer.group(2)
    # "*" ist ein Platzhalter und darf nicht maskiert werden, alle echten Werte schon.
    felder = [f if f == "*" else _ESCAPE.sub(r"\\\1", f) for f in (hersteller, produkt, version, update)]
    return "cpe:2.3:{}:{}:{}:{}:{}:*:*:*:*:*:*".format(teil, *felder)


def _cvss_lesen(metriken: dict) -> float | None:
    """Nimmt den aktuellsten verfügbaren CVSS-Basiswert (v4.0, v3.1, v3.0, dann v2)."""
    for schluessel in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        eintraege = metriken.get(schluessel) or []
        # Bevorzugt die Bewertung der NVD selbst ("Primary"), sonst die erste vorhandene.
        eintraege = sorted(eintraege, key=lambda e: e.get("type") != "Primary")
        for eintrag in eintraege:
            wert = eintrag.get("cvssData", {}).get("baseScore")
            if isinstance(wert, (int, float)):
                return float(wert)
    return None


def antwort_auswerten(daten: dict) -> list[dict]:
    """Extrahiert aus einer NVD-Antwort die für uns relevanten Felder."""
    ergebnis = []
    for eintrag in daten.get("vulnerabilities", []):
        cve = eintrag.get("cve", {})
        cve_id = cve.get("id", "")
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve_id):
            continue
        beschreibung = next(
            (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), ""
        )
        ergebnis.append({"id": cve_id, "cvss": _cvss_lesen(cve.get("metrics", {})), "beschreibung": beschreibung[:600]})
    ergebnis.sort(key=lambda c: c["cvss"] or 0, reverse=True)
    return ergebnis[:MAX_CVES_PRO_PRODUKT]


class CveAbfrage:
    def __init__(self, cache_datei: Path, api_schluessel: str = "", oeffnen: Callable | None = None):
        self.cache_datei = cache_datei
        self.api_schluessel = api_schluessel.strip()
        self.pause = 0.8 if self.api_schluessel else 6.5  # Rate-Limit der NVD einhalten
        self._oeffnen = oeffnen or urllib.request.urlopen
        self._letzte_anfrage = 0.0
        try:
            self._cache = json.loads(cache_datei.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._cache = {}

    def _cache_speichern(self) -> None:
        try:
            self.cache_datei.write_text(json.dumps(self._cache), encoding="utf-8")
        except OSError:
            pass

    def abfragen(self, cpe23: str) -> list[dict]:
        """Liefert die CVEs zu einer CPE (aus dem Cache oder von der NVD)."""
        zwischengespeichert = self._cache.get(cpe23)
        if zwischengespeichert and time.time() - zwischengespeichert["zeit"] < CACHE_GUELTIG_SEKUNDEN:
            return zwischengespeichert["cves"]

        warten = self._letzte_anfrage + self.pause - time.time()
        if warten > 0:
            time.sleep(warten)
        parameter = urllib.parse.urlencode({"virtualMatchString": cpe23, "resultsPerPage": 2000, "noRejected": ""})
        # Feste https-URL der NVD, daher kein Risiko durch file:- oder andere Schemata.
        anfrage = urllib.request.Request(f"{NVD_URL}?{parameter}", headers={"User-Agent": "NetzwerkScan"})  # noqa: S310
        if self.api_schluessel:
            anfrage.add_header("apiKey", self.api_schluessel)
        self._letzte_anfrage = time.time()
        with self._oeffnen(anfrage, timeout=30) as antwort:
            daten = json.loads(antwort.read().decode("utf-8"))
        cves = antwort_auswerten(daten)
        self._cache[cpe23] = {"zeit": time.time(), "cves": cves}
        self._cache_speichern()
        return cves

    def hosts_anreichern(self, hosts: list[Host], fortschritt: Callable[[str, float], None]) -> list[str]:
        """
        Fragt für alle gefundenen Software-Versionen die CVEs ab und hängt sie an die Hosts.
        Gibt eine Liste mit Hinweisen zurück (z. B. wenn die NVD nicht erreichbar war).
        """
        # Jede CPE nur einmal abfragen, auch wenn sie auf vielen Geräten vorkommt.
        zuordnung: dict[str, list[tuple[Host, int, str]]] = {}
        for host in hosts:
            host.cves = []
            for port in host.ports:
                for cpe in port.cpe:
                    cpe23 = cpe22_zu_cpe23(cpe)
                    if cpe23:
                        zuordnung.setdefault(cpe23, []).append((host, port.port, port.software or cpe))
        hinweise: list[str] = []
        fehler = 0
        for nummer, (cpe23, treffer) in enumerate(zuordnung.items()):
            fortschritt(f"CVE-Abgleich: {treffer[0][2]} ({nummer + 1} von {len(zuordnung)})", nummer / max(len(zuordnung), 1))
            try:
                cves = self.abfragen(cpe23)
            except (urllib.error.URLError, OSError, ValueError) as fehlermeldung:
                fehler += 1
                if fehler == 1:
                    hinweise.append(f"CVE-Abgleich teilweise fehlgeschlagen (NVD nicht erreichbar?): {fehlermeldung}")
                if fehler >= 3:
                    hinweise.append("CVE-Abgleich nach mehreren Fehlern abgebrochen.")
                    break
                continue
            for host, port, produkt in treffer:
                bekannt = {(c.id, c.port) for c in host.cves}
                for c in cves:
                    if (c["id"], port) in bekannt:
                        continue
                    host.cves.append(Cve(
                        id=c["id"], cvss=c["cvss"], schwere=schwere_aus_cvss(c["cvss"]),
                        beschreibung=c["beschreibung"], link=f"https://nvd.nist.gov/vuln/detail/{c['id']}",
                        produkt=produkt, port=port,
                    ))
        for host in hosts:
            host.cves.sort(key=lambda c: c.cvss or 0, reverse=True)
        return hinweise
