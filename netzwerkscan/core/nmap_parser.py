"""
Liest die XML-Ausgabe von nmap (-oX) ein und wandelt sie in das Datenmodell um.

Funktioniert auch mit älteren, bereits vorhandenen nmap-XML-Dateien, die als
Vergleichsbasis importiert werden. Zum Parsen wird defusedxml verwendet, damit
manipulierte XML-Dateien (z. B. "Billion Laughs") keinen Schaden anrichten.
"""

from __future__ import annotations

import ipaddress

from defusedxml import ElementTree

from netzwerkscan.core.modell import Host, Port


class NmapXmlFehler(ValueError):
    pass


def _host_lesen(knoten) -> Host | None:
    status = knoten.find("status")
    if status is not None and status.get("state") != "up":
        return None

    host = Host(ip="")
    host.ttl = _ttl(status)
    for adresse in knoten.findall("address"):
        art = adresse.get("addrtype")
        if art == "ipv4":
            # Importierte Dateien können beliebigen Text enthalten. Nur echte IPv4-Adressen übernehmen,
            # sonst scheitern Sortierung, Bericht und die Links "Im Browser öffnen".
            try:
                host.ip = str(ipaddress.IPv4Address(adresse.get("addr", "")))
            except ValueError:
                host.ip = ""
        elif art == "mac":
            host.mac = adresse.get("addr", "")
            host.hersteller = adresse.get("vendor", "")
    if not host.ip:
        return None  # IPv6-only-Einträge werden in diesem Werkzeug nicht betrachtet

    namen = [h.get("name", "") for h in knoten.findall("hostnames/hostname")]
    host.hostname = next((n for n in namen if n), "")

    for p in knoten.findall("ports/port"):
        zustand = p.find("state")
        skripte = {s.get("id", ""): s.get("output", "") for s in p.findall("script")}
        # Bei UDP heißt "open|filtered" nur "keine Antwort". Hat ein Skript aber Daten geliefert,
        # hat das Gerät geantwortet und der Port ist tatsächlich offen.
        if zustand is None or not (
            zustand.get("state") == "open" or (zustand.get("state") == "open|filtered" and skripte)
        ):
            continue
        host.ttl = max(host.ttl, _ttl(zustand))
        try:
            nummer = int(p.get("portid", ""))
        except ValueError:
            continue
        if not 0 < nummer < 65536:
            continue
        port = Port(port=nummer, protokoll=p.get("protocol", "tcp"), zustand="open")
        dienst = p.find("service")
        if dienst is not None:
            port.dienst = dienst.get("name", "")
            port.produkt = dienst.get("product", "")
            port.version = dienst.get("version", "")
            port.zusatz = dienst.get("extrainfo", "")
            port.tunnel = dienst.get("tunnel", "")
            port.cpe = [c.text for c in dienst.findall("cpe") if c.text]
            # Betriebssystem-Hinweis aus der Dienst-Erkennung, falls -O nichts liefert
            if dienst.get("ostype") and not host.os:
                host.os = dienst.get("ostype", "")
        port.skripte = skripte
        host.ports.append(port)

    beste, beste_genauigkeit = None, -1
    for treffer in knoten.findall("os/osmatch"):
        genauigkeit = _zahl(treffer.get("accuracy"))
        if genauigkeit > beste_genauigkeit:
            beste, beste_genauigkeit = treffer, genauigkeit
    if beste is not None:
        host.os, host.os_genauigkeit = beste.get("name", ""), beste_genauigkeit
        klasse = beste.find("osclass")
        if klasse is not None:
            host.os_klasse = {
                schluessel: klasse.get(attribut, "")
                for schluessel, attribut in (("typ", "type"), ("hersteller", "vendor"), ("familie", "osfamily"),
                                             ("generation", "osgen"))
                if klasse.get(attribut)
            }
    host.os_nmap = host.os

    for skript in knoten.findall("hostscript/script"):
        host.host_skripte[skript.get("id", "")] = skript.get("output", "")

    return host


def _zahl(text: str | None) -> int:
    try:
        return int(text or 0)
    except ValueError:
        return 0


def _ttl(knoten) -> int:
    """TTL der Antwort (reason_ttl), die nmap bei Status und Ports mitschreibt."""
    return _zahl(knoten.get("reason_ttl")) if knoten is not None else 0


def xml_lesen(inhalt: str | bytes) -> tuple[list[Host], dict]:
    """
    Parst nmap-XML und liefert (Hosts, Metadaten).
    Metadaten enthalten u. a. die nmap-Version und den Startzeitpunkt des Scans.
    """
    try:
        wurzel = ElementTree.fromstring(inhalt)
    except Exception as fehler:  # defusedxml wirft verschiedene Fehlertypen
        raise NmapXmlFehler(f"Keine gültige nmap-XML-Datei: {fehler}") from None
    if wurzel.tag != "nmaprun":
        raise NmapXmlFehler("Die Datei ist keine nmap-XML-Ausgabe (Wurzelelement 'nmaprun' fehlt).")

    hosts = [h for h in (_host_lesen(k) for k in wurzel.findall("host")) if h]
    meta = {
        "nmap_version": wurzel.get("version", ""),
        "start": wurzel.get("start", ""),
        "argumente": wurzel.get("args", ""),
    }
    return hosts, meta


def xml_datei_lesen(pfad: str) -> tuple[list[Host], dict]:
    with open(pfad, "rb") as datei:
        return xml_lesen(datei.read())
