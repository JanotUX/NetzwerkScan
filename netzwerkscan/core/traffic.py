"""
Optionale passive Traffic-Analyse (PCAP-Datei oder kurzes Live-Mitschneiden).

Sucht nach typischen Warnsignalen im lokalen Netz:
  - unverschlüsselte Protokolle (Telnet, FTP, HTTP, POP3/IMAP, LDAP, SNMP v1/v2c, TFTP …)
  - Klartext-Zugangsdaten (es wird nur das Vorkommen gemeldet, niemals die Daten selbst)
  - ARP-Auffälligkeiten (eine IP mit mehreren MACs, eine MAC mit sehr vielen IPs)
  - auffällig viele DNS-Fehler eines Clients (Hinweis auf Fehlkonfiguration oder Schadsoftware)
  - LLMNR/NBT-NS/mDNS (ermöglichen Angriffe mit Tools wie Responder)
  - Verbindungen zu ungewöhnlichen oder bekannt verdächtigen Ports

Es wird nichts gesendet, das Modul hört nur zu. Für das Live-Mitschneiden sind
Administratorrechte und Npcap (kommt mit nmap) nötig.
"""

from __future__ import annotations

import ipaddress
import time
from collections import Counter, defaultdict
from dataclasses import asdict
from typing import Callable

from netzwerkscan.core.modell import Fund

MAX_PAKETE = 2_000_000  # Schutz vor sehr großen Mitschnitten

KLARTEXT_TCP = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3", 143: "IMAP", 389: "LDAP",
    512: "rexec", 513: "rlogin", 514: "rsh", 1883: "MQTT", 5900: "VNC", 8080: "HTTP",
}
KLARTEXT_UDP = {69: "TFTP", 161: "SNMP", 162: "SNMP-Trap", 514: "Syslog"}

# Muster in den ersten Bytes einer Nutzlast, die auf Klartext-Logins hindeuten.
LOGIN_MUSTER = [
    (b"USER ", "FTP/POP3-Benutzername"),
    (b"PASS ", "FTP/POP3-Passwort"),
    (b"Authorization: Basic ", "HTTP-Basic-Anmeldung"),
    (b" LOGIN ", "IMAP-Anmeldung"),
    (b"AUTH PLAIN", "SMTP/IMAP-Klartext-Anmeldung"),
    (b"AUTH LOGIN", "SMTP-Klartext-Anmeldung"),
]

UEBLICHE_PORTS = {
    20, 21, 22, 23, 25, 53, 67, 68, 80, 88, 110, 123, 135, 137, 138, 139, 143, 161, 389, 443, 445, 464,
    465, 514, 587, 631, 636, 993, 995, 1433, 1521, 3268, 3269, 3306, 3389, 5060, 5061, 5353, 5355,
    5432, 5985, 5986, 8080, 8443, 9100, 9389,
}
VERDAECHTIGE_PORTS = {
    1337: "oft von Hacker-Tools genutzt", 4444: "Standardport von Metasploit/Reverse Shells",
    5555: "Android Debug Bridge / Backdoors", 6666: "IRC (Botnetz-Steuerung)", 6667: "IRC (Botnetz-Steuerung)",
    6668: "IRC", 6669: "IRC", 9001: "Tor", 9050: "Tor-SOCKS", 12345: "bekannte Backdoor", 31337: "Back Orifice",
}


def scapy_verfuegbar() -> tuple[bool, str]:
    try:
        import scapy.all  # noqa: F401
    except Exception as fehler:  # ImportError oder fehlende Npcap-Bibliotheken
        return False, f"scapy ist nicht verfügbar: {fehler}"
    return True, ""


def schnittstellen() -> list[dict]:
    """Netzwerkkarten für das Live-Mitschneiden (Name, Beschreibung, IP)."""
    from scapy.all import conf

    liste = []
    for iface in conf.ifaces.values():
        liste.append({
            "name": iface.name,
            "beschreibung": getattr(iface, "description", "") or iface.name,
            "ip": getattr(iface, "ip", "") or "",
        })
    return liste


def _privat(ip: str) -> bool:
    try:
        adresse = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return adresse.is_private or adresse.is_multicast or adresse.is_link_local or adresse.is_loopback


class TrafficAnalyse:
    """Sammelt Statistiken Paket für Paket und erzeugt am Ende die Befunde."""

    def __init__(self):
        self.pakete = 0
        self.start: float | None = None
        self.ende: float | None = None
        self.hosts: set[str] = set()
        self.klartext: Counter = Counter()  # (Protokoll, Client, Server) -> Pakete
        self.logins: Counter = Counter()  # (Art, Client, Server) -> Anzahl
        self.arp_ip_macs: dict[str, set[str]] = defaultdict(set)
        self.arp_mac_ips: dict[str, set[str]] = defaultdict(set)
        self.dns_fehler: Counter = Counter()  # Client -> Anzahl NXDOMAIN/SERVFAIL
        self.dns_fehler_namen: Counter = Counter()
        self.dns_anfragen: Counter = Counter()
        self.namensdienste: Counter = Counter()  # "LLMNR"/"NBT-NS"/"mDNS" -> Pakete
        self.namensdienste_clients: dict[str, set[str]] = defaultdict(set)
        self.wpad: set[str] = set()
        self.ungewoehnlich: Counter = Counter()  # (Client, Ziel, Port) -> Verbindungsversuche

    # ---------- Pakete verarbeiten ----------

    def paket(self, pkt) -> None:
        from scapy.layers.dns import DNS
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.l2 import ARP

        self.pakete += 1
        zeit = float(pkt.time)
        self.start = zeit if self.start is None else min(self.start, zeit)
        self.ende = zeit if self.ende is None else max(self.ende, zeit)

        if ARP in pkt and pkt[ARP].op == 2:  # ARP-Antwort ("is-at")
            self.arp_ip_macs[pkt[ARP].psrc].add(pkt[ARP].hwsrc.lower())
            self.arp_mac_ips[pkt[ARP].hwsrc.lower()].add(pkt[ARP].psrc)
            return
        if IP not in pkt:
            return
        quelle, ziel = pkt[IP].src, pkt[IP].dst
        self.hosts.update((quelle, ziel))

        if TCP in pkt:
            tcp = pkt[TCP]
            if tcp.dport in KLARTEXT_TCP:
                self.klartext[(KLARTEXT_TCP[tcp.dport], quelle, ziel)] += 1
                nutzlast = bytes(tcp.payload)[:512]
                for muster, art in LOGIN_MUSTER:
                    if muster in nutzlast:
                        self.logins[(art, quelle, ziel)] += 1
            # Neue Verbindung (SYN ohne ACK) zu einem ungewöhnlichen Port
            if tcp.flags & 0x02 and not tcp.flags & 0x10:
                if tcp.dport not in UEBLICHE_PORTS and tcp.dport not in KLARTEXT_TCP and tcp.dport < 49152:
                    self.ungewoehnlich[(quelle, ziel, tcp.dport)] += 1
            return

        if UDP in pkt:
            udp = pkt[UDP]
            if udp.dport in KLARTEXT_UDP:
                self.klartext[(KLARTEXT_UDP[udp.dport], quelle, ziel)] += 1
            if udp.dport == 5355:
                self._namensdienst("LLMNR", quelle, pkt)
            elif udp.dport == 137:
                self._namensdienst("NBT-NS", quelle, pkt)
            elif udp.dport == 5353:
                self.namensdienste["mDNS"] += 1
            if DNS in pkt and (udp.sport == 53 or udp.dport == 53):
                dns = pkt[DNS]
                if dns.qr == 0:
                    self.dns_anfragen[quelle] += 1
                elif dns.rcode in (2, 3):  # SERVFAIL, NXDOMAIN
                    self.dns_fehler[ziel] += 1
                    # Neuere scapy-Versionen liefern qd als Liste, ältere als einzelnes Paket.
                    fragen = dns.qd if isinstance(dns.qd, list) else ([dns.qd] if dns.qd is not None else [])
                    for frage in fragen[:1]:
                        name = getattr(frage, "qname", b"")
                        if isinstance(name, bytes):
                            self.dns_fehler_namen[name.decode(errors="replace").rstrip(".")] += 1

    def _namensdienst(self, name: str, quelle: str, pkt) -> None:
        self.namensdienste[name] += 1
        self.namensdienste_clients[name].add(quelle)
        if b"wpad" in bytes(pkt).lower():
            self.wpad.add(quelle)

    # ---------- Auswertung ----------

    def auswerten(self) -> dict:
        funde: list[Fund] = []

        protokolle: dict[str, set] = defaultdict(set)
        for (protokoll, client, server), _ in self.klartext.items():
            protokolle[protokoll].add((client, server))
        schwer = {"Telnet": "hoch", "rlogin": "hoch", "rsh": "hoch", "rexec": "hoch", "FTP": "mittel", "TFTP": "mittel",
                  "SNMP": "mittel", "VNC": "mittel", "LDAP": "mittel"}
        for protokoll, paare in sorted(protokolle.items()):
            server = sorted({s for _, s in paare})
            funde.append(Fund(
                f"traffic-klartext-{protokoll.lower()}", schwer.get(protokoll, "niedrig"),
                f"Unverschlüsseltes Protokoll im Netz: {protokoll}",
                f"{len(paare)} Verbindungen zu {len(server)} Servern, z. B. {', '.join(server[:5])}.",
                [_KLARTEXT_TIPPS.get(protokoll, "Auf eine verschlüsselte Variante des Protokolls umstellen.")],
            ))

        for (art, client, server), anzahl in self.logins.most_common(20):
            funde.append(Fund(
                "traffic-login-klartext", "hoch", f"Klartext-Anmeldung gesehen: {art}",
                f"{client} → {server} ({anzahl}×). Die Zugangsdaten sind für jeden im Netzsegment lesbar "
                "(aus Datenschutzgründen hier nicht angezeigt).",
                ["Betroffenes Passwort ändern.", "Dienst auf eine verschlüsselte Variante umstellen."],
            ))

        for ip, macs in self.arp_ip_macs.items():
            if len(macs) > 1:
                funde.append(Fund(
                    "traffic-arp-konflikt", "hoch", f"ARP: Mehrere MAC-Adressen für {ip}",
                    f"MACs: {', '.join(sorted(macs))}. Möglicher ARP-Spoofing-Angriff oder IP-Konflikt "
                    "(Ausnahme: Cluster/VRRP mit virtueller MAC).",
                    ["Die MACs den Switch-Ports zuordnen und das fremde Gerät identifizieren.",
                     "Auf den Switches Dynamic ARP Inspection (DAI) und DHCP Snooping aktivieren."],
                ))
        for mac, ips in self.arp_mac_ips.items():
            if len(ips) > 10:
                funde.append(Fund(
                    "traffic-arp-viele-ips", "mittel", f"ARP: Eine MAC antwortet für {len(ips)} IP-Adressen",
                    f"MAC {mac}. Typisch für Proxy-ARP am Router – oder für ein Gerät, das Verkehr umleitet.",
                    ["Prüfen, ob die MAC zum Router/zur Firewall gehört. Falls nicht: Gerät sofort lokalisieren."],
                ))

        for client, fehler in self.dns_fehler.most_common(10):
            anfragen = self.dns_anfragen.get(client, 0)
            if fehler >= 50 and (anfragen == 0 or fehler / max(anfragen, 1) > 0.3):
                funde.append(Fund(
                    "traffic-dns-fehler", "mittel", f"Viele fehlgeschlagene DNS-Anfragen von {client}",
                    f"{fehler} Fehlerantworten (NXDOMAIN/SERVFAIL) bei {anfragen} Anfragen. Ursache kann eine "
                    "Fehlkonfiguration sein, aber auch Schadsoftware, die zufällige Domains abfragt (DGA).",
                    ["Häufigste fehlerhafte Namen prüfen (siehe Tabelle) und den Client untersuchen."],
                ))

        for name in ("LLMNR", "NBT-NS"):
            if self.namensdienste.get(name):
                clients = sorted(self.namensdienste_clients[name])
                funde.append(Fund(
                    f"traffic-{name.lower()}", "mittel", f"{name} aktiv ({len(clients)} Geräte)",
                    f"Geräte fragen Namen per Broadcast ab, z. B. {', '.join(clients[:5])}. Angreifer im selben Netz "
                    "können antworten und so Passwort-Hashes abgreifen (Responder).",
                    [_NAMENSDIENST_TIPPS[name]],
                ))
        if self.wpad:
            funde.append(Fund(
                "traffic-wpad", "mittel", "WPAD-Anfragen per Broadcast",
                f"{len(self.wpad)} Geräte suchen per LLMNR/NBT-NS nach einem Proxy (WPAD) – ein beliebtes Angriffsziel.",
                ["Automatische Proxy-Erkennung deaktivieren oder einen festen DNS-Eintrag 'wpad' anlegen."],
            ))

        verdaechtig = [(k, n) for k, n in self.ungewoehnlich.items() if k[2] in VERDAECHTIGE_PORTS]
        for (client, ziel, port), anzahl in sorted(verdaechtig, key=lambda e: -e[1])[:10]:
            funde.append(Fund(
                "traffic-verdaechtiger-port", "hoch" if not _privat(ziel) else "mittel",
                f"Verbindung zu verdächtigem Port {port} ({VERDAECHTIGE_PORTS[port]})",
                f"{client} → {ziel}:{port} ({anzahl} Verbindungsversuche).",
                ["Den Client auf Schadsoftware prüfen und die Verbindung an der Firewall blockieren."],
            ))

        return {
            "pakete": self.pakete,
            "dauer_sekunden": round((self.ende or 0) - (self.start or 0), 1),
            "hosts": len(self.hosts),
            "funde": [asdict(f) for f in sorted(funde, key=lambda f: _RANG[f.schwere], reverse=True)],
            "klartext": [
                {"protokoll": p, "client": c, "server": s, "pakete": n} for (p, c, s), n in self.klartext.most_common(50)
            ],
            "ungewoehnliche_ports": [
                {"client": c, "ziel": z, "port": p, "versuche": n, "extern": not _privat(z)}
                for (c, z, p), n in self.ungewoehnlich.most_common(30)
            ],
            "dns_fehler": [{"name": n, "anzahl": a} for n, a in self.dns_fehler_namen.most_common(20)],
            "namensdienste": dict(self.namensdienste),
        }


_RANG = {"info": 0, "niedrig": 1, "mittel": 2, "hoch": 3, "kritisch": 4}

_KLARTEXT_TIPPS = {
    "Telnet": "Telnet abschalten und SSH verwenden.",
    "FTP": "SFTP oder FTPS statt FTP verwenden.",
    "HTTP": "Interne Weboberflächen auf HTTPS umstellen.",
    "LDAP": "LDAPS (636) oder LDAP-Signierung/Channel Binding erzwingen.",
    "SNMP": "Auf SNMPv3 mit Authentifizierung und Verschlüsselung umstellen.",
    "TFTP": "TFTP nur in einem abgeschotteten Management-Netz nutzen.",
    "POP3": "Nur POP3S (995) zulassen.",
    "IMAP": "Nur IMAPS (993) zulassen.",
    "SMTP": "Zwischen Servern STARTTLS erzwingen; Clients nur über 587 mit TLS einliefern lassen.",
    "VNC": "VNC nur über SSH-Tunnel/VPN nutzen.",
    "MQTT": "MQTT über TLS (8883) betreiben.",
    "Syslog": "Syslog über TLS (6514) übertragen, falls die Geräte es unterstützen.",
}

_NAMENSDIENST_TIPPS = {
    "LLMNR": "Per GPO deaktivieren: Computerkonfiguration > Administrative Vorlagen > Netzwerk > DNS-Client > "
             "'Multicastnamensauflösung deaktivieren' = Aktiviert.",
    "NBT-NS": "NetBIOS über TCP/IP deaktivieren (DHCP-Option 001 = 0x2 für Microsoft-Clients oder in den "
              "Adaptereinstellungen).",
}


def pcap_analysieren(pfad: str, fortschritt: Callable[[int], None] | None = None) -> dict:
    """Liest eine .pcap/.pcapng-Datei paketweise ein (speicherschonend)."""
    from scapy.utils import PcapReader

    analyse = TrafficAnalyse()
    with PcapReader(pfad) as leser:
        for pkt in leser:
            analyse.paket(pkt)
            if fortschritt and analyse.pakete % 5000 == 0:
                fortschritt(analyse.pakete)
            if analyse.pakete >= MAX_PAKETE:
                break
    return analyse.auswerten()


def live_mitschneiden(schnittstelle: str, sekunden: int, abbruch: Callable[[], bool] | None = None,
                      fortschritt: Callable[[int], None] | None = None) -> dict:
    """Hört `sekunden` lang passiv an der Netzwerkkarte mit (es wird nichts gespeichert außer Statistiken)."""
    from scapy.all import AsyncSniffer

    analyse = TrafficAnalyse()
    start = time.time()

    def verarbeiten(pkt):
        analyse.paket(pkt)
        if fortschritt and analyse.pakete % 500 == 0:
            fortschritt(analyse.pakete)

    # stop_filter greift nur, wenn ein Paket ankommt. In einem ruhigen Netz würde "Abbrechen" dann
    # bis zum Ende der Zeit nichts bewirken – deshalb wird hier zusätzlich zweimal pro Sekunde geprüft.
    mitschnitt = AsyncSniffer(iface=schnittstelle, prn=verarbeiten, store=False,
                              timeout=max(5, min(sekunden, 3600)),
                              stop_filter=lambda _: analyse.pakete >= MAX_PAKETE)
    mitschnitt.start()
    while mitschnitt.thread.is_alive():
        if abbruch and abbruch() and mitschnitt.running:
            try:
                mitschnitt.stop(join=False)
            except Exception:  # noch nicht ganz gestartet – beim nächsten Durchlauf erneut versuchen
                pass
        mitschnitt.thread.join(timeout=0.5)
    mitschnitt.join()  # gibt einen Fehler des Mitschnitts (z. B. fehlende Rechte) weiter
    ergebnis = analyse.auswerten()
    ergebnis["dauer_sekunden"] = round(time.time() - start, 1)
    return ergebnis
