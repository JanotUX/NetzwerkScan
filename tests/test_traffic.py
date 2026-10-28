import pytest

scapy = pytest.importorskip("scapy.all")
from scapy.all import ARP, DNS, DNSQR, IP, TCP, UDP, Ether, Raw, wrpcap  # noqa: E402

from netzwerkscan.core import traffic  # noqa: E402


def _mitschnitt(pfad):
    pakete = [
        # Klartext-FTP mit Login
        Ether() / IP(src="10.0.0.10", dst="10.0.0.20") / TCP(sport=50000, dport=21, flags="PA") / Raw(b"USER admin\r\n"),
        Ether() / IP(src="10.0.0.10", dst="10.0.0.20") / TCP(sport=50000, dport=21, flags="PA") / Raw(b"PASS geheim123\r\n"),
        # Telnet
        Ether() / IP(src="10.0.0.11", dst="10.0.0.1") / TCP(sport=50001, dport=23, flags="S"),
        # ARP: zwei MACs für das Gateway
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc="10.0.0.1", hwsrc="00:11:22:33:44:55"),
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc="10.0.0.1", hwsrc="66:77:88:99:aa:bb"),
        # LLMNR-Anfrage nach wpad
        Ether() / IP(src="10.0.0.12", dst="224.0.0.252") / UDP(sport=50002, dport=5355) / DNS(qd=DNSQR(qname="wpad")),
        # Verbindung zu Port 4444 nach extern
        Ether() / IP(src="10.0.0.13", dst="185.220.101.1") / TCP(sport=50003, dport=4444, flags="S"),
    ]
    # Viele NXDOMAIN-Antworten für einen Client
    for i in range(60):
        pakete.append(Ether() / IP(src="10.0.0.2", dst="10.0.0.14") / UDP(sport=53, dport=40000 + i)
                      / DNS(qr=1, rcode=3, qd=DNSQR(qname=f"x{i}.zufall.example")))
    wrpcap(str(pfad), pakete)


def test_pcap_analyse(tmp_path):
    pfad = tmp_path / "test.pcap"
    _mitschnitt(pfad)
    erg = traffic.pcap_analysieren(str(pfad))
    ids = {f["id"] for f in erg["funde"]}
    assert {"traffic-klartext-ftp", "traffic-klartext-telnet", "traffic-login-klartext", "traffic-arp-konflikt",
            "traffic-llmnr", "traffic-wpad", "traffic-verdaechtiger-port", "traffic-dns-fehler"} <= ids
    # Zugangsdaten dürfen niemals im Ergebnis auftauchen
    assert "geheim123" not in str(erg) and "admin" not in str(erg)
    port = next(u for u in erg["ungewoehnliche_ports"] if u["port"] == 4444)
    assert port["extern"] is True
    assert erg["funde"][0]["schwere"] == "hoch"  # nach Schwere sortiert
