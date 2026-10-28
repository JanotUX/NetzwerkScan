import io
import json

from netzwerkscan.core import cve
from netzwerkscan.core.modell import Host, Port

NVD_ANTWORT = {
    "vulnerabilities": [
        {"cve": {"id": "CVE-2021-41773", "descriptions": [{"lang": "en", "value": "Path traversal"}],
                 "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}]}}},
        {"cve": {"id": "CVE-2017-15715", "descriptions": [{"lang": "en", "value": "Upload bypass"}],
                 "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 6.8}}]}}},
        {"cve": {"id": "KEIN-CVE", "descriptions": [], "metrics": {}}},
    ]
}


def test_cpe_umwandlung():
    assert cve.cpe22_zu_cpe23("cpe:/a:apache:http_server:2.4.29") == "cpe:2.3:a:apache:http_server:2.4.29:*:*:*:*:*:*:*"
    assert cve.cpe22_zu_cpe23("cpe:/a:openbsd:openssh:8.2p1") == "cpe:2.3:a:openbsd:openssh:8.2:p1:*:*:*:*:*:*"
    assert cve.cpe22_zu_cpe23("cpe:/o:linux:linux_kernel") is None  # ohne Version kein Abgleich
    assert cve.cpe22_zu_cpe23("unsinn") is None
    # Sonderzeichen werden für CPE 2.3 maskiert
    assert "a\\(b\\)" in cve.cpe22_zu_cpe23("cpe:/a:x:y:a(b)")


def test_antwort_auswerten_sortiert_und_filtert():
    ergebnis = cve.antwort_auswerten(NVD_ANTWORT)
    assert [c["id"] for c in ergebnis] == ["CVE-2021-41773", "CVE-2017-15715"]
    assert ergebnis[0]["cvss"] == 7.5 and ergebnis[1]["cvss"] == 6.8


class FalscheAntwort(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_hosts_anreichern_mit_cache(tmp_path):
    anfragen = []

    def oeffnen(anfrage, timeout):
        anfragen.append(anfrage.full_url)
        assert "10.0.0." not in anfrage.full_url  # niemals IP-Adressen übertragen
        return FalscheAntwort(json.dumps(NVD_ANTWORT).encode())

    hosts = [Host(ip=f"10.0.0.{i}", ports=[Port(port=80, produkt="Apache httpd", version="2.4.29",
                                                cpe=["cpe:/a:apache:http_server:2.4.29"])]) for i in (1, 2)]
    abfrage = cve.CveAbfrage(tmp_path / "cache.json", oeffnen=oeffnen)
    abfrage.pause = 0
    hinweise = abfrage.hosts_anreichern(hosts, lambda *_: None)
    assert hinweise == []
    assert len(anfragen) == 1  # gleiche Software nur einmal abgefragt
    assert [c.id for c in hosts[0].cves] == ["CVE-2021-41773", "CVE-2017-15715"]
    assert hosts[0].cves[0].schwere == "hoch" and hosts[0].cves[1].schwere == "mittel"
    assert hosts[0].risiko == "hoch"

    # Zweiter Lauf kommt aus dem Cache
    abfrage2 = cve.CveAbfrage(tmp_path / "cache.json", oeffnen=oeffnen)
    abfrage2.hosts_anreichern(hosts, lambda *_: None)
    assert len(anfragen) == 1


def test_nvd_nicht_erreichbar(tmp_path):
    def oeffnen(anfrage, timeout):
        raise OSError("keine Verbindung")

    hosts = [Host(ip="10.0.0.1", ports=[Port(port=p, cpe=[f"cpe:/a:x:prod{p}:1.0"]) for p in range(5)])]
    abfrage = cve.CveAbfrage(tmp_path / "cache.json", oeffnen=oeffnen)
    abfrage.pause = 0
    hinweise = abfrage.hosts_anreichern(hosts, lambda *_: None)
    assert any("nicht erreichbar" in h for h in hinweise)
    assert any("abgebrochen" in h for h in hinweise)
