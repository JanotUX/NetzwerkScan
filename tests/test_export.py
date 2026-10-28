import csv
import io

from netzwerkscan.core import export
from netzwerkscan.core.modell import Fund, Host, Port, ScanErgebnis


def test_csv_export_und_formelschutz():
    scan = ScanErgebnis(id="2026-10-28_100000", gestartet="2026-10-28T10:00:00", hosts=[
        Host(ip="10.0.0.10", hostname="=HYPERLINK(\"http://boese\")", ports=[Port(port=80, produkt="nginx", version="1.18")],
             funde=[Fund("x", "mittel", "Titel", "B")]),
        Host(ip="10.0.0.2", hostname="pc-02", mac="AA:BB:CC:DD:EE:FF", status_vergleich="neu"),
    ])
    zeilen = list(csv.reader(io.StringIO(export.csv_erzeugen(scan)), delimiter=";"))
    assert zeilen[0][0] == "IP-Adresse"
    assert [z[0] for z in zeilen[1:]] == ["10.0.0.2", "10.0.0.10"]  # numerisch sortiert
    assert zeilen[1][11] == "neu"
    assert zeilen[2][1].startswith("'=")  # Formel wird nicht ausgeführt
    assert zeilen[2][7] == "80/tcp" and zeilen[2][8] == "80: nginx 1.18"
    assert zeilen[2][9] == "[mittel] Titel"
    for z in ("-1+1", "+1", "@SUM(A1)", "\tx"):
        assert export.zelle(z).startswith("'")
    assert export.zelle("10.0.0.1") == "10.0.0.1"
