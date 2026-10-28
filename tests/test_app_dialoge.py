"""Prüft die Dateifilter der Dialoge gegen pywebview selbst (dort ist z. B. kein Bindestrich erlaubt)."""

import pytest

pytest.importorskip("webview")
from webview.util import parse_file_type  # noqa: E402

from netzwerkscan import app  # noqa: E402


@pytest.mark.parametrize("name", [n for n in dir(app) if n.startswith("FILTER_")])
def test_dateifilter_sind_fuer_pywebview_gueltig(name):
    parse_file_type(getattr(app, name))


def test_fenster_erlaubt_textauswahl():
    import inspect

    assert "text_select=True" in inspect.getsource(app.main)


class FalschesFenster:
    """Ahmt pywebview nach, inklusive der Prüfung der Dateifilter."""

    def __init__(self, ziel):
        self.ziel = ziel
        self.filter = None

    def create_file_dialog(self, dialog_type, directory="", allow_multiple=False, save_filename="", file_types=()):
        for f in file_types:
            parse_file_type(f)
        self.filter = file_types
        return self.ziel


def _api(tmp_path, monkeypatch, ziel):
    from netzwerkscan.core.modell import Host, Port, ScanErgebnis

    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    geoeffnet = []
    monkeypatch.setattr(app, "datei_anzeigen", lambda pfad: geoeffnet.append(pfad))
    api = app.Api()
    api._fenster = FalschesFenster(ziel)
    api._speicher.speichern(ScanErgebnis(id="2026-10-28_100000", gestartet="2026-10-28T10:00:00",
                                         hosts=[Host(ip="10.0.0.1", ports=[Port(port=22)])]))
    return api, geoeffnet


def test_html_export_speichert_und_oeffnet(tmp_path, monkeypatch):
    api, geoeffnet = _api(tmp_path, monkeypatch, str(tmp_path / "bericht"))  # ohne Endung eingegeben
    antwort = api.html_exportieren("2026-10-28_100000")
    assert antwort["ok"], antwort
    datei = tmp_path / "bericht.html"
    assert datei.exists() and "10.0.0.1" in datei.read_text(encoding="utf-8")
    assert geoeffnet == [datei]


def test_csv_export(tmp_path, monkeypatch):
    api, _ = _api(tmp_path, monkeypatch, (str(tmp_path / "liste.csv"),))  # manche Plattformen liefern ein Tupel
    antwort = api.csv_exportieren("2026-10-28_100000")
    assert antwort["ok"], antwort
    assert (tmp_path / "liste.csv").read_bytes().startswith(b"\xef\xbb\xbfIP-Adresse;")


def test_export_abgebrochen(tmp_path, monkeypatch):
    api, geoeffnet = _api(tmp_path, monkeypatch, None)
    assert api.html_exportieren("2026-10-28_100000") == {"ok": False, "meldung": ""}
    assert geoeffnet == []


def test_xml_import_dialog(tmp_path, monkeypatch):
    from pathlib import Path

    api, _ = _api(tmp_path, monkeypatch, (str(Path(__file__).parent / "daten" / "windows.xml"),))
    antwort = api.xml_importieren()
    assert antwort["ok"], antwort


def test_csp_erlaubt_pywebview_rueckkanal():
    # pywebview gibt Rückgaben der Python-Seite per eval() an die Seite zurück. Fehlt 'unsafe-eval',
    # bleiben alle Aufrufe unbeantwortet und die Oberfläche hängt beim Start (v0.3.0).
    import re
    from pathlib import Path

    html = (Path(app.__file__).parent / "ui" / "index.html").read_text(encoding="utf-8")
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', html).group(1)
    script_src = next(d for d in csp.split(";") if d.strip().startswith("script-src"))
    assert "'unsafe-eval'" in script_src
    assert "'unsafe-inline'" not in script_src  # eingeschleuste <script>-Blöcke bleiben verboten


def test_protokoll_wird_geschrieben(tmp_path):
    import logging

    vorher = list(logging.getLogger().handlers)
    try:
        app.protokoll_einrichten(tmp_path)
        logging.getLogger("pywebview").error("Testfehler")
        for h in logging.getLogger().handlers:
            h.flush()
        inhalt = (tmp_path / "netzwerkscan.log").read_text(encoding="utf-8")
        assert "startet" in inhalt and "Testfehler" in inhalt
    finally:
        for h in logging.getLogger().handlers:
            if h not in vorher:
                logging.getLogger().removeHandler(h)
                h.close()
