"""
Erzeugt den HTML-Bericht als eine einzige, eigenständige Datei (Jinja2).

Der Bericht lädt bewusst nichts aus dem Internet: Er enthält interne Netzwerkdaten, soll auf
einem Admin-PC auch offline funktionieren und lässt sich so gefahrlos archivieren oder weitergeben.
Diagramme werden deshalb als SVG/CSS direkt eingebettet.

Alle Inhalte aus dem Netz (Hostnamen, Banner, Skriptausgaben) gelten als nicht vertrauenswürdig und
werden durch die Autoescape-Funktion von Jinja2 maskiert, damit kein Gerät Code in den Bericht
einschleusen kann.
"""

from __future__ import annotations

import base64
import hashlib
import math
import re
from datetime import datetime

from jinja2 import Environment, select_autoescape

from netzwerkscan import __version__
from netzwerkscan.core import geraeteinfo
from netzwerkscan.core.modell import SCHWEREGRADE, Host, ScanErgebnis, schwere_rang

FARBEN = {"kritisch": "#dc2626", "hoch": "#ea580c", "mittel": "#d97706", "niedrig": "#2563eb", "info": "#64748b"}
NAMEN = {"kritisch": "Kritisch", "hoch": "Hoch", "mittel": "Mittel", "niedrig": "Niedrig", "info": "Info"}


def donut_segmente(verteilung: dict[str, int]) -> list[dict]:
    """Berechnet die SVG-Bögen für das Ringdiagramm der Risikoverteilung."""
    gesamt = sum(verteilung.values())
    if not gesamt:
        return []
    umfang = 2 * math.pi * 40
    segmente, versatz = [], 0.0
    for schwere in reversed(SCHWEREGRADE):
        anzahl = verteilung.get(schwere, 0)
        if not anzahl:
            continue
        laenge = umfang * anzahl / gesamt
        segmente.append({"farbe": FARBEN[schwere], "laenge": round(laenge, 2), "rest": round(umfang - laenge, 2),
                         "versatz": round(-versatz, 2)})
        versatz += laenge
    return segmente


VORLAGE = r"""<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'sha256-{{ skript_hash }}'; base-uri 'none'; form-action 'none'">
<title>Netzwerk-Audit {{ scan.gestartet[:10] }}</title>
<style>
:root{--bg:#f4f6fa;--fl:#fff;--fl2:#eef1f6;--rand:#dde2ea;--text:#1a2230;--text2:#5b6576;--akzent:#2563eb;color-scheme:light}
:root[data-theme=dark]{--bg:#0e131b;--fl:#161d28;--fl2:#1d2634;--rand:#2a3546;--text:#e6ebf2;--text2:#94a0b2;--akzent:#4f8cff;color-scheme:dark}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0e131b;--fl:#161d28;--fl2:#1d2634;--rand:#2a3546;--text:#e6ebf2;--text2:#94a0b2;--akzent:#4f8cff;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 "Segoe UI",system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--text)}
.wrap{max-width:1200px;margin:0 auto;padding:24px 16px 64px}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;margin-bottom:20px}
h1{margin:0;font-size:22px}
.meta{color:var(--text2);font-size:13px}
button{font:inherit;cursor:pointer}
.knopf{padding:7px 12px;border:1px solid var(--rand);border-radius:8px;background:var(--fl);color:var(--text)}
.raster{display:grid;gap:12px}
.k4{grid-template-columns:repeat(auto-fit,minmax(160px,1fr))}
.k2{grid-template-columns:repeat(auto-fit,minmax(320px,1fr));margin-top:12px}
.karte{background:var(--fl);border:1px solid var(--rand);border-radius:10px;padding:14px 16px}
.wert{font-size:26px;font-weight:600;font-variant-numeric:tabular-nums}
.name{color:var(--text2);font-size:12px}
h2{font-size:15px;margin:0 0 10px}
.donut{display:flex;align-items:center;gap:20px}
.legende{display:grid;gap:4px;font-size:13px}
.legende span{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px}
.balken{display:grid;grid-template-columns:auto 1fr auto;gap:6px 10px;align-items:center;font-size:13px}
.balken div.b{height:10px;border-radius:4px;background:var(--akzent)}
.reiter{display:flex;gap:4px;background:var(--fl2);padding:3px;border-radius:8px;width:max-content;margin:24px 0 12px}
.reiter button{border:0;background:none;color:var(--text2);padding:6px 14px;border-radius:6px}
.reiter button.aktiv{background:var(--fl);color:var(--text)}
.filter{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.filter input,.filter select{padding:7px 10px;border:1px solid var(--rand);border-radius:8px;background:var(--fl);color:var(--text);font:inherit}
.filter input{flex:1;min-width:220px}
details.host{background:var(--fl);border:1px solid var(--rand);border-radius:10px;margin-bottom:8px;border-left:4px solid var(--rf)}
details.host>summary{list-style:none;cursor:pointer;padding:12px 16px;display:grid;grid-template-columns:150px 1fr auto;gap:12px;align-items:center}
details.host>summary::-webkit-details-marker{display:none}
.ip{font-family:Consolas,ui-monospace,monospace;font-weight:600}
.sub{color:var(--text2);font-size:12px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;color:#fff;background:var(--bf)}
.tag{display:inline-block;padding:1px 7px;border-radius:999px;font-size:11px;border:1px solid var(--rand);color:var(--text2);margin-left:6px}
.tag.neu{border-color:#16a34a;color:#16a34a}.tag.veraendert{border-color:#d97706;color:#d97706}
.innen{padding:0 16px 16px;display:grid;gap:14px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--rand);vertical-align:top}
th{color:var(--text2);font-weight:600;font-size:12px}
.mono{font-family:Consolas,ui-monospace,monospace;font-size:12px}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:0;font-size:13px}
.kv dt{color:var(--text2)}.kv dd{margin:0;overflow-wrap:anywhere}
.fund{border:1px solid var(--rand);border-left:4px solid var(--bf);border-radius:8px;padding:10px 12px;background:var(--fl2)}
.fund h4{margin:0 0 4px;font-size:14px}
.fund p{margin:0 0 6px;color:var(--text2)}
.fund ul{margin:0;padding-left:18px}
.fund li{margin:2px 0}
a{color:var(--akzent)}
.hinweis{background:var(--fl2);border-radius:8px;padding:8px 12px;font-size:13px;color:var(--text2);margin-top:8px}
.versteckt{display:none!important}
@media (max-width:640px){details.host>summary{grid-template-columns:1fr auto}details.host>summary .mitte{display:none}}
@media print{.filter,.reiter,#theme{display:none}details.host{break-inside:avoid}}
</style>
</head>
<body>
<div class="wrap">
<header>
  <div>
    <h1>Netzwerk-Audit</h1>
    <div class="meta">Scan vom {{ datum(scan.gestartet) }}{% if scan.beendet %} bis {{ datum(scan.beendet) }}{% endif %} · Profil: {{ scan.profil }} · nmap {{ scan.nmap_version or "?" }}</div>
    <div class="meta">Ziele: <span class="mono">{{ scan.ziele|join(", ") }}</span>{% if scan.ausnahmen %} · Ausnahmen: <span class="mono">{{ scan.ausnahmen|join(", ") }}</span>{% endif %}</div>
    {% for h in scan.hinweise %}<div class="hinweis">{{ h }}</div>{% endfor %}
  </div>
  <button class="knopf" id="theme" type="button">Hell / Dunkel</button>
</header>

<section class="raster k4">
  <div class="karte"><div class="wert">{{ stat.hosts }}</div><div class="name">Geräte</div></div>
  <div class="karte"><div class="wert">{{ stat.offene_ports }}</div><div class="name">Offene Ports</div></div>
  <div class="karte"><div class="wert" style="color:{{ farben.kritisch }}">{{ stat.kritisch_hoch }}</div><div class="name">Geräte mit kritischem/hohem Risiko</div></div>
  <div class="karte"><div class="wert">{{ stat.cves }}</div><div class="name">CVE-Hinweise</div></div>
  {% if scan.vergleich_mit %}
  <div class="karte"><div class="wert" style="color:#16a34a">{{ stat.neu }}</div><div class="name">Neu seit {{ scan.vergleich_mit[:10] }}</div></div>
  <div class="karte"><div class="wert">{{ stat.verschwunden }}</div><div class="name">Nicht mehr gesehen</div></div>
  {% endif %}
</section>

<section class="raster k2">
  <div class="karte">
    <h2>Risikoverteilung der Geräte</h2>
    <div class="donut">
      <svg width="130" height="130" viewBox="0 0 100 100" role="img" aria-label="Risikoverteilung">
        <circle cx="50" cy="50" r="40" fill="none" stroke="var(--fl2)" stroke-width="14"/>
        {% for s in segmente %}<circle cx="50" cy="50" r="40" fill="none" stroke="{{ s.farbe }}" stroke-width="14" stroke-dasharray="{{ s.laenge }} {{ s.rest }}" stroke-dashoffset="{{ s.versatz }}" transform="rotate(-90 50 50)"/>{% endfor %}
        <text x="50" y="55" text-anchor="middle" font-size="16" font-weight="600" fill="currentColor">{{ stat.hosts }}</text>
      </svg>
      <div class="legende">
        {% for s in schweregrade|reverse %}<div><span style="background:{{ farben[s] }}"></span>{{ namen[s] }}: {{ stat.risiko_verteilung[s] }}</div>{% endfor %}
      </div>
    </div>
  </div>
  <div class="karte">
    <h2>Häufigste offene Ports</h2>
    <div class="balken">
      {% set maximum = (stat.top_ports[0][1] if stat.top_ports else 1) %}
      {% for port, anzahl in stat.top_ports %}
      <span class="mono">{{ port }}</span><div class="b" style="width:{{ (100 * anzahl / maximum)|round(1) }}%"></div><span>{{ anzahl }}</span>
      {% else %}<span class="sub">Keine offenen Ports gefunden.</span>
      {% endfor %}
    </div>
  </div>
</section>

<nav class="reiter">
  <button class="aktiv" data-reiter="geraete" type="button">Geräte ({{ hosts|length }})</button>
  {% if scan.verschwunden %}<button data-reiter="verschwunden" type="button">Nicht mehr gesehen ({{ scan.verschwunden|length }})</button>{% endif %}
  {% if traffic %}<button data-reiter="traffic" type="button">Traffic-Analyse</button>{% endif %}
</nav>

<section id="geraete" class="tab">
  <div class="filter">
    <input type="search" id="suche" placeholder="Suchen nach IP, Name, Dienst, CVE …">
    <select id="f-risiko"><option value="">Alle Risiken</option>{% for s in schweregrade|reverse %}<option value="{{ s }}">{{ namen[s] }}</option>{% endfor %}</select>
    <select id="f-rolle"><option value="">Alle Gerätetypen</option>{% for r in rollen %}<option>{{ r }}</option>{% endfor %}</select>
    {% if scan.vergleich_mit %}<select id="f-vergleich"><option value="">Alle Geräte</option><option value="neu">Nur neue</option><option value="veraendert">Nur veränderte</option></select>{% endif %}
  </div>
  {% for h in hosts %}
  <details class="host" data-risiko="{{ h.risiko }}" data-rolle="{{ h.rolle }}" data-vergleich="{{ h.status_vergleich }}" style="--rf:{{ farben[h.risiko] }}">
    <summary>
      <div><div class="ip">{{ h.ip }}</div><div class="sub">{{ h.hostname or "–" }}</div></div>
      <div class="mitte"><div>{{ h.rolle }}{% if h.status_vergleich %}<span class="tag {{ h.status_vergleich }}">{{ "neu" if h.status_vergleich == "neu" else "verändert" }}</span>{% endif %}</div>
        <div class="sub">{{ h.kurz or "Betriebssystem unbekannt" }} · {{ h.ports|length }} offene Ports{% if h.cves %} · {{ h.cves|length }} CVEs{% endif %}</div></div>
      <span class="badge" style="--bf:{{ farben[h.risiko] }}">{{ namen[h.risiko] }}</span>
    </summary>
    <div class="innen">
      <table><tr><th>MAC-Adresse</th><th>Hersteller</th><th>Hostname</th><th>Betriebssystem</th></tr>
        <tr><td class="mono">{{ h.mac or "–" }}</td><td>{{ h.hersteller or "–" }}</td><td>{{ h.hostname or "–" }}</td><td>{{ h.os_anzeige or "–" }}</td></tr></table>
      {% if h.details %}
      <div><h2>Geräteinfos</h2>
        <dl class="kv">{% for name, wert in h.details.items() %}<dt>{{ name }}</dt><dd>{{ wert }}</dd>{% endfor %}</dl>
      </div>
      {% endif %}
      {% if h.aenderungen %}<div class="hinweis"><strong>Änderungen seit dem letzten Scan:</strong> {{ h.aenderungen|join(" · ") }}</div>{% endif %}
      {% if h.ports %}
      <table><tr><th>Port</th><th>Dienst</th><th>Software / Version</th><th>Details</th></tr>
        {% for p in h.ports %}<tr><td class="mono">{{ p.port }}/{{ p.protokoll }}</td><td>{{ p.dienst }}{% if p.tunnel %} ({{ p.tunnel }}){% endif %}</td><td>{{ (p.produkt ~ " " ~ p.version)|trim or "–" }}</td><td class="sub">{{ p.zusatz }}</td></tr>{% endfor %}
      </table>
      {% endif %}
      {% if h.funde %}
      <div><h2>To-do: Hardening-Maßnahmen</h2>
        <div class="raster">
        {% for f in h.funde|sort(attribute="rang", reverse=True) %}
          <div class="fund" style="--bf:{{ farben[f.schwere] }}">
            <h4><span class="badge" style="--bf:{{ farben[f.schwere] }}">{{ namen[f.schwere] }}</span> {{ f.titel }}</h4>
            <p>{{ f.beschreibung }}</p>
            <ul>{% for m in f.massnahmen %}<li>{{ m }}</li>{% endfor %}</ul>
          </div>
        {% endfor %}
        </div>
      </div>
      {% endif %}
      {% if h.cves %}
      <div><h2>Bekannte Schwachstellen (CVE)</h2>
        <table><tr><th>CVE</th><th>CVSS</th><th>Betrifft</th><th>Beschreibung</th></tr>
        {% for c in h.cves[:30] %}<tr><td class="mono"><a href="https://nvd.nist.gov/vuln/detail/{{ c.id|urlencode }}" target="_blank" rel="noopener noreferrer">{{ c.id }}</a></td>
          <td><span class="badge" style="--bf:{{ farben[c.schwere] }}">{{ c.cvss if c.cvss is not none else "?" }}</span></td>
          <td>{{ c.produkt }} (Port {{ c.port }})</td><td class="sub">{{ c.beschreibung|truncate(220) }}</td></tr>{% endfor %}
        </table>
        {% if h.cves|length > 30 %}<div class="sub">… und {{ h.cves|length - 30 }} weitere.</div>{% endif %}
        <div class="hinweis">CVE-Treffer beruhen auf der Versionsnummer. Linux-Distributionen spielen Korrekturen oft ohne neue Versionsnummer ein (Backports) – bitte am System prüfen.</div>
      </div>
      {% endif %}
    </div>
  </details>
  {% else %}
  <div class="karte">Es wurden keine aktiven Geräte gefunden.</div>
  {% endfor %}
</section>

{% if scan.verschwunden %}
<section id="verschwunden" class="tab versteckt">
  <div class="karte"><table><tr><th>IP</th><th>MAC</th><th>Hostname</th><th>Rolle</th></tr>
  {% for v in scan.verschwunden %}<tr><td class="mono">{{ v.ip }}</td><td class="mono">{{ v.mac or "–" }}</td><td>{{ v.hostname or "–" }}</td><td>{{ v.rolle }}</td></tr>{% endfor %}
  </table></div>
</section>
{% endif %}

{% if traffic %}
<section id="traffic" class="tab versteckt">
  <div class="raster k4">
    <div class="karte"><div class="wert">{{ traffic.pakete }}</div><div class="name">Pakete analysiert</div></div>
    <div class="karte"><div class="wert">{{ traffic.dauer_sekunden }} s</div><div class="name">Zeitraum</div></div>
    <div class="karte"><div class="wert">{{ traffic.hosts }}</div><div class="name">Beteiligte Adressen</div></div>
    <div class="karte"><div class="wert">{{ traffic.funde|length }}</div><div class="name">Auffälligkeiten</div></div>
  </div>
  <div class="raster" style="margin-top:12px">
  {% for f in traffic.funde %}
    <div class="fund" style="--bf:{{ farben[f.schwere] }}"><h4><span class="badge" style="--bf:{{ farben[f.schwere] }}">{{ namen[f.schwere] }}</span> {{ f.titel }}</h4><p>{{ f.beschreibung }}</p><ul>{% for m in f.massnahmen %}<li>{{ m }}</li>{% endfor %}</ul></div>
  {% else %}<div class="karte">Keine Auffälligkeiten im Mitschnitt.</div>{% endfor %}
  </div>
  {% if traffic.klartext %}<div class="karte" style="margin-top:12px"><h2>Unverschlüsselte Verbindungen</h2><table><tr><th>Protokoll</th><th>Client</th><th>Server</th><th>Pakete</th></tr>
  {% for k in traffic.klartext %}<tr><td>{{ k.protokoll }}</td><td class="mono">{{ k.client }}</td><td class="mono">{{ k.server }}</td><td>{{ k.pakete }}</td></tr>{% endfor %}</table></div>{% endif %}
  {% if traffic.ungewoehnliche_ports %}<div class="karte" style="margin-top:12px"><h2>Verbindungen zu ungewöhnlichen Ports</h2><table><tr><th>Client</th><th>Ziel</th><th>Port</th><th>Versuche</th></tr>
  {% for u in traffic.ungewoehnliche_ports %}<tr><td class="mono">{{ u.client }}</td><td class="mono">{{ u.ziel }}{% if u.extern %} <span class="tag">extern</span>{% endif %}</td><td>{{ u.port }}</td><td>{{ u.versuche }}</td></tr>{% endfor %}</table></div>{% endif %}
  {% if traffic.dns_fehler %}<div class="karte" style="margin-top:12px"><h2>Häufigste fehlgeschlagene DNS-Namen</h2><table><tr><th>Name</th><th>Fehler</th></tr>
  {% for d in traffic.dns_fehler %}<tr><td class="mono">{{ d.name }}</td><td>{{ d.anzahl }}</td></tr>{% endfor %}</table></div>{% endif %}
</section>
{% endif %}

<p class="sub" style="margin-top:32px">Erstellt mit NetzwerkScan {{ version }} am {{ erstellt }}. Rein passive Bewertung anhand von Versionen und Konfiguration, es wurden keine Exploits ausgeführt.</p>
</div>
<script>
(function(){
  var root=document.documentElement;
  document.getElementById("theme").addEventListener("click",function(){
    var dunkel=root.dataset.theme? root.dataset.theme==="dark" : matchMedia("(prefers-color-scheme: dark)").matches;
    root.dataset.theme=dunkel?"light":"dark";
  });
  document.querySelectorAll(".reiter button").forEach(function(b){
    b.addEventListener("click",function(){
      document.querySelectorAll(".reiter button").forEach(function(x){x.classList.toggle("aktiv",x===b)});
      document.querySelectorAll(".tab").forEach(function(t){t.classList.toggle("versteckt",t.id!==b.dataset.reiter)});
    });
  });
  var suche=document.getElementById("suche"),fr=document.getElementById("f-risiko"),fo=document.getElementById("f-rolle"),fv=document.getElementById("f-vergleich");
  function filtern(){
    var q=suche.value.trim().toLowerCase();
    document.querySelectorAll("details.host").forEach(function(d){
      var ok=(!q||d.textContent.toLowerCase().indexOf(q)>=0)&&(!fr.value||d.dataset.risiko===fr.value)&&(!fo.value||d.dataset.rolle===fo.value)&&(!fv||!fv.value||d.dataset.vergleich===fv.value);
      d.classList.toggle("versteckt",!ok);
    });
  }
  [suche,fr,fo,fv].forEach(function(e){if(e){e.addEventListener("input",filtern)}});
})();
</script>
</body>
</html>
"""

# Zweite Schutzschicht neben dem Autoescaping: Die CSP des Berichts erlaubt nur genau das eine
# mitgelieferte Skript (per Hash) und lädt nichts nach. Selbst eingeschleustes HTML bliebe wirkungslos.
_skript = re.search(r"<script>(.*?)</script>", VORLAGE, re.S).group(1)
_SKRIPT_HASH = base64.b64encode(hashlib.sha256(_skript.encode("utf-8")).digest()).decode("ascii")

_umgebung = Environment(autoescape=select_autoescape(default=True, default_for_string=True))
_vorlage = _umgebung.from_string(VORLAGE)


def _datum(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).strftime("%d.%m.%Y %H:%M")
    except ValueError:
        return iso


def os_anzeige(h: Host) -> str:
    """Betriebssystem mit Herkunft, z. B. "Windows 11 24H2 (Build 26100) · laut RDP" oder "Linux 5.4 (96 %)"."""
    if not h.os:
        return ""
    if h.os_quelle and h.os_quelle != "nmap":
        return f"{h.os} · laut {h.os_quelle}"
    return f"{h.os} ({h.os_genauigkeit} %)" if h.os_genauigkeit else h.os


def html_erzeugen(scan: ScanErgebnis, traffic: dict | None = None) -> str:
    """Rendert den kompletten Bericht und gibt ihn als HTML-Text zurück."""
    hosts = sorted(scan.hosts, key=lambda h: (-schwere_rang(h.risiko), tuple(int(t) for t in h.ip.split("."))))
    host_daten = []
    for h in hosts:
        daten = h.als_dict()
        daten["os_anzeige"] = os_anzeige(h)
        daten["kurz"] = geraeteinfo.kurzbeschreibung(h)
        for f in daten["funde"]:
            f["rang"] = schwere_rang(f["schwere"])
        host_daten.append(daten)
    stat = scan.statistik()
    return _vorlage.render(
        scan=scan,
        hosts=host_daten,
        stat=stat,
        segmente=donut_segmente(stat["risiko_verteilung"]),
        rollen=sorted({h.rolle for h in hosts if h.rolle}),
        traffic=traffic,
        farben=FARBEN,
        namen=NAMEN,
        schweregrade=SCHWEREGRADE,
        datum=_datum,
        version=__version__,
        skript_hash=_SKRIPT_HASH,
        erstellt=datetime.now().strftime("%d.%m.%Y %H:%M"),
    )
