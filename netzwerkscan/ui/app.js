// NetzwerkScan – Logik der Oberfläche.
// Die Python-Seite ist über window.pywebview.api erreichbar (siehe app.py, Klasse Api).
//
// Sicherheit: Alle Inhalte aus dem Netz (Hostnamen, Banner, Skriptausgaben) werden ausschließlich
// über textContent eingefügt, nie als HTML. So kann kein Gerät Code in die Oberfläche einschleusen.

"use strict";

const $ = (id) => document.getElementById(id);
const zahl = (n) => Number(n).toLocaleString("de-DE");
const SCHWERE_NAME = { kritisch: "Kritisch", hoch: "Hoch", mittel: "Mittel", niedrig: "Niedrig", info: "Info" };
const SCHWERE_RANG = { info: 0, niedrig: 1, mittel: 2, hoch: 3, kritisch: 4 };

let api = null;
let pruefTimer = null;
let speicherTimer = null;
let statusTimer = null;
let trafficTimer = null;

const zustand = {
  hosts: [],          // aktuell angezeigte Geräte
  scanId: null,       // angezeigter gespeicherter Scan
  scanLaeuft: false,
  vergleichMit: "",
};

// ---------- kleine DOM-Helfer (immer textContent, nie innerHTML) ----------

function el(tag, attribute = {}, ...kinder) {
  const knoten = document.createElement(tag);
  for (const [name, wert] of Object.entries(attribute)) {
    if (wert === undefined || wert === null || wert === false) continue;
    if (name === "class") knoten.className = wert;
    else if (name === "text") knoten.textContent = wert;
    else if (name.startsWith("on")) knoten.addEventListener(name.slice(2), wert);
    else knoten.setAttribute(name, wert === true ? "" : wert);
  }
  for (const kind of kinder.flat()) {
    if (kind === null || kind === undefined || kind === false) continue;
    knoten.append(kind instanceof Node ? kind : document.createTextNode(String(kind)));
  }
  return knoten;
}

function badge(schwere, text) {
  return el("span", { class: `badge risiko-${schwere}`, text: text ?? SCHWERE_NAME[schwere] });
}

function tabelle(kopf, zeilen) {
  return el("table", { class: "tabelle" },
    el("thead", {}, el("tr", {}, kopf.map((k) => el("th", { text: k })))),
    el("tbody", {}, zeilen.map((z) => el("tr", {}, z.map((zelle) => zelle instanceof Node ? el("td", {}, zelle) : el("td", { text: zelle ?? "–" }))))),
  );
}

// ---------- Theme ----------

function themeSetzen(theme) {
  const dunkel = theme === "dark" || (theme === "auto" && matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.dataset.theme = dunkel ? "dark" : "light";
}

$("theme-knopf").addEventListener("click", () => {
  const neu = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  themeSetzen(neu);
  api?.einstellungen_speichern({ theme: neu });
});

// ---------- Reiter ----------

document.querySelectorAll(".reiter button").forEach((knopf) => {
  knopf.addEventListener("click", () => {
    document.querySelectorAll(".reiter button").forEach((k) => k.classList.toggle("aktiv", k === knopf));
    for (const name of ["geraete", "verlauf", "traffic"]) $(`tab-${name}`).hidden = name !== knopf.dataset.reiter;
    $("geraete-werkzeuge").style.visibility = knopf.dataset.reiter === "geraete" ? "visible" : "hidden";
    if (knopf.dataset.reiter === "traffic") trafficVorbereiten();
  });
});

// ---------- Kopfzeile ----------

function nmapAnzeigen(status) {
  const pille = $("nmap-status");
  if (!status.gefunden) {
    pille.className = "pille fehler";
    pille.textContent = "nmap fehlt";
    meldung(status.hinweis, true);
  } else if (status.hinweis) {
    pille.className = "pille warn";
    pille.textContent = `nmap ${status.version} · ohne Npcap`;
  } else {
    pille.className = "pille ok";
    pille.textContent = `nmap ${status.version}`;
  }
  pille.title = status.hinweis || status.pfad || "";
}

// ---------- Eingaben prüfen ----------

function pruefungAnzeigen(element, ergebnis, istAusnahme) {
  element.replaceChildren();
  if (ergebnis.ziele.length) {
    const art = istAusnahme ? "ausgenommen" : "zu scannen";
    element.append(el("div", { class: "zusammenfassung", text: `${ergebnis.ziele.length} ${ergebnis.ziele.length === 1 ? "Eintrag" : "Einträge"} · ${zahl(ergebnis.anzahl_adressen)} Adressen ${art}` }));
  }
  ergebnis.fehler.forEach((f) => element.append(el("div", { class: "fehler", text: f })));
  ergebnis.warnungen.forEach((w) => element.append(el("div", { class: "warnung", text: w })));
}

let eingabeGueltig = false;

async function eingabenPruefen() {
  const ergebnis = await api.ziele_pruefen($("ziele").value, $("ausnahmen").value);
  pruefungAnzeigen($("ziele-pruefung"), ergebnis.ziele, false);
  pruefungAnzeigen($("ausnahmen-pruefung"), ergebnis.ausnahmen, true);
  eingabeGueltig = ergebnis.ziele.ok && ergebnis.ausnahmen.fehler.length === 0;
  startKnopfAktualisieren();
}

function startKnopfAktualisieren() {
  const knopf = $("start-knopf");
  knopf.classList.toggle("abbrechen", zustand.scanLaeuft);
  knopf.querySelector("span").textContent = zustand.scanLaeuft ? "Scan abbrechen" : "Scan starten";
  knopf.disabled = !zustand.scanLaeuft && !eingabeGueltig;
}

function optionenLesen() {
  return {
    profil: $("profil").value,
    schonend: $("schonend").checked,
    cve: $("cve").checked,
  };
}

function beiEingabe() {
  clearTimeout(pruefTimer);
  pruefTimer = setTimeout(eingabenPruefen, 250);
  clearTimeout(speicherTimer);
  speicherTimer = setTimeout(() => api.einstellungen_speichern({
    ziele: $("ziele").value, ausnahmen: $("ausnahmen").value, ...optionenLesen(),
    nvd_schluessel: $("nvd-schluessel").value,
  }), 800);
}

for (const id of ["ziele", "ausnahmen", "nvd-schluessel"]) $(id).addEventListener("input", beiEingabe);
for (const id of ["profil", "schonend", "cve"]) $(id).addEventListener("change", beiEingabe);

function meldung(text, fehler = false) {
  const element = $("start-meldung");
  element.textContent = text || "";
  element.classList.toggle("fehler", fehler);
}

// ---------- Scan ----------

$("start-knopf").addEventListener("click", async () => {
  if (zustand.scanLaeuft) {
    $("start-knopf").disabled = true;
    meldung("Scan wird abgebrochen …");
    await api.scan_abbrechen();
    return;
  }
  clearTimeout(speicherTimer);
  await api.einstellungen_speichern({ nvd_schluessel: $("nvd-schluessel").value });
  const antwort = await api.scan_starten($("ziele").value, $("ausnahmen").value, optionenLesen());
  meldung(antwort.meldung, !antwort.ok);
  if (!antwort.ok) return;
  zustand.scanLaeuft = true;
  zustand.hosts = [];
  zustand.scanId = null;
  zustand.vergleichMit = "";
  $("scan-kopf").hidden = true;
  $("export-knopf").disabled = true;
  $("fortschritt").hidden = false;
  startKnopfAktualisieren();
  hostsAnzeigen();
  statusAbfragen();
});

async function statusAbfragen() {
  const status = await api.scan_status(zustand.hosts.length);
  zustand.hosts.push(...status.hosts);
  if (status.hosts.length) hostsAnzeigen();
  $("phase").textContent = status.phase || "";
  $("prozent").textContent = `${Math.round((status.fortschritt || 0) * 100)} %`;
  $("leiste-fuellung").style.width = `${(status.fortschritt || 0) * 100}%`;
  meldung(status.fehler || status.meldung, Boolean(status.fehler));
  if (status.laeuft) {
    statusTimer = setTimeout(statusAbfragen, 1000);
    return;
  }
  zustand.scanLaeuft = false;
  startKnopfAktualisieren();
  setTimeout(() => { $("fortschritt").hidden = true; }, 1500);
  if (status.ergebnis_id) {
    await verlaufLaden();
    await scanOeffnen(status.ergebnis_id);
  }
}

// ---------- Ergebnisse anzeigen ----------

function kennzahlen(hosts, verschwunden) {
  $("k-hosts").textContent = zahl(hosts.length);
  $("k-ports").textContent = zahl(hosts.reduce((s, h) => s + h.ports.length, 0));
  $("k-kritisch").textContent = zahl(hosts.filter((h) => SCHWERE_RANG[h.risiko] >= 3).length);
  if (zustand.vergleichMit) {
    $("k-neu").textContent = zahl(hosts.filter((h) => h.status_vergleich === "neu").length);
    $("k-neu-name").textContent = `Neu seit ${zustand.vergleichMit.slice(0, 10)}` + (verschwunden ? ` · ${verschwunden} weg` : "");
  } else {
    $("k-neu").textContent = "–";
    $("k-neu-name").textContent = "Neu seit letztem Scan";
  }
}

function hostKarte(h) {
  const innen = el("div", { class: "host-innen" });
  innen.append(tabelle(["MAC-Adresse", "Hersteller", "Hostname", "Betriebssystem"],
    [[h.mac || "–", h.hersteller || "–", h.hostname || "–", h.os ? `${h.os}${h.os_genauigkeit ? ` (${h.os_genauigkeit} %)` : ""}` : "–"]]));
  if (h.aenderungen?.length) innen.append(el("div", { class: "hinweis-box", text: "Änderungen seit dem letzten Scan: " + h.aenderungen.join(" · ") }));
  if (h.ports.length) {
    innen.append(tabelle(["Port", "Dienst", "Software / Version", "Details"], h.ports.map((p) => [
      `${p.port}/${p.protokoll}`, p.dienst + (p.tunnel ? ` (${p.tunnel})` : ""), [p.produkt, p.version].filter(Boolean).join(" ") || "–", p.zusatz || "",
    ])));
  } else {
    innen.append(el("div", { class: "sub", text: "Keine offenen TCP-Ports gefunden." }));
  }
  if (h.funde.length) {
    const funde = [...h.funde].sort((a, b) => SCHWERE_RANG[b.schwere] - SCHWERE_RANG[a.schwere]);
    innen.append(el("div", {}, el("h3", { text: "To-do: Hardening-Maßnahmen" }), el("div", { class: "funde" },
      funde.map((f) => el("div", { class: `fund risiko-${f.schwere}` },
        el("h4", {}, badge(f.schwere), f.titel),
        el("p", { text: f.beschreibung }),
        el("ul", {}, f.massnahmen.map((m) => el("li", { text: m }))),
      )))));
  }
  if (h.cves.length) {
    innen.append(el("div", {}, el("h3", { text: `Bekannte Schwachstellen (${h.cves.length} CVE-Hinweise)` }),
      tabelle(["CVE", "CVSS", "Betrifft", "Beschreibung"], h.cves.slice(0, 30).map((c) => [
        el("a", { href: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(c.id)}`, target: "_blank", rel: "noopener noreferrer", class: "mono", text: c.id }),
        badge(c.schwere, c.cvss ?? "?"),
        `${c.produkt} (Port ${c.port})`,
        c.beschreibung.length > 220 ? c.beschreibung.slice(0, 220) + " …" : c.beschreibung,
      ])),
      el("div", { class: "hinweis-box", text: "CVE-Treffer beruhen auf der Versionsnummer. Linux-Distributionen spielen Korrekturen oft ohne neue Versionsnummer ein (Backports), bitte am System prüfen." })));
  }

  const vergleich = h.status_vergleich ? el("span", { class: `tag ${h.status_vergleich}`, text: h.status_vergleich === "neu" ? "neu" : "verändert" }) : null;
  const karte = el("details", { class: `host risiko-${h.risiko}` },
    el("summary", {},
      el("div", {}, el("div", { class: "ip", text: h.ip }), el("div", { class: "sub", text: h.hostname || "–" })),
      el("div", {}, el("div", {}, h.rolle || "Unbekannt", vergleich),
        el("div", { class: "sub", text: `${h.os || "Betriebssystem unbekannt"} · ${h.ports.length} offene Ports${h.cves.length ? ` · ${h.cves.length} CVEs` : ""}${h.hersteller ? ` · ${h.hersteller}` : ""}` })),
      badge(h.risiko),
    ),
    innen,
  );
  // Suchtext einmal vorberechnen (für die schnelle Filterung)
  karte.dataset.suche = [h.ip, h.hostname, h.mac, h.hersteller, h.os, h.rolle,
    ...h.ports.map((p) => `${p.port} ${p.dienst} ${p.produkt} ${p.version}`), ...h.cves.map((c) => c.id),
    ...h.funde.map((f) => f.titel)].join(" ").toLowerCase();
  karte.dataset.risiko = h.risiko;
  karte.dataset.rolle = h.rolle || "";
  return karte;
}

function hostsAnzeigen() {
  const liste = $("host-liste");
  const sortiert = [...zustand.hosts].sort((a, b) => SCHWERE_RANG[b.risiko] - SCHWERE_RANG[a.risiko] || ipWert(a.ip) - ipWert(b.ip));
  liste.replaceChildren(...sortiert.map(hostKarte));
  $("leer").hidden = sortiert.length > 0 || zustand.scanLaeuft;
  kennzahlen(zustand.hosts, zustand.verschwunden || 0);
  rollenFilterFuellen();
  filtern();
}

function ipWert(ip) {
  return ip.split(".").reduce((summe, teil) => summe * 256 + Number(teil), 0);
}

function rollenFilterFuellen() {
  const auswahl = $("f-rolle");
  const aktuell = auswahl.value;
  const rollen = [...new Set(zustand.hosts.map((h) => h.rolle).filter(Boolean))].sort();
  auswahl.replaceChildren(el("option", { value: "", text: "Alle Gerätetypen" }), ...rollen.map((r) => el("option", { value: r, text: r })));
  auswahl.value = rollen.includes(aktuell) ? aktuell : "";
}

function filtern() {
  const suche = $("suche").value.trim().toLowerCase();
  const risiko = $("f-risiko").value;
  const rolle = $("f-rolle").value;
  for (const karte of $("host-liste").children) {
    karte.hidden = (suche && !karte.dataset.suche.includes(suche)) || (risiko && karte.dataset.risiko !== risiko) || (rolle && karte.dataset.rolle !== rolle);
  }
}

for (const id of ["suche", "f-risiko", "f-rolle"]) $(id).addEventListener("input", filtern);

function scanKopf(scan) {
  const kopf = $("scan-kopf");
  const datum = new Date(scan.gestartet).toLocaleString("de-DE");
  kopf.replaceChildren(
    el("div", { text: `Scan vom ${datum} · ${scan.profil} · Ziele: ${scan.ziele.join(", ") || "–"}${scan.vergleich_mit ? ` · verglichen mit ${scan.vergleich_mit}` : ""}` }),
    ...scan.hinweise.map((h) => el("div", { class: "hinweis", text: h })),
  );
  kopf.hidden = false;
}

async function scanOeffnen(scanId) {
  const scan = await api.scan_laden(scanId);
  zustand.scanId = scanId;
  zustand.hosts = scan.hosts;
  zustand.vergleichMit = scan.vergleich_mit;
  zustand.verschwunden = scan.verschwunden.length;
  scanKopf(scan);
  hostsAnzeigen();
  $("export-knopf").disabled = false;
  $("export-knopf").title = "";
  document.querySelectorAll("#verlauf-liste tr").forEach((tr) => tr.classList.toggle("aktiv", tr.dataset.id === scanId));
}

$("export-knopf").addEventListener("click", async () => {
  if (!zustand.scanId) return;
  const mitTraffic = Boolean(letzterTraffic) && confirm("Ergebnisse der Traffic-Analyse in den Bericht aufnehmen?");
  const antwort = await api.html_exportieren(zustand.scanId, mitTraffic);
  if (antwort.meldung) meldung(antwort.meldung, !antwort.ok);
});

// ---------- Verlauf ----------

async function verlaufLaden(liste) {
  const scans = liste || await api.scans_liste();
  $("verlauf-liste").replaceChildren(...scans.map((s) => {
    const zeile = el("tr", { "data-id": s.id },
      el("td", { text: new Date(s.gestartet).toLocaleString("de-DE") + (s.abgebrochen ? " (abgebrochen)" : "") }),
      el("td", { class: "mono", text: s.ziele.join(", ") || "–" }),
      el("td", { text: zahl(s.hosts) }),
      el("td", { text: s.profil }),
      el("td", {}, el("div", { class: "verlauf-aktionen" },
        el("button", { class: "klein-knopf", text: "Öffnen", onclick: () => { scanOeffnen(s.id); document.querySelector('[data-reiter="geraete"]').click(); } }),
        el("button", { class: "klein-knopf gefahr", text: "Löschen", onclick: async () => {
          if (!confirm(`Scan vom ${new Date(s.gestartet).toLocaleString("de-DE")} löschen?`)) return;
          verlaufLaden(await api.scan_loeschen(s.id));
        } }),
      )),
    );
    return zeile;
  }));
  if (!scans.length) $("verlauf-liste").append(el("tr", {}, el("td", { colspan: "5", class: "sub", text: "Noch keine Scans gespeichert." })));
  return scans;
}

$("import-knopf").addEventListener("click", async () => {
  const antwort = await api.xml_importieren();
  if (antwort.meldung) meldung(antwort.meldung, !antwort.ok);
  if (antwort.ok) verlaufLaden(antwort.scans);
});

// ---------- Traffic-Analyse ----------

let trafficGeladen = false;
let letzterTraffic = null;

async function trafficVorbereiten() {
  if (trafficGeladen) return;
  trafficGeladen = true;
  const info = await api.traffic_info();
  const auswahl = $("t-schnittstelle");
  auswahl.replaceChildren(...info.schnittstellen.map((s) => el("option", { value: s.name, text: `${s.beschreibung}${s.ip ? ` (${s.ip})` : ""}` })));
  $("t-live").disabled = !info.schnittstellen.length;
  $("t-pcap").disabled = !info.verfuegbar;
  let text = info.meldung;
  if (info.verfuegbar && !info.admin) text = (text ? text + " " : "") + "Für das Live-Mithören wird die App mit Administratorrechten benötigt.";
  $("t-meldung").textContent = text || "";
}

async function trafficStarten(aufruf) {
  const antwort = await aufruf();
  $("t-meldung").textContent = antwort.meldung || "";
  if (!antwort.ok) return;
  $("t-stopp").hidden = false;
  $("t-live").disabled = $("t-pcap").disabled = true;
  trafficAbfragen();
}

$("t-live").addEventListener("click", () => trafficStarten(() => api.traffic_live($("t-schnittstelle").value, Number($("t-sekunden").value) || 60)));
$("t-pcap").addEventListener("click", () => trafficStarten(() => api.traffic_pcap()));
$("t-stopp").addEventListener("click", () => api.traffic_abbrechen());

async function trafficAbfragen() {
  const status = await api.traffic_status();
  $("t-meldung").textContent = status.fehler ? `Fehler: ${status.fehler}` : `${status.meldung || ""} ${status.pakete ? `(${zahl(status.pakete)} Pakete)` : ""}`;
  if (status.laeuft) {
    trafficTimer = setTimeout(trafficAbfragen, 1000);
    return;
  }
  $("t-stopp").hidden = true;
  $("t-live").disabled = $("t-pcap").disabled = false;
  if (status.ergebnis) {
    letzterTraffic = status.ergebnis;
    trafficAnzeigen(status.ergebnis);
  }
}

function trafficAnzeigen(t) {
  const ziel = $("t-ergebnis");
  const teile = [
    el("div", { class: "kennzahlen" },
      el("div", { class: "kachel" }, el("span", { class: "kachel-wert", text: zahl(t.pakete) }), el("span", { class: "kachel-name", text: "Pakete" })),
      el("div", { class: "kachel" }, el("span", { class: "kachel-wert", text: `${t.dauer_sekunden} s` }), el("span", { class: "kachel-name", text: "Zeitraum" })),
      el("div", { class: "kachel" }, el("span", { class: "kachel-wert", text: zahl(t.hosts) }), el("span", { class: "kachel-name", text: "Adressen" })),
      el("div", { class: "kachel kritisch" }, el("span", { class: "kachel-wert", text: zahl(t.funde.length) }), el("span", { class: "kachel-name", text: "Auffälligkeiten" })),
    ),
    el("div", { class: "funde" }, t.funde.length ? t.funde.map((f) => el("div", { class: `fund risiko-${f.schwere}` },
      el("h4", {}, badge(f.schwere), f.titel), el("p", { text: f.beschreibung }), el("ul", {}, f.massnahmen.map((m) => el("li", { text: m })))))
      : el("div", { class: "karte", text: "Keine Auffälligkeiten im Mitschnitt." })),
  ];
  if (t.klartext.length) teile.push(el("div", { class: "karte" }, el("h2", { text: "Unverschlüsselte Verbindungen" }),
    tabelle(["Protokoll", "Client", "Server", "Pakete"], t.klartext.map((k) => [k.protokoll, k.client, k.server, zahl(k.pakete)]))));
  if (t.ungewoehnliche_ports.length) teile.push(el("div", { class: "karte" }, el("h2", { text: "Verbindungen zu ungewöhnlichen Ports" }),
    tabelle(["Client", "Ziel", "Port", "Versuche"], t.ungewoehnliche_ports.map((u) => [u.client, u.ziel + (u.extern ? " (extern)" : ""), String(u.port), zahl(u.versuche)]))));
  if (t.dns_fehler.length) teile.push(el("div", { class: "karte" }, el("h2", { text: "Häufigste fehlgeschlagene DNS-Namen" }),
    tabelle(["Name", "Fehler"], t.dns_fehler.map((d) => [d.name, zahl(d.anzahl)]))));
  ziel.replaceChildren(...teile);
}

// ---------- Start ----------

async function initialisieren() {
  const info = await api.start_info();
  $("version").textContent = `v${info.version}`;
  const e = info.einstellungen;
  themeSetzen(e.theme);
  $("ziele").value = e.ziele;
  $("ausnahmen").value = e.ausnahmen;
  $("profil").replaceChildren(...Object.entries(info.profile).map(([wert, name]) => el("option", { value: wert, text: name })));
  $("profil").value = e.profil;
  $("schonend").checked = e.schonend;
  $("cve").checked = e.cve;
  $("nvd-schluessel").value = e.nvd_schluessel;
  $("admin-status").hidden = info.admin;
  $("admin-status").className = "pille warn";
  $("admin-status").title = "Ohne Administratorrechte sind Betriebssystem-Erkennung und MAC-Adressen eingeschränkt.";
  $("datenordner").textContent = `Speicherort: ${info.datenordner}`;
  nmapAnzeigen(info.nmap);
  await eingabenPruefen();
  await verlaufLaden(info.scans);
  if (info.scans.length) scanOeffnen(info.scans[0].id);
}

themeSetzen("auto");
window.addEventListener("pywebviewready", () => {
  api = window.pywebview.api;
  initialisieren();
});
