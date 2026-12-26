// Kontaktschutz Fassung 2 (deutsches Recht) für Websites mit eigenem build.mjs und Caddy.
// Regel: ~/Software/CLAUDE.md „Webseiten: Kontaktdaten“, AUFTRAG.md in diesem Ordner. Löst caddy-node/kontakt.mjs ab.
//
// Die Werte (kontakt-werte.json, nur im Repo) stehen als Klartext NUR auf den Rechtsseiten (Impressum, Datenschutz,
// Widerruf, alle Sprachen). In Texten und Vorlagen stehen Platzhalter ⟦k:feld⟧; fuelleRecht() setzt auf Rechtsseiten
// die Werte ein, auf jeder anderen Seite ist ein übrig gebliebener Platzhalter ein Befund (Build bricht ab).
// Mails werden in <!--email_off--> gesetzt (Cloudflare darf sie nicht verschleiern: ohne JavaScript lesbar bleiben).
import fs from "node:fs";

const TOKEN = /⟦k:(\w+)⟧/g;
export const token = (feld) => `⟦k:${feld}⟧`;
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** Liest kontakt-werte.json (nur im Repo, nie ausgeliefert außer auf den Rechtsseiten). */
export function ladeWerte(pfad, pflicht = ["name", "co", "strasse", "ort", "mail"]) {
  const werte = JSON.parse(fs.readFileSync(pfad, "utf8"));
  for (const f of pflicht) if (typeof werte[f] !== "string" || werte[f].length < 4) throw new Error(`${pfad}: Feld ${f} fehlt`);
  for (const [f, w] of Object.entries(werte)) if (typeof w !== "string" || !/^\w+$/.test(f)) throw new Error(`${pfad}: Feld ${f} ungültig`);
  return werte;
}

/** Ersetzt jeden Wert im Klartext (längster zuerst) durch seinen Platzhalter. */
export function schuetze(text, werte) {
  let t = text;
  for (const [f, w] of Object.entries(werte).sort((a, b) => b[1].length - a[1].length)) if (w.length >= 4) t = t.split(w).join(token(f));
  return t;
}

/** schuetze() über jeden String eines geladenen JSON-Baums. */
export function schuetzeBaum(x, werte) {
  if (typeof x === "string") return schuetze(x, werte);
  if (Array.isArray(x)) return x.map((e) => schuetzeBaum(e, werte));
  if (x && typeof x === "object") return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, schuetzeBaum(v, werte)]));
  return x;
}

/**
 * Rechtsseite: Platzhalter durch die Werte ersetzen. Andere Seite: kein Platzhalter erlaubt (fehler(text) meldet es,
 * der Platzhalter bleibt dann stehen und bricht auch die Prüfung ab). Gibt das HTML zurück.
 */
export function fuelleRecht(html, werte, istRecht, fehler) {
  if (!html.includes("⟦k:")) return html;
  if (!istRecht) { fehler("Platzhalter für Kontaktdaten außerhalb der Rechtsseiten"); return html; }
  return html.replace(TOKEN, (_, f) => {
    if (!(f in werte)) { fehler(`Feld ${f} fehlt in kontakt-werte.json`); return ""; }
    const t = esc(werte[f]);
    return werte[f].includes("@") ? `<!--email_off-->${t}<!--/email_off-->` : t;
  });
}

// Dieselbe Liste wie $ks_automat in nginx-http.conf (leerer User-Agent separat, siehe caddyAutomat).
// Zwei bewusste Feinheiten:
// - „google-“ sperrt jeden Abrufer von Google mit diesem Vorsatz, nur nicht Google-CWS (deshalb die Form
//   google-(?:[^c]|c[^w]|cw[^s])): Das ist der Abrufer des Chrome Web Store für die Adressen, die im Store-Eintrag
//   hinterlegt sind, also auch die Datenschutzerklärung. Eine dort nicht abrufbare Datenschutzadresse nennt der
//   Store als Ablehnungsgrund.
// - Yandex und Baidu stehen nur mit den Kennungen ihrer Roboter in der Liste (yandex.com/bots, yandexbot,
//   baiduspider, baidu.com/search), nicht mit dem bloßen Namen: Die Such-Apps beider Anbieter tragen den Namen
//   im User-Agent, und davor sitzen Menschen.
export const BOT = String.raw`(?i)(\bbot\b|bot/|crawl|spider|slurp|scrap|headless|lighthouse|python|curl|wget|httpx|okhttp|axios|node-fetch|undici|go-http|java/|libwww|gptbot|chatgpt|oai-search|claude|anthropic|perplexity|google-extended|googleother|applebot|meta-external|facebookexternal|amazonbot|ccbot|cohere|bytespider|diffbot|petalbot|yandex.com/bots|yandexbot|baiduspider|baidu.com/search|semrush|ahrefs|archive|mistral|adsbot|mediapartners|inspectiontool|googlebot|google-(?:[^c]|c[^w]|cw[^s])|-google|googledocs|googlemessages|googleimageproxy|google.web.preview|google.favicon|pageburst|amzn-|slackbot|slack-imgproxy|yeti/|webindexer|microsoftpreview|bingvideopreview)`;

/** KI- und Archiv-Crawler für robots.txt (je Rechtsseite ein Disallow). */
export const KI_CRAWLER = ["GPTBot", "OAI-SearchBot", "ChatGPT-User", "ClaudeBot", "Claude-SearchBot", "Claude-User", "anthropic-ai",
  "PerplexityBot", "Perplexity-User", "Google-Extended", "Applebot-Extended", "meta-externalagent", "Amazonbot", "CCBot", "cohere-ai",
  "Bytespider", "MistralAI-User", "MistralAI-Index", "MistralAI-Training", "ia_archiver", "archive.org_bot"];

/** robots.txt-Teil: KI-/Archiv-Crawler dürfen alles außer den Rechtsseiten. Kein Disallow für `*`. */
export function robotsKI(pfade, zusatz = []) {
  return [...KI_CRAWLER, ...zusatz].map((b) => `User-agent: ${b}\n`).join("") + "Allow: /\n" + pfade.map((p) => `Disallow: ${p}\n`).join("");
}

/**
 * Caddy-Zeilen (für einen Site-Block, innerhalb von `route`): Rechtsseiten (pfad = Regex auf den Pfad, Go-Syntax,
 * ohne (?i)) liefern jedem Automaten 403, auch dem leeren User-Agent; dazu X-Robots-Tag. Bewusste Ausnahme in BOT:
 * Google-CWS (siehe Kommentar dort). Die beiden erzeugten Kommentarzeilen nennen sie nicht, damit bestehende Caddy-Dateien gleich bleiben.
 * `einzug` = Tabs der Zeilen. Muss VOR file_server/handle stehen.
 */
export function caddyAutomat(pfad, einzug = "\t\t") {
  const z = [
    "# Rechtsseiten (Impressum, Datenschutz, Widerruf): Menschen sehen die Angaben als Text, jeder Automat (Suchmaschinen, KI,",
    "# Archive, Werkzeuge, leerer User-Agent) bekommt 403. Liste = $ks_automat in vorlagen/kontaktschutz/nginx-http.conf.",
    `@recht path_regexp recht (?i)${pfad}`,
    'header @recht X-Robots-Tag "noindex, nofollow, noarchive, nosnippet"',
    "@recht_bot {",
    `\tpath_regexp recht_bot (?i)${pfad}`,
    "\theader_regexp User-Agent `" + BOT + "`",
    "}",
    "@recht_ohne_ua {",
    `\tpath_regexp recht_leer (?i)${pfad}`,
    "\texpression {http.request.header.User-Agent} == ''",
    "}",
    "respond @recht_bot 403",
    "respond @recht_ohne_ua 403",
  ];
  return z.map((l) => (l ? einzug + l : l)).join("\n");
}
