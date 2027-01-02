// HTML builders of the new pizzini.app: seal, chat demo, comparison table, page bodies. No dependencies.
// Everything here is static markup. The one small script (chat.js) only enhances it; without it every page is complete.
import crypto from "node:crypto";
import { CHATS } from "./chats.mjs";
import { COMPARE, SOURCES, UI, DEMO, PAGES, PATHS, GH, GHB, STAND, LAGE_SOURCES, TIMELINE, WHATIF } from "./text.mjs";

export const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

/** Escape, then turn [text](url) into links and `code` into <code>. */
export function inline(s) {
  return esc(s)
    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, t, u) => `<a href="${u}"${/^https?:/.test(u) ? ' rel="noopener"' : ""}>${t}</a>`)
    .replace(/`([^`]+)`/g, "<code>$1</code>");
}

// Deterministic "ciphertext": same length as the text, letters and digits that mean nothing. Seeded, so the build is stable.
export function scramble(text, seed) {
  const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ+/";
  let out = "", i = 0, block = 0;
  const bytes = crypto.createHash("sha256").update(seed).digest();
  let ctr = 0, pool = bytes;
  const next = () => {
    if (i >= pool.length) { pool = crypto.createHash("sha256").update(seed + ":" + ++ctr).digest(); i = 0; }
    return pool[i++];
  };
  while (out.length < text.length) { out += alphabet[next() % alphabet.length]; if (++block % 6 === 0 && out.length < text.length) out += " "; }
  return out.slice(0, text.length);
}

const hex = (seed, n) => crypto.createHash("sha256").update(seed).digest("hex").slice(0, n);

// ---- seal (the signature element) -------------------------------------------------------------------------------------
export function seal(cls = "") {
  return `<svg class="seal ${cls}" viewBox="0 0 100 100" aria-hidden="true" focusable="false">` +
    `<circle class="seal-ring" cx="50" cy="50" r="46"/>` +
    `<circle class="seal-ticks" cx="50" cy="50" r="39"/>` +
    `<circle class="seal-disc" cx="50" cy="50" r="30"/>` +
    `<path class="seal-glyph" d="M39 49v-6a11 11 0 0 1 22 0v6h2.5a2.5 2.5 0 0 1 2.5 2.5v14a2.5 2.5 0 0 1-2.5 2.5h-27A2.5 2.5 0 0 1 34 65.5v-14A2.5 2.5 0 0 1 36.5 49Zm6 0h10v-6a5 5 0 0 0-10 0Z"/>` +
    `</svg>`;
}
const rule = () => `<div class="rule" aria-hidden="true"><span></span>${seal("seal-s")}<span></span></div>`;

// Symbol of europe.social from its brand kit, inline (CSP: no style attributes).
const OWN_MARK = '<svg class="own__mark" viewBox="130 130 776 740" aria-hidden="true" focusable="false"><g class="own__ring" fill-rule="evenodd" transform="translate(30 0)"><path d="M803.3400040721,344.5610033318 A367.8,367.8 0 1 0 803.3400040721,655.4389966682 L734.8231353721,623.4890560806 A292.2,292.2 0 1 1 734.8231353721,376.5109439194 Z"/><path d="M688.5552561711,537.8000000000 A221.8,221.8 0 1 0 671.0190671647,593.7367304541 L602.5021984648,561.7867898665 A146.2,146.2 0 0 1 328.7711077718,537.8000000000 Z M328.7711077718,462.2000000000 A146.2,146.2 0 0 1 611.2288922282,462.2000000000 Z"/><path fill="#FFCC00" d="M800.00000,422.00000 L817.51209,475.89667 L874.18241,475.89667 L828.33516,509.20665 L845.84725,563.10333 L800.00000,529.79335 L754.15275,563.10333 L771.66484,509.20665 L725.81759,475.89667 L782.48791,475.89667 Z"/></g></svg>';

// ---- chat window --------------------------------------------------------------------------------------------------------
function phone(chat, lang, id, opts = {}) {
  const c = chat[lang], d = DEMO[lang];
  const msgs = c.msgs.map(([who, text, kind], i) => {
    if (kind === "att") {
      return `<li class="b ${who} att"><span class="file" aria-hidden="true"></span><span class="sr">${esc(d.attachment)}: </span>${esc(text)}</li>`;
    }
    return `<li class="b ${who}">${esc(text)}</li>`;
  }).join("");
  const initials = c.with.replace(/[^\p{L}]/gu, "").slice(0, 1).toUpperCase();
  return `<div class="phone${opts.hero ? " phone-hero" : ""}" role="group" aria-label="${esc(d.exampleNote.split(".")[0])}: ${esc(c.tab)}">
<div class="phone-top"><span class="avatar" aria-hidden="true">${esc(initials)}</span><span class="pn"><span class="pn-name">${esc(c.with)}</span><span class="pn-sub">${esc(c.role)}</span></span></div>
<ol class="msgs">${msgs}</ol>
<div class="phone-bottom"><span class="field">${esc(d.composer)}</span><span class="send" aria-hidden="true"></span></div>
<p class="e2e"><span class="lock" aria-hidden="true"></span>${esc(d.e2e)}</p>
</div>`;
}

function attacker(chat, lang, idx) {
  const d = DEMO[lang], c = chat[lang];
  const n = idx + 1;
  const numA = `+49 30 0000 ${String(100 + n * 2).padStart(4, "0")}`, numB = `+49 30 0000 ${String(101 + n * 2).padStart(4, "0")}`;
  const ipA = `203.0.113.${10 + n * 7}`, ipB = `198.51.100.${20 + n * 5}`;
  const first = c.msgs.find((m) => m[2] !== "att")[1];
  const rows = [
    [d.rowFrom, numA], [d.rowTo, numB], [d.rowIp, `${ipA}, ${ipB}`], [d.rowTime, chat.time],
    ...(c.group ? [[d.rowGroup, c.group.join(", ")]] : []),
  ].map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join("");
  const idA = `${hex("a" + chat.id, 4)}…${hex("a" + chat.id, 12).slice(8)}`, idB = `${hex("b" + chat.id, 4)}…${hex("b" + chat.id, 12).slice(8)}`;
  return `<div class="atk-grid">
<section class="atk-card atk-typical" aria-labelledby="atk-t-${chat.id}">
<h4 id="atk-t-${chat.id}">${esc(d.typical)}</h4>
<dl>${rows}<div><dt>${esc(d.rowId)}</dt><dd>${esc(d.typicalIds)}</dd></div><div><dt>${esc(d.rowNet)}</dt><dd>${esc(d.typicalIp)}</dd></div></dl>
<p class="rec-label">${esc(d.rowContent)}</p>
<p class="rec" data-plain="${esc(first)}" data-seed="t${chat.id}" data-mode="classic" data-first="${esc(scramble(first, "t" + chat.id))}"><code aria-hidden="true">${esc(scramble(first, "t" + chat.id))}</code><span class="sr">${esc(UI[lang].srSealed)}</span></p>
<p class="rec-note">${esc(d.typicalContent)}</p>
</section>
<section class="atk-card atk-pz" aria-labelledby="atk-p-${chat.id}">
<h4 id="atk-p-${chat.id}">${esc(d.pizzini)}</h4>
<dl><div><dt>${esc(d.rowFrom)}</dt><dd><code>${esc(idA)}</code></dd></div><div><dt>${esc(d.rowTo)}</dt><dd><code>${esc(idB)}</code></dd></div>
<div><dt>${esc(d.rowId)}</dt><dd>${esc(d.pzId)}</dd></div><div><dt>${esc(d.rowNet)}</dt><dd>${esc(d.pzNet)}</dd></div><div><dt>${esc(d.rowWho)}</dt><dd>${esc(d.pzWho)}</dd></div></dl>
<p class="rec-label">${esc(d.rowContent)}</p>
<p class="rec" data-plain="${esc(first)}" data-seed="p${chat.id}" data-mode="pizzini"><code aria-hidden="true">${esc(scramble(first, "p" + chat.id))}</code><span class="sr">${esc(UI[lang].srSealed)}</span></p>
<p class="rec-note">${esc(d.pzContent)}</p>
</section>
</div>`;
}

export function chatDemo(lang) {
  const d = DEMO[lang];
  const panels = CHATS.map((chat, i) => {
    const c = chat[lang];
    return `<article class="panel" id="chat-${chat.id}" data-tab="${esc(c.tab)}">
<h3 class="panel-h">${esc(c.tab)}</h3>
<div class="panel-grid">
${phone(chat, lang, chat.id)}
<div class="side">
<p class="cap">${inline(c.caption)}</p>
<div class="atk-wrap">
<input type="checkbox" id="atk-${chat.id}" class="atk-toggle">
<label for="atk-${chat.id}" class="switch"><span class="knob" aria-hidden="true"></span>${esc(d.toggle)}</label>
<div class="atk">
<h4 class="atk-title">${esc(d.attackerTitle)}</h4>
${attacker(chat, lang, i)}
<div class="yr js-only"><label for="yr-${chat.id}">${esc(d.year)}: <output class="yr-out" for="yr-${chat.id}">2026</output></label>
<input type="range" id="yr-${chat.id}" class="yr-in" min="2026" max="2040" step="1" value="2026">
<p class="yr-note">${esc(d.assume)} <em>${esc(d.illustration)}.</em></p></div>
</div>
</div>
</div>
</div>
</article>`;
  }).join("\n");
  return `<div class="demo" data-demo data-tabs-aria="${esc(d.tabsAria)}" data-yes="${esc(d.readable)}" data-no="${esc(d.stillSealed)}" data-break="2028">
<p class="demo-note">${esc(d.exampleNote)}</p>
${panels}
</div>`;
}

// ---- comparison table ----------------------------------------------------------------------------------------------------
export function compareTable(lang, base) {
  const head = COMPARE.cols.map((c, i) => `<th scope="col"${i === 0 ? ' class="pz"' : ""}>${esc(c)}</th>`).join("");
  const rows = COMPARE.rows.map((r) => {
    const cells = r.cells.map(([cell, refs], i) => {
      const cls = [i === 0 ? "pz" : "", cell.nf ? "nf" : "", cell.nc ? "nc" : ""].filter(Boolean).join(" ");
      const sup = refs.length ? `<sup class="ref">${refs.map((n) => `<a href="${base}#src-${n}" aria-label="${esc(lang === "de" ? "Quelle" : "Source")} ${n}">${n}</a>`).join(" ")}</sup>` : "";
      return `<td${cls ? ` class="${cls}"` : ""}>${esc(cell[lang])}${sup}</td>`;
    }).join("");
    return `<tr><th scope="row">${esc(r[lang])}</th>${cells}</tr>`;
  }).join("\n");
  return `<div class="tablewrap" role="region" tabindex="0" aria-label="${esc(lang === "de" ? "Vergleichstabelle" : "Comparison table")}">
<table class="cmp"><caption class="sr">${esc(PAGES[lang].compare.tableCaption)}</caption>
<thead><tr><th scope="col"><span class="sr">${esc(lang === "de" ? "Merkmal" : "Feature")}</span></th>${head}</tr></thead>
<tbody>
${rows}
</tbody></table></div>`;
}

// ---- small blocks ---------------------------------------------------------------------------------------------------------
const list = (arr) => `<ul>${arr.map((x) => `<li>${inline(x)}</li>`).join("")}</ul>`;
const paras = (arr) => arr.map((p) => `<p>${inline(p)}</p>`).join("\n");
const sec = (id, h, inner, cls = "") => `<section class="sec ${cls}"${id ? ` id="${id}"` : ""}>\n<h2>${esc(h)}</h2>\n${inner}</section>\n`;

function logInfo(log, lang, t) {
  if (!log) return "";
  return `<div class="logbox"><p class="logbox-h">${esc(t.logLabel)}</p>
<dl><div><dt>${esc(t.logSigned)}</dt><dd>${esc(log.signedAt)}</dd></div><div><dt>${esc(t.logBuild)}</dt><dd><code>${esc(log.git)}</code></dd></div>
<div><dt>${esc(t.logHash)}</dt><dd><code class="hash">${esc(log.sha)}</code></dd></div><div><dt>${esc(lang === "de" ? "Einträge im Log" : "Entries in the log")}</dt><dd>${log.count}</dd></div></dl>
${log.verified ? `<p class="logbox-v">${esc(t.logVerified)}</p>` : ""}</div>`;
}


// ---- December 2026: timeline, layer table, limits ---------------------------------------------------------------------------
function timeline(lang) {
  const lage = PATHS.lage[lang];
  return `<ol class="timeline">${TIMELINE.map((e, i) => {
    const t = e[lang];
    const refs = e.refs.map((n) => `<a href="${lage}#s-${n}" aria-label="${esc(lang === "de" ? "Quelle" : "Source")} ${n}">${n}</a>`).join(" ");
    return `<li${i === TIMELINE.length - 1 ? ' class="last"' : ""}><span class="when">${esc(t.when)}</span><h3>${esc(t.h)}</h3><p>${esc(t.t)} <sup class="ref">${refs}</sup></p></li>`;
  }).join("")}</ol>`;
}
function whatifBlock(lang, label) {
  const w = WHATIF[lang];
  return `<div class="tablewrap" role="region" tabindex="0" aria-label="${esc(label)}"><table class="plain"><thead><tr>${w.cols.map((c) => `<th scope="col">${esc(c)}</th>`).join("")}</tr></thead><tbody>
${w.rows.map(([a, b, c, d]) => `<tr><th scope="row">${esc(a)}</th><td>${inline(b)}</td><td>${inline(c)}</td><td>${inline(d)}</td></tr>`).join("\n")}
</tbody></table></div>
<h3 class="sub-h">${esc(w.limitsH)}</h3>
${list(w.limits)}
<p class="note">${inline(w.note)}</p>`;
}

// ---- pages ----------------------------------------------------------------------------------------------------------------
export function homeBody(lang, ctx) {
  const p = PAGES[lang].home, d = DEMO[lang], u = UI[lang];
  const bizPath = PATHS.business[lang], secPath = PATHS.security[lang], cmpPath = PATHS.compare[lang];
  const hero = `<section class="hero" aria-labelledby="h1">
<div class="hero-text">
<p class="eyebrow">${esc(p.status)}</p>
<h1 id="h1">${esc(p.h1)}</h1>
<p class="lead">${esc(p.lead)}</p>
<p class="tagline">${esc(p.tagline)}</p>
<p class="cta"><a class="btn btn-main" href="#business">${esc(p.ctaBusiness)}</a> <a class="btn" href="${secPath}">${esc(p.ctaHow)}</a></p>
</div>
<div class="hero-visual">
${phone(CHATS[0], lang, "hero", { hero: true })}
<div class="wire" aria-hidden="true"><span class="wire-l">${esc(lang === "de" ? "Auf der Leitung" : "On the wire")}</span><code class="wire-t" data-plain="${esc(CHATS[0][lang].msgs[0][1])}">${esc(scramble(CHATS[0][lang].msgs[0][1], "wire0"))}</code></div>
<p class="hero-note">${esc(d.exampleNote)}</p>
</div>
</section>`;

  const problem = sec("problem", p.problem.h, `<p class="sec-intro">${esc(p.problem.intro)}</p>
${timeline(lang)}
<p class="srcs">${inline(p.problem.srcs)}</p>`);

  const whatif = sec("whatif", p.whatif.h, `<p class="sec-intro">${esc(WHATIF[lang].intro)}</p>
${whatifBlock(lang, p.whatif.h)}
<p class="more"><a href="${PATHS.lage[lang]}">${esc(p.whatif.more)}</a></p>`);

  const chats = sec("chats", p.chats.h, `<p class="sec-intro">${esc(p.chats.intro)}</p>\n${chatDemo(lang)}`, "sec-chats");

  const layers = sec("layers", p.layers.h, `<p class="sec-intro">${esc(p.layers.intro)}</p>
<div class="cards3">${p.layers.items.map(([h, t, more], i) => `<article class="card layer"><span class="num" aria-hidden="true">${i + 1}</span><h3>${esc(h)}</h3><p>${esc(t)}</p><p class="more"><a href="${secPath}#${["content", "identity", "relay"][i]}">${esc(more)}</a></p></article>`).join("")}</div>`);

  const cmp = sec("compare", p.compare.h, `<p class="sec-intro">${esc(p.compare.intro)}</p>
${compareTable(lang, cmpPath)}
<p class="srcs">${esc(STAND[lang])}. <a href="${cmpPath}#sources">${esc(p.compare.more)}</a>.</p>`);

  const biz = sec("business", p.business.h, `<p class="sec-intro">${esc(p.business.intro)}</p>
<div class="cards3">${p.business.points.map(([h, t]) => `<article class="card"><h3>${esc(h)}</h3><p>${esc(t)}</p></article>`).join("")}</div>
<p class="cta"><a class="btn btn-main" href="${bizPath}">${esc(p.business.cta)}</a></p>`, "sec-biz");

  const cant = sec("cannot", p.cant.h, `<p class="sec-intro">${esc(p.cant.intro)}</p>
<div class="cards3 cards-honest">${p.cant.items.map(([h, t]) => `<article class="card honest"><h3>${esc(h)}</h3><p>${inline(t)}</p></article>`).join("")}</div>
<p class="more"><a href="${secPath}#limits">${esc(p.cant.more)}</a></p>`);

  const links = [`${GH}`, `${GHB}/docs/VERIFYING.md`, `${GH}/blob/main/transparency-log.ndjson`, `${GHB}/SECURITY.md`];
  const verify = sec("verify", p.verify.h, `<div class="cards4">${p.verify.items.map(([h, t, more], i) => `<article class="card"><h3>${esc(h)}</h3><p>${esc(t)}</p><p class="more"><a href="${links[i]}" rel="noopener">${esc(more)}</a></p></article>`).join("")}</div>
${logInfo(ctx.log, lang, p.verify)}`);

  const faq = sec("faq", p.faq.h, `<div class="faq">${p.faq.items.map(([q, a]) => `<details><summary>${esc(q)}</summary><p>${inline(a)}</p></details>`).join("\n")}</div>`);

  // Notice for our own network europe.social (same company), start page only, after the questions. A plain link, nothing loads
  // from there. It is about public posts only.
  const own = `<aside class="own" aria-label="${esc(p.ownAd.label)}: europe.social">${OWN_MARK}
<div><p class="own-label">${esc(p.ownAd.label)}</p><h2>${esc(p.ownAd.h)}</h2><p>${esc(p.ownAd.text)}</p></div>
<a class="btn" href="https://europe.social/${lang}" rel="noopener">${esc(p.ownAd.link)}</a></aside>`;

  return [hero, problem, whatif, rule(), chats, rule(), layers, cmp, biz, cant, verify, faq, own].join("\n");
}

export function businessBody(lang) {
  const p = PAGES[lang].business;
  const intro = `<p class="lead">${esc(p.lead)}</p>`;
  const pilot = sec("pilot", p.pilotH, `${paras(p.pilot)}
<div class="callout"><h3>${esc(p.howH)}</h3>${`<ol>${p.how.map((x) => `<li>${inline(x)}</li>`).join("")}</ol>`}<p class="note">${esc(p.howNote)}</p></div>`);
  const why = sec("fit", p.whyH, `<p class="sec-intro">${esc(p.whyIntro)}</p>
<div class="tablewrap" role="region" tabindex="0" aria-label="${esc(p.whyH)}"><table class="plain"><thead><tr><th scope="col">${esc(p.colSector)}</th><th scope="col">${esc(p.colFear)}</th><th scope="col">${esc(p.colLaw)}</th></tr></thead><tbody>
${p.rows.map(([a, b, c]) => `<tr><th scope="row">${esc(a)}</th><td>${esc(b)}</td><td>${esc(c)}</td></tr>`).join("\n")}
</tbody></table></div>
<p class="note">${esc(p.tradeNote)}</p>`);
  const have = sec("have", p.haveH, list(p.have));
  const miss = sec("missing", p.missH, `<p class="sec-intro">${esc(p.missIntro)}</p>
<div class="cards3 cards-honest">${p.miss.map(([h, t]) => `<article class="card honest"><h3>${esc(h)}</h3><p>${inline(t)}</p></article>`).join("")}</div>`);
  const cta = sec("start", p.ctaH, `<p>${inline(p.cta)}</p>`);
  return [intro, pilot, have, miss, why, cta].join("\n");
}

export function securityBody(lang) {
  const p = PAGES[lang].security;
  const body = [
    `<p class="lead">${inline(p.lead)}</p>`,
    sec("status", p.statusH, `<ul class="status">${p.status.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>`),
    sec("attackers", p.attackersH, `<dl class="defs">${p.attackers.map(([a, b]) => `<div><dt>${esc(a)}</dt><dd>${esc(b)}</dd></div>`).join("")}</dl>`),
    sec("layers", p.layersH, `<div class="tablewrap" role="region" tabindex="0" aria-label="${esc(p.layersH)}"><table class="plain"><thead><tr>${p.layersCols.map((c) => `<th scope="col">${esc(c)}</th>`).join("")}</tr></thead><tbody>
${p.layers.map(([a, b, c]) => `<tr><th scope="row">${esc(a)}</th><td>${esc(b)}</td><td>${esc(c)}</td></tr>`).join("\n")}
</tbody></table></div>`),
    sec("whatif", PAGES[lang].home.whatif.h, `<p class="sec-intro">${esc(WHATIF[lang].intro)}</p>\n${whatifBlock(lang, PAGES[lang].home.whatif.h)}`),
    sec("content", p.contentH, paras(p.content)),
    sec("identity", p.identityH, paras(p.identity)),
    sec("relay", p.relayH, paras(p.relay)),
    sec("device", p.deviceH, paras(p.device)),
    sec("releases", p.releasesH, paras(p.releases)),
    sec("limits", p.limitsH, list(p.limits)),
    sec("check", p.checkH, list(p.check)),
  ];
  return body.join("\n");
}

export function journalistsBody(lang) {
  const p = PAGES[lang].journalists;
  return [
    `<p class="lead">${esc(p.lead)}</p>`,
    sec("does", p.whatH, list(p.what)),
    sec("doesnt", p.notH, list(p.not), "sec-honest"),
    sec("securedrop", p.workflowH, `<ol>${p.workflow.map((x) => `<li>${inline(x)}</li>`).join("")}</ol>`),
    sec("law", p.lawH, `<p>${esc(p.law)}</p>`),
  ].join("\n");
}

export function compareBody(lang) {
  const p = PAGES[lang].compare;
  const base = PATHS.compare[lang];
  const used = new Set();
  for (const r of COMPARE.rows) for (const [, refs] of r.cells) refs.forEach((n) => used.add(n));
  const src = [...SOURCES].sort((a, b) => a[0] - b[0]).map(([n, title, url, what]) => `<li id="src-${n}" value="${n}"><a href="${url}" rel="noopener">${esc(title)}</a> <span class="meta">${esc(lang === "de" ? "gelesen am 09.12.2026" : "read on 2026-12-09")}</span><br>${esc(what[lang])}</li>`).join("\n");
  return [
    `<p class="lead">${esc(p.lead)}</p>`,
    `<p class="stand">${esc(p.stand)}</p>`,
    sec("how", p.howH, list(p.how)),
    `<section class="sec" id="table"><h2>${esc(lang === "de" ? "Die Tabelle" : "The table")}</h2>\n${compareTable(lang, base)}</section>`,
    sec("behind", p.honestH, list(p.honest), "sec-honest"),
    sec("not", p.notH, `<p>${esc(p.notText)}</p>`),
    sec("sources", p.sourcesH, `<p>${esc(p.sourcesNote)}</p>\n<ol class="sources">${src}</ol>`),
  ].join("\n");
}

export function lageBody(lang) {
  const p = PAGES[lang].lage;
  const src = [...LAGE_SOURCES].sort((a, b) => a[0] - b[0]).map(([n, title, url, date, what]) => `<li id="s-${n}" value="${n}"><a href="${url}" rel="noopener">${esc(title)}</a> <span class="meta">${esc(date ? (lang === "de" ? `veröffentlicht ${date.split("-").reverse().join(".")}, ` : `published ${date}, `) : "")}${esc(lang === "de" ? "gelesen am 09.12.2026" : "read on 2026-12-09")}</span><br>${esc(what[lang])}</li>`).join("\n");
  return [
    `<p class="lead">${esc(p.lead)}</p>`,
    `<p class="stand">${esc(STAND[lang])}</p>`,
    sec("status", p.statusH, list(p.status)),
    sec("timeline", p.timeH, `<p class="sec-intro">${esc(p.timeNote)}</p>\n${timeline(lang)}`),
    sec("whatif", PAGES[lang].home.whatif.h, `<p class="sec-intro">${esc(WHATIF[lang].intro)}</p>\n${whatifBlock(lang, PAGES[lang].home.whatif.h)}`),
    sec("means", p.meansH, list(p.means)),
    `<p class="note">${inline(p.related)}</p>`,
    sec("sources", p.sourcesH, `<p>${esc(p.sourcesNote)}</p>\n<ol class="sources">${src}</ol>`),
  ].join("\n");
}
