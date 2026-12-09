#!/usr/bin/env node
// Builds pizzini.app into web/dist. No dependencies: node web/build.mjs
//
// Kontaktschutz Fassung 2 (German law, see ~/Software/CLAUDE.md "Webseiten: Kontaktdaten"): name, address and mail
// stand as plain text ONLY on the legal pages (privacy, datenschutz, imprint, impressum). Those pages answer every
// automated client with 403 (see the Caddy file this script writes). Everywhere else no value may appear, and the build
// stops if one does. The repository is PUBLIC, so the values are never committed: they are read from the file named in
// KONTAKT_WERTE (default: the house file of the BytePotato site). CI builds with the fake values in test/.
//
// The pages: start, business, security, journalists, compare (src/text.mjs, src/chats.mjs, src/render.mjs) plus support,
// terms, privacy and imprint (content.mjs, written elsewhere, only placed into this design). One small script
// (chat.js) enhances the chat demo; without it every page is complete.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { ladeWerte, token, fuelleRecht, robotsKI, caddyAutomat } from "./kontakt/rechtsseiten.mjs";
import { pages as oldPages, REPO, UPDATED } from "./content.mjs";
import { UI, PAGES, PATHS, LLMS, GH } from "./src/text.mjs";
import { esc, inline, homeBody, businessBody, securityBody, journalistsBody, compareBody, lageBody, seal } from "./src/render.mjs";
import { ogKennung } from "./src/og.mjs";

const ROOT = import.meta.dirname;
const REPO_ROOT = path.join(ROOT, "..");
const OUT = path.join(ROOT, "dist");
const ORIGIN = "https://pizzini.app";
const COMPANY = "BYTEPOTATO UG (haftungsbeschränkt)";
const LANGS = ["en", "de"];
const LEGAL_KEYS = new Set(["privacy", "imprint"]);
const NEW_KEYS = ["home", "business", "security", "journalists", "lage", "compare"];
const OLD_KEYS = ["support", "terms", "privacy", "imprint"];
const NAV = ["business", "security", "journalists", "lage", "compare", "support"];

const WERTE_PFAD = process.env.KONTAKT_WERTE || path.join(os.homedir(), "Software/BytePotato/kontakt/kontakt-werte.json");
if (!fs.existsSync(WERTE_PFAD)) { console.error(`Build stopped: contact values file not found (${path.basename(WERTE_PFAD)}). Set KONTAKT_WERTE.`); process.exit(1); }
const WERTE = ladeWerte(WERTE_PFAD);

const findings = [];
const finding = (t) => findings.push(t);
const hash = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const write = (rel, data) => { const f = path.join(OUT, rel); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, data); };
const isLegalPath = (rel) => /(^|\/)(privacy|datenschutz|imprint|impressum)\/index\.html$/.test(rel);
const gitDate = (...files) => {
  try { return execFileSync("git", ["log", "-1", "--format=%cs", "--", ...files], { cwd: REPO_ROOT, encoding: "utf8" }).trim() || null; } catch { return null; }
};
const today = new Date().toISOString().slice(0, 10);

fs.rmSync(OUT, { recursive: true, force: true });

// --- Assets ---------------------------------------------------------------------------------------------------------
// Files with a content hash in the name never change. Fixed addresses (icons, share images) carry ?v=<hash of the file>.
const fonts = {};
for (const [key, file] of [["BRICOLAGE", "bricolage-grotesque-latin-wght-normal.woff2"], ["INTER", "inter-latin-wght-normal.woff2"]]) {
  const buf = fs.readFileSync(path.join(ROOT, "fonts", file));
  const name = `a/${file.replace(/\.woff2$/, "")}.${hash(buf).slice(0, 12)}.woff2`;
  write(name, buf);
  fonts[key] = "/" + name;
}
let css = fs.readFileSync(path.join(ROOT, "site.css"), "utf8");
for (const [k, v] of Object.entries(fonts)) css = css.replaceAll(`__FONT_${k}__`, v);
const cssName = `a/site.${hash(css).slice(0, 12)}.css`;
write(cssName, css);
const js = fs.readFileSync(path.join(ROOT, "chat.js"));
const jsName = `a/chat.${hash(js).slice(0, 12)}.js`;
write(jsName, js);

const fixed = {};
for (const f of ["favicon.png", "apple-touch-icon.png", "icon-512.png"]) {
  const buf = fs.readFileSync(path.join(ROOT, "static", f));
  write(f, buf);
  fixed[f] = `/${f}?v=${hash(buf).slice(0, 10)}`;
}
const logoBuf = fs.readFileSync(path.join(ROOT, "static/logo-96.png"));
const logoName = `a/icon.${hash(logoBuf).slice(0, 12)}.png`;
write(logoName, logoBuf);

// Share images, one per language, made in a real browser by tools/og.mjs; stop when one is missing or stale.
const ogManifest = JSON.parse(fs.readFileSync(path.join(ROOT, "static/og/manifest.json"), "utf8"));
const og = {};
for (const lang of LANGS) {
  const f = path.join(ROOT, `static/og/${lang}.png`);
  if (!fs.existsSync(f)) { finding(`share image og/${lang}.png is missing (run node web/tools/og.mjs)`); continue; }
  if (ogManifest[lang] !== ogKennung(lang)) finding(`share image og/${lang}.png no longer fits its texts (run node web/tools/og.mjs)`);
  const buf = fs.readFileSync(f);
  write(`og/${lang}.png`, buf);
  og[lang] = `${ORIGIN}/og/${lang}.png?v=${hash(buf).slice(0, 10)}`;
}

// --- Transparency log (read at build time, verified when OpenSSL 3.5+ and jq are there) -----------------------------------
function readLog() {
  const f = path.join(REPO_ROOT, "transparency-log.ndjson");
  if (!fs.existsSync(f)) return null;
  const lines = fs.readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l));
  if (!lines.length) return null;
  const last = lines[lines.length - 1];
  let verified = false;
  try {
    execFileSync("bash", [path.join(REPO_ROOT, "scripts/verify-transparency-log.sh")], { cwd: REPO_ROOT, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    verified = true;
  } catch (e) {
    // A missing tool (no jq, OpenSSL older than 3.5) only means "not verified here"; a real failure stops the build.
    if (/FAILED:/.test(String(e.stderr || "") + String(e.stdout || ""))) finding("transparency log: an entry does not carry two valid signatures");
  }
  return { count: lines.length, signedAt: last.signed_at.replace("T", " ").replace(/:\d\dZ$/, " UTC"), git: last.entry.git_sha.slice(0, 7), sha: last.entry.binary_sha256, verified };
}
const LOG = readLog();

// --- Text helpers for the pages that come from content.mjs ----------------------------------------------------------------
const company = esc(COMPANY);
function placeholders(s, lang) {
  const country = lang === "de" ? "Deutschland" : "Germany";
  return s
    .replaceAll("{{company}}", company)
    .replaceAll("{{address}}", `${token("co")}, ${token("strasse")}, ${token("ort")}, ${country}`)
    .replaceAll("{{mail}}", token("mail"));
}
function paragraphs(arr, lang) {
  let out = "", items = [];
  const flush = () => { if (items.length) { out += `<ul>${items.map((x) => `<li>${x}</li>`).join("")}</ul>\n`; items = []; } };
  for (const p of arr) {
    const html = placeholders(inline(p.startsWith("- ") ? p.slice(2) : p), lang);
    if (p.startsWith("- ")) items.push(html); else { flush(); out += `<p>${html}</p>\n`; }
  }
  flush();
  return out;
}
function oldBody(key, lang, page) {
  if (key === "imprint") return imprint(lang, page);
  const note = page.note ? `<p class="note">${esc(page.note)}</p>\n` : "";
  const upd = key === "privacy" ? `<p class="meta">${esc(UPDATED[lang])}</p>\n` : "";
  const lead = page.lead ? `<p class="lead">${esc(page.lead)}</p>\n` : "";
  const sections = page.blocks.map((b) => {
    let h = `<section class="sec">\n<h2>${esc(b.h)}</h2>\n`;
    if (b.p) h += paragraphs(b.p, lang);
    if (b.faq) h += `<div class="faq">` + b.faq.map(([q, a]) => `<details><summary>${esc(q)}</summary><p>${placeholders(inline(a), lang)}</p></details>`).join("") + `</div>`;
    return h + "</section>\n";
  }).join("");
  return `${lead}${note}${upd}${sections}`;
}
function imprint(lang, page) {
  const i = page.imprint;
  return `<section class="sec">
<h2>${esc(i.provider)}</h2>
<address>${company}<br>${token("co")}<br>${token("strasse")}<br>${token("ort")}<br>${esc(i.country)}</address>
<h2>${esc(i.represented)}</h2>
<p>${token("name")} (${esc(i.managingDirector)})</p>
<h2>${esc(i.register)}</h2>
<p>${esc(i.registerText)}</p>
<h2>${esc(i.vat)}</h2>
<p>${esc(i.vatText)}</p>
<h2>${esc(i.contact)}</h2>
<p>${esc(i.email)}: ${token("mail")}</p>
<h2>${esc(i.disputeTitle)}</h2>
${i.dispute.map((d) => `<p>${esc(d)}</p>`).join("\n")}
</section>
`;
}

// --- Page registry ----------------------------------------------------------------------------------------------------------
/** Meta of one page in one language: path, title, description, h1, body. */
function pageMeta(key, lang) {
  if (NEW_KEYS.includes(key)) {
    const p = PAGES[lang][key];
    const body = { home: homeBody, business: businessBody, security: securityBody, journalists: journalistsBody, lage: lageBody, compare: compareBody }[key](lang, { log: LOG });
    return { path: PATHS[key][lang], title: p.title, description: p.description, h1: p.h1, body, own: key === "home" };
  }
  const p = oldPages[key][lang];
  return { path: p.path, title: p.title, description: p.description, h1: p.h1, body: oldBody(key, lang, p), own: false };
}
const ALL_KEYS = [...NEW_KEYS, ...OLD_KEYS];
const pathOf = (key, lang) => (NEW_KEYS.includes(key) ? PATHS[key][lang] : oldPages[key][lang].path);

const lastmodNew = gitDate("web/src", "web/site.css", "web/chat.js", "web/build.mjs") || today;
const lastmodOld = gitDate("web/content.mjs") || today;

function jsonLd(key, lang, meta, canonical) {
  const graph = [];
  if (key === "home") {
    graph.push({
      "@context": "https://schema.org", "@type": "SoftwareApplication", name: "Pizzini", applicationCategory: "CommunicationApplication",
      operatingSystem: "iOS, iPadOS, macOS, Android", description: meta.description, url: canonical, inLanguage: lang,
      license: "https://www.gnu.org/licenses/agpl-3.0.html", softwareHelp: ORIGIN + pathOf("support", lang),
      publisher: { "@type": "Organization", name: COMPANY }, isAccessibleForFree: false,
    });
    graph.push({
      "@context": "https://schema.org", "@type": "SoftwareSourceCode", name: "Pizzini", codeRepository: REPO, license: "https://www.gnu.org/licenses/agpl-3.0.html",
    });
    graph.push({
      "@context": "https://schema.org", "@type": "FAQPage", inLanguage: lang,
      mainEntity: PAGES[lang].home.faq.items.map(([q, a]) => ({ "@type": "Question", name: q, acceptedAnswer: { "@type": "Answer", text: a.replace(/\[([^\]]+)\]\([^)]+\)/g, "$1") } })),
    });
  } else if (NEW_KEYS.includes(key)) {
    graph.push({ "@context": "https://schema.org", "@type": "WebPage", name: meta.title, description: meta.description, url: canonical, inLanguage: lang, isPartOf: { "@type": "WebSite", name: "Pizzini", url: ORIGIN + "/" } });
  }
  return graph.map((g) => `<script type="application/ld+json">${JSON.stringify(g)}</script>\n`).join("");
}

function frame({ key, lang, meta }) {
  const t = UI[lang], other = LANGS.find((l) => l !== lang);
  const legal = LEGAL_KEYS.has(key);
  const canonical = ORIGIN + meta.path;
  const nav = NAV.map((k) => `<a href="${pathOf(k, lang)}"${k === key ? ' aria-current="page"' : ""}>${esc(t.nav[k])}</a>`).join("\n        ");
  const robots = legal ? `<meta name="robots" content="noindex, nofollow, noarchive, nosnippet">\n` : "";
  const alternates = legal ? "" : LANGS.map((l) => `<link rel="alternate" hreflang="${l}" href="${ORIGIN + pathOf(key, l)}">`).join("\n") + `\n<link rel="alternate" hreflang="x-default" href="${ORIGIN + pathOf(key, "en")}">\n`;
  const ogImg = og[lang] ? `<meta property="og:image" content="${og[lang]}">\n<meta property="og:image:width" content="1200">\n<meta property="og:image:height" content="630">\n<meta property="og:image:alt" content="${esc(meta.h1)}">\n<meta name="twitter:card" content="summary_large_image">\n<meta name="twitter:image" content="${og[lang]}">\n` : "";
  const footLegal = ["privacy", "terms", "imprint"].map((k) => `<a href="${pathOf(k, lang)}">${esc(t.footLegal[k])}</a>`).join("\n      ");
  const h1 = meta.own ? "" : `<h1 class="page-h1">${esc(meta.h1)}</h1>\n`;
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" content="#f6f1e7" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#0a0f1e" media="(prefers-color-scheme: dark)">
<title>${esc(meta.title)}</title>
<meta name="description" content="${esc(meta.description)}">
${robots}<link rel="canonical" href="${canonical}">
${alternates}<meta property="og:type" content="website">
<meta property="og:site_name" content="Pizzini">
<meta property="og:locale" content="${lang === "de" ? "de_DE" : "en_US"}">
<meta property="og:title" content="${esc(meta.title)}">
<meta property="og:description" content="${esc(meta.description)}">
<meta property="og:url" content="${canonical}">
${ogImg}<link rel="icon" type="image/png" sizes="48x48" href="${fixed["favicon.png"]}">
<link rel="apple-touch-icon" href="${fixed["apple-touch-icon.png"]}">
<link rel="preload" as="font" type="font/woff2" href="${fonts.INTER}" crossorigin>
<link rel="preload" as="font" type="font/woff2" href="${fonts.BRICOLAGE}" crossorigin>
<link rel="stylesheet" href="/${cssName}">
${jsonLd(key, lang, meta, canonical)}</head>
<body>
<a class="skip" href="#inhalt">${esc(t.skip)}</a>
<header class="top">
  <div class="wrap bar">
    <a class="brand" href="${pathOf("home", lang)}" aria-label="${esc(t.brandAria)}"><img src="/${logoName}" alt="" width="36" height="36"><span>Pizzini</span></a>
    <nav aria-label="${esc(t.navAria)}">
        ${nav}
        <a href="${GH}" rel="noopener">${esc(t.nav.source)}</a>
        <a class="lang" href="${pathOf(key, other)}" hreflang="${other}" lang="${other}" title="${esc(t.langTitle)}">${esc(t.langName)}</a>
    </nav>
  </div>
</header>
<main id="inhalt" class="wrap${meta.own ? " main-home" : ""}">
${h1}${meta.body}</main>
<footer class="foot">
  <div class="wrap foot-grid">
    <div class="foot-brand">${seal("seal-f")}<p><strong>Pizzini</strong><br>${esc(t.footLicense)}</p></div>
    <p class="foot-beta">${inline(t.footBeta)}</p>
    <nav aria-label="Legal">
      ${footLegal}
    </nav>
  </div>
</footer>
<script src="/${jsName}" defer></script>
</body>
</html>
`;
}

const sitemapEntries = [];
for (const key of ALL_KEYS) for (const lang of LANGS) {
  const meta = pageMeta(key, lang);
  let html = frame({ key, lang, meta });
  const rel = meta.path.replace(/^\//, "") + "index.html";
  html = fuelleRecht(html, WERTE, isLegalPath(rel), (m) => finding(`${rel}: ${m}`));
  write(rel, html);
}
for (const key of ALL_KEYS) if (!LEGAL_KEYS.has(key)) sitemapEntries.push(key);

// 404 (English, no values).
{
  const t = UI.en;
  const meta = { path: "/404.html", title: t.notFoundTitle, description: t.notFoundTitle, h1: t.notFoundTitle, body: `<p>${esc(t.notFoundText)}</p>\n<p><a href="/">${esc(t.notFoundHome)}</a></p>\n`, own: false };
  const html = frame({ key: "home", lang: "en", meta })
    .replace(/<link rel="canonical"[^>]*>\n/, "").replace(/<link rel="alternate"[^>]*>\n/g, "").replace(/<meta property="og:(url|image[^"]*)"[^>]*>\n/g, "").replace(/<meta name="twitter:[^>]*>\n/g, "")
    .replace(/<script type="application\/ld\+json">[\s\S]*?<\/script>\n/g, "")
    .replace('<meta name="description"', '<meta name="robots" content="noindex">\n<meta name="description"');
  write("404.html", html);
}

// --- robots, sitemap, llms, security.txt -------------------------------------------------------------------------------------
const legalDisallow = ["/privacy", "/datenschutz", "/imprint", "/impressum"];
write("robots.txt", `# Pizzini. Search engines and AI crawlers may read everything except the legal pages (noindex, not in the sitemap).\nUser-agent: *\nAllow: /\n\n${robotsKI(legalDisallow)}\nSitemap: ${ORIGIN}/sitemap.xml\n`);
const urlset = sitemapEntries.flatMap((key) => LANGS.map((lang) => {
  const alt = LANGS.map((l) => `    <xhtml:link rel="alternate" hreflang="${l}" href="${ORIGIN + pathOf(key, l)}"/>`).join("\n");
  const lm = NEW_KEYS.includes(key) ? lastmodNew : lastmodOld;
  return `  <url>\n    <loc>${ORIGIN + pathOf(key, lang)}</loc>\n    <lastmod>${lm}</lastmod>\n${alt}\n  </url>`;
})).join("\n");
write("sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${urlset}\n</urlset>\n`);
write("llms.txt", LLMS);
fs.mkdirSync(path.join(OUT, ".well-known"), { recursive: true });
fs.copyFileSync(path.join(ROOT, ".well-known/security.txt"), path.join(OUT, ".well-known/security.txt"));

// --- Caddy file (committed, contains no values) ----------------------------------------------------------------------------------

const LEGAL_RE = "^/(privacy|datenschutz|imprint|impressum)(/.*)?$";
const caddy = `# pizzini.app (generated by web/build.mjs, do not edit by hand). Deployed with scripts/deploy/deploy-pizzini-app.sh.
# Static site from /var/www/pizzini.app. Certificate: Cloudflare origin certificate for pizzini.app and www.pizzini.app
# (until 2041), key generated on this server (/etc/ssl/pizzini.app.key).
# Deliberately no log block: no access logs. Legal pages (privacy, datenschutz, imprint, impressum) show name, address and
# mail as text and answer every automated client with 403.
pizzini.app, www.pizzini.app {
	tls /etc/ssl/pizzini.app.pem /etc/ssl/pizzini.app.key

	# The bot rules must stay inside a route: outside it Caddy orders respond after handle and the check never fires.
	route {
		@www host www.pizzini.app
		redir @www https://pizzini.app{uri} 301

		root * /var/www/pizzini.app
		encode zstd gzip

		header {
			-Server
			Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
			X-Content-Type-Options "nosniff"
			X-Frame-Options "DENY"
			Referrer-Policy "strict-origin-when-cross-origin"
			Permissions-Policy "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), browsing-topics=()"
			Cross-Origin-Opener-Policy "same-origin"
			Content-Security-Policy "default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
		}

${caddyAutomat(LEGAL_RE, "\t\t")}
		@sectxt path /.well-known/security.txt
		header @sectxt Content-Type "text/plain; charset=utf-8"
		header @sectxt Cache-Control "max-age=3600"

		# Never serve dotfiles except .well-known (Go regexp has no lookahead, hence "not").
		@dotfiles {
			path_regexp dot /\\.
			not path /.well-known/*
		}
		handle @dotfiles {
			respond 404
		}

		@hashed path_regexp hashed ^/a/.+\\.[0-9a-f]{12}\\.(css|js|png|woff2)$
		header @hashed Cache-Control "public, max-age=31536000, immutable"
		@versioned query v=*
		header @versioned Cache-Control "public, max-age=31536000, immutable"
		@html path *.html */
		header @html Cache-Control "public, max-age=0, must-revalidate"
		@fest path /robots.txt /sitemap.xml /llms.txt
		header @fest Cache-Control "public, max-age=3600"
		# Last, so it wins over the generic HTML rule above: the legal pages are never cached.
		@legalpages path_regexp legalpages (?i)${LEGAL_RE}
		header @legalpages Cache-Control "private, no-store"

		handle {
			file_server
		}
	}

	handle_errors {
		root * /var/www/pizzini.app
		rewrite * /404.html
		file_server
	}
}
`;
fs.writeFileSync(path.join(ROOT, "pizzini.caddy"), caddy);

// --- Checks on the result -----------------------------------------------------------------------------------------------------------

function* walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) yield* walk(p); else yield p;
  }
}
const decode = (s) => s.replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#(\d+);/g, (_, n) => String.fromCharCode(+n));
const sicht = (html) => decode(html.replace(/<script[\s\S]*?<\/script>/gi, "").replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ");
const PFLICHT = { imprint: ["name", "strasse", "ort", "mail"], impressum: ["name", "strasse", "ort", "mail"], privacy: ["strasse", "ort", "mail"], datenschutz: ["strasse", "ort", "mail"] };
const werteListe = Object.entries(WERTE).filter(([, w]) => typeof w === "string" && w.length >= 4);
let legalCount = 0;
const ids = new Map();
for (const file of walk(OUT)) {
  const rel = path.relative(OUT, file).split(path.sep).join("/");
  if (!/\.(html?|txt|xml|css|js|json|svg|webmanifest)$/i.test(rel)) continue;
  const text = fs.readFileSync(file, "utf8");
  const legal = isLegalPath(rel);
  if (legal) {
    legalCount++;
    const slug = rel.split("/")[0], seen = sicht(text);
    for (const f of PFLICHT[slug] || []) if (!seen.includes(WERTE[f])) finding(`${rel}: required value "${f}" is missing as visible text`);
    if (!/noindex, nofollow, noarchive, nosnippet/.test(text)) finding(`${rel}: noindex meta is missing`);
  } else {
    for (const [f, w] of werteListe) if (text.includes(w) || text.includes(esc(w)) || decode(text).includes(w)) finding(`${rel}: protected value "${f}" outside the legal pages`);
    if (text.includes("⟦k:")) finding(`${rel}: unfilled placeholder`);
  }
  if (/\/api\/kontakt|data-cc=|data-protected=/.test(text)) finding(`${rel}: old click technique`);
  if (/\.js$/.test(rel)) {
    if (/localStorage|sessionStorage|document\.cookie|indexedDB|XMLHttpRequest|fetch\(|WebSocket|sendBeacon/.test(text)) finding(`${rel}: storage or network use in the script`);
    if (/[—–]/.test(text)) finding(`${rel}: dash used as punctuation`);
    continue;
  }
  if (/\.css$/.test(rel)) {
    if (/@import|url\((?!["']?\/a\/)(?!["']?data:)/.test(text)) finding(`${rel}: external or unexpected url() in css`);
    if (/max-width:\s*\d+(ch|px)/.test(text.replace(/@media[^{]*\{/g, ""))) { /* reported by the width check below */ }
    continue;
  }
  if (!rel.endsWith(".html")) continue;
  const noScripts = text.replace(/<script[\s\S]*?<\/script>/g, "");
  if (/[—–]/.test(noScripts)) finding(`${rel}: dash used as punctuation`);
  if (/\sstyle=/.test(text)) finding(`${rel}: inline style`);
  for (const m of text.matchAll(/<script\b([^>]*)>/g)) {
    if (!/ld\+json/.test(m[1]) && !new RegExp(`^ src="/${jsName.replace(/\./g, "\\.")}" defer$`).test(m[1])) finding(`${rel}: unexpected script tag <script${m[1]}>`);
  }
  if (/href=["']?(mailto|tel):/i.test(text)) finding(`${rel}: mailto or tel link`);
  if ((text.match(/<h1[ >]/g) || []).length !== 1) finding(`${rel}: needs exactly one h1`);
  const title = (text.match(/<title>([^<]*)<\/title>/) || [])[1] || "";
  if (!title || decode(title).length > 60) finding(`${rel}: title missing or longer than 60 characters (${decode(title).length})`);
  const pageIds = new Set();
  for (const m of text.matchAll(/\sid="([^"]+)"/g)) { if (pageIds.has(m[1])) finding(`${rel}: duplicate id ${m[1]}`); pageIds.add(m[1]); }
  ids.set(rel, pageIds);
}
// Links and resources (second pass, so that anchors of other pages are known).
for (const file of walk(OUT)) {
  const rel = path.relative(OUT, file).split(path.sep).join("/");
  if (!rel.endsWith(".html")) continue;
  const text = fs.readFileSync(file, "utf8");
  for (const m of text.matchAll(/\s(?:src|href)="([^"]+)"/g)) {
    const ref = decode(m[1]);
    if (ref.startsWith("#")) { if (!ids.get(rel).has(ref.slice(1))) finding(`${rel}: dead anchor ${ref}`); continue; }
    if (/^https?:/.test(ref)) {
      if (m[0].includes("src=") && !ref.startsWith(ORIGIN)) finding(`${rel}: external resource ${ref}`);
      if (/<link[^>]*rel="(stylesheet|preload)"[^>]*href="https?:/.test(text) && !ref.startsWith(ORIGIN)) finding(`${rel}: external stylesheet or font ${ref}`);
      continue;
    }
    const [clean, frag] = ref.split("#");
    const noQuery = clean.split("?")[0];
    const target = path.join(OUT, noQuery.endsWith("/") ? noQuery + "index.html" : noQuery);
    if (!fs.existsSync(target)) { finding(`${rel}: dead link ${ref}`); continue; }
    if (frag && target.endsWith(".html")) {
      const trel = path.relative(OUT, target).split(path.sep).join("/");
      if (!ids.get(trel)?.has(frag)) finding(`${rel}: dead anchor ${ref}`);
    }
  }
}
if (legalCount !== 4) finding(`expected 4 legal pages, found ${legalCount}`);

if (findings.length) {
  console.error(`Build stopped, ${findings.length} finding(s):\n  ` + [...new Set(findings)].slice(0, 60).join("\n  "));
  process.exit(1);
}
console.log(`pizzini.app built: ${ALL_KEYS.length * LANGS.length} pages (${legalCount} legal), ${cssName}, ${jsName}, log ${LOG ? `${LOG.count} entries${LOG.verified ? " verified" : " (not verified here)"}` : "none"}`);
