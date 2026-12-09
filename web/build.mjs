#!/usr/bin/env node
// Builds pizzini.app into web/dist. No dependencies: node web/build.mjs
//
// Kontaktschutz Fassung 2 (German law, see ~/Software/CLAUDE.md "Webseiten: Kontaktdaten"): name, address and mail
// stand as plain text ONLY on the legal pages (privacy, datenschutz, imprint, impressum). Those pages answer every
// automated client with 403 (see the Caddy file this script writes). Everywhere else no value may appear, and the build
// stops if one does. The repository is PUBLIC, so the values are never committed: they are read from the file named in
// KONTAKT_WERTE (default: the house file of the BytePotato site). CI builds with the fake values in test/.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { ladeWerte, token, fuelleRecht, robotsKI, caddyAutomat } from "./kontakt/rechtsseiten.mjs";
import { pages, UI, REPO, UPDATED, LLMS } from "./content.mjs";

const ROOT = import.meta.dirname;
const OUT = path.join(ROOT, "dist");
const ORIGIN = "https://pizzini.app";
const COMPANY = "BYTEPOTATO UG (haftungsbeschränkt)";
const LEGAL_KEYS = new Set(["privacy", "imprint"]);
const LANGS = ["en", "de"];

const WERTE_PFAD = process.env.KONTAKT_WERTE || path.join(os.homedir(), "Software/BytePotato/kontakt/kontakt-werte.json");
if (!fs.existsSync(WERTE_PFAD)) { console.error(`Build stopped: contact values file not found (${path.basename(WERTE_PFAD)}). Set KONTAKT_WERTE.`); process.exit(1); }
const WERTE = ladeWerte(WERTE_PFAD);

const findings = [];
const finding = (t) => findings.push(t);
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
const hash = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const write = (rel, data) => { const f = path.join(OUT, rel); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, data); };
const isLegalPath = (rel) => /(^|\/)(privacy|datenschutz|imprint|impressum)\/index\.html$/.test(rel);

fs.rmSync(OUT, { recursive: true, force: true });

// --- Assets ------------------------------------------------------------------------

// Files with a content hash in the name never change. Fixed addresses (icons) carry ?v=<hash of the file>.
const css = fs.readFileSync(path.join(ROOT, "site.css"));
const cssName = `a/site.${hash(css).slice(0, 12)}.css`;
write(cssName, css);
const fixed = {};
for (const f of ["favicon.png", "apple-touch-icon.png", "icon-512.png"]) {
  const buf = fs.readFileSync(path.join(ROOT, "static", f));
  write(f, buf);
  fixed[f] = `/${f}?v=${hash(buf).slice(0, 10)}`;
}
// Hashed copy of the logo for use inside pages.
const logoBuf = fs.readFileSync(path.join(ROOT, "static/icon-512.png"));
const logoName = `a/icon.${hash(logoBuf).slice(0, 12)}.png`;
write(logoName, logoBuf);

// --- Text helpers ------------------------------------------------------------------

/** Escape, then turn [text](url) into links and `code` into <code>. */
function inline(s) {
  return esc(s)
    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, t, u) => `<a href="${u}"${/^https?:/.test(u) ? ' rel="noopener"' : ""}>${t}</a>`)
    .replace(/`([^`]+)`/g, "<code>$1</code>");
}
const company = esc(COMPANY);
function placeholders(s, lang) {
  const country = lang === "de" ? "Deutschland" : "Germany";
  return s
    .replaceAll("{{company}}", company)
    .replaceAll("{{address}}", `${token("co")}, ${token("strasse")}, ${token("ort")}, ${country}`)
    .replaceAll("{{mail}}", token("mail"));
}
/** Paragraphs and lists: consecutive "- " items form one list. */
function paragraphs(arr, lang) {
  let out = "", list = [];
  const flush = () => { if (list.length) { out += `<ul>${list.map((x) => `<li>${x}</li>`).join("")}</ul>\n`; list = []; } };
  for (const p of arr) {
    const html = placeholders(inline(p.startsWith("- ") ? p.slice(2) : p), lang);
    if (p.startsWith("- ")) list.push(html); else { flush(); out += `<p>${html}</p>\n`; }
  }
  flush();
  return out;
}
function bodyOf(key, lang, page) {
  if (key === "imprint") return imprint(lang, page);
  const note = page.note ? `<p class="note">${esc(page.note)}</p>\n` : "";
  const upd = key === "privacy" ? `<p class="meta">${esc(UPDATED[lang])}</p>\n` : "";
  const lead = page.lead ? `<p class="lead">${esc(page.lead)}</p>\n` : "";
  const sections = page.blocks.map((b) => {
    let h = `<section>\n<h2>${esc(b.h)}</h2>\n`;
    if (b.p) h += paragraphs(b.p, lang);
    if (b.faq) h += b.faq.map(([q, a]) => `<h3>${esc(q)}</h3>\n<p>${placeholders(inline(a), lang)}</p>\n`).join("");
    return h + "</section>\n";
  }).join("");
  return `${lead}${note}${upd}${sections}`;
}
function imprint(lang, page) {
  const i = page.imprint;
  return `<section>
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

// --- Pages -------------------------------------------------------------------------

const keys = Object.keys(pages);
const lastmod = (() => {
  try { return execFileSync("git", ["log", "-1", "--format=%cs", "--", "web/content.mjs"], { cwd: path.join(ROOT, ".."), encoding: "utf8" }).trim() || null; } catch { return null; }
})() || new Date().toISOString().slice(0, 10);

function frame({ key, lang, page, body }) {
  const t = UI[lang], other = LANGS.find((l) => l !== lang);
  const legal = LEGAL_KEYS.has(key);
  const otherPage = pages[key][other];
  const canonical = ORIGIN + page.path;
  const nav = [["home", "home"], ["support", "support"], ["privacy", "privacy"], ["terms", "terms"], ["imprint", "imprint"]]
    .map(([k, label]) => `<a href="${pages[k][lang].path}"${k === key ? ' aria-current="page"' : ""}>${esc(t.nav[label])}</a>`).join("\n        ");
  const robots = legal ? `<meta name="robots" content="noindex, nofollow, noarchive, nosnippet">\n` : "";
  const alternates = legal ? "" : LANGS.map((l) => `<link rel="alternate" hreflang="${l}" href="${ORIGIN + pages[key][l].path}">`).join("\n") + `\n<link rel="alternate" hreflang="x-default" href="${ORIGIN + pages[key].en.path}">\n`;
  const ld = key === "home" ? `<script type="application/ld+json">${JSON.stringify({
    "@context": "https://schema.org", "@type": "SoftwareApplication", name: "Pizzini", applicationCategory: "CommunicationApplication",
    description: page.description, url: canonical, license: "https://www.gnu.org/licenses/agpl-3.0.html", codeRepository: REPO, inLanguage: lang,
  })}</script>\n` : "";
  return `<!doctype html>
<html lang="${lang}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(page.title)}</title>
<meta name="description" content="${esc(page.description)}">
${robots}<link rel="canonical" href="${canonical}">
${alternates}<meta property="og:type" content="website">
<meta property="og:title" content="${esc(page.title)}">
<meta property="og:description" content="${esc(page.description)}">
<meta property="og:url" content="${canonical}">
<link rel="icon" type="image/png" sizes="48x48" href="${fixed["favicon.png"]}">
<link rel="apple-touch-icon" href="${fixed["apple-touch-icon.png"]}">
<link rel="stylesheet" href="/${cssName}">
${ld}</head>
<body>
<a class="skip" href="#inhalt">${esc(t.skip)}</a>
<header class="top">
  <div class="wrap bar">
    <a class="brand" href="${pages.home[lang].path}"><img src="/${logoName}" alt="" width="32" height="32"><span>Pizzini</span></a>
    <nav aria-label="Main">
        ${nav}
        <a href="${REPO}" rel="noopener">${esc(t.nav.source)}</a>
        <a class="lang" href="${otherPage.path}" hreflang="${other}" lang="${other}" title="${esc(t.otherLabel)}">${esc(t.other)}</a>
    </nav>
  </div>
</header>
<main id="inhalt" class="wrap">
<h1>${esc(page.h1)}</h1>
${body}</main>
<footer class="foot">
  <div class="wrap"><p>${esc(t.footer)}</p></div>
</footer>
</body>
</html>
`;
}

const sitemapUrls = [];
for (const key of keys) for (const lang of LANGS) {
  const page = pages[key][lang];
  let html = frame({ key, lang, page, body: bodyOf(key, lang, page) });
  const rel = page.path.replace(/^\//, "") + "index.html";
  html = fuelleRecht(html, WERTE, isLegalPath(rel), (m) => finding(`${rel}: ${m}`));
  write(rel, html);
  if (!LEGAL_KEYS.has(key)) sitemapUrls.push({ key, lang });
}

// 404 (English, no values).
{
  const t = UI.en;
  const page = { path: "/404.html", title: t.notFoundTitle, description: t.notFoundTitle, h1: t.notFoundTitle };
  const html = frame({ key: "home", lang: "en", page, body: `<p>${esc(t.notFoundText)}</p>\n<p><a href="/">${esc(t.notFoundHome)}</a></p>\n` })
    .replace(/<link rel="canonical"[^>]*>\n/, "").replace(/<link rel="alternate"[^>]*>\n/g, "").replace(/<meta property="og:url"[^>]*>\n/, "")
    .replace(/<script type="application\/ld\+json">[\s\S]*?<\/script>\n/, "")
    .replace("<head>\n", '<head>\n').replace('<meta name="description"', '<meta name="robots" content="noindex">\n<meta name="description"');
  write("404.html", html);
}

// --- robots, sitemap, llms, security.txt --------------------------------------------

const legalDisallow = ["/privacy", "/datenschutz", "/imprint", "/impressum"];
write("robots.txt", `# Pizzini. Search engines may read everything; the legal pages are not in the sitemap and are noindex.\nUser-agent: *\nAllow: /\n\n${robotsKI(legalDisallow)}\nSitemap: ${ORIGIN}/sitemap.xml\n`);
const urlset = [...new Set(sitemapUrls.map((u) => u.key))].flatMap((key) => LANGS.map((lang) => {
  const alt = LANGS.map((l) => `    <xhtml:link rel="alternate" hreflang="${l}" href="${ORIGIN + pages[key][l].path}"/>`).join("\n");
  return `  <url>\n    <loc>${ORIGIN + pages[key][lang].path}</loc>\n    <lastmod>${lastmod}</lastmod>\n${alt}\n  </url>`;
})).join("\n");
write("sitemap.xml", `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${urlset}\n</urlset>\n`);
write("llms.txt", LLMS);
fs.mkdirSync(path.join(OUT, ".well-known"), { recursive: true });
fs.copyFileSync(path.join(ROOT, ".well-known/security.txt"), path.join(OUT, ".well-known/security.txt"));

// --- Caddy file (committed, contains no values) --------------------------------------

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
			Content-Security-Policy "default-src 'none'; img-src 'self'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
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

		@hashed path_regexp hashed ^/a/.+\\.[0-9a-f]{12}\\.(css|png)$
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

// --- Checks on the result ------------------------------------------------------------

function* walk(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) yield* walk(p); else yield p;
  }
}
const decode = (s) => s.replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#(\d+);/g, (_, n) => String.fromCharCode(+n));
const sicht = (html) => decode(html.replace(/<script[\s\S]*?<\/script>/gi, "").replace(/<[^>]+>/g, " ")).replace(/\s+/g, " ");
const PFLICHT = { "imprint": ["name", "strasse", "ort", "mail"], "impressum": ["name", "strasse", "ort", "mail"], "privacy": ["strasse", "ort", "mail"], "datenschutz": ["strasse", "ort", "mail"] };
const werteListe = Object.entries(WERTE).filter(([, w]) => typeof w === "string" && w.length >= 4);
let legalCount = 0;
for (const file of walk(OUT)) {
  const rel = path.relative(OUT, file).split(path.sep).join("/");
  if (!/\.(html?|txt|xml|css|json|svg|webmanifest)$/i.test(rel)) continue;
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
  if (!rel.endsWith(".html")) continue;
  const noScripts = text.replace(/<script[\s\S]*?<\/script>/g, "");
  if (/[—–]/.test(noScripts)) finding(`${rel}: dash used as punctuation`);
  if (/\sstyle=/.test(text)) finding(`${rel}: inline style`);
  if (/<script(?![^>]*ld\+json)/.test(text)) finding(`${rel}: script (the site needs none)`);
  if (/href=["']?(mailto|tel):/i.test(text)) finding(`${rel}: mailto or tel link`);
  if ((text.match(/<h1[ >]/g) || []).length !== 1) finding(`${rel}: needs exactly one h1`);
  const title = (text.match(/<title>([^<]*)<\/title>/) || [])[1] || "";
  if (!title || decode(title).length > 60) finding(`${rel}: title missing or longer than 60 characters`);
  for (const m of text.matchAll(/\s(?:src|href)="([^"]+)"/g)) {
    const ref = decode(m[1]);
    if (ref.startsWith("#")) continue;
    if (/^https?:/.test(ref)) {
      if (m[0].includes("src=") && !ref.startsWith(ORIGIN)) finding(`${rel}: external resource ${ref}`);
      if (!ref.startsWith(ORIGIN) && !ref.startsWith("https://github.com/bytepotato-ug/pizzini")) finding(`${rel}: unexpected external link ${ref}`);
      continue;
    }
    const clean = ref.split(/[?#]/)[0];
    const target = path.join(OUT, clean.endsWith("/") ? clean + "index.html" : clean);
    if (!fs.existsSync(target)) finding(`${rel}: dead link ${ref}`);
  }
}
if (legalCount !== 4) finding(`expected 4 legal pages, found ${legalCount}`);

if (findings.length) {
  console.error(`Build stopped, ${findings.length} finding(s):\n  ` + [...new Set(findings)].slice(0, 60).join("\n  "));
  process.exit(1);
}
console.log(`pizzini.app built: ${keys.length * LANGS.length} pages (${legalCount} legal), ${cssName}`);
