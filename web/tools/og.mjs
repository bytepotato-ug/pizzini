#!/usr/bin/env node
// Makes the share images (og:image, 1200 x 630) of pizzini.app, one per language, in a real browser (headless Chrome),
// into static/og/<lang>.png, and writes static/og/manifest.json (a fingerprint of the inputs per language).
// build.mjs stops when an image is missing or no longer fits its texts. Run: node web/tools/og.mjs
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { ogKennung, ogTexts } from "../src/og.mjs";

const ROOT = path.join(import.meta.dirname, "..");
const CHROME = process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const esc = (s) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const tpl = fs.readFileSync(path.join(ROOT, "tools/og-vorlage.html"), "utf8");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pizzini-og-"));
const manifest = {};
for (const lang of ["en", "de"]) {
  const t = ogTexts(lang);
  const html = tpl
    .replaceAll("__LANG__", lang)
    .replaceAll("__FONT_BRICOLAGE__", "file://" + path.join(ROOT, "fonts/bricolage-grotesque-latin-wght-normal.woff2"))
    .replaceAll("__FONT_INTER__", "file://" + path.join(ROOT, "fonts/inter-latin-wght-normal.woff2"))
    .replaceAll("__ICON__", "file://" + path.join(ROOT, "static/logo-96.png"))
    .replaceAll("__H1__", esc(t.h1)).replaceAll("__LEAD__", esc(t.lead)).replaceAll("__TAG__", esc(t.tagline));
  const f = path.join(tmp, `${lang}.html`);
  fs.writeFileSync(f, html);
  const out = path.join(ROOT, `static/og/${lang}.png`);
  execFileSync(CHROME, ["--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1", "--window-size=1200,630",
    "--allow-file-access-from-files", `--screenshot=${out}`, "--virtual-time-budget=4000", "file://" + f], { stdio: "ignore" });
  manifest[lang] = ogKennung(lang);
  console.log(`og/${lang}.png ${fs.statSync(out).size} bytes`);
}
fs.writeFileSync(path.join(ROOT, "static/og/manifest.json"), JSON.stringify(manifest, null, 2) + "\n");
fs.rmSync(tmp, { recursive: true, force: true });
