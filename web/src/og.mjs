// Fingerprint of the inputs of the share image (og:image) of one language. Used by tools/og.mjs (writes the image and the
// manifest) and by build.mjs (stops when an image is missing or no longer fits the texts), as the house rule asks.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { PAGES } from "./text.mjs";

const ROOT = path.join(import.meta.dirname, "..");
export const OG_VERSION = "1"; // raise when the design changes: every image then counts as stale

export function ogTexts(lang) {
  const p = PAGES[lang].home;
  return { h1: p.h1, lead: p.ogLead, tagline: p.tagline, status: p.status };
}

export function ogKennung(lang) {
  const t = ogTexts(lang);
  const tpl = fs.readFileSync(path.join(ROOT, "tools/og-vorlage.html"));
  const icon = fs.readFileSync(path.join(ROOT, "static/logo-96.png"));
  const h = (b) => crypto.createHash("sha256").update(b).digest("hex");
  return crypto.createHash("sha256").update([OG_VERSION, t.h1, t.lead, t.tagline, t.status, h(tpl), h(icon)].join("\n")).digest("hex").slice(0, 16);
}
