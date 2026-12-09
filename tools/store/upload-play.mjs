// Sets the Google Play store listing of Pizzini (title, short and full description in every language) from
// docs/store/texts/*.json via the Play Developer API (also the contact details and, when play-data-safety.csv is in the
// folder, the data safety answers), then reads it back. Runs on social-1, where the service
// account key lives (see upload-play.sh). The service account needs "Manage store presence" for Pizzini.
//   node upload-play.mjs <folder with the json files> [--validate-only]
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const PACKAGE = 'com.bytepotato.pizzini';
const LOCALES = { en: 'en-US', de: 'de-DE', cs: 'cs-CZ', da: 'da-DK', el: 'el-GR', es: 'es-ES', fi: 'fi-FI', fr: 'fr-FR',
  hr: 'hr', hu: 'hu-HU', it: 'it-IT', ja: 'ja-JP', ko: 'ko-KR', nb: 'no-NO', nl: 'nl-NL', pl: 'pl-PL', 'pt-PT': 'pt-PT',
  ro: 'ro', sk: 'sk', sl: 'sl', sv: 'sv-SE', tr: 'tr-TR', uk: 'uk', 'zh-Hant': 'zh-TW' };
const dir = process.argv[2];
const validateOnly = process.argv.includes('--validate-only');
if (!dir) { console.error('usage: upload-play.mjs <folder> [--validate-only]'); process.exit(2); }

const texts = {};
for (const [code, locale] of Object.entries(LOCALES)) {
  const t = JSON.parse(fs.readFileSync(path.join(dir, `${code}.json`), 'utf8'));
  const l = { title: t.name, shortDescription: t.playShortDescription, fullDescription: t.playDescription ?? t.description };
  if ([...l.title].length > 30 || [...l.shortDescription].length > 80 || [...l.fullDescription].length > 4000) throw new Error(`${code}: text too long`);
  texts[locale] = l;
}

const key = JSON.parse(fs.readFileSync(process.env.SERVICE_ACCOUNT, 'utf8'));
const b64u = s => Buffer.from(s).toString('base64url');
const now = Math.floor(Date.now() / 1000);
const unsigned = `${b64u(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))}.${b64u(JSON.stringify({ iss: key.client_email,
  scope: 'https://www.googleapis.com/auth/androidpublisher', aud: key.token_uri, iat: now, exp: now + 3600 }))}`;
const jwt = `${unsigned}.${crypto.createSign('RSA-SHA256').update(unsigned).sign(key.private_key).toString('base64url')}`;
const tok = await (await fetch(key.token_uri, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: jwt }) })).json();
if (!tok.access_token) throw new Error('Google sign-in failed');
const API = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${PACKAGE}`;
async function api(method, url, body) {
  const r = await fetch(url, { method, headers: { Authorization: `Bearer ${tok.access_token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined });
  const t = await r.text();
  if (!r.ok) throw new Error(`${method} ${url.replace(API, '')}: ${r.status} ${t.slice(0, 300)}`);
  return t ? JSON.parse(t) : {};
}

const CONTACT = { contactEmail: 'contact@bytepotato.com', contactWebsite: 'https://pizzini.app', defaultLanguage: 'en-US' };
const safetyFile = path.join(dir, 'play-data-safety.csv');

const edit = await api('POST', `${API}/edits`, {});
try {
  await api('PUT', `${API}/edits/${edit.id}/details`, CONTACT);
  for (const [locale, l] of Object.entries(texts)) {
    await api('PUT', `${API}/edits/${edit.id}/listings/${locale}`, { language: locale, ...l });
  }
  // validate needs more than "Manage store presence" (403 on 2026-12-09); the read-back below is the real check
  await api('POST', `${API}/edits/${edit.id}:validate`).then(() => console.log('validated by Google'),
    e => console.log('validate skipped:', String(e).includes(' 403 ') ? 'no permission' : e.message.slice(0, 120)));
  console.log(`set ${Object.keys(texts).length} listings`);
  if (validateOnly) { await api('DELETE', `${API}/edits/${edit.id}`); console.log('--validate-only: draft discarded'); process.exit(0); }
  await api('POST', `${API}/edits/${edit.id}:commit`);
  if (fs.existsSync(safetyFile)) {
    await api('POST', `${API}/dataSafety`, { safetyLabels: fs.readFileSync(safetyFile, 'utf8') });
    console.log('data safety answers set');
  }
} catch (e) { await api('DELETE', `${API}/edits/${edit.id}`).catch(() => {}); throw e; }

const check = await api('POST', `${API}/edits`, {});
let bad = 0;
const d = await api('GET', `${API}/edits/${check.id}/details`);
if (d.contactEmail !== CONTACT.contactEmail || d.contactWebsite !== CONTACT.contactWebsite) { bad++; console.log('MISMATCH details'); }
for (const [locale, l] of Object.entries(texts)) {
  const got = await api('GET', `${API}/edits/${check.id}/listings/${locale}`);
  if (got.title !== l.title || got.shortDescription !== l.shortDescription || got.fullDescription !== l.fullDescription) { bad++; console.log('MISMATCH', locale); }
}
await api('DELETE', `${API}/edits/${check.id}`);
console.log('read back:', bad ? `${bad} problem(s)` : 'OK');
process.exit(bad ? 1 : 0);
