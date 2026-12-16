// Uploads the Pizzini bundle through the Google Play Developer API to the INTERNAL test track only (never production),
// with release notes (de-DE, en-US from versionshinweise.json next to it). Taken from DocumentScan
// (klarscan/android/tools/play-release.mjs). Runs on the upload host: the service account key lives only there
// (path in DIENSTKONTO) and never leaves the server.
//   DIENSTKONTO=<key file> node play-release.mjs <bundle.aab> [--nur-pruefen] [--entwurf]
// versionCode and release name are not arguments: they come from meta.json next to the bundle, so the uploading
// machine never has to put them into a remote command line.
// --nur-pruefen: hochladen und von Google prüfen lassen (edits.validate), dann den Entwurf verwerfen.
import crypto from 'node:crypto';
import fs from 'node:fs';

const datei = process.argv[2];
const nurPruefen = process.argv.includes('--nur-pruefen');
// --entwurf: Release nur als Entwurf anlegen. Nötig, solange die App bei Google noch nie veröffentlicht war
// ("Only releases with status draft may be created on draft app"); veröffentlicht wird dann in der Play Console.
const entwurf = process.argv.includes('--entwurf');
if (!datei || datei.startsWith('--')) { console.error('Aufruf: play-release.mjs <aab> [--nur-pruefen] [--entwurf]'); process.exit(2); }
const meta = JSON.parse(fs.readFileSync(datei.replace(/[^/]*$/, 'meta.json'), 'utf8'));
const versionCode = String(meta.versionCode ?? '');
const name = String(meta.name ?? '');
// Same rule as the uploading script: a release name is "<code> (<versionName>)" and nothing else.
if (!/^\d+$/.test(versionCode) || !/^\d+ \([0-9A-Za-z.+_-]+\)$/.test(name)) { console.error('meta.json: ungültiger versionCode oder Name'); process.exit(2); }

const PAKET = 'com.bytepotato.pizzini';
const hinweise = JSON.parse(fs.readFileSync(new URL('./versionshinweise.json', import.meta.url), 'utf8'));
const TRACK = 'internal';
if (!process.env.DIENSTKONTO) { console.error('DIENSTKONTO (Pfad der Dienstkonto-Datei) fehlt'); process.exit(2); }
const konto = JSON.parse(fs.readFileSync(process.env.DIENSTKONTO, 'utf8'));
const API = `https://androidpublisher.googleapis.com/androidpublisher/v3/applications/${PAKET}`;
const UPLOAD = `https://androidpublisher.googleapis.com/upload/androidpublisher/v3/applications/${PAKET}`;

const b64u = s => Buffer.from(s).toString('base64url');
async function zugang() {
  const jetzt = Math.floor(Date.now() / 1000);
  const roh = `${b64u(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))}.${b64u(JSON.stringify({
    iss: konto.client_email, scope: 'https://www.googleapis.com/auth/androidpublisher',
    aud: konto.token_uri || 'https://oauth2.googleapis.com/token', iat: jetzt, exp: jetzt + 3600 }))}`;
  const sig = crypto.createSign('RSA-SHA256').update(roh).sign(konto.private_key).toString('base64url');
  const r = await fetch(konto.token_uri || 'https://oauth2.googleapis.com/token', { method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${roh}.${sig}` }) });
  const j = await r.json();
  if (!j.access_token) throw new Error(`Anmeldung bei Google: ${r.status} ${j.error || ''}`);
  return j.access_token;
}

const token = await zugang();
async function api(methode, url, body, typ = 'application/json') {
  const r = await fetch(url, { method: methode, headers: { Authorization: `Bearer ${token}`, ...(body !== undefined ? { 'Content-Type': typ } : {}) },
    body: body === undefined ? undefined : typ === 'application/json' ? JSON.stringify(body) : body });
  const text = await r.text();
  if (!r.ok) {
    let msg = text; try { msg = JSON.parse(text).error?.message || text; } catch {}
    throw new Error(`${methode} ${url.replace(API, '').replace(UPLOAD, '')}: ${r.status} ${msg}`);
  }
  return text ? JSON.parse(text) : {};
}

const edit = await api('POST', `${API}/edits`, {});
const e = edit.id;
console.log(`  Entwurf ${e} angelegt`);
try {
  const inhalt = fs.readFileSync(datei);
  const b = await api('POST', `${UPLOAD}/edits/${e}/bundles?uploadType=media`, inhalt, 'application/octet-stream');
  // R8-Zuordnungsdatei (liegt neben dem Bundle, wenn play-hochladen.sh sie mitschickt): ohne sie sind Abstürze in der
  // Console unlesbar, und nachreichen lässt sie sich für eine hochgeladene Version nicht.
  const zuordnung = datei.replace(/[^/]*$/, 'mapping.txt');
  if (fs.existsSync(zuordnung)) {
    await api('POST', `${UPLOAD}/edits/${e}/apks/${b.versionCode}/deobfuscationFiles/proguard?uploadType=media`, fs.readFileSync(zuordnung), 'application/octet-stream');
    console.log('  R8-Zuordnungsdatei hochgeladen');
  }
  console.log(`  Bundle hochgeladen: versionCode ${b.versionCode}, SHA-256 ${b.sha256}`);
  if (String(b.versionCode) !== versionCode) throw new Error(`Bundle hat versionCode ${b.versionCode}, erwartet ${versionCode}`);
  await api('PUT', `${API}/edits/${e}/tracks/${TRACK}`, { track: TRACK, releases: [{ name, versionCodes: [versionCode], status: entwurf ? 'draft' : 'completed',
    releaseNotes: Object.entries(hinweise).map(([language, text]) => ({ language, text })) }] });
  await api('POST', `${API}/edits/${e}:validate`);
  console.log('  von Google geprüft');
  if (nurPruefen) {
    await api('DELETE', `${API}/edits/${e}`);
    console.log('  --nur-pruefen: Entwurf verworfen, nichts veröffentlicht');
  } else {
    await api('POST', `${API}/edits/${e}:commit`);
    console.log(`  veröffentlicht im internen Test: ${name}`);
    // Nachlesen in einem neuen Entwurf (nur lesend, wird verworfen)
    const n = await api('POST', `${API}/edits`, {});
    const t = await api('GET', `${API}/edits/${n.id}/tracks/${TRACK}`);
    await api('DELETE', `${API}/edits/${n.id}`);
    const r = (t.releases || []).find(x => (x.versionCodes || []).includes(versionCode));
    if (!r) throw new Error(`versionCode ${versionCode} steht nach dem Veröffentlichen nicht im Track ${TRACK}`);
    console.log(`  nachgelesen: ${r.name}, Status ${r.status}`);
  }
} catch (err) {
  await api('DELETE', `${API}/edits/${e}`).catch(() => {});
  console.error(`FEHLER: ${err.message}`);
  process.exit(1);
}
