// Checks one language of a translation work folder and, with --write, merges it into pizzini/Localization/<code>.json.
//
//   node tools/localization/merge-translation.mjs <code> [DIR] [--write]
//
// Reads DIR/source/part-NN.json and DIR/<code>/part-NN.json (each { "<key>": translation }). Errors (exit 2):
// missing or unknown keys, empty strings, placeholder mismatch (%@, %lld, %llu, %d, %u, %i, %x, %f, %% by type and count; numbered
// forms like %2$@ count as their type), plural objects with categories other than the language's CLDR set or a
// form without the number, a dash used as punctuation (— or – or a spaced hyphen). Warnings: translation equal to
// the English (fine for brand names), much longer than the English for short UI strings, trailing spaces.
// After --write run `node tools/localization/catalog.mjs` to rebuild the catalogs.
import fs from 'node:fs';
import path from 'node:path';

const args = process.argv.slice(2);
const write = args.includes('--write');
const [code, dirArg] = args.filter(a => !a.startsWith('--'));
if (!code) { console.error('usage: merge-translation.mjs <code> [DIR] [--write]'); process.exit(2); }
const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');
const DIR = path.resolve(dirArg || path.join(ROOT, 'build.noindex', 'translation'));
const SRC = path.join(DIR, 'source');

const placeholders = s => {
  const m = String(s).match(/%(?:\d+\$)?(?:@|llu|lld|lu|ld|d|u|i|x|X|f|%)/g) || [];
  return m.map(t => t.replace(/^%\d+\$/, '%')).sort().join(' ');
};
const DASH = /[—–]|\s-\s/;
// Same table as catalog.mjs (PLURAL_FORMS): the large-number "many" of fr/es/it/pt is not required there, so it is
// not accepted here either; keep both tables in step.
const PLURAL_FORMS = {
  cs: ['one', 'few', 'many', 'other'], da: ['one', 'other'], de: ['one', 'other'], el: ['one', 'other'], es: ['one', 'other'],
  fi: ['one', 'other'], fr: ['one', 'other'], hr: ['one', 'few', 'other'], hu: ['one', 'other'], it: ['one', 'other'],
  ja: ['other'], ko: ['other'], nb: ['one', 'other'], nl: ['one', 'other'], pl: ['one', 'few', 'many', 'other'],
  'pt-PT': ['one', 'other'], ro: ['one', 'few', 'other'], sk: ['one', 'few', 'many', 'other'], sl: ['one', 'two', 'few', 'other'],
  sv: ['one', 'other'], tr: ['one', 'other'], uk: ['one', 'few', 'many', 'other'], 'zh-Hant': ['other'],
};
if (!PLURAL_FORMS[code]) { console.error(`unknown language ${code}`); process.exit(2); }
const categories = PLURAL_FORMS[code].slice().sort();

const errors = [], warnings = [];
const merged = {};
const parts = fs.readdirSync(SRC).filter(f => /^part-\d+\.json$/.test(f)).sort();
for (const p of parts) {
  const src = JSON.parse(fs.readFileSync(path.join(SRC, p), 'utf8'));
  const file = path.join(DIR, code, p);
  if (!fs.existsSync(file)) { errors.push(`${p}: missing file ${file}`); continue; }
  let tr;
  try { tr = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { errors.push(`${p}: invalid JSON (${e.message})`); continue; }
  const known = new Set(src.map(e => e.k));
  for (const k of Object.keys(tr)) if (!known.has(k)) errors.push(`${p}: unknown key ${JSON.stringify(k.slice(0, 60))}`);
  for (const e of src) {
    const t = tr[e.k];
    const where = `${p} ${JSON.stringify(e.k.slice(0, 50))}`;
    if (t === undefined) { errors.push(`${where}: missing`); continue; }
    const forms = typeof t === 'string' ? { '': t } : t;
    if (typeof t !== 'string') {
      if (!/%(?:\d+\$)?(?:lld|ld|d)/.test(e.k)) { errors.push(`${where}: plural object for a key without a number`); continue; }
      const got = Object.keys(t).sort();
      if (got.join() !== categories.join()) errors.push(`${where}: plural categories ${got.join('/')} but ${code} uses ${categories.join('/')}`);
    } else if (typeof e.en === 'object') {
      if (categories.length > 1) errors.push(`${where}: English has plural forms, ${code} needs ${categories.join('/')}`);
    }
    const enText = typeof e.en === 'string' ? e.en : e.en.other;
    for (const [cat, s] of Object.entries(forms)) {
      const at = cat ? `${where} [${cat}]` : where;
      if (typeof s !== 'string' || !s.trim()) { errors.push(`${at}: empty`); continue; }
      if (placeholders(s) !== placeholders(e.k)) errors.push(`${at}: placeholders ${placeholders(s) || 'none'} but key has ${placeholders(e.k) || 'none'}`);
      if (cat && !/%(?:\d+\$)?(?:lld|ld|d)/.test(s)) errors.push(`${at}: plural form without the number`);
      if (DASH.test(s)) errors.push(`${at}: dash used as punctuation`);
      if (/[ \t]$/.test(s) || /^[ \t]/.test(s)) warnings.push(`${at}: leading or trailing space`);
      if (s === enText && /[a-z]{4}/.test(s) && s.length > 12) warnings.push(`${at}: identical to the English`);
      if (enText.length <= 25 && s.length > enText.length * 2.2 + 6) warnings.push(`${at}: ${s.length} chars for ${enText.length} in English (fits a button?)`);
    }
    merged[e.k] = t;
  }
}
for (const w of warnings) console.log('! ' + w);
for (const e of errors) console.log('✗ ' + e);
console.log(`${code}: ${Object.keys(merged).length} strings, ${errors.length} errors, ${warnings.length} warnings, plural categories ${categories.join('/')}`);
if (errors.length) process.exit(2);
if (write) {
  const out = path.join(ROOT, 'pizzini', 'Localization', `${code}.json`);
  const sorted = Object.fromEntries(Object.keys(merged).sort().map(k => [k, merged[k]]));
  fs.writeFileSync(out, JSON.stringify(sorted, null, 1) + '\n');
  console.log(`written ${out}`);
}
