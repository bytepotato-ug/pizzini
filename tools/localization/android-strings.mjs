// Generates the Android string resources of the Pizzini Android app from the translation files of the iOS app.
//
//   node tools/localization/android-strings.mjs            write android/app/src/main/res/values*/strings.xml
//   node tools/localization/android-strings.mjs --check    write nothing; exit 1 when a committed file is out of date
//   node tools/localization/android-strings.mjs --index    print "resource name<TAB>English key" for every string
//   node tools/localization/android-strings.mjs --selftest run the built-in checks and exit
//
// Inputs
//   pizzini/Localization/<code>.json        English key -> translation (string, or plural object with CLDR forms). The same
//                                           files the iOS catalog is built from; en.json only holds English plural forms.
//   android/app/localization/keys.json      {"existing": [English keys that exist in the iOS catalog],
//                                            "new": {"English text": "translator comment"}}
//                                           "existing" strings are taken from the catalog in all 24 languages; a key that is
//                                           missing from a language file is an error (exit 2), never a silent English fallback.
//                                           "new" strings exist only on Android until they are translated.
//   android/app/localization/new/<code>.json  optional translations of the "new" strings, same format as the catalog files.
//                                           A language without a translation falls back to English at run time (Android uses
//                                           values/ when values-xx/ has no such name).
//
// Output (generated, do not edit by hand): values/strings.xml (English) and one values-<qualifier>/strings.xml per language.
//
// Rules, each with a reason:
//   * Resource name = lowercase ASCII slug of the key (at most 32 characters, cut at a word boundary) + "_" + the first six hex
//     digits of SHA-256 of the key. It depends on nothing but the key, so adding or removing other strings never renames one.
//   * Placeholders: %@ becomes %<n>$s, %lld and %u become %<n>$d. Numbered placeholders of a translation (%2$@) keep their
//     number. A translation must use the same placeholders as the English key, else exit 2: a swapped %@ and %lld would crash
//     String.format at run time.
//   * Plural objects become <plurals>. "other" is required by Android; a plural form must contain the number.
//   * Every string is written inside double quotes with \" \\ \n escaped, so whitespace is kept exactly. Strings without a
//     placeholder have %% reduced to %, because they are never passed to String.format.
//   * Output is sorted by resource name; no timestamps. Two runs give identical bytes.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const CATALOG = path.join(ROOT, 'pizzini', 'Localization');
const APP = path.join(ROOT, 'android', 'app');
const KEYS = path.join(APP, 'localization', 'keys.json');
const NEW_DIR = path.join(APP, 'localization', 'new');
const RES = path.join(APP, 'src', 'main', 'res');

/** iOS language code -> Android resource qualifier ('' is the default, English). */
export const LANGUAGES = {
  en: '', cs: 'cs', da: 'da', de: 'de', el: 'el', es: 'es', fi: 'fi', fr: 'fr', hr: 'hr', hu: 'hu', it: 'it', ja: 'ja', ko: 'ko',
  nb: 'nb', nl: 'nl', pl: 'pl', 'pt-PT': 'pt-rPT', ro: 'ro', sk: 'sk', sl: 'sl', sv: 'sv', tr: 'tr', uk: 'uk', 'zh-Hant': 'b+zh+Hant',
};

const PLURAL_FORMS = ['zero', 'one', 'two', 'few', 'many', 'other'];

export function resourceName(key) {
  const words = key.normalize('NFKD').replace(/[^\x00-\x7f]/g, '').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  let slug = '';
  for (const w of words) {
    const next = slug ? `${slug}_${w}` : w;
    if (next.length > 32) break;
    slug = next;
  }
  if (!slug) slug = 's';
  if (/^[0-9]/.test(slug)) slug = `s_${slug}`;
  const hash = crypto.createHash('sha256').update(key, 'utf8').digest('hex').slice(0, 6);
  return `${slug}_${hash}`;
}

const PLACEHOLDER = /%(?:(\d+)\$)?(@|lld|u)|%%/g;

/** The placeholders of a string as [{type: 's'|'d', index|null}], in order of appearance. */
export function placeholders(text) {
  const out = [];
  for (const m of text.matchAll(PLACEHOLDER)) {
    if (m[0] === '%%') continue;
    out.push({ type: m[2] === '@' ? 's' : 'd', index: m[1] ? Number(m[1]) : null });
  }
  return out;
}

/** Normal form for comparing placeholders of a translation with those of its key: types by position. */
function signature(text) {
  const ph = placeholders(text);
  const slots = new Array(ph.length).fill(null);
  let next = 0;
  for (const p of ph) {
    const i = p.index !== null ? p.index - 1 : next++;
    if (i < 0 || i >= slots.length || slots[i] !== null) return null;
    slots[i] = p.type;
  }
  return slots.includes(null) ? null : slots.join('');
}

export function convertPlaceholders(text) {
  let next = 0;
  const count = placeholders(text).length;
  const out = text.replace(PLACEHOLDER, (m, idx, kind) => {
    if (m === '%%') return count === 0 ? '%' : '%%';
    const n = idx ? Number(idx) : ++next;
    return `%${n}$${kind === '@' ? 's' : 'd'}`;
  });
  return out;
}

export function xmlEscape(text) {
  let s = text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\\/g, '\\\\').replace(/"/g, '\\"')
    .replace(/\r\n|\r|\n/g, '\\n').replace(/\t/g, '\\t');
  if (s.startsWith('@')) s = `\\${s}`;
  else if (s.startsWith('?')) s = `\\${s}`;
  return `"${s}"`;
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
}

function loadSources() {
  const manifest = readJson(KEYS);
  const existing = [...new Set(manifest.existing)];
  const added = manifest.new ?? {};
  const errors = [];
  for (const k of Object.keys(added)) if (existing.includes(k)) errors.push(`"${k}" is listed as new but exists in the iOS key list`);
  const catalogs = {};
  const extras = {};
  for (const code of Object.keys(LANGUAGES)) {
    const f = path.join(CATALOG, `${code}.json`);
    catalogs[code] = fs.existsSync(f) ? readJson(f) : {};
    const g = path.join(NEW_DIR, `${code}.json`);
    extras[code] = fs.existsSync(g) ? readJson(g) : {};
  }
  return { existing, added, catalogs, extras, errors };
}

function plainOrPlural(value) {
  return typeof value === 'string' ? { text: value } : { forms: value };
}

/** One entry for language `code`, or null (use English) with a reason in `errors`. */
export function entryFor(key, code, source, errors) {
  // The English side: the key itself, or en.json's plural object.
  const english = source.en[key] ?? source.enExtra?.[key];
  // A catalog can inflect a count in just one language (e.g. Swedish unread counts).
  // Android needs the same resource type for every locale. Invariant translations
  // use the CLDR fallback, while explicit plural forms stay intact.
  const isPlural = Boolean(english) && typeof english === 'object';
  const localPlural = source.localPlural && !isPlural;
  let value = code === 'en' ? (english ?? key) : source.lang[key];
  if (value === undefined) return null;
  if (!localPlural && code !== 'en' && isPlural !== (typeof value === 'object')) {
    errors.push(`${code}: "${key}" is ${isPlural ? 'a plural in English but a plain string' : 'a plain string in English but a plural'} here`);
    return null;
  }
  const want = isPlural ? null : signature(key);
  const checkForms = (text, what) => {
    const sig = signature(text);
    const ref = isPlural ? signature(Object.values(english)[0]) : want;
    if (sig === null || sig !== ref) errors.push(`${code}: "${key}" ${what} has placeholders "${sig}" but the key has "${ref}"`);
  };
  if (typeof value === 'string') {
    if (code !== 'en') checkForms(value, 'translation');
    return localPlural ? { forms: { other: value } } : { text: value };
  }
  if (!('other' in value)) errors.push(`${code}: plural "${key}" has no "other" form`);
  for (const [form, text] of Object.entries(value)) {
    if (!PLURAL_FORMS.includes(form)) errors.push(`${code}: plural "${key}" has an unknown form "${form}"`);
    if (code !== 'en') checkForms(text, `plural form ${form}`);
  }
  return { forms: value };
}

export function renderXml(entries) {
  const lines = ['<?xml version="1.0" encoding="utf-8"?>', '<!-- Generated by tools/localization/android-strings.mjs from pizzini/Localization. Do not edit. -->', '<resources>'];
  for (const e of [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    if (e.text !== undefined) {
      lines.push(`    <string name="${e.name}">${xmlEscape(convertPlaceholders(e.text))}</string>`);
    } else {
      lines.push(`    <plurals name="${e.name}">`);
      for (const form of PLURAL_FORMS) {
        if (form in e.forms) lines.push(`        <item quantity="${form}">${xmlEscape(convertPlaceholders(e.forms[form]))}</item>`);
      }
      lines.push('    </plurals>');
    }
  }
  lines.push('</resources>', '');
  return lines.join('\n');
}

export function build() {
  const { existing, added, catalogs, extras, errors } = loadSources();
  const names = new Map();
  const allKeys = [...existing, ...Object.keys(added)];
  for (const k of allKeys) {
    const n = resourceName(k);
    if (names.has(n)) errors.push(`resource name clash: "${k}" and "${names.get(n)}"`);
    names.set(n, k);
  }
  const localPlurals = new Set(existing.filter(key =>
    !catalogs.en[key] && Object.values(catalogs).some(catalog => typeof catalog[key] === 'object')
  ));
  const files = new Map();
  for (const [code, qualifier] of Object.entries(LANGUAGES)) {
    const entries = [];
    for (const key of allKeys) {
      const isNew = key in added;
      const source = { en: catalogs.en, lang: isNew ? extras[code] : catalogs[code], localPlural: localPlurals.has(key) };
      const entry = code === 'en' && isNew ? { text: key } : entryFor(key, code, source, errors);
      if (entry === null || entry === undefined) {
        if (code === 'en' || !isNew) {
          if (code !== 'en') errors.push(`${code}: "${key}" has no translation in pizzini/Localization/${code}.json`);
          else entries.push({ name: resourceName(key), text: key });
        }
        continue;
      }
      entries.push({ name: resourceName(key), ...entry });
    }
    const dir = qualifier ? `values-${qualifier}` : 'values';
    files.set(path.join(RES, dir, 'strings.xml'), renderXml(entries));
  }
  return { files, errors, names };
}

function main(argv) {
  if (argv.includes('--selftest')) return selftest();
  const { files, errors, names } = build();
  if (errors.length) {
    for (const e of errors) console.error(`error: ${e}`);
    return 2;
  }
  if (argv.includes('--index')) {
    for (const [n, k] of [...names.entries()].sort()) console.log(`${n}\t${k.replace(/\n/g, '\\n')}`);
    return 0;
  }
  const check = argv.includes('--check');
  let stale = 0;
  for (const [file, text] of files) {
    const current = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null;
    if (current === text) continue;
    stale++;
    if (check) console.error(`out of date: ${path.relative(ROOT, file)}`);
    else {
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, text);
    }
  }
  if (check) return stale ? 1 : 0;
  console.log(`${files.size} files, ${names.size} strings, ${stale} written`);
  return 0;
}

function selftest() {
  const assert = (cond, msg) => {
    if (!cond) {
      console.error(`selftest failed: ${msg}`);
      process.exit(1);
    }
  };
  assert(resourceName('Welcome to Pizzini') === resourceName('Welcome to Pizzini'), 'stable name');
  assert(/^welcome_to_pizzini_[0-9a-f]{6}$/.test(resourceName('Welcome to Pizzini')), 'name shape');
  assert(resourceName('Connecting to Tor %lld%%') !== resourceName('Connecting to Tor… %lld%%'), 'near keys differ');
  assert(/^s_9_/.test(resourceName('9 lives')), 'leading digit');
  assert(convertPlaceholders('%@ • %lld') === '%1$s • %2$d', 'placeholders positional');
  assert(convertPlaceholders('%2$@ and %1$lld') === '%2$s and %1$d', 'numbered placeholders keep their number');
  assert(convertPlaceholders('100%% sure') === '100% sure', 'percent without placeholder');
  assert(convertPlaceholders('%lld%% done') === '%1$d%% done', 'percent with placeholder');
  assert(signature('%@ x %lld') === 'sd' && signature('%2$lld %1$@') === 'sd', 'signature');
  assert(signature('%1$@ %1$@') === null, 'duplicate index rejected');
  assert(xmlEscape(`it's "q" & <b>\nnext`) === '"it\'s \\"q\\" &amp; &lt;b&gt;\\nnext"', 'xml escape');
  assert(xmlEscape('@home') === '"\\@home"' && xmlEscape('?x') === '"\\?x"', 'leading @ and ?');
  const errs = [];
  const en = { '%lld days': { one: '%lld day', other: '%lld days' } };
  const ok = entryFor('%lld days', 'de', { en, lang: { '%lld days': { one: '%lld Tag', other: '%lld Tage' } } }, errs);
  assert(ok && ok.forms.one === '%lld Tag' && errs.length === 0, 'plural entry');
  entryFor('%lld days', 'de', { en, lang: { '%lld days': { one: '%@ Tag', other: '%lld Tage' } } }, errs);
  assert(errs.length === 1, 'plural placeholder mismatch caught');
  entryFor('A %@ b %lld', 'de', { en: {}, lang: { 'A %@ b %lld': 'X %lld Y %@' } }, errs);
  assert(errs.length === 2, 'swapped placeholders caught');
  const invariant = entryFor('%lld unread', 'en', { en: {}, lang: {}, localPlural: true }, errs);
  const inflected = entryFor('%lld unread', 'sv', { en: {}, lang: { '%lld unread': { one: '%lld oläst', other: '%lld olästa' } }, localPlural: true }, errs);
  assert(invariant.forms.other === '%lld unread' && inflected.forms.one === '%lld oläst' && errs.length === 2, 'locale-only plural');
  const xml = renderXml([
    { name: 'b_000000', text: 'Hi "you"' },
    { name: 'a_000000', forms: { one: '%lld day', other: '%lld days' } },
  ]);
  assert(xml.indexOf('a_000000') < xml.indexOf('b_000000'), 'sorted by name');
  assert(xml.includes('<item quantity="one">"%1$d day"</item>'), 'plural xml');
  console.log('android-strings selftest ok');
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exit(main(process.argv.slice(2)));
