// Builds the String Catalogs of the Pizzini iOS app (English source, 23 more languages).
//
//   node tools/localization/catalog.mjs            build, write the catalogs, report missing translations (exit 1)
//   node tools/localization/catalog.mjs --check    build and validate only, write nothing
//   node tools/localization/catalog.mjs --no-build reuse the previous build in build.noindex/catalog (fast, for iterating)
//   node tools/localization/catalog.mjs --export DIR   also write the untranslated keys per language to DIR/<code>.json
//   node tools/localization/catalog.mjs --selftest run the built-in checks of the validators and exit
//   node tools/localization/catalog.mjs --no-macos skip the macOS build (faster, for iterating only). By default the macOS
//                                                  app is built too and its keys are taken: strings that exist only in the
//                                                  Mac sources (`#if os(macOS)`) are invisible to the iOS build, and a run
//                                                  without them would silently drop their translations from the catalogs.
//
// Exit codes: 0 = complete and valid, 1 = translations missing, 2 = structural or placeholder errors
//
// Where the keys come from: the Swift compiler itself. Building with SWIFT_EMIT_LOC_STRINGS=YES leaves one
// `.stringsdata` file per source file; it lists every String(localized:), Text("..."), LocalizedStringKey and
// LocalizedStringResource literal with its translator comment. NEVER use `xcodebuild -exportLocalizations` as the
// key source: once a catalog exists it silently drops keys (measured in the europe.social app, 2026-11-10).
// Keys are kept exactly as the compiler emits them, including unnumbered placeholders ("%@ added %@"). Translation
// files may use numbered placeholders ("%2$@ ... %1$@") to reorder arguments.
//
// Inputs:
//   pizzini/Localization/<code>.json   flat object, English key -> translation (string) or plural object
//                                      {"one": "...", "other": "..."} with the CLDR forms of the language.
//                                      The Info.plist usage descriptions are keyed by their English text as well.
//                                      en.json is optional and only holds English plural forms or overrides.
// Outputs (generated, do not edit by hand):
//   pizzini/pizzini/Localizable.xcstrings
//   pizzini/pizziniNotificationService/Localizable.xcstrings
//   pizzini/pizzini/InfoPlist.xcstrings
//
// A plural variation in a catalog must contain the number (%lld) in every form, otherwise Xcode fails the build
// ("Plural variation requires referencing the number"). This tool checks that.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const PROJECT = path.join(ROOT, 'pizzini', 'pizzini.xcodeproj');
const APP_DIR = path.join(ROOT, 'pizzini', 'pizzini');
const NSE_DIR = path.join(ROOT, 'pizzini', 'pizziniNotificationService');
const TRANSLATIONS = path.join(ROOT, 'pizzini', 'Localization');
const BUILD = path.join(ROOT, 'build.noindex', 'catalog');

const LANGUAGES = ['cs', 'da', 'de', 'el', 'es', 'fi', 'fr', 'hr', 'hu', 'it', 'ja', 'ko', 'nb', 'nl', 'pl', 'pt-PT', 'ro', 'sk', 'sl', 'sv', 'tr', 'uk', 'zh-Hant'];
// CLDR plural categories a plural entry must provide per language (large-number "many" of fr/es/it/pt is not required)
const PLURAL_FORMS = {
  cs: ['one', 'few', 'many', 'other'], da: ['one', 'other'], de: ['one', 'other'], el: ['one', 'other'], es: ['one', 'other'],
  fi: ['one', 'other'], fr: ['one', 'other'], hr: ['one', 'few', 'other'], hu: ['one', 'other'], it: ['one', 'other'],
  ja: ['other'], ko: ['other'], nb: ['one', 'other'], nl: ['one', 'other'], pl: ['one', 'few', 'many', 'other'],
  'pt-PT': ['one', 'other'], ro: ['one', 'few', 'other'], sk: ['one', 'few', 'many', 'other'], sl: ['one', 'two', 'few', 'other'],
  sv: ['one', 'other'], tr: ['one', 'other'], uk: ['one', 'few', 'many', 'other'], 'zh-Hant': ['other'], en: ['one', 'other'],
};
const ALL_FORMS = new Set(['zero', 'one', 'two', 'few', 'many', 'other']);

const args = new Set(process.argv.slice(2));
const argList = process.argv.slice(2);
const CHECK = args.has('--check');
const NO_BUILD = args.has('--no-build');
const WITH_MACOS = !args.has('--no-macos');
const exportDir = argList.includes('--export') ? path.resolve(argList[argList.indexOf('--export') + 1] ?? '') : null;

// ---------------------------------------------------------------------------------------------------------------
// Placeholder handling
// ---------------------------------------------------------------------------------------------------------------
const SPEC = /%(?:(\d+)\$)?(?:[-+ #0]*)(?:\d+|\*)?(?:\.\d+)?(@|lld|ld|d|u|f|s|c|x|X|lu|llu|i)|%%/g;

/** Tokens of a format string: {type, pos|null} for each conversion, count of literal %%, and stray % characters. */
function placeholders(s) {
  const specs = [];
  let literal = 0;
  const rest = s.replace(SPEC, (m, pos, type) => {
    if (m === '%%') { literal++; return '\u0000'; }
    specs.push({ type: normalizeType(type), pos: pos ? Number(pos) : null });
    return '\u0000';
  });
  const stray = (rest.match(/%/g) || []).length;
  return { specs, literal, stray };
}
function normalizeType(t) {
  if (['lld', 'ld', 'd', 'i', 'u', 'lu', 'llu'].includes(t)) return 'int';
  if (t === 'f') return 'float';
  if (t === '@' || t === 's') return 'object';
  return t;
}
/** The argument list a string consumes, as types ordered by argument position (1-based). */
function argTypes(s) {
  const { specs } = placeholders(s);
  const numbered = specs.filter(x => x.pos !== null);
  const plain = specs.filter(x => x.pos === null);
  if (numbered.length && plain.length) return { error: 'mixes numbered and unnumbered placeholders' };
  const out = [];
  if (numbered.length) {
    for (const s2 of numbered) {
      if (out[s2.pos - 1] && out[s2.pos - 1] !== s2.type) return { error: `placeholder %${s2.pos}$ is used with different types` };
      out[s2.pos - 1] = s2.type;
    }
    for (let i = 0; i < out.length; i++) if (!out[i]) return { error: `placeholder %${i + 1}$ is missing` };
  } else {
    for (const s2 of plain) out.push(s2.type);
  }
  return { types: out };
}
/** Returns an error text, or null when `translation` takes exactly the arguments of `english`. */
function parityError(english, translation) {
  const e = argTypes(english);
  const t = argTypes(translation);
  if (t.error) return t.error;
  if (e.error) return `English key: ${e.error}`;
  if (e.types.length !== t.types.length || e.types.some((x, i) => x !== t.types[i])) {
    return `placeholders differ (English: ${e.types.join(' ') || 'none'}; translation: ${t.types.join(' ') || 'none'})`;
  }
  const pe = placeholders(english);
  const pt = placeholders(translation);
  if (pt.stray) return 'contains a bare % (write %% for a literal percent sign)';
  if (pe.literal !== pt.literal) return `literal percent signs differ (English ${pe.literal}, translation ${pt.literal})`;
  return null;
}
const hasInteger = s => argTypes(s).types?.includes('int') ?? false;

// ---------------------------------------------------------------------------------------------------------------
// Xcode-style JSON ("key" : value, two-space indent) so regenerating does not churn the files
// ---------------------------------------------------------------------------------------------------------------
function xcJSON(v, indent = '') {
  if (v === null || typeof v !== 'object') return JSON.stringify(v);
  const next = indent + '  ';
  if (Array.isArray(v)) return v.length ? `[\n${v.map(x => next + xcJSON(x, next)).join(',\n')}\n${indent}]` : '[]';
  const keys = Object.keys(v);
  if (!keys.length) return '{}';
  return `{\n${keys.map(k => `${next}${JSON.stringify(k)} : ${xcJSON(v[k], next)}`).join(',\n')}\n${indent}}`;
}
const unit = value => ({ stringUnit: { state: 'translated', value } });
const entry = v => typeof v === 'string'
  ? unit(v)
  : { variations: { plural: Object.fromEntries(Object.entries(v).map(([f, t]) => [f, unit(t)])) } };

// ---------------------------------------------------------------------------------------------------------------
// Selftest of the validators (node tools/localization/catalog.mjs --selftest)
// ---------------------------------------------------------------------------------------------------------------
if (args.has('--selftest')) {
  const eq = (a, b, m) => { if (a !== b) { console.error(`FAIL ${m}: ${a} !== ${b}`); process.exit(1); } };
  eq(parityError('%@ added %@', '%2$@ hat %1$@ hinzugefügt'), null, 'numbered reorder');
  eq(parityError('%@ added %@', '%@ hat %@ hinzugefügt'), null, 'unnumbered');
  eq(parityError('%@ added %@', '%@ hat hinzugefügt') !== null, true, 'missing placeholder');
  eq(parityError('%lld days', '%@ Tage') !== null, true, 'type mismatch');
  eq(parityError('Tor %lld%%', 'Tor %lld%%'), null, 'percent literal');
  eq(parityError('Tor %lld%%', 'Tor %lld%') !== null, true, 'stray percent');
  eq(parityError('%@ and %lld', '%1$@ und %lld') !== null, true, 'mixed numbering');
  eq(parityError('Hello', 'Hallo %@') !== null, true, 'extra placeholder');
  eq(parityError('%lld members', '%1$lld Mitglieder'), null, 'numbered int');
  eq(hasInteger('Ein Mitglied'), false, 'plural needs number');
  eq(hasInteger('%lld Mitglieder'), true, 'plural has number');
  console.log('selftest ok');
  process.exit(0);
}

// ---------------------------------------------------------------------------------------------------------------
// 1. Build and collect the keys the compiler extracted
// ---------------------------------------------------------------------------------------------------------------
function xcodebuildMac(scheme) {
  execFileSync('xcodebuild', ['build', '-scheme', scheme, '-project', PROJECT, '-configuration', 'Release',
    '-destination', 'generic/platform=macOS', '-derivedDataPath', BUILD,
    'CODE_SIGNING_ALLOWED=NO', 'ARCHS=arm64', 'ONLY_ACTIVE_ARCH=YES'], { stdio: ['ignore', 'ignore', 'inherit'], maxBuffer: 1 << 28 });
}
function xcodebuild(scheme) {
  // The Rust crypto XCFramework ships an arm64 simulator slice only, hence ARCHS=arm64.
  execFileSync('xcodebuild', ['build', '-scheme', scheme, '-project', PROJECT, '-configuration', 'Release',
    '-destination', 'generic/platform=iOS Simulator', '-derivedDataPath', BUILD,
    'CODE_SIGNING_ALLOWED=NO', 'ARCHS=arm64', 'ONLY_ACTIVE_ARCH=YES'], { stdio: ['ignore', 'ignore', 'inherit'], maxBuffer: 1 << 28 });
}
if (!NO_BUILD) {
  for (const scheme of ['pizzini', 'pizziniNotificationService']) {
    process.stderr.write(`building ${scheme} ...\n`);
    try { xcodebuild(scheme); } catch { console.error(`build of scheme ${scheme} failed (run xcodebuild by hand for the log)`); process.exit(2); }
  }
  if (WITH_MACOS) {
    for (const scheme of ['pizzini']) {
      process.stderr.write(`building ${scheme} for macOS ...\n`);
      try { xcodebuildMac(scheme); } catch { console.error(`macOS build of scheme ${scheme} failed (run xcodebuild by hand for the log)`); process.exit(2); }
    }
  }
}
if (!fs.existsSync(BUILD)) { console.error(`no build in ${path.relative(ROOT, BUILD)}; run without --no-build`); process.exit(2); }

const stringsdata = [];
(function walk(d) {
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const p = path.join(d, e.name);
    if (e.isDirectory()) walk(p); else if (e.name.endsWith('.stringsdata')) stringsdata.push(p);
  }
})(BUILD);

/** target ('app' | 'nse') -> key -> {comments:Set, value} */
const found = { app: new Map(), nse: new Map() };
const ignoredTables = new Set();
for (const f of stringsdata) {
  let d; try { d = JSON.parse(fs.readFileSync(f, 'utf8')); } catch { continue; }
  // Xcode drops a leading /private from paths, node does not: compare the real path.
  const src = d.source && fs.existsSync(d.source) ? fs.realpathSync(d.source) : null;
  if (!src) continue;                       // output of a deleted source file
  if (/\/(pizziniTests|pizziniUITests)\//.test(src) || /Tests?\.swift$/.test(src)) continue;
  let target = null;
  if (src.startsWith(NSE_DIR + path.sep)) target = 'nse';
  else if (src.startsWith(ROOT + path.sep) && !src.includes(`${path.sep}.build${path.sep}`)) target = 'app';
  if (!target) continue;                                            // sources outside the repo (SDK, checkouts)
  for (const [table, list] of Object.entries(d.tables || {})) {
    if (table !== 'Localizable') { ignoredTables.add(table); continue; }
    for (const e of list) {
      const m = found[target];
      const cur = m.get(e.key) ?? { comments: new Set(), value: null };
      if (e.comment && e.comment.trim()) cur.comments.add(e.comment.trim());
      if (e.value && e.value !== e.key) cur.value = e.value;
      m.set(e.key, cur);
    }
  }
}
// A key used by both targets lives in both catalogs; keep the catalogs independent.
if (found.app.size < 50) { console.error(`only ${found.app.size} keys found in the app build; the build output looks incomplete`); process.exit(2); }

// ---------------------------------------------------------------------------------------------------------------
// 2. Translations
// ---------------------------------------------------------------------------------------------------------------
const errors = [];
const warnings = [];
const err = m => errors.push(m);
const readJSON = f => {
  try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { err(`${path.relative(ROOT, f)}: ${e.message}`); return {}; }
};
const tr = {};                                   // code -> {key: string | plural object}
for (const code of ['en', ...LANGUAGES]) {
  const f = path.join(TRANSLATIONS, `${code}.json`);
  if (!fs.existsSync(f)) { tr[code] = {}; continue; }
  const d = readJSON(f);
  if (d === null || typeof d !== 'object' || Array.isArray(d)) { err(`${code}.json: top level must be an object`); tr[code] = {}; continue; }
  tr[code] = d;
}
// Existing files not in the language list are a typo
if (fs.existsSync(TRANSLATIONS)) {
  for (const f of fs.readdirSync(TRANSLATIONS)) {
    if (!f.endsWith('.json')) continue;
    const c = f.slice(0, -5);
    if (c !== 'en' && !LANGUAGES.includes(c)) err(`Localization/${f}: ${c} is not one of the ${LANGUAGES.length} supported languages`);
  }
}

// Info.plist strings: English text is taken from the build settings and the iPhone's plist, so it cannot drift from the project
const pbx = fs.readFileSync(path.join(PROJECT, 'project.pbxproj'), 'utf8');
const plistEnglish = new Map();                  // plist key -> English text
for (const m of pbx.matchAll(/INFOPLIST_KEY_(NS\w+UsageDescription)(?:\[[^\]]*\])?\"?\s*=\s*"((?:[^"\\]|\\.)*)";/g)) {
  const text = m[2].replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  if (plistEnglish.has(m[1]) && plistEnglish.get(m[1]) !== text) err(`${m[1]} differs between build configurations`);
  plistEnglish.set(m[1], text);
}
const iosPlist = fs.readFileSync(path.join(path.dirname(PROJECT), 'pizzini-Info-iOS.plist'), 'utf8');
for (const m of iosPlist.matchAll(/<key>(NS\w+UsageDescription)<\/key>\s*<string>([^<]*)<\/string>/g)) {
  plistEnglish.set(m[1], m[2].replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, '&'));
}
if (!plistEnglish.size) err('no INFOPLIST_KEY_NS*UsageDescription found in the project');

/** Every distinct English string that needs translating, with the targets that use it */
const noTranslate = key => !/[A-Za-z]/.test(key.replace(SPEC, ''));
const lookup = (code, key) => {
  const d = tr[code];
  if (key in d) return d[key];
  // tolerate the numbered spelling of an unnumbered key
  let i = 0;
  const numbered = key.replace(/%(@|lld)/g, (_, t) => `%${++i}$${t}`);
  if (i > 1 && numbered in d) return d[numbered];
  return undefined;
};

const missing = Object.fromEntries(LANGUAGES.map(c => [c, []]));
const usedJsonKeys = Object.fromEntries(['en', ...LANGUAGES].map(c => [c, new Set()]));

function localizationsFor(key, englishValue) {
  const loc = {};
  // English: key itself unless en.json overrides it (plural forms)
  const enOverride = lookup('en', key);
  if (enOverride !== undefined) usedJsonKeys.en.add(key);
  const en = enOverride ?? englishValue ?? key;
  if (typeof en === 'object') validatePlural('en', key, key, en);
  else if (en !== key && parityError(key, en)) err(`en.json "${key}": ${parityError(key, en)}`);
  loc.en = entry(en);
  if (noTranslate(key)) return loc;
  for (const c of LANGUAGES) {
    const v = lookup(c, key);
    if (v === undefined) { missing[c].push(key); continue; }
    usedJsonKeys[c].add(key);
    if (typeof v === 'string') {
      if (!v.trim()) { err(`${c}.json "${key}": empty translation`); continue; }
      const p = parityError(key, v);
      if (p) { err(`${c}.json "${key}": ${p}`); continue; }
      loc[c] = entry(v);
    } else if (v && typeof v === 'object' && !Array.isArray(v)) {
      if (validatePlural(c, key, key, v)) loc[c] = entry(v);
    } else err(`${c}.json "${key}": value must be a string or a plural object`);
  }
  return loc;
}
function validatePlural(code, jsonKey, englishKey, forms) {
  let ok = true;
  const need = PLURAL_FORMS[code] ?? ['other'];
  for (const f of Object.keys(forms)) if (!ALL_FORMS.has(f)) { err(`${code}.json "${jsonKey}": unknown plural form "${f}"`); ok = false; }
  for (const f of need) if (!(f in forms)) { err(`${code}.json "${jsonKey}": plural form "${f}" is required for ${code}`); ok = false; }
  if (!ok) return false;
  if (!argTypes(englishKey).types?.includes('int')) { err(`${code}.json "${jsonKey}": a plural entry needs an integer placeholder (%lld) in the English key`); return false; }
  for (const [f, t] of Object.entries(forms)) {
    if (typeof t !== 'string' || !t.trim()) { err(`${code}.json "${jsonKey}" [${f}]: empty`); ok = false; continue; }
    // The plural variation substitutes the number, so every form must contain it (Xcode fails the build otherwise)
    if (!hasInteger(t)) { err(`${code}.json "${jsonKey}" [${f}]: plural form must contain the number (%lld)`); ok = false; continue; }
    const p = parityError(englishKey, t);
    if (p) { err(`${code}.json "${jsonKey}" [${f}]: ${p}`); ok = false; }
  }
  return ok;
}

function buildCatalog(map) {
  const strings = {};
  for (const key of [...map.keys()].sort()) {
    const { comments, value } = map.get(key);
    const e = {};
    if (comments.size) e.comment = [...comments].join(' | ');
    if (noTranslate(key)) e.shouldTranslate = false;
    e.localizations = localizationsFor(key, value);
    strings[key] = e;
  }
  return { sourceLanguage: 'en', strings, version: '1.0' };
}
const appCatalog = buildCatalog(found.app);
const nseCatalog = buildCatalog(found.nse);

// InfoPlist.xcstrings
const plistStrings = {};
for (const [k, text] of [...plistEnglish].sort()) {
  const loc = { en: unit(text) };
  for (const c of LANGUAGES) {
    const v = lookup(c, text);
    if (v === undefined) { missing[c].push(text); continue; }
    usedJsonKeys[c].add(text);
    if (typeof v !== 'string' || !v.trim()) { err(`${c}.json "${text}": Info.plist text must be a non-empty string`); continue; }
    const p = parityError(text, v);
    if (p) { err(`${c}.json "${text}": ${p}`); continue; }
    loc[c] = unit(v);
  }
  plistStrings[k] = { comment: `Info.plist: ${k}. Shown in the system permission dialog`, localizations: loc };
}
const plistCatalog = { sourceLanguage: 'en', strings: plistStrings, version: '1.0' };

// Translation keys that no longer exist in the code
const allKeys = new Set([...found.app.keys(), ...found.nse.keys(), ...plistEnglish.values()]);
for (const [c, d] of Object.entries(tr)) {
  const unused = Object.keys(d).filter(k => !usedJsonKeys[c].has(k) && !(allKeys.has(k)) && !noTranslate(k));
  // numbered spellings of existing keys are fine
  const real = unused.filter(k => {
    for (const a of allKeys) {
      let i = 0;
      if (a.replace(/%(@|lld)/g, (_, t) => `%${++i}$${t}`) === k) return false;
    }
    return true;
  });
  if (real.length) warnings.push(`${c}.json: ${real.length} key(s) not used by the code, e.g. ${JSON.stringify(real[0])}`);
}

// ---------------------------------------------------------------------------------------------------------------
// 3. Write and report
// ---------------------------------------------------------------------------------------------------------------
const targets = [
  [path.join(APP_DIR, 'Localizable.xcstrings'), appCatalog],
  [path.join(NSE_DIR, 'Localizable.xcstrings'), nseCatalog],
  [path.join(APP_DIR, 'InfoPlist.xcstrings'), plistCatalog],
];
if (!errors.length && !CHECK) {
  for (const [f, c] of targets) fs.writeFileSync(f, xcJSON(c) + '\n');
}
if (ignoredTables.size) warnings.push(`ignored string tables: ${[...ignoredTables].join(', ')}`);

if (exportDir) {
  fs.mkdirSync(exportDir, { recursive: true });
  const meta = new Map([...found.app, ...found.nse]);
  for (const c of LANGUAGES) {
    const o = {};
    for (const k of missing[c]) o[k] = { comment: [...(meta.get(k)?.comments ?? [])].join(' | ') };
    fs.writeFileSync(path.join(exportDir, `${c}.json`), JSON.stringify(o, null, 2) + '\n');
  }
}

for (const w of warnings) console.log(`warning: ${w}`);
for (const e of errors) console.log(`error: ${e}`);
const total = new Set([...found.app.keys(), ...found.nse.keys()].filter(k => !noTranslate(k))).size + plistEnglish.size;
let missingTotal = 0;
for (const c of LANGUAGES) {
  const n = new Set(missing[c]).size;
  missingTotal += n;
  if (n) console.log(`missing ${c}: ${n} of ${total}${n <= 3 ? '' : `, e.g. ${JSON.stringify(missing[c][0])}`}`);
}
console.log(`${found.app.size} app keys, ${found.nse.size} extension keys, ${plistEnglish.size} Info.plist strings, ${LANGUAGES.length + 1} languages` +
  `${CHECK ? ' (check only, nothing written)' : errors.length ? ' (errors, nothing written)' : ', catalogs written'}`);
if (errors.length) process.exit(2);
process.exit(missingTotal ? 1 : 0);
