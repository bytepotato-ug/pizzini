// Prepares a translation work folder from the generated String Catalogs.
//
//   node tools/localization/prepare-translation.mjs [DIR]     (default build.noindex/translation)
//
// Writes DIR/source/part-NN.json, each [{ k, en, comment, where }]:
//   k        the catalog key (exactly as the compiler emits it; never change it)
//   en       the English users see (en.json plural forms where they exist, else the key)
//   comment  the translator comment from the code, if any
//   where    file:line of the literal in the Swift sources (best effort, first 60 characters of the key)
// and DIR/source/plurals.json with the plural keys. Run `node tools/localization/catalog.mjs` first so the
// catalogs are current. Translations go to DIR/<code>/part-NN.json and are checked and merged by
// merge-translation.mjs.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..', '..');
const DIR = path.resolve(process.argv[2] || path.join(ROOT, 'build.noindex', 'translation'));
const CATALOGS = [
  'pizzini/pizzini/Localizable.xcstrings',
  'pizzini/pizziniNotificationService/Localizable.xcstrings',
  'pizzini/pizzini/InfoPlist.xcstrings',
];
const MAX_CHARS = 7000;

const enOverrides = JSON.parse(fs.readFileSync(path.join(ROOT, 'pizzini/Localization/en.json'), 'utf8'));
const entries = new Map();
for (const c of CATALOGS) {
  const d = JSON.parse(fs.readFileSync(path.join(ROOT, c), 'utf8'));
  const plist = c.endsWith('InfoPlist.xcstrings');
  for (const [key, v] of Object.entries(d.strings)) {
    // InfoPlist.xcstrings is keyed by the plist key (NSCameraUsageDescription); the translation files are keyed by
    // the English text, which catalog.mjs takes from the build settings. Use that text as the key here.
    const k = plist ? v.localizations?.en?.stringUnit?.value : key;
    if (!k || entries.has(k)) continue;
    entries.set(k, { k, en: enOverrides[k] ?? k, comment: v.comment || '', where: plist ? ['pizzini/pizzini.xcodeproj/project.pbxproj'] : [], catalog: path.basename(path.dirname(c)) + '/' + path.basename(c) });
  }
}

// Locate each key in the Swift sources (fixed-string grep on the first line, up to 60 characters).
const swiftRoots = ['pizzini/pizzini', 'pizzini/pizziniNotificationService', 'swift/Sources'];
for (const e of entries.values()) {
  let probe = e.k.split('\n')[0].slice(0, 60);
  // interpolations appear as \(…) in source but %@/%lld in the key: search the part before the first placeholder
  probe = probe.split(/%(?:\d+\$)?(?:@|lld|ld|d|f)/)[0];
  if (probe.trim().length < 4) continue;
  try {
    const out = execFileSync('grep', ['-rnF', '--include=*.swift', '--', probe, ...swiftRoots], { cwd: ROOT, encoding: 'utf8' });
    e.where = out.split('\n').filter(Boolean).slice(0, 3).map(l => l.split(':').slice(0, 2).join(':'));
  } catch { /* not found */ }
}

fs.mkdirSync(path.join(DIR, 'source'), { recursive: true });
let part = [], size = 0, n = 0;
const flush = () => {
  if (!part.length) return;
  n += 1;
  fs.writeFileSync(path.join(DIR, 'source', `part-${String(n).padStart(2, '0')}.json`), JSON.stringify(part, null, 1) + '\n');
  part = []; size = 0;
};
const sorted = [...entries.values()].sort((a, b) => (a.where[0] || '~').localeCompare(b.where[0] || '~') || a.k.localeCompare(b.k));
for (const e of sorted) {
  const len = JSON.stringify(e.en).length + e.comment.length;
  if (size + len > MAX_CHARS) flush();
  part.push({ k: e.k, en: e.en, comment: e.comment, where: e.where });
  size += len;
}
flush();
fs.writeFileSync(path.join(DIR, 'source', 'plurals.json'), JSON.stringify(Object.keys(enOverrides), null, 1) + '\n');
const located = [...entries.values()].filter(e => e.where.length).length;
console.log(`${entries.size} keys in ${n} parts under ${path.join(DIR, 'source')} (${located} located in the Swift sources)`);
