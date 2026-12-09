#!/usr/bin/env python3
"""Check the store texts in docs/store/texts/*.json: fields, lengths, forbidden words.

Usage: python3 tools/store/check-texts.py [dir]   (exit 1 on any problem)
"""
import importlib.util, json, re, sys
from pathlib import Path

LIMITS = {"name": 30, "subtitle": 30, "keywords": 100, "promotionalText": 170,
          "playShortDescription": 80, "description": 4000, "playDescription": 4000}
LANGS = "en de cs da el es fi fr hr hu it ja ko nb nl pl pt-PT ro sk sl sv tr uk zh-Hant".split()
COMPANY = "BYTEPOTATO UG (haftungsbeschränkt)"
# Apple texts must not name another platform (2.3.10); Apple trademarks not in name, subtitle, keywords (5.2.5).
OTHER_PLATFORMS = re.compile(r"android|google play|play store|f-droid", re.I)
APPLE_MARKS = re.compile(r"iphone|ipad|\bmac\b|macos|\bios\b|apple|face id|touch id|app store", re.I)

_spec = importlib.util.spec_from_file_location("mpd", Path(__file__).with_name("make-play-descriptions.py"))
_mpd = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_mpd)

d = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/store/texts")
problems = []
for lang in LANGS:
    f = d / f"{lang}.json"
    if not f.exists():
        problems.append(f"{lang}: file missing"); continue
    t = json.loads(f.read_text())
    for k, lim in LIMITS.items():
        v = t.get(k)
        if not v or not v.strip():
            problems.append(f"{lang}: {k} empty"); continue
        if len(v) > lim:
            problems.append(f"{lang}: {k} {len(v)} > {lim}")
        if re.search("[–—]", v):
            problems.append(f"{lang}: {k} contains a dash (– or —)")
        if OTHER_PLATFORMS.search(v):
            problems.append(f"{lang}: {k} names another platform")
    if t.get("description") and t.get("playDescription") != _mpd.play_description(lang, t["description"]):
        problems.append(f"{lang}: playDescription is stale, run tools/store/make-play-descriptions.py")
    if t.get("name") != "Pizzini: Secure PQC Messenger":
        problems.append(f"{lang}: name must stay 'Pizzini: Secure PQC Messenger'")
    for k in ("subtitle", "keywords"):
        if APPLE_MARKS.search(t.get(k, "")):
            problems.append(f"{lang}: Apple trademark in {k}")
    kw = t.get("keywords", "")
    if ", " in kw:
        problems.append(f"{lang}: keywords: no space after commas")
    desc = t.get("description", "")
    if COMPANY not in desc:
        problems.append(f"{lang}: company name not exactly '{COMPANY}'")
    if lang != "de" and "Göttingen" not in desc:
        problems.append(f"{lang}: Göttingen missing")
    for k, want in (("marketingUrl", "https://pizzini.app"), ("supportUrl", "https://pizzini.app/support/")):
        if t.get(k) != want:
            problems.append(f"{lang}: {k} wrong")
for p in problems:
    print(p)
print("OK" if not problems else f"{len(problems)} problem(s)")
sys.exit(1 if problems else 0)
