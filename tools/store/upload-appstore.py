#!/usr/bin/env python3
"""Upload docs/store/texts/*.json to App Store Connect (name, subtitle; description,
keywords, promotional text, URLs on every editable iOS and macOS version), then read
everything back and compare.

Usage: python3 tools/store/upload-appstore.py [--dry-run]
"""
import json, sys
from pathlib import Path
import asc

APP = "6844949173"
TEXTS = Path(__file__).resolve().parents[2] / "docs/store/texts"
# our file code -> App Store Connect locale
LOCALES = {"en": "en-US", "de": "de-DE", "cs": "cs", "da": "da", "el": "el", "es": "es-ES", "fi": "fi",
           "fr": "fr-FR", "hr": "hr", "hu": "hu", "it": "it", "ja": "ja", "ko": "ko", "nb": "no",
           "nl": "nl-NL", "pl": "pl", "pt-PT": "pt-PT", "ro": "ro", "sk": "sk", "sl": "sl-SI", "sv": "sv",
           "tr": "tr", "uk": "uk", "zh-Hant": "zh-Hant"}
EDITABLE = {"PREPARE_FOR_SUBMISSION", "DEVELOPER_REJECTED", "REJECTED", "METADATA_REJECTED"}
DRY = "--dry-run" in sys.argv

def all_pages(path):
    out = []
    while path:
        r = asc.call("GET", path); out += r["data"]
        n = r.get("links", {}).get("next"); path = n.replace(asc.API, "") if n else None
    return out

def upsert(kind, rel_type, rel_id, existing, locale, attrs):
    if DRY:
        print(f"  would set {kind} {locale}"); return
    if locale in existing:
        asc.call("PATCH", f"/v1/{kind}/{existing[locale]}", {"data": {"type": kind, "id": existing[locale], "attributes": attrs}})
    else:
        asc.call("POST", f"/v1/{kind}", {"data": {"type": kind, "attributes": {"locale": locale, **attrs},
                 "relationships": {rel_type: {"data": {"type": rel_type + "s", "id": rel_id}}}}})

texts = {LOCALES[f.stem]: json.loads(f.read_text()) for f in sorted(TEXTS.glob("*.json"))}
infos = [i for i in all_pages(f"/v1/apps/{APP}/appInfos") if i["attributes"].get("appStoreState") in EDITABLE or i["attributes"].get("state") in {"PREPARE_FOR_SUBMISSION", "READY_FOR_REVIEW_SUBMISSION"}]
versions = [v for v in all_pages(f"/v1/apps/{APP}/appStoreVersions") if v["attributes"]["appStoreState"] in EDITABLE]
print(f"{len(texts)} languages, {len(infos)} app info(s), versions: {[v['attributes']['platform'] for v in versions]}")

for info in infos:
    have = {l["attributes"]["locale"]: l["id"] for l in all_pages(f"/v1/appInfos/{info['id']}/appInfoLocalizations")}
    for loc, t in texts.items():
        upsert("appInfoLocalizations", "appInfo", info["id"], have, loc, {"name": t["name"], "subtitle": t["subtitle"]})
for v in versions:
    have = {l["attributes"]["locale"]: l["id"] for l in all_pages(f"/v1/appStoreVersions/{v['id']}/appStoreVersionLocalizations")}
    for loc, t in texts.items():
        upsert("appStoreVersionLocalizations", "appStoreVersion", v["id"], have, loc,
               {k: t[k] for k in ("description", "keywords", "promotionalText", "marketingUrl", "supportUrl")})

if DRY:
    sys.exit(0)
# read back and compare every field
bad = 0
for info in infos:
    for l in all_pages(f"/v1/appInfos/{info['id']}/appInfoLocalizations"):
        a = l["attributes"]; t = texts.get(a["locale"])
        if t and (a["name"], a["subtitle"]) != (t["name"], t["subtitle"]):
            bad += 1; print("MISMATCH appInfo", a["locale"])
for v in versions:
    seen = set()
    for l in all_pages(f"/v1/appStoreVersions/{v['id']}/appStoreVersionLocalizations"):
        a = l["attributes"]; t = texts.get(a["locale"]); seen.add(a["locale"])
        if t and any(a[k] != t[k] for k in ("description", "keywords", "promotionalText", "marketingUrl", "supportUrl")):
            bad += 1; print("MISMATCH", v["attributes"]["platform"], a["locale"])
    missing = set(texts) - seen
    if missing:
        bad += 1; print("MISSING", v["attributes"]["platform"], sorted(missing))
print("read back:", "OK" if not bad else f"{bad} problem(s)")
sys.exit(1 if bad else 0)
