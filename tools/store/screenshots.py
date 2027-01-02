#!/usr/bin/env python3
"""Upload docs/store/screenshots/{iphone,ipad,mac}/<en|de>-<n>.png to the editable versions in App Store Connect and read back.
Every other language falls back to the primary language (English) by itself. Images that are already there (same MD5, same
order) are left alone; otherwise the set of that language is emptied and filled again.

Usage: python3 tools/store/screenshots.py [--apply]
"""
import hashlib, sys, time, urllib.request
from pathlib import Path
import asc

APP = "6844949173"
DIR = Path(__file__).resolve().parents[2] / "docs/store/screenshots"
SETS = {"IOS": {"iphone": "APP_IPHONE_67", "ipad": "APP_IPAD_PRO_3GEN_129"}, "MAC_OS": {"mac": "APP_DESKTOP"}}
LOCALES = {"en-US": "en", "de-DE": "de"}
APPLY = "--apply" in sys.argv

def upload(set_id, f):
    data = f.read_bytes()
    s = asc.call("POST", "/v1/appScreenshots", {"data": {"type": "appScreenshots", "attributes": {"fileName": f.name, "fileSize": len(data)},
                 "relationships": {"appScreenshotSet": {"data": {"type": "appScreenshotSets", "id": set_id}}}}})["data"]
    for op in s["attributes"]["uploadOperations"]:
        req = urllib.request.Request(op["url"], method=op["method"], data=data[op["offset"]:op["offset"] + op["length"]],
                                     headers={h["name"]: h["value"] for h in op["requestHeaders"]})
        urllib.request.urlopen(req).read()
    asc.call("PATCH", f"/v1/appScreenshots/{s['id']}", {"data": {"type": "appScreenshots", "id": s["id"],
             "attributes": {"uploaded": True, "sourceFileChecksum": hashlib.md5(data).hexdigest()}}})

bad = 0
for v in asc.call("GET", f"/v1/apps/{APP}/appStoreVersions?limit=20")["data"]:
    a = v["attributes"]
    if a["appStoreState"] not in {"PREPARE_FOR_SUBMISSION", "DEVELOPER_REJECTED", "REJECTED", "METADATA_REJECTED"}: continue
    for loc in asc.call("GET", f"/v1/appStoreVersions/{v['id']}/appStoreVersionLocalizations?limit=50")["data"]:
        lang = LOCALES.get(loc["attributes"]["locale"])
        if not lang: continue
        sets = {s["attributes"]["screenshotDisplayType"]: s["id"] for s in asc.call("GET", f"/v1/appStoreVersionLocalizations/{loc['id']}/appScreenshotSets")["data"]}
        for folder, kind in SETS[a["platform"]].items():
            files = sorted((DIR / folder).glob(f"{lang}-*.png")); want = [hashlib.md5(f.read_bytes()).hexdigest() for f in files]
            have = asc.call("GET", f"/v1/appScreenshotSets/{sets[kind]}/appScreenshots")["data"] if kind in sets else []
            name = f"{a['platform']} {loc['attributes']['locale']} {folder}"
            if [h["attributes"]["sourceFileChecksum"] for h in have] != want:
                print(f"  {'set  ' if APPLY else 'would'} {name}: {len(files)} images, {len(have)} there")
                if not APPLY: continue
                for h in have: asc.call("DELETE", f"/v1/appScreenshots/{h['id']}")
                if kind not in sets:
                    sets[kind] = asc.call("POST", "/v1/appScreenshotSets", {"data": {"type": "appScreenshotSets", "attributes": {"screenshotDisplayType": kind},
                        "relationships": {"appStoreVersionLocalization": {"data": {"type": "appStoreVersionLocalizations", "id": loc["id"]}}}}})["data"]["id"]
                for f in files: upload(sets[kind], f)
            for _ in range(30):
                have = asc.call("GET", f"/v1/appScreenshotSets/{sets[kind]}/appScreenshots")["data"]
                states = [h["attributes"]["assetDeliveryState"]["state"] for h in have]
                if all(s in ("COMPLETE", "FAILED") for s in states): break
                time.sleep(2)
            ok = states == ["COMPLETE"] * len(files) and [h["attributes"]["sourceFileChecksum"] for h in have] == want
            bad += not ok; print(f"  {'ok   ' if ok else 'BAD  '} {name}: {len(have)} images {'' if ok else states}")
sys.exit(1 if bad else 0)
