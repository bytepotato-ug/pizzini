#!/usr/bin/env python3
"""Set up the business model in App Store Connect: the app is free, the 3-day trial is a
free non-consumable (App Review Guideline 3.1.1), the full version costs EUR 1.99 once.

    python3 tools/store/purchases.py <review-screenshot.png> [--apply]

Without --apply it only prints what it would do. It can run any number of times.
Texts: docs/store/purchases.json. The app and both products are offered everywhere except
mainland China and France (export declaration, see pizzini/pizzini-Info-Bonjour.plist).
"""
import hashlib, json, sys, urllib.request
from pathlib import Path
import asc

APP, BASE, APPLY = "6844949173", "DEU", "--apply" in sys.argv
EXCLUDED = {"CHN", "FRA"}
LOCALES = {"en": "en-US", "de": "de-DE", "es": "es-ES", "fr": "fr-FR", "nb": "no", "nl": "nl-NL", "sl": "sl-SI"}
TEXTS = json.loads((Path(__file__).resolve().parents[2] / "docs/store/purchases.json").read_text())
PRODUCTS = [("com.bytepotato.pizzini.trial", "3-day Trial", 0.0, TEXTS["trial"]),
            ("com.bytepotato.pizzini.unlock", "Pizzini Unlock", 1.99, TEXTS["unlock"])]
SHOT = Path(next(a for a in sys.argv[1:] if not a.startswith("--")))

def say(text): print(("  done  " if APPLY else "  would ") + text)

def pages(path):
    out = []
    while path:
        r = asc.call("GET", path); out += r["data"]
        n = r.get("links", {}).get("next"); path = n.replace(asc.API, "") if n else None
    return out

def maybe(path):
    try: return asc.call("GET", path)
    except RuntimeError as e:
        if ": 404" in str(e): return None
        raise

def ref(kind, id_): return {"data": {"type": kind, "id": id_}}

def price_point(path, price):
    return next(p["id"] for p in pages(f"{path}?filter[territory]={BASE}&limit=200") if float(p["attributes"]["customerPrice"]) == price)

def app_free():
    free = price_point(f"/v1/apps/{APP}/appPricePoints", 0.0)
    now = maybe(f"/v1/appPriceSchedules/{APP}/manualPrices?include=appPricePoint&limit=200")
    if now and now["data"] and all(p["relationships"]["appPricePoint"]["data"]["id"] == free for p in now["data"]):
        print("  ok    app is free"); return
    if APPLY:
        asc.call("POST", "/v1/appPriceSchedules", {
            "data": {"type": "appPriceSchedules", "relationships": {
                "app": ref("apps", APP), "baseTerritory": ref("territories", BASE),
                "manualPrices": {"data": [{"type": "appPrices", "id": "${new}"}]}}},
            "included": [{"type": "appPrices", "id": "${new}", "attributes": {"startDate": None},
                          "relationships": {"appPricePoint": ref("appPricePoints", free)}}]})
    say("app price: free")

def app_available(territories):
    if maybe(f"/v1/apps/{APP}/appAvailabilityV2"):
        print("  ok    app availability is set"); return
    if APPLY:
        asc.call("POST", "/v2/appAvailabilities", {
            "data": {"type": "appAvailabilities", "attributes": {"availableInNewTerritories": False}, "relationships": {
                "app": ref("apps", APP),
                "territoryAvailabilities": {"data": [{"type": "territoryAvailabilities", "id": "${%s}" % t} for t in territories]}}},
            "included": [{"type": "territoryAvailabilities", "id": "${%s}" % t,
                          "attributes": {"available": t not in EXCLUDED},
                          "relationships": {"territory": ref("territories", t)}} for t in territories]})
    say(f"app available in {len([t for t in territories if t not in EXCLUDED])} of {len(territories)} territories")

def product(pid, name, price, texts, have, territories):
    if pid in have: iap = have[pid]; print(f"  ok    {pid} exists")
    else:
        say(f"create {pid}")
        if not APPLY: return
        iap = asc.call("POST", "/v2/inAppPurchases", {"data": {"type": "inAppPurchases",
            "attributes": {"name": name, "productId": pid, "inAppPurchaseType": "NON_CONSUMABLE"},
            "relationships": {"app": ref("apps", APP)}}})["data"]["id"]
    loc = {l["attributes"]["locale"]: l for l in pages(f"/v2/inAppPurchases/{iap}/inAppPurchaseLocalizations?limit=50")}
    for code, (title, text) in texts.items():
        l = LOCALES.get(code, code); a = {"name": title, "description": text}
        if l in loc and all(loc[l]["attributes"][k] == v for k, v in a.items()): continue
        if APPLY and l in loc:
            asc.call("PATCH", f"/v1/inAppPurchaseLocalizations/{loc[l]['id']}", {"data": {"type": "inAppPurchaseLocalizations", "id": loc[l]["id"], "attributes": a}})
        elif APPLY:
            asc.call("POST", "/v1/inAppPurchaseLocalizations", {"data": {"type": "inAppPurchaseLocalizations", "attributes": {"locale": l, **a},
                     "relationships": {"inAppPurchaseV2": ref("inAppPurchases", iap)}}})
        say(f"{pid}: {l} {title}")
    plan = maybe(f"/v2/inAppPurchases/{iap}/iapPriceSchedule?include=manualPrices")
    if plan and plan.get("included"): print(f"  ok    {pid} has a price")
    else:
        point = price_point(f"/v2/inAppPurchases/{iap}/pricePoints", price)
        if APPLY:
            asc.call("POST", "/v1/inAppPurchasePriceSchedules", {
                "data": {"type": "inAppPurchasePriceSchedules", "relationships": {
                    "inAppPurchase": ref("inAppPurchases", iap), "baseTerritory": ref("territories", BASE),
                    "manualPrices": {"data": [{"type": "inAppPurchasePrices", "id": "${new}"}]}}},
                "included": [{"type": "inAppPurchasePrices", "id": "${new}", "attributes": {"startDate": None},
                              "relationships": {"inAppPurchasePricePoint": ref("inAppPurchasePricePoints", point)}}]})
        say(f"{pid}: EUR {price}")
    available = maybe(f"/v2/inAppPurchases/{iap}/inAppPurchaseAvailability")
    if available and available.get("data"): print(f"  ok    {pid} availability is set")
    else:
        where = [t for t in territories if t not in EXCLUDED]
        if APPLY:
            asc.call("POST", "/v1/inAppPurchaseAvailabilities", {"data": {"type": "inAppPurchaseAvailabilities",
                "attributes": {"availableInNewTerritories": False}, "relationships": {
                    "inAppPurchase": ref("inAppPurchases", iap),
                    "availableTerritories": {"data": [{"type": "territories", "id": t} for t in where]}}}})
        say(f"{pid}: {len(where)} territories")
    data = SHOT.read_bytes(); md5 = hashlib.md5(data).hexdigest()
    old = (maybe(f"/v2/inAppPurchases/{iap}/appStoreReviewScreenshot") or {}).get("data")
    if old and old["attributes"].get("sourceFileChecksum") == md5: print(f"  ok    {pid} review screenshot"); return
    if APPLY:
        kind = "inAppPurchaseAppStoreReviewScreenshots"
        if old: asc.call("DELETE", f"/v1/{kind}/{old['id']}")
        new = asc.call("POST", f"/v1/{kind}", {"data": {"type": kind, "attributes": {"fileName": SHOT.name, "fileSize": len(data)},
                       "relationships": {"inAppPurchaseV2": ref("inAppPurchases", iap)}}})["data"]
        for op in new["attributes"]["uploadOperations"]:
            part = data[op["offset"]:op["offset"] + op["length"]]
            urllib.request.urlopen(urllib.request.Request(op["url"], data=part, method=op["method"],
                                   headers={h["name"]: h["value"] for h in op["requestHeaders"]})).read()
        asc.call("PATCH", f"/v1/{kind}/{new['id']}", {"data": {"type": kind, "id": new["id"], "attributes": {"uploaded": True, "sourceFileChecksum": md5}}})
    say(f"{pid}: review screenshot")

territories = [t["id"] for t in pages("/v1/territories?limit=200")]
assert EXCLUDED <= set(territories)
app_free()
app_available(territories)
have = {i["attributes"]["productId"]: i["id"] for i in pages(f"/v1/apps/{APP}/inAppPurchasesV2?limit=200")}
for p in PRODUCTS: product(*p, have, territories)
for i in pages(f"/v1/apps/{APP}/inAppPurchasesV2?limit=200"): print(" ", i["attributes"]["productId"], i["attributes"]["state"])
