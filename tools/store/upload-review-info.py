#!/usr/bin/env python3
"""Fill the App Store Connect fields a submission needs besides the texts (nothing is submitted):
category, content rights, copyright, privacy policy URL per language, support URL per language,
age rating questionnaire, review notes and review contact (iOS and macOS version).

Usage: python3 tools/store/upload-review-info.py [--dry-run] [--notes-only]
  --notes-only  touch nothing but the review notes of the editable versions (the notes carry the card of the review
                contact, docs/REVIEW-CONTACT.md, and are read back byte for byte)
The review contact is copied from the editable-or-latest version of another house app
(FairAuth), never typed here.
"""
import json, sys
from pathlib import Path
import asc

APP = "6844949173"
HERE = Path(__file__).resolve().parents[2] / "Marketing/appstore"
COPYRIGHT = "2026 BYTEPOTATO UG (haftungsbeschränkt)"
SUPPORT = "https://pizzini.app/support/"
PRIVACY = {"de-DE": "https://pizzini.app/datenschutz/"}
PRIVACY_DEFAULT = "https://pizzini.app/privacy/"
EDITABLE = {"PREPARE_FOR_SUBMISSION", "DEVELOPER_REJECTED", "REJECTED", "METADATA_REJECTED"}
NOTES = {"IOS": HERE / "pruefnotizen.txt", "MAC_OS": HERE / "pruefnotizen-mac.txt"}
DRY = "--dry-run" in sys.argv
NOTES_ONLY = "--notes-only" in sys.argv

# Answers, checked against the code: a private messenger (messaging and user content: yes),
# no location sharing, no web browser, no ads, no gambling, nothing else.
AGE = {"advertising": False, "ageAssurance": False, "alcoholTobaccoOrDrugUseOrReferences": "NONE",
       "contests": "NONE", "datingAndRelationships": False, "gambling": False,
       "gamblingSimulated": "NONE", "gunsOrOtherWeapons": "NONE", "healthOrWellnessTopics": False,
       "horrorOrFearThemes": "NONE", "lootBox": False, "matureOrSuggestiveThemes": "NONE",
       "medicalOrTreatmentInformation": "NONE", "messagingAndChat": True, "parentalControls": False,
       "profanityOrCrudeHumor": "NONE", "sexualContentGraphicAndNudity": "NONE",
       "sexualContentOrNudity": "NONE", "sharedLocation": False, "socialMedia": False,
       "unrestrictedWebAccess": False, "userGeneratedContent": True,
       "violenceCartoonOrFantasy": "NONE", "violenceRealistic": "NONE",
       "violenceRealisticProlongedGraphicOrSadistic": "NONE"}


def pages(path):
    out = []
    while path:
        r = asc.call("GET", path); out += r["data"]
        n = r.get("links", {}).get("next"); path = n.replace(asc.API, "") if n else None
    return out


def patch(kind, id_, attrs=None, rels=None):
    body = {"type": kind, "id": id_}
    if attrs is not None: body["attributes"] = attrs
    if rels is not None: body["relationships"] = rels
    if DRY: print(f"  would PATCH {kind} {id_[:8]} {list((attrs or {}).keys()) or list((rels or {}).keys())}"); return
    asc.call("PATCH", f"/v1/{kind}/{id_}", {"data": body})


# review contact from another house app
src = asc.call("GET", "/v1/apps?filter[bundleId]=com.bytepotato.fairauth")["data"][0]["id"]
contact = {}
for v in pages(f"/v1/apps/{src}/appStoreVersions?limit=20"):
    d = (asc.call("GET", f"/v1/appStoreVersions/{v['id']}/appStoreReviewDetail").get("data") or {}).get("attributes", {})
    fields = ("contactFirstName", "contactLastName", "contactPhone", "contactEmail")
    if all(d.get(f) for f in fields):
        contact = {f: d[f] for f in fields}; break
assert contact, "no review contact found on the reference app"

if not NOTES_ONLY:
    print("app")
    patch("apps", APP, {"contentRightsDeclaration": "DOES_NOT_USE_THIRD_PARTY_CONTENT"})

    infos = [i for i in pages(f"/v1/apps/{APP}/appInfos") if i["attributes"].get("appStoreState") in EDITABLE]
    for info in infos:
        print("app info", info["id"][:8])
        patch("appInfos", info["id"], rels={"primaryCategory": {"data": {"type": "appCategories", "id": "SOCIAL_NETWORKING"}}})
        for loc in pages(f"/v1/appInfos/{info['id']}/appInfoLocalizations?limit=50"):
            url = PRIVACY.get(loc["attributes"]["locale"], PRIVACY_DEFAULT)
            if loc["attributes"].get("privacyPolicyUrl") != url:
                patch("appInfoLocalizations", loc["id"], {"privacyPolicyUrl": url})
        decl = asc.call("GET", f"/v1/appInfos/{info['id']}/ageRatingDeclaration")["data"]
        patch("ageRatingDeclarations", decl["id"], AGE)

for ver in pages(f"/v1/apps/{APP}/appStoreVersions"):
    if ver["attributes"]["appStoreState"] not in EDITABLE: continue
    plat = ver["attributes"]["platform"]
    print("version", plat, ver["id"][:8])
    if not NOTES_ONLY:
        patch("appStoreVersions", ver["id"], {"copyright": COPYRIGHT, "releaseType": "AFTER_APPROVAL"})
        for loc in pages(f"/v1/appStoreVersions/{ver['id']}/appStoreVersionLocalizations?limit=50"):
            if loc["attributes"].get("supportUrl") != SUPPORT:
                patch("appStoreVersionLocalizations", loc["id"], {"supportUrl": SUPPORT})
    notes = NOTES[plat].read_text(encoding="utf-8").strip()
    assert len(notes) <= 4000, len(notes)
    det = (asc.call("GET", f"/v1/appStoreVersions/{ver['id']}/appStoreReviewDetail").get("data"))
    assert det or not NOTES_ONLY, "no review detail exists yet: run without --notes-only first"
    attrs = {"notes": notes} if NOTES_ONLY else {"notes": notes, "demoAccountRequired": False, **contact}
    if DRY: print(f"  would set review notes ({len(notes)} chars) and contact"); continue
    if det:
        asc.call("PATCH", f"/v1/appStoreReviewDetails/{det['id']}", {"data": {"type": "appStoreReviewDetails", "id": det["id"], "attributes": attrs}})
    else:
        asc.call("POST", "/v1/appStoreReviewDetails", {"data": {"type": "appStoreReviewDetails", "attributes": attrs,
                 "relationships": {"appStoreVersion": {"data": {"type": "appStoreVersions", "id": ver["id"]}}}}})
    got = asc.call("GET", f"/v1/appStoreVersions/{ver['id']}/appStoreReviewDetail")["data"]["attributes"]
    assert got["notes"] == notes, "notes were not stored byte for byte"
print("done" + (" (dry run)" if DRY else ""))
