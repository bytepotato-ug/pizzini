"""Store-Texte fuer vor-einreichung.py ("beschreibungenAus"): liest docs/store/texts/<code>.json
(eine Quelle, dieselbe, die tools/store/upload-appstore.py hochlaedt)."""
import json
from pathlib import Path

TEXTS = Path(__file__).resolve().parents[2] / "docs/store/texts"
LOCALES = {"en": "en-US", "de": "de-DE", "es": "es-ES", "fr": "fr-FR", "nb": "no", "nl": "nl-NL",
           "sl": "sl-SI"}


def lesen():
    out = {}
    for datei in sorted(TEXTS.glob("*.json")):
        d = json.loads(datei.read_text(encoding="utf-8"))
        out[LOCALES.get(datei.stem, datei.stem)] = {
            "name": d["name"], "subtitle": d["subtitle"], "keywords": d["keywords"],
            "promotionalText": d["promotionalText"], "description": d["description"]}
    return out
