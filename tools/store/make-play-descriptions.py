#!/usr/bin/env python3
"""Write playDescription (the Google Play full description) into docs/store/texts/<code>.json.

The Play description is the Apple one with exactly two bullets swapped (docs/store/play-android-bullets.json):
the key protection and the received files, which differ on Android (secure hardware only where the phone has it;
pictures show a small thumbnail, while the Apple app keeps previews off by default). Run again after any change to a description; check-texts.py
fails when playDescription is stale.   Usage: python3 tools/store/make-play-descriptions.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2] / "docs/store"
SWAP = json.loads((ROOT / "play-android-bullets.json").read_text())


def play_description(lang: str, description: str) -> str:
    lines = description.split("\n")
    idx = [i for i, l in enumerate(lines) if l.startswith("• ")]
    if len(idx) != 8:
        raise SystemExit(f"{lang}: expected 8 bullets, found {len(idx)}")
    lines[idx[0]] = "• " + SWAP[lang]["keys"]   # Apple: key protected by the device's secure hardware
    lines[idx[2]] = "• " + SWAP[lang]["files"]  # Apple: files stored, previews off by default
    return "\n".join(lines)


if __name__ == "__main__":
    for f in sorted((ROOT / "texts").glob("*.json")):
        t = json.loads(f.read_text())
        t["playDescription"] = play_description(f.stem, t["description"])
        f.write_text(json.dumps(t, ensure_ascii=False, indent=2) + "\n")
        print("ok", f.stem)
