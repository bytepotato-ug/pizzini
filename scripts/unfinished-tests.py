#!/usr/bin/env python3
"""List the Swift Testing tests that started but did not end in an xcodebuild log."""
import re
import sys

text = open(sys.argv[1], errors="replace").read()
started = re.findall(r"\u25c7 Test (?!run |case )(.+?) started\.", text)
ended = set(re.findall(r"Test (?!run |case )(.+?)(?: with \d+ test cases?)? (?:passed after|failed after|skipped)", text))
open_tests = [t for t in started if t not in ended]
print(f"{len(started)} tests started, {len(open_tests)} did not end:")
for name in open_tests[:40]:
    print("  " + name)
