#!/usr/bin/env python3
"""Print the failed tests of an .xcresult bundle, one line per failure."""
import json
import subprocess
import sys

out = subprocess.run(
    ["xcrun", "xcresulttool", "get", "test-results", "summary", "--path", sys.argv[1]],
    check=True, capture_output=True, text=True).stdout
summary = json.loads(out)
failures = summary.get("testFailures", [])
print(f"result {summary.get('result')}: {summary.get('passedTests')} passed, "
      f"{summary.get('failedTests')} failed, {summary.get('skippedTests')} skipped")
for f in failures:
    text = " ".join(f.get("failureText", "").split())
    print(f"  {f.get('testIdentifierString') or f.get('testName')}: {text[:600]}")
