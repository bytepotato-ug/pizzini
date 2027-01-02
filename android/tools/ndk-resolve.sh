#!/usr/bin/env bash
# Resolves the Android NDK directory. Meant to be sourced. The version comes from android/ndk-version.txt so that a
# release built on a workstation uses the same NDK as CI instead of whichever is newest on disk.
# ANDROID_NDK_HOME still wins when set. Usage: pizzini_resolve_ndk <android-dir>   (prints the directory)
pizzini_resolve_ndk() {
  local android="$1" version sdk
  if [[ -n "${ANDROID_NDK_HOME:-}" ]]; then
    echo "$ANDROID_NDK_HOME"
    return 0
  fi
  version="$(tr -d '[:space:]' < "$android/ndk-version.txt" 2>/dev/null || true)"
  [[ "$version" =~ ^[0-9]+(\.[0-9]+)+$ ]] || { echo "android/ndk-version.txt is missing or does not hold a version" >&2; return 1; }
  sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/opt/homebrew/share/android-commandlinetools}}"
  [[ -d "$sdk/ndk/$version" ]] || { echo "NDK $version not found under $sdk/ndk (sdkmanager \"ndk;$version\", or set ANDROID_NDK_HOME)" >&2; return 1; }
  echo "$sdk/ndk/$version"
}
