#!/usr/bin/env bash
# Shared checks of the Play upload scripts (android/tools/play-hochladen.sh, tools/store/upload-play.sh). Meant to be
# sourced; every function prints the reason to stderr and returns non-zero instead of exiting, so tests can call them.

# Everything that ends up inside the ssh command line or the release metadata must be a plain token. The values are
# operator-controlled, but they are typed into a shell on a machine that also holds the Play service account key.
pizzini_valid_version_name() {
  [[ "$1" =~ ^[0-9A-Za-z.+_-]+$ ]] || { echo "versionName '$1' contains characters outside [0-9A-Za-z.+_-]" >&2; return 1; }
}

pizzini_valid_version_code() {
  [[ "$1" =~ ^[0-9]+$ ]] || { echo "versionCode '$1' is not a number" >&2; return 1; }
}

# The upload host and the paths on it are deployment details, so they come from the operator's environment and are
# never committed. Usage: pizzini_require_upload_env  (checks PIZZINI_PLAY_UPLOAD_HOST, _NODE and _ACCOUNT)
pizzini_require_upload_env() {
  local name
  for name in PIZZINI_PLAY_UPLOAD_HOST PIZZINI_PLAY_UPLOAD_NODE PIZZINI_PLAY_UPLOAD_ACCOUNT; do
    [[ -n "${!name:-}" ]] || {
      echo "$name is not set. The upload goes through a host that holds the Play service account key:" >&2
      echo "  PIZZINI_PLAY_UPLOAD_HOST     ssh alias of that host" >&2
      echo "  PIZZINI_PLAY_UPLOAD_NODE     absolute path of node on that host" >&2
      echo "  PIZZINI_PLAY_UPLOAD_ACCOUNT  absolute path of the service account key file on that host" >&2
      return 1
    }
  done
  [[ "$PIZZINI_PLAY_UPLOAD_HOST" =~ ^[A-Za-z0-9][A-Za-z0-9._@-]*$ ]] || { echo "PIZZINI_PLAY_UPLOAD_HOST is not a plain ssh alias" >&2; return 1; }
  [[ "$PIZZINI_PLAY_UPLOAD_NODE" =~ ^/[A-Za-z0-9._/+-]+$ ]] || { echo "PIZZINI_PLAY_UPLOAD_NODE is not a plain absolute path" >&2; return 1; }
  [[ "$PIZZINI_PLAY_UPLOAD_ACCOUNT" =~ ^/[A-Za-z0-9._/+-]+$ ]] || { echo "PIZZINI_PLAY_UPLOAD_ACCOUNT is not a plain absolute path" >&2; return 1; }
}

# Compares the native libraries built here with the hash list CI wrote for the same commit (android-hashes.txt: lines of
# "<sha256>  <path>"). Only the libpizzini_ffi.so lines are compared; the APK lines differ by signing. Every library
# built here must appear in the CI list with the same hash, and the CI list must not carry a library missing here.
# Usage: pizzini_compare_library_hashes <ci-list> <repo-root>
pizzini_compare_library_hashes() {
  local ci="$1" root="$2" want have rc=0
  want="$(grep 'libpizzini_ffi\.so$' "$ci" | awk '{print $1 "  " $2}' | sort || true)"
  [[ -n "$want" ]] || { echo "the CI hash list has no libpizzini_ffi.so entries" >&2; return 1; }
  have="$(cd "$root" && shasum -a 256 android/core/build/rust/jniLibs/*/libpizzini_ffi.so | awk '{print $1 "  " $2}' | sort)"
  if [[ "$want" != "$have" ]]; then
    echo "libraries built here differ from the CI build of the same commit:" >&2
    diff <(echo "$want") <(echo "$have") >&2 || true
    rc=1
  fi
  return $rc
}
