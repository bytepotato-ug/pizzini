#!/usr/bin/env bash
# Strict reader and checker for the pins of the reproducible relay build
# (scripts/relay-build-pins.env). Meant to be sourced.
#
# The pins file is data, never code: it is not executed or sourced. Every
# line is either blank, a comment, or exactly NAME='value' with one of three
# known names, and each value must match a fixed pattern. A value that does
# not fit (a leading '-' in the image, a space-separated option in the apt
# list, a shell metacharacter) is refused before it can reach a command line.
#
# Functions:
#   relay_pins_check          validate RELAY_BASE_IMAGE, APT_PINS and
#                             DEBIAN_SNAPSHOT from the environment
#   relay_pins_read FILE      parse FILE into those three variables, then check

RELAY_PIN_IMAGE_RE='^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$'
RELAY_PIN_APT_RE='^[a-z0-9][a-z0-9+.-]*=[A-Za-z0-9.+~:-]+( [a-z0-9][a-z0-9+.-]*=[A-Za-z0-9.+~:-]+)*$'
RELAY_PIN_SNAPSHOT_RE='^[0-9]{8}T[0-9]{6}Z$'

relay_pins_check() {
    local bad=0
    if [[ ! "${RELAY_BASE_IMAGE:-}" =~ $RELAY_PIN_IMAGE_RE ]]; then
        echo "error: RELAY_BASE_IMAGE must be a digest-pinned image reference (name:tag@sha256:<64 hex>)." >&2
        bad=1
    fi
    if [[ ! "${APT_PINS:-}" =~ $RELAY_PIN_APT_RE ]]; then
        echo "error: APT_PINS must be space-separated name=version pairs and nothing else." >&2
        bad=1
    fi
    if [[ ! "${DEBIAN_SNAPSHOT:-}" =~ $RELAY_PIN_SNAPSHOT_RE ]]; then
        echo "error: DEBIAN_SNAPSHOT must be a snapshot.debian.org timestamp (YYYYMMDDThhmmssZ)." >&2
        bad=1
    fi
    return "$bad"
}

relay_pins_read() {
    local file="$1" line name value
    local have_image=0 have_apt=0 have_snapshot=0
    local line_re="^([A-Z_]+)='([^']*)'\$"
    RELAY_BASE_IMAGE=""
    APT_PINS=""
    DEBIAN_SNAPSHOT=""
    [[ -f "$file" ]] || { echo "error: pins file $file not found." >&2; return 1; }
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ -z "$line" || "$line" == "#"* ]]; then
            continue
        fi
        if [[ ! "$line" =~ $line_re ]]; then
            echo "error: $file has a line that is not NAME='value'." >&2
            return 1
        fi
        name="${BASH_REMATCH[1]}"
        value="${BASH_REMATCH[2]}"
        case "$name" in
            RELAY_BASE_IMAGE)
                [[ "$have_image" -eq 0 ]] || { echo "error: $file sets $name twice." >&2; return 1; }
                have_image=1; RELAY_BASE_IMAGE="$value" ;;
            APT_PINS)
                [[ "$have_apt" -eq 0 ]] || { echo "error: $file sets $name twice." >&2; return 1; }
                have_apt=1; APT_PINS="$value" ;;
            DEBIAN_SNAPSHOT)
                [[ "$have_snapshot" -eq 0 ]] || { echo "error: $file sets $name twice." >&2; return 1; }
                have_snapshot=1; DEBIAN_SNAPSHOT="$value" ;;
            *)
                echo "error: $file sets a name that is not allowed." >&2
                return 1 ;;
        esac
    done < "$file"
    if [[ $((have_image + have_apt + have_snapshot)) -ne 3 ]]; then
        echo "error: $file must set RELAY_BASE_IMAGE, APT_PINS and DEBIAN_SNAPSHOT." >&2
        return 1
    fi
    relay_pins_check
}
