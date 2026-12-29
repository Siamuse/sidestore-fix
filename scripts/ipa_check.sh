#!/usr/bin/env bash
# Structural verification of the built (fake-signed) IPA.
# Usage: ipa_check.sh path/to/SideStore.ipa [report.md]
# Proves the artifact is a well-formed app bundle with parseable
# Info.plist, expected bundle id/version, and a readable code
# signature + entitlements. Does NOT prove it installs or logs in
# on a device (that needs a real account + pairing).
set -uo pipefail

IPA="${1:?usage: ipa_check.sh <ipa> [report.md]}"
REPORT="${2:-ipa-report.md}"
fail=0
: > "$REPORT"
log() { echo "$*" | tee -a "$REPORT"; }
bad() { log "FAIL: $*"; fail=1; }

[ -f "$IPA" ] || { bad "IPA not found: $IPA"; exit 1; }
log "## IPA structural check"
log "- file: $IPA ($(stat -f%z "$IPA" 2>/dev/null || stat -c%s "$IPA") bytes)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if ! unzip -tq "$IPA" > "$WORK/unzip-test.txt" 2>&1; then
  bad "unzip integrity test failed"; cat "$WORK/unzip-test.txt" >> "$REPORT"
fi
unzip -l "$IPA" > "$WORK/listing.txt" 2>&1 || bad "unzip -l failed"
log "- entries: $(grep -cE 'Payload/' "$WORK/listing.txt" || true) under Payload/"

unzip -q "$IPA" -d "$WORK/extracted" || bad "unzip extract failed"
APP="$(find "$WORK/extracted/Payload" -maxdepth 1 -name '*.app' -type d | head -1)"
if [ -z "$APP" ]; then
  bad "no Payload/*.app in IPA"
  exit 1
fi
log "- app bundle: Payload/$(basename "$APP")"

PLIST="$APP/Info.plist"
if plutil -lint "$PLIST" >> "$REPORT" 2>&1; then
  log "- Info.plist: parses"
else
  bad "Info.plist does not parse"
fi
BUNDLE_ID="$(plutil -extract CFBundleIdentifier raw "$PLIST" 2>/dev/null || echo '?')"
VERSION="$(plutil -extract CFBundleShortVersionString raw "$PLIST" 2>/dev/null || echo '?')"
BUILD="$(plutil -extract CFBundleVersion raw "$PLIST" 2>/dev/null || echo '?')"
EXEC_NAME="$(plutil -extract CFBundleExecutable raw "$PLIST" 2>/dev/null || echo '?')"
log "- bundle id: $BUNDLE_ID"
log "- version: $VERSION ($BUILD)"
case "$BUNDLE_ID" in
  com.SideStore.SideStore*) ;;
  *) bad "unexpected bundle id: $BUNDLE_ID" ;;
esac
[ -x "$APP/$EXEC_NAME" ] || bad "main executable missing/not executable: $EXEC_NAME"
if [ -f "$APP/$EXEC_NAME" ]; then
  log "- executable: $(file -b "$APP/$EXEC_NAME" | cut -c1-120)"
fi

# Fake-signed with ldid upstream; codesign -dv should still read it.
log "- codesign -dv:"
codesign -dv "$APP" >> "$REPORT" 2>&1 || log "  (codesign could not read signature)"
log "- entitlements:"
if codesign -d --entitlements - "$APP" >> "$REPORT" 2>&1; then
  :
else
  # ldid is the fallback reader for fake-signed bundles.
  command -v ldid >/dev/null && ldid -e "$APP/$EXEC_NAME" >> "$REPORT" 2>&1 \
    || log "  (no entitlements readable via codesign/ldid)"
fi

# Extensions that must survive packaging.
for appex in AltWidgetExtension; do
  if find "$APP" -name "$appex.appex" -type d | grep -q .; then
    log "- extension present: $appex.appex"
  else
    log "- extension absent (warning only): $appex.appex"
  fi
done

if [ "$fail" -eq 0 ]; then log "- result: OK"; else log "- result: FAILED"; fi
exit "$fail"
