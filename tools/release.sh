#!/usr/bin/env bash
# One-command sigil release: bump versionCode, build all APKs, publish a
# GitHub Release, update ota/manifest.json, push. Installed apps then offer
# the update in-app on next launch (see OtaUpdater).
#
# usage: tools/release.sh <versionName>        e.g. tools/release.sh 0.1.1-spike
#        FORCE_FLOOR=<code> tools/release.sh <versionName>
#          raises minSupportedVersionCode (clamped to the new build);
#          without it the previous manifest's floor is carried over.
#
# Requires: clean working tree (commit code first), gh auth, and the
# persistent signing key (see tools/build-manual.sh). Any failure aborts
# loudly; the manifest is only pushed after the release assets exist, so a
# failed run never points installed apps at a missing download.
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION_NAME=${1:-}
if [ -z "$VERSION_NAME" ]; then
  echo "ERROR: usage: tools/release.sh <versionName>   e.g. tools/release.sh 0.1.1-spike" >&2
  exit 1
fi
if ! printf '%s' "$VERSION_NAME" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  echo "ERROR: versionName '$VERSION_NAME' does not look like x.y.z[-suffix]" >&2
  exit 1
fi

if [ -n "$(git status --porcelain)" ]; then
  echo "ERROR: working tree is not clean. Commit your code changes first," >&2
  echo "so the release assets always match code that is in the repo:" >&2
  git status --short >&2
  exit 1
fi
gh auth status >/dev/null

OLD_CODE=$(sed -n 's/^versionCode=//p' version.properties)
NEW_CODE=$((OLD_CODE + 1))
TAG="v$VERSION_NAME"
echo "releasing sigil $VERSION_NAME (code $OLD_CODE -> $NEW_CODE), tag $TAG"

# floor: carry the previous manifest's floor over, never derive it from the
# build being published; FORCE_FLOOR raises it deliberately; clamp either way.
PREV_FLOOR=1
if [ -f ota/manifest.json ]; then
  PREV_FLOOR=$(python3 -c "
import json
m = json.load(open('ota/manifest.json'))
print(m['apps']['io.github.fahadbinhussain.sigil']['minSupportedVersionCode'])")
fi
FLOOR=${FORCE_FLOOR:-$PREV_FLOOR}
if [ "$FLOOR" -gt "$NEW_CODE" ]; then FLOOR=$NEW_CODE; fi
if [ "$FLOOR" -lt 1 ]; then FLOOR=1; fi
echo "minSupportedVersionCode: $FLOOR (previous floor $PREV_FLOOR)"

# bump version everywhere it is recorded
printf 'versionCode=%s\nversionName=%s\n' "$NEW_CODE" "$VERSION_NAME" > version.properties
sed -i -E "s/versionCode [0-9]+/versionCode $NEW_CODE/; s/versionName '[^']*'/versionName '$VERSION_NAME'/" \
  framework/build.gradle dummy-provider/build.gradle provider-bitwarden/build.gradle

# build both APKs (unit tests run inside; persistent signing key required)
bash tools/build-manual.sh

FRAMEWORK_APK="dist/sigil-framework-$VERSION_NAME.apk"
DUMMY_APK="dist/sigil-dummy-provider-$VERSION_NAME.apk"
BITWARDEN_APK="dist/sigil-bitwarden-provider-$VERSION_NAME.apk"
SAMPLE_APK="dist/sigil-sample-$VERSION_NAME.apk"
for apk in "$FRAMEWORK_APK" "$DUMMY_APK" "$BITWARDEN_APK" "$SAMPLE_APK"; do
  if [ ! -f "$apk" ]; then
    echo "ERROR: expected build output $apk is missing" >&2
    exit 1
  fi
done

# commit + push the version bump first, so the release tag points at it
git add version.properties framework/build.gradle dummy-provider/build.gradle provider-bitwarden/build.gradle provider-bitwarden/build.gradle
git commit -m "sigil $VERSION_NAME (code $NEW_CODE)"
git push

# publish APKs as release assets; only after this succeeds does the
# manifest get pointed at them
if gh release view "$TAG" >/dev/null 2>&1; then
  echo "release $TAG exists, replacing assets"
  gh release upload "$TAG" "$FRAMEWORK_APK" "$DUMMY_APK" "$BITWARDEN_APK" "$SAMPLE_APK" --clobber
else
  gh release create "$TAG" "$FRAMEWORK_APK" "$DUMMY_APK" "$BITWARDEN_APK" "$SAMPLE_APK" \
    --title "sigil $VERSION_NAME" \
    --notes "sigil $VERSION_NAME (versionCode $NEW_CODE). framework + dummy + bitwarden provider + sample app APKs; installed apps update in-app via ota/manifest.json. sample app is a native passkey test app, no ota."
fi
RELEASE_URL=$(gh release view "$TAG" --json url -q .url)
echo "release: $RELEASE_URL"

# write the OTA manifest with real size/sha256 of the built APKs
mkdir -p ota
VERSION_NAME="$VERSION_NAME" NEW_CODE="$NEW_CODE" FLOOR="$FLOOR" TAG="$TAG" \
FRAMEWORK_APK="$FRAMEWORK_APK" DUMMY_APK="$DUMMY_APK" BITWARDEN_APK="$BITWARDEN_APK" python3 - <<'PYEOF'
import hashlib, json, os

def entry(apk):
    data = open(apk, 'rb').read()
    return {
        "versionName": os.environ["VERSION_NAME"],
        "versionCode": int(os.environ["NEW_CODE"]),
        "minSupportedVersionCode": int(os.environ["FLOOR"]),
        "sizeBytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "downloadUrl": "https://github.com/FahadBinHussain/sigil/releases/download/"
                       + os.environ["TAG"] + "/" + os.path.basename(apk),
    }

manifest = {"apps": {
    "io.github.fahadbinhussain.sigil": entry(os.environ["FRAMEWORK_APK"]),
    "io.github.fahadbinhussain.sigil.dummy": entry(os.environ["DUMMY_APK"]),
    "io.github.fahadbinhussain.sigil.bitwarden": entry(os.environ["BITWARDEN_APK"]),
}}
with open("ota/manifest.json", "w") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
print(json.dumps(manifest, indent=2))
PYEOF

git add ota/manifest.json
git commit -m "ota manifest $VERSION_NAME"
git push

# verify what installed apps will actually see
MANIFEST_URL="https://raw.githubusercontent.com/FahadBinHussain/sigil/main/ota/manifest.json"
echo "verifying live manifest: $MANIFEST_URL"
curl -sSL "$MANIFEST_URL?ts=$(date +%s)" | grep -q "\"versionCode\": $NEW_CODE" || {
  echo "ERROR: live manifest does not show versionCode $NEW_CODE yet (CDN cache?)" >&2
  exit 1
}
for apk in "$FRAMEWORK_APK" "$DUMMY_APK" "$BITWARDEN_APK" "$SAMPLE_APK"; do
  url="https://github.com/FahadBinHussain/sigil/releases/download/$TAG/$(basename "$apk")"
  code=$(curl -sIL -o /dev/null -w '%{http_code}' "$url")
  echo "download check $url -> HTTP $code"
  if [ "$code" != "200" ]; then
    echo "ERROR: release asset not downloadable: $url (HTTP $code)" >&2
    exit 1
  fi
done
echo "done: sigil $VERSION_NAME (code $NEW_CODE) live; installed apps will offer it on next launch"
echo "manifest: $MANIFEST_URL"
echo "release:  $RELEASE_URL"
