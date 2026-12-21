#!/usr/bin/env bash
# Manual spike build: javac + aapt2 + d8 + apksigner.
# Used because the Gradle daemon cannot connect in this VM right now;
# the Gradle build files in the repo remain the canonical build.
set -euo pipefail
cd "$(dirname "$0")/.."
export JAVA_HOME="${JAVA_HOME:-$HOME/workspace/toolchain/jdk17}"
export PATH="$JAVA_HOME/bin:$PATH"
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/workspace/toolchain/android-sdk}}"
BT="$SDK/build-tools/34.0.0"
ANDROID_JAR="$SDK/platforms/android-34/android.jar"
OUT="${SIGIL_BUILD_OUT:-/tmp/sigil-build}"
CP_SEP=":"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*)
    CP_SEP=";"
    OUT="$(cygpath -m "$OUT")"
    SDK="$(cygpath -m "$SDK")"
    BT="$SDK/build-tools/34.0.0"
    ANDROID_JAR="$SDK/platforms/android-34/android.jar"
    [ -n "${SIGIL_KEYSTORE:-}" ] && SIGIL_KEYSTORE="$(cygpath -m "$SIGIL_KEYSTORE")"
    [ -n "${SIGIL_KEYSTORE_PASS_FILE:-}" ] && SIGIL_KEYSTORE_PASS_FILE="$(cygpath -m "$SIGIL_KEYSTORE_PASS_FILE")"
    ;;
esac
rm -rf "$OUT"; mkdir -p "$OUT/deps" "$OUT/classes"

# version: single source of truth, bumped by tools/release.sh
VERSION_CODE=$(sed -n 's/^versionCode=//p' version.properties)
VERSION_NAME=$(sed -n 's/^versionName=//p' version.properties)
if [ -z "$VERSION_CODE" ] || [ -z "$VERSION_NAME" ]; then
  echo "ERROR: version.properties must contain versionCode and versionName" >&2
  exit 1
fi
echo "building sigil $VERSION_NAME (code $VERSION_CODE)"

# signing key: ONE persistent keystore OUTSIDE the repo (public repo, no secrets).
# Every build must use the same key or Android refuses update-installs.
# If it is missing, FAIL LOUDLY — never silently generate a different key.
KEYSTORE=${SIGIL_KEYSTORE:-$HOME/workspace/sigil-signing/sigil.keystore}
KEYSTORE_PASS_FILE=${SIGIL_KEYSTORE_PASS_FILE:-$HOME/workspace/sigil-signing/keystore.pass}
if [ ! -f "$KEYSTORE" ]; then
  echo "ERROR: signing keystore not found at $KEYSTORE" >&2
  echo "Restore it from the vault copy (sigil signing key) to that path, or set SIGIL_KEYSTORE." >&2
  echo "Refusing to generate a new key: a new key cannot update-install over existing installs." >&2
  exit 1
fi
if [ ! -f "$KEYSTORE_PASS_FILE" ]; then
  echo "ERROR: keystore password file not found at $KEYSTORE_PASS_FILE" >&2
  echo "Restore it from the vault copy, or set SIGIL_KEYSTORE_PASS_FILE." >&2
  exit 1
fi

# deps (test + compile-only xposed api)
curl -sSL -o "$OUT/deps/junit.jar" https://repo1.maven.org/maven2/junit/junit/4.13.2/junit-4.13.2.jar
curl -sSL -o "$OUT/deps/hamcrest.jar" https://repo1.maven.org/maven2/org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar
curl -sSL -o "$OUT/deps/xposed-api.jar" https://api.xposed.info/de/robv/android/xposed/api/82/api-82.jar
curl -sSL -o "$OUT/deps/bcprov.jar" https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.78.1/bcprov-jdk18on-1.78.1.jar
curl -sSL -o "$OUT/deps/json.jar" https://repo1.maven.org/maven2/org/json/json/20240303/json-20240303.jar
ls -la "$OUT/deps"

# aidl -> java
mkdir -p "$OUT/aidl"
"$BT/aidl" -p"$SDK/platforms/android-34/framework.aidl" -I protocol/src/main/aidl -o "$OUT/aidl" \
  protocol/src/main/aidl/io/github/fahadbinhussain/sigil/protocol/ISigilProvider.aidl

# protocol classes
find protocol/src/main/java "$OUT/aidl" -name '*.java' > "$OUT/protocol-sources.txt"
javac -encoding UTF-8 -source 17 -target 17 -cp "$ANDROID_JAR" -d "$OUT/classes/protocol" @"$OUT/protocol-sources.txt"
echo "protocol compiled"

# unit tests (pure java)
find protocol/src/test/java -name '*.java' > "$OUT/test-sources.txt"
javac -encoding UTF-8 -cp "$OUT/classes/protocol${CP_SEP}$OUT/deps/junit.jar" -d "$OUT/classes/test" @"$OUT/test-sources.txt"
java -cp "$OUT/classes/protocol${CP_SEP}$OUT/classes/test${CP_SEP}$OUT/deps/junit.jar${CP_SEP}$OUT/deps/hamcrest.jar" \
  org.junit.runner.JUnitCore \
  io.github.fahadbinhussain.sigil.protocol.SafeParcelTest \
  io.github.fahadbinhussain.sigil.protocol.WebAuthnTest \
  io.github.fahadbinhussain.sigil.protocol.OtaManifestTest

# bitwarden provider core (pure java) + tests
mkdir -p "$OUT/classes/provider-bitwarden"
javac -encoding UTF-8 -source 17 -target 17 -cp "$ANDROID_JAR${CP_SEP}$OUT/classes/protocol${CP_SEP}$OUT/deps/bcprov.jar${CP_SEP}$OUT/deps/json.jar" \
  -d "$OUT/classes/provider-bitwarden" \
  provider-bitwarden/src/main/java/io/github/fahadbinhussain/sigil/bitwarden/BwCrypto.java \
  provider-bitwarden/src/main/java/io/github/fahadbinhussain/sigil/bitwarden/BwApi.java \
  provider-bitwarden/src/main/java/io/github/fahadbinhussain/sigil/bitwarden/BwVault.java
find provider-bitwarden/src/test/java -name '*.java' > "$OUT/provider-test-sources.txt"
javac -encoding UTF-8 -cp "$OUT/classes/provider-bitwarden${CP_SEP}$OUT/deps/bcprov.jar${CP_SEP}$OUT/deps/json.jar${CP_SEP}$OUT/deps/junit.jar" \
  -d "$OUT/classes/test" @"$OUT/provider-test-sources.txt"
java -cp "$OUT/classes/provider-bitwarden${CP_SEP}$OUT/classes/test${CP_SEP}$OUT/deps/bcprov.jar${CP_SEP}$OUT/deps/json.jar${CP_SEP}$OUT/deps/junit.jar${CP_SEP}$OUT/deps/hamcrest.jar" \
  org.junit.runner.JUnitCore \
  io.github.fahadbinhussain.sigil.bitwarden.BwCryptoTest \
  io.github.fahadbinhussain.sigil.bitwarden.BwVaultTest


# framework native-adapter pure-java tests (requestJson/origin/assetlinks)
mkdir -p "$OUT/classes/framework-pure"
javac -encoding UTF-8 -source 17 -target 17 -cp "$OUT/deps/json.jar" \
  -d "$OUT/classes/framework-pure" \
  framework/src/main/java/io/github/fahadbinhussain/sigil/NativeRequest.java \
  framework/src/main/java/io/github/fahadbinhussain/sigil/AssetLinks.java \
  framework/src/main/java/io/github/fahadbinhussain/sigil/NativeAllowlist.java \
  framework/src/main/java/io/github/fahadbinhussain/sigil/NativeProtocol.java
find framework/src/test/java -name '*.java' > "$OUT/framework-test-sources.txt"
javac -encoding UTF-8 -cp "$OUT/classes/framework-pure${CP_SEP}$OUT/deps/json.jar${CP_SEP}$OUT/deps/junit.jar" \
  -d "$OUT/classes/test" @"$OUT/framework-test-sources.txt"
java -cp "$OUT/classes/framework-pure${CP_SEP}$OUT/classes/test${CP_SEP}$OUT/deps/json.jar${CP_SEP}$OUT/deps/junit.jar${CP_SEP}$OUT/deps/hamcrest.jar" \
  org.junit.runner.JUnitCore \
  io.github.fahadbinhussain.sigil.NativeAdapterTest

D8="$BT/d8"
[ -f "$D8" ] || D8="$BT/d8.bat"
APKSIGNER="$BT/apksigner"
[ -f "$APKSIGNER" ] || APKSIGNER="$BT/apksigner.bat"

build_app() {
  local module=$1 name=$2 extra_cp=$3 extra_dex=${4:-}
  local work="$OUT/$name"
  mkdir -p "$work/gen" "$work/classes" "$work/res-compiled"
  if [ -d "$module/src/main/res" ]; then
    "$BT/aapt2" compile --dir "$module/src/main/res" -o "$work/res-compiled"
  fi
  local res_args=()
  for f in "$work"/res-compiled/*.flat; do [ -e "$f" ] && res_args+=("$f"); done
  "$BT/aapt2" link -o "$work/base.apk" -I "$ANDROID_JAR" \
    --manifest "$module/src/main/AndroidManifest.xml" \
    --java "$work/gen" --min-sdk-version 28 --target-sdk-version 33 \
    --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
    "${res_args[@]}"
  find "$module/src/main/java" "$work/gen" -name '*.java' > "$work/sources.txt"
  javac -encoding UTF-8 -source 17 -target 17 -cp "$ANDROID_JAR${CP_SEP}$OUT/classes/protocol$extra_cp" \
    -d "$work/classes" @"$work/sources.txt"
  # dex app + protocol classes
  mkdir -p "$work/dex"
  (cd "$work/classes" && find . -name '*.class' | sed 's#^\./##') | tr -d '\r' > "$work/class-list.txt"
  (cd "$OUT/classes/protocol" && find . -name '*.class' | sed 's#^\./##') | tr -d '\r' > "$work/protocol-class-list.txt"
  "$D8" --lib "$ANDROID_JAR" --min-api 28 --output "$work/dex" \
    $(sed "s#^#$work/classes/#" "$work/class-list.txt") \
    $(sed "s#^#$OUT/classes/protocol/#" "$work/protocol-class-list.txt") \
    $extra_dex
  cp "$work/base.apk" "$work/unsigned.apk"
  (cd "$work/dex" && zip -q "$work/unsigned.apk" classes.dex)
  if [ -d "$module/src/main/assets" ]; then
    (cd "$module/src/main" && zip -qr "$work/unsigned.apk" assets)
  fi
  echo "$name packaged"
}


# ---- sample-app: third-party stand-in, androidx.credentials only ----
# Pinned runtime closure for the passkey path (versions from the
# credentials / credentials-play-services-auth 1.3.0 POMs, highest wins).
# NOT dexed: androidx.fragment/lifecycle/core-ktx etc. that Gradle would
# also pull via play-services-auth — nothing on the Credential Manager
# passkey path loads them; d8 missing-class warnings name them loudly.
# If the phone ever throws NoClassDefFoundError for one, add it here.
# Deps are cached outside $OUT (pinned maven artifacts are immutable);
# delete the cache dir to force a re-fetch.
build_sample() {
  local work="$OUT/sigil-sample"
  local cache="${SIGIL_DEPS_CACHE:-$HOME/.cache/sigil-manual-deps}"
  mkdir -p "$work/gen" "$work/classes" "$work/res-compiled" "$work/aars" "$cache"
  local google_maven="https://maven.google.com"
  local central="https://repo1.maven.org/maven2"
  local aars=(
    "credentials-1.3.0.aar $google_maven/androidx/credentials/credentials/1.3.0/credentials-1.3.0.aar"
    "credentials-play-services-auth-1.3.0.aar $google_maven/androidx/credentials/credentials-play-services-auth/1.3.0/credentials-play-services-auth-1.3.0.aar"
    "play-services-auth-21.1.1.aar $google_maven/com/google/android/gms/play-services-auth/21.1.1/play-services-auth-21.1.1.aar"
    "play-services-fido-21.0.0.aar $google_maven/com/google/android/gms/play-services-fido/21.0.0/play-services-fido-21.0.0.aar"
    "googleid-1.1.0.aar $google_maven/com/google/android/libraries/identity/googleid/googleid/1.1.0/googleid-1.1.0.aar"
    "play-services-auth-base-18.0.10.aar $google_maven/com/google/android/gms/play-services-auth-base/18.0.10/play-services-auth-base-18.0.10.aar"
    "play-services-auth-api-phone-18.0.2.aar $google_maven/com/google/android/gms/play-services-auth-api-phone/18.0.2/play-services-auth-api-phone-18.0.2.aar"
    "play-services-base-18.3.0.aar $google_maven/com/google/android/gms/play-services-base/18.3.0/play-services-base-18.3.0.aar"
    "play-services-basement-18.3.0.aar $google_maven/com/google/android/gms/play-services-basement/18.3.0/play-services-basement-18.3.0.aar"
    "play-services-tasks-18.1.0.aar $google_maven/com/google/android/gms/play-services-tasks/18.1.0/play-services-tasks-18.1.0.aar"
  )
  local jars=(
    "collection-1.4.2.jar $google_maven/androidx/collection/collection/1.4.2/collection-1.4.2.jar"
    "annotation-1.5.0.jar $google_maven/androidx/annotation/annotation/1.5.0/annotation-1.5.0.jar"
    "kotlin-stdlib-1.8.22.jar $central/org/jetbrains/kotlin/kotlin-stdlib/1.8.22/kotlin-stdlib-1.8.22.jar"
    "kotlinx-coroutines-core-jvm-1.7.3.jar $central/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.7.3/kotlinx-coroutines-core-jvm-1.7.3.jar"
  )
  local entry file url
  for entry in "${aars[@]}" "${jars[@]}"; do
    file=${entry%% *}; url=${entry#* }
    if [ ! -s "$cache/$file" ]; then
      echo "fetching sample dep $file"
      curl -sSL -o "$cache/$file.tmp" "$url"
      mv "$cache/$file.tmp" "$cache/$file"
    fi
  done
  local dex_inputs=()
  for entry in "${aars[@]}"; do
    file=${entry%% *}
    local dir="$work/aars/${file%.aar}"
    mkdir -p "$dir"
    unzip -qo "$cache/$file" -d "$dir"
    dex_inputs+=("$dir/classes.jar")
    for extra in "$dir"/libs/*.jar; do [ -e "$extra" ] && dex_inputs+=("$extra"); done
    if [ -d "$dir/res" ]; then
      "$BT/aapt2" compile --dir "$dir/res" -o "$work/res-compiled"
    fi
  done
  for entry in "${jars[@]}"; do
    file=${entry%% *}
    dex_inputs+=("$cache/$file")
  done
  local res_args=()
  for f in "$work"/res-compiled/*.flat; do [ -e "$f" ] && res_args+=("$f"); done
  "$BT/aapt2" link -o "$work/base.apk" -I "$ANDROID_JAR" \
    --manifest sample-app/src/main/AndroidManifest.xml \
    --java "$work/gen" --min-sdk-version 28 --target-sdk-version 33 \
    --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" \
    "${res_args[@]}"
  find sample-app/src/main/java "$work/gen" -name '*.java' > "$work/sources.txt"
  javac -encoding UTF-8 -source 17 -target 17 \
    -cp "$ANDROID_JAR${CP_SEP}$work/aars/credentials-1.3.0/classes.jar${CP_SEP}$cache/annotation-1.5.0.jar${CP_SEP}$cache/kotlin-stdlib-1.8.22.jar" \
    -d "$work/classes" @"$work/sources.txt"
  mkdir -p "$work/dex"
  (cd "$work/classes" && find . -name '*.class' | sed 's#^\./##') | tr -d '\r' > "$work/class-list.txt"
  "$D8" --lib "$ANDROID_JAR" --min-api 28 --output "$work/dex" \
    $(sed "s#^#$work/classes/#" "$work/class-list.txt") \
    "${dex_inputs[@]}"
  cp "$work/base.apk" "$work/unsigned.apk"
  (cd "$work/dex" && zip -q "$work/unsigned.apk" classes*.dex)
  echo "sigil-sample packaged (dex files: $(ls "$work/dex" | tr '\n' ' '))"
}

build_app framework sigil-framework "${CP_SEP}$OUT/deps/xposed-api.jar"
build_app dummy-provider sigil-dummy-provider ""
build_app provider-bitwarden sigil-bitwarden-provider "${CP_SEP}$OUT/deps/bcprov.jar" "$OUT/deps/bcprov.jar"
build_sample

# sign with the persistent key (checked above; never regenerated here)
mkdir -p dist
for name in sigil-framework sigil-dummy-provider sigil-bitwarden-provider sigil-sample; do
  "$BT/zipalign" -f 4 "$OUT/$name/unsigned.apk" "$OUT/$name/aligned.apk"
  "$APKSIGNER" sign --ks "$KEYSTORE" --ks-pass "file:$KEYSTORE_PASS_FILE" \
    --out "dist/$name-$VERSION_NAME.apk" "$OUT/$name/aligned.apk"
  "$APKSIGNER" verify --print-certs "dist/$name-$VERSION_NAME.apk" | head -2
done
ls -la dist/*-"$VERSION_NAME".apk
sha256sum dist/*-"$VERSION_NAME".apk
