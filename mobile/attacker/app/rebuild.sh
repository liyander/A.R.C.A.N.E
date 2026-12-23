#!/usr/bin/env bash
# Rebuilds classes.dex, the code of the ARCANE test app, from src/. Only needed after changing the Java
# source; ARCANE itself embeds the result and never runs this.
#
# Needs a Java 11 (or newer) runtime, curl, and an Android SDK with build-tools and a platform, found through
# ANDROID_HOME. The compiler is a pinned Eclipse compiler, so every machine produces the same bytes.
set -euo pipefail
cd "$(dirname "$0")"

SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-${LOCALAPPDATA:-$HOME/Android}/Android/Sdk}}"
SDK="${SDK//\\//}"
TOOLS="$SDK/build-tools/${BUILD_TOOLS:-36.0.0}"
PLATFORM="$SDK/platforms/${PLATFORM:-android-36}/android.jar"
ECJ_VERSION=3.32.0
ECJ_SHA256=07e034c44a019c0c6394a06ee7b5c344e5518f6083c0fd046f2d8fd16a6760e2

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
native() { if command -v cygpath >/dev/null; then cygpath -m "$1"; else echo "$1"; fi; }
W="$(native "$WORK")"

ECJ="${ECJ_JAR:-$WORK/ecj.jar}"
[ -f "$ECJ" ] || curl -sSfL -o "$ECJ" "https://repo1.maven.org/maven2/org/eclipse/jdt/ecj/$ECJ_VERSION/ecj-$ECJ_VERSION.jar"
echo "$ECJ_SHA256  $ECJ" | sha256sum -c --quiet -

mkdir "$WORK/classes"
java -jar "$(native "$ECJ")" -encoding UTF-8 -source 8 -target 8 -bootclasspath "$PLATFORM" -proc:none \
  -warn:-deprecation -g:lines,source -d "$W/classes" src
java -cp "$TOOLS/lib/d8.jar" com.android.tools.r8.D8 --release --min-api 24 --lib "$PLATFORM" --output "$W" \
  $(find "$W/classes" -name '*.class' | sort)
cp "$WORK/classes.dex" classes.dex

# The test compares both sums, so a changed source without a rebuild fails.
{
  echo "$(sha256sum < classes.dex | cut -d' ' -f1)  classes.dex"
  echo "$(find src -name '*.java' | LC_ALL=C sort | xargs cat | tr -d '\r' | sha256sum | cut -d' ' -f1)  src"
} > SHA256SUMS
cat SHA256SUMS
