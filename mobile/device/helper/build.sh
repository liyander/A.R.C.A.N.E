#!/bin/sh
# Rebuilds ../helper.dex from src/. Only needed after changing the Java source;
# ARCANE embeds the built file, so nobody running it needs Java or an SDK.
# Usage: build.sh <java> <ecj.jar> <r8.jar>
#   ecj 3.39.0:  repo1.maven.org/maven2/org/eclipse/jdt/ecj/3.39.0/ecj-3.39.0.jar
#   r8 8.5.35:   dl.google.com/android/maven2/com/android/tools/r8/8.5.35/r8-8.5.35.jar
set -e
java=$1 ecj=$2 r8=$3
cd "$(dirname "$0")"
rm -rf build && mkdir -p build/stubs build/stubclasses build/classes build/out
awk '/^\/\/\/\/ /{f="build/stubs/" $2 ".java"; d=f; sub(/\/[^\/]*$/,"",d); system("mkdir -p " d); p=$2; sub(/\/[^\/]*$/,"",p); gsub(/\//,".",p); print "package " p ";" > f; next} f{print > f}' stubs.txt
"$java" -jar "$ecj" -8 -proc:none -nowarn -d build/stubclasses build/stubs
"$java" -jar "$ecj" -8 -proc:none -nowarn -cp build/stubclasses -d build/classes src
"$java" -cp "$r8" com.android.tools.r8.D8 --release --min-api 30 --classpath build/stubclasses --output build/out $(find build/classes -name '*.class')
cp build/out/classes.dex ../helper.dex
rm -rf build
