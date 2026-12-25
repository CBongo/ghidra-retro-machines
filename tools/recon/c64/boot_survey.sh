#!/usr/bin/env bash
# Boot C64 disk images with the extension's C64BootRun and print where each run stops (grm-5c93.11).
# Usage: bash tools/recon/c64/boot_survey.sh MAX_STEPS RAM_DUMP_DIR|- IMAGE_OR_DIR...
# Needs compiled classes (./gradlew compileJava), GRM_C64_KERNAL and GRM_C64_BASIC.
set -euo pipefail
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
classes="$root/build/classes/java/main"
out="$root/build/boot-survey"
mkdir -p "$out"
javac -nowarn -cp "$classes" -d "$out" "$root/tools/recon/c64/BootRunSurvey.java"
case "$(uname -s)" in MINGW* | MSYS* | CYGWIN*) sep=';' ;; *) sep=':' ;; esac
java -cp "$out$sep$classes" retromachines.cbm.BootRunSurvey "$@"
