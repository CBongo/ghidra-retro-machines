#!/usr/bin/env bash
# TMS9900 register-model prototype (bead grm-1.12.1, docs/ti994a-memory-map.md section 1).
# Usage: bash tools/recon/ti99/regmodel/run.sh WORKDIR [MODES]
#   WORKDIR  a scratch directory; a throwaway Ghidra profile and project go there
#   MODES    joined with _, default 0_0w_1_2_2a:
#            0 registers through WP, 0w the same with WP assumed, 1 RAM at the known WP,
#            2 register file, 2a register file with aliases and the other workspace marked
# Needs GRM_GHIDRA_INSTALL. Prints the listing and the decompiled C of each routine.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="${1:?scratch directory}"; modes="${2:-0_0w_1_2_2a}"
g="$(cygpath -m "${GRM_GHIDRA_INSTALL:?the Ghidra install}")"
mkdir -p "$work"; work="$(cygpath -m "$work")"
here="$(cygpath -m "$here")"
version="$(sed -n 's/^application.version=//p' "$g/Ghidra/application.properties")"
ext="$work/home/ghidra/ghidra_${version}_PUBLIC/Extensions/tiproto"
mkdir -p "$ext/data/languages" "$work/proj"
printf 'name=tiproto\ndescription=prototype\nauthor=\ncreatedOn=\nversion=%s\n' "$version" > "$ext/extension.properties"
touch "$ext/Module.manifest"
cp -f "$here"/language/* "$ext/data/languages/"
cp="$(for j in "$g"/Ghidra/Framework/{SoftwareModeling,Generic,Utility}/lib/*.jar; do printf '%s;' "$j"; done)"
MSYS2_ARG_CONV_EXCL='*' java -cp "$cp" ghidra.pcodeCPort.slgh_compile.SleighCompile "$ext/data/languages/tiproto.slaspec"
python -I "$here/asm.py" "$work/t.bin" "$work/t.labels"
export GHIDRA_HEADLESS_JAVA_OPTIONS="-Dapplication.settingsdir=$work/home -Dapplication.cachedir=$work/home/cache"
"$g/support/analyzeHeadless.bat" "$work/proj" p1 -import "$work/t.bin" -processor TMS9900P:BE:16:proto \
	-loader BinaryLoader -loader-baseAddr A000 -noanalysis -scriptPath "$here" \
	-postScript TiProto.java "$work/t.labels" "$(stat -c %s "$work/t.bin")" "$modes" -deleteProject < /dev/null \
	| sed 's/^INFO  TiProto.java> //; s/(GhidraScript)//'
