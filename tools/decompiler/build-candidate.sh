#!/usr/bin/env bash
# Build a decompiler candidate from source: the Ghidra 12.2 decompiler tree, candidate 14's full
# diff, then the given apply scripts in order (grm-949h.11; was a scratchpad script per candidate).
#
# Usage: bash tools/decompiler/build-candidate.sh <work dir> <output exe> <apply script>...
#   <work dir>     scratch dir; <work dir>/cpp is (re)created from $GRM_GHIDRA_SRC
#   <output exe>   where tools/decompiler/build.sh copies the binary (prints its sha256)
#   <apply script> names under tools/decompiler/, applied in order
# Candidate 19 = apply-hf5h21.py apply-w2rm.py apply-hf5h36.py
# Candidate 21 = candidate 19 + apply-hf5h34.py
# Candidate 22 = candidate 21 + apply-949h11.py
# Candidate 23 = candidate 22 + apply-hf5h35.py (apply-hf5h39.py is HELD, see its docstring)
# Candidate 23c = candidate 23 + apply-hf5h39.py (installed 2026-12-06)
# Candidate 24 = candidate 23c + apply-hf5h19.py
# Candidate 25 = candidate 24 + apply-hf5h40.py
# Candidate 26 = candidate 25 + apply-w2sn.py
# Run from the repo root. Add the printed sha256 to grm_decompiler_build_name
# (tools/banktest/lib/common.sh), and gate it on a shadow install (tools/banktest/mkshadow.ps1).
set -eu
work="${1:?usage: build-candidate.sh <work dir> <output exe> <apply script>...}"
out="${2:?usage: build-candidate.sh <work dir> <output exe> <apply script>...}"
shift 2
: "${GRM_GHIDRA_SRC:?set GRM_GHIDRA_SRC to the Ghidra source checkout}"
src="$GRM_GHIDRA_SRC/Ghidra/Features/Decompiler/src/decompile/cpp"
diff="$PWD/build/decompiler-candidates/grm-hf5h20-full-vs-12.2.diff"
[ -f "$diff" ] || { echo "missing $diff" >&2; exit 1; }
rm -rf "$work"
mkdir -p "$work"
cp -Rf "$src" "$work/cpp"
# The tree's CRLF would defeat the diff's and the apply scripts' anchors.
sed -i 's/\r$//' "$work"/cpp/*.cc "$work"/cpp/*.hh "$work"/cpp/*.y "$work"/cpp/*.l
patch -s -d "$work" -p2 < "$diff"
for p in "$@"; do
	echo "apply $p"
	python -I "tools/decompiler/$p" "$work/cpp"
done
# Back-date the grammar sources so make uses the checked-in parsers rather than wanting bison.
touch -d '2000-01-01' "$work"/cpp/*.y "$work"/cpp/*.l
bash tools/decompiler/build.sh "$work/cpp" "$out"
