#!/usr/bin/env bash
# Import every Apple IIgs OMF load file on the ProDOS images in GRM_APPLE2_ROM_DIR with the staged
# extension, analyze it, and dump its instructions, to compare two builds (grm-1.10.16).
#
#   bash tools/recon/apple2/omf-sweep.sh OUTDIR [--no-build] [--jobs N] [--post SCRIPT]...
#
# Writes OUTDIR/ild/<name>.ild per file (InstructionListDump) and OUTDIR/log/<shard>.log. Prints
# totals: files, instructions, Error bookmarks. --post adds a read-only postScript (a path under
# tools/banktest). Files are split over N headless JVMs (default 6). Diff two OUTDIR/ild folders.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../banktest" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
# shellcheck source=../../banktest/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
[ $# -ge 1 ] || { sed -n '2,10p' "$0"; exit 2; }
OUT="$1"; shift
# shellcheck disable=SC2034 # read by grm_preflight
NO_BUILD=0
JOBS=6
POST=()
while [ $# -gt 0 ]; do
	case "$1" in
		--no-build) NO_BUILD=1 ;;
		--jobs) JOBS="$2"; shift ;;
		--post) POST+=(-postScript "$2"); shift ;;
		*) echo "unknown option $1" >&2; exit 2 ;;
	esac
	shift
done
[ ! -e "$OUT" ] || { echo "$OUT exists; name a new folder" >&2; exit 2; }
mkdir -p "$OUT/files" "$OUT/ild" "$OUT/log" "$OUT/proj"
OUT="$(cd "$OUT" && { pwd -W 2>/dev/null || pwd; })"
cd "$REPO_ROOT"
grm_default_headless
grm_preflight unit
python -I tools/recon/apple2/prodos_files.py --extract "$OUT/files" > "$OUT/log/extract.log"
mapfile -t FILES < <(find "$OUT/files" -type f | sort)
[ "${#FILES[@]}" -gt 0 ] || { echo "no load files; is GRM_APPLE2_ROM_DIR set?" >&2; exit 1; }
for i in "${!FILES[@]}"; do
	s=$((i % JOBS))
	mkdir -p "$OUT/in/$s"
	# No dots: the dump's name would lose what follows one, and two files could share it.
	name="$(basename "${FILES[$i]}")"
	mv -f "${FILES[$i]}" "$OUT/in/$s/${name//./_}"
done
export REALROM_WORK_DIR="$OUT/ild"
pids=()
for ((s = 0; s < JOBS; s++)); do
	[ -d "$OUT/in/$s" ] || continue
	mkdir -p "$OUT/proj/$s"
	# Each job has its own cache: they would wait for one lock whenever a type archive is opened.
	GHIDRA_HEADLESS_JAVA_OPTIONS="${GHIDRA_HEADLESS_JAVA_OPTIONS:-} -Dapplication.cachedir=$OUT/cache/$s" \
	"$GHIDRA_HEADLESS" "$OUT/proj/$s" p -import "$OUT/in/$s" -loader AppleOmfLoader \
		-scriptPath "$REPO_ROOT/tools/banktest" \
		-postScript dump/InstructionListDump.java -postScript probe/ErrorBookmarkProbe.java \
		"${POST[@]}" -deleteProject </dev/null > "$OUT/log/$s.log" 2>&1 &
	pids+=($!)
done
fail=0
for p in "${pids[@]}"; do wait "$p" || fail=1; done
total() { cat "$OUT"/log/[0-9]*.log | sed -n "s/.*$1 total[= ]\([0-9]*\).*/\1/p" | awk '{n+=$1} END {print n+0}'; }
echo "SWEEP files=${#FILES[@]} dumped=$(find "$OUT/ild" -name '*.ild' | wc -l) instructions=$(total ILD) errors=$(total ERRBM) headless_failures=$fail"
exit "$fail"
