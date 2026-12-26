#!/usr/bin/env bash
# Which instructions exist only because a descriptor's symbol sets are on (bead grm-7y4n; the trap is
# grm-oidi's: Ghidra's EntryPointAnalyzer tries every label in memory with contents as a routine).
#
#   bash tools/banktest/symbol-set-code.sh [--no-build] [--out DIR] --loader NAME --sets A,B,... \
#        [--opts "LOADER OPTIONS"] FILE...
#
# Imports every FILE twice with analysis, once with the named symbol sets off and once with them on
# (two analyzeHeadless side by side), and compares the instruction lists. For each file it prints
#   SETCODE <file> off=<n> on=<n> added=<n> removed=<n>
# then each added (+) and removed (-) instruction, at most 60 of each; all are in DIR/<n>.diff.
# "added" is what to read: an added instruction that is not real code sits on or after a name that
# should be `kind: variable`.
#
# --opts words are passed in both runs (loader options, or -processor for a raw file); @VAR is the file that environment variable
# names. DIR defaults to build/symbol-set-code. Exit 0 when every import worked, whatever the counts.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=tools/banktest/lib/common.sh
source "$SCRIPT_DIR/lib/common.sh"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

NO_BUILD=0 OUT="$REPO_ROOT/build/symbol-set-code" LOADER="" SETS="" OPTS="" FILES=()
while [ $# -gt 0 ]; do
	case "$1" in
		--no-build) NO_BUILD=1; shift ;;
		--out) OUT="$2"; shift 2 ;;
		--loader) LOADER="$2"; shift 2 ;;
		--sets) SETS="$2"; shift 2 ;;
		--opts) OPTS="$2"; shift 2 ;;
		-h | --help) sed -n '2,18p' "$0"; exit 0 ;;
		-*) echo "ERROR: unknown option $1" >&2; exit 2 ;;
		*) FILES+=("$1"); shift ;;
	esac
done
if [ -z "$LOADER" ] || [ -z "$SETS" ] || [ "${#FILES[@]}" -eq 0 ]; then
	echo "ERROR: --loader, --sets and at least one file are needed (see --help)" >&2
	exit 2
fi
for f in "${FILES[@]}"; do
	[ -f "$f" ] || { echo "ERROR: no such file: $f" >&2; exit 2; }
done

grm_default_headless
grm_preflight unit
grm_print_identity_banners ab row
grm_headless_timeout_init 200 90
mkdir -p "$OUT"
rm -f "$OUT"/[0-9][0-9].{off,on,diff} "$OUT"/{off,on}.log
WORK="$(grm_work_dir symbol-set-code)" || exit 1
grm_on_exit "rm -rf '$WORK'"

LOADER_ARGS=()
for word in $OPTS; do # intentionally unquoted: several words
	case "$word" in
		@*)
			mkdir -p "$WORK/opt"
			var="${word#@}"
			copy="$WORK/opt/$(sanitize "$(basename "${!var}")")"
			cp -f "${!var}" "$copy"
			LOADER_ARGS+=("$(native "$copy")")
			;;
		*) LOADER_ARGS+=("$word") ;;
	esac
done

# Plain names for the .bat launcher; the extension stays, because loaders may look at it.
IMPORTS=()
for i in "${!FILES[@]}"; do
	n="$(printf '%02d' "$i")"
	ext="$(basename "${FILES[$i]}")"
	case "$ext" in *.*) ext=".${ext##*.}" ;; *) ext="" ;; esac
	cp -f "${FILES[$i]}" "$WORK/$n$ext"
	IMPORTS+=(-import "$(native "$WORK/$n$ext")")
done

run_side() { # <off|on> <true|false>
	local side="$1" value="$2" set args=()
	mkdir -p "$WORK/$side" "$WORK/proj_$side"
	for set in ${SETS//,/ }; do args+=("-loader-symbols-$set" "$value"); done
	REALROM_WORK_DIR="$(native "$WORK/$side")" run_headless_timed "${#FILES[@]}" "$side" \
		"$OUT/$side.log" "$(native "$WORK/proj_$side")" \
		"$GHIDRA_HEADLESS" "$(native "$WORK/proj_$side")" headless "${IMPORTS[@]}" -loader "$LOADER" \
		"${args[@]}" ${LOADER_ARGS[@]+"${LOADER_ARGS[@]}"} \
		-scriptPath "$(native "$SCRIPT_DIR")" -postScript dump/InstructionListDump.java -deleteProject
}
run_side off false &
pid=$!
run_side on true
wait "$pid"

status=0
for i in "${!FILES[@]}"; do
	n="$(printf '%02d' "$i")"
	name="$(basename "${FILES[$i]}")"
	if [ ! -e "$WORK/off/$n.ild" ] || [ ! -e "$WORK/on/$n.ild" ]; then
		echo "SETCODE $name FAILED: no instruction list (logs: $OUT/off.log, $OUT/on.log)"
		status=1
		continue
	fi
	# Address and instruction only: a function that grows is not a new instruction.
	for side in off on; do
		tr -d '\r' <"$WORK/$side/$n.ild" | sed -E 's/^ILD //; s/ fn=[^ ]*$//' | LC_ALL=C sort >"$OUT/$n.$side"
	done
	{
		LC_ALL=C comm -13 "$OUT/$n.off" "$OUT/$n.on" | sed 's/^/+ /'
		LC_ALL=C comm -23 "$OUT/$n.off" "$OUT/$n.on" | sed 's/^/- /'
	} >"$OUT/$n.diff"
	echo "SETCODE $name off=$(wc -l <"$OUT/$n.off") on=$(wc -l <"$OUT/$n.on")" \
		"added=$(grep -c '^+' "$OUT/$n.diff") removed=$(grep -c '^-' "$OUT/$n.diff")  ($n.diff)"
	grep '^+' "$OUT/$n.diff" | head -60
	grep '^-' "$OUT/$n.diff" | head -60
done
exit "$status"
