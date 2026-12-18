#!/usr/bin/env bash
# Scripted real-ROM A/B (bead grm-5jjs). Turns the hand-run procedure documented across the
# realrom-ab-needs-rebuild / realrom-howto / which-script-builds-the-extension bd memories into
# one command, with the grm-mej.2 "both sides must actually differ" guard ENFORCED instead of
# merely printed.
#
# THE KEY ENABLER: git worktrees. Each side gets its own throwaway worktree, and therefore its
# own REPO_ROOT and its own per-worktree build/ghidra-home -- so "forgot to rebuild between
# sides" is structurally impossible rather than a discipline you must remember. This also means
# the sides could run concurrently (not done here, to keep the script simple and the output
# readable; nothing prevents it later).
#
# WHAT grm-4t2d MADE REDUNDANT: the bead's original sketch called for, per side,
#   `build-and-test.sh check nes-banking` THEN `realrom-test.sh check ...`
# As of grm-4t2d option (e), realrom-test.sh builds and stages the extension itself
# (gradle stageExtensionForTests) before analyzing -- so this script calls realrom-test.sh ONLY.
# Running build-and-test.sh per side first would just pay for the same build twice.
#
# Usage:
#   ab-test.sh [options] [SET ...] REF_A REF_B [REF_C]
#   ab-test.sh --dirty   [options] REF_B
#
#   REF_A, REF_B, REF_C   git refs (commit/branch/tag). Three refs compares adjacent pairs,
#                         named BASE/MID/TIP (attributing two commits separately).
#   --dirty REF           side A is the CURRENT working tree, UNTOUCHED -- no worktree, no
#                         checkout, your uncommitted changes are the side. Side B (REF) gets a
#                         worktree as usual. A dirty tree cannot be checked out twice, so this
#                         is the only way to A/B uncommitted work; the alternative is committing
#                         it to a throwaway branch and passing two refs instead.
#                         Mutually exclusive with supplying REF_A.
#
# Row selection (forwarded verbatim to realrom-test.sh; same semantics there):
#   SET ...                   positional SET names, the same vocabulary as realrom-test.sh
#                             (core, nes-curated, nes-gme, snes-cart, nes, snes, all; see
#                             `realrom-test.sh --list-sets`). Forwarded UNCHANGED to realrom-test.sh
#                             on every side, which owns set resolution. Default with none given:
#                             core (5 rows). A word is taken as a SET only if realrom-test.sh knows
#                             it, so a git ref that shares a set's name must be spelled
#                             refs/heads/<name> (or the like). The old --gme/--all flags are gone
#                             (grm-x4y1.5): use nes-gme / nes.
#   --only IDS | --except IDS filter WITHIN whichever SET(s) are named (or the core default)
#                             -- they narrow it, they do NOT widen it. An --only naming rows
#                             outside core (e.g. dodge, lwings) needs a wider SET too (nes,
#                             nes-gme, ...), or every named row is filtered out and NOTHING is
#                             compared (see grm-29a9: this used to print a false movement=NO).
#
#   *** A SINGLE-ROW A/B CAN MASK ORDER-DEPENDENT MOVEMENT. *** tmnt (grm-82u3, 2026-08-28)
#   passed on both sides of `--only tmnt` alone and FAILED on the second side of
#   `--only smb,tmnt` -- same two builds, different verdict, because Ghidra's ClassSearcher
#   indexing is apparently sensitive to which program is analyzed first in an invocation. This
#   script WARNS if --only names exactly one id with no comma. Prefer naming at least one
#   preceding row (`--only <other-id>,<id-you-care-about>`), or name a wider SET (nes, nes-gme).
#
# Repeat / nondeterminism handling (bistable-golden-sticky-states):
#   --repeat N            run EACH side N times (default 1). Sticky rows are NOT independent
#                         per-run draws -- dodge and ff1 traded places between two consecutive
#                         nes-set runs on 2026-08-28, and tmnt was byte-identical across two. The
#                         report is therefore a per-side SET of observed dump hashes per id, not
#                         a single diff. A single non-matching run proves nothing.
#
# Dump-shape / toolchain variants:
#   --raise-sample N       raise RealRomDump.java's SAMPLE constant to N on BOTH sides before
#                         running, to see WHICH sample line moved instead of just a count. This
#                         is a headless SCRIPT edit, not part of the extension, so it needs no
#                         rebuild -- but it changes the dump shape, so realrom-test.sh's own
#                         PASS/FAIL against the (unraised) golden is MEANINGLESS under this flag
#                         and this script refuses to report it as a verdict. Dump-vs-dump
#                         diffing (this script's actual comparison) remains valid.
#   --toolchain VERSION    hold source BYTE-IDENTICAL and flip ONLY the LAST side's
#                         gradle.properties' ghidraTargetVersion to VERSION (the grm-9wl6
#                         method). Because the source is unchanged, the two sides' installed
#                         EXTENSION content is expected to be IDENTICAL -- so under this flag the
#                         identity guard checks the resolved Ghidra install path instead of
#                         ext_identity(), and a note explains why ext_identity matching is
#                         expected, not a bug.
#
# Probe output (grm-2a2a.7):
#   --probe NAME.java      also A/B a diagnostic probe (tools/banktest/<NAME>.java, run on every
#                         side as REALROM_EXTRA_POSTSCRIPT). Each row's probe lines are pulled out
#                         of its headless log (probediff.py extract), diffed per adjacent pair
#                         (probediff.py diff), and summarised as probe-movement=YES|NO|UNKNOWN on
#                         the final AB-TEST line (the dump verdict and exit codes are unchanged).
#                         HOLD THE INSTRUMENT CONSTANT: a probe diff must reflect the analysis, not
#                         two versions of the probe, so the INVOKING tree's copy of the probe and of
#                         ProbeSupport.java is copied over each created worktree's own (the --dirty
#                         side IS the invoking tree and is left alone), with a note per side saying
#                         whether the side's copy was absent / identical / overridden. This is the
#                         same idea as --raise-sample patching the dump script on every side. A probe
#                         that is absent on a ref (newer than it) therefore still runs there.
#                         Probe env vars (GRM_SITES, GRM_DBR_FUNCS, ...) are inherited by both sides.
#   --probe-own            do NOT force the invoking tree's probe: each side runs its OWN copy (and
#                         must have one). Use it when the current probe references analyzer symbols
#                         an older ref lacks, so it cannot compile there (seen on f211da4~1 with
#                         DbrCensusProbe, grm-2a2a.7). The per-side note then says whether the two
#                         copies differ: if they do, a probe diff may be instrument drift, not movement.
#   --probe-key N          probediff --key: first N fields form the per-line key (default 2)
#   --probe-ignore RE      probediff --ignore (repeatable): matches become `*` before comparing
#   --probe-show N         probediff --show: keys detailed per row (default 20)
#
# Other:
#   --romdir DIR           forwarded to realrom-test.sh (repeatable). Default: GRM_ROM_DIR.
#   --keep-worktrees        do not remove the throwaway worktrees on exit (post-mortem).
#   -h | --help
#
# Batching (grm-x4y1.3): each side's realrom-test.sh runs with ITS default batch size, or whatever
# GRM_REALROM_BATCH_SIZE is exported here (inherited, both sides alike). Set it to 1 to compare
# per-row JVMs. Batch composition does not change the dumps this script diffs (they are the same
# <id>.dump files); a batch-dependent dump would show up in each side's own FAIL diagnostic.
#
# THE GRM-MEJ.2 GUARD, ENFORCED: after both sides build, this script asserts their installed
# extension identities (ext_identity(), lib/common.sh) DIFFER (or, under --toolchain, that their
# resolved Ghidra install paths differ) and ABORTS LOUDLY if they do not. A silent zero-movement
# claim from comparing a build against itself is exactly what cost grm-mej.2 a committed, pushed,
# wrong result -- this makes that outcome impossible to produce from this script rather than
# merely detectable by eye.
#
# Every side's dumps are compared DUMP-vs-DUMP, never against the golden -- unchanged from the
# hand-run procedure, and the only comparison that is meaningful under --raise-sample.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Establishes REPO_ROOT and GRM_TARGET_VERSION, and defines native()/ext_identity()/etc.
. "$SCRIPT_DIR/lib/common.sh"

usage() {
	sed -n '2,/^set -u/p' "${BASH_SOURCE[0]}" | sed '$d; s/^# \{0,1\}//'
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
	usage
	exit 0
fi

DIRTY=0
ONLY_IDS=""
EXCEPT_IDS=""
SETS=()
REPEAT=1
RAISE_SAMPLE=""
TOOLCHAIN_VERSION=""
KEEP_WORKTREES=0
ROMDIRS=()
REFS=()
PROBE=""
PROBE_KEY=2
PROBE_SHOW=20
PROBE_IGNORES=()
PROBE_OWN=0

while [ $# -gt 0 ]; do
	case "$1" in
		--dirty) DIRTY=1; shift ;;
		--only) [ $# -ge 2 ] || { echo "ERROR: --only needs an id list" >&2; exit 2; }
			ONLY_IDS="$2"; shift 2 ;;
		--except) [ $# -ge 2 ] || { echo "ERROR: --except needs an id list" >&2; exit 2; }
			EXCEPT_IDS="$2"; shift 2 ;;
		--gme|--all)
			case "$1" in --gme) repl=nes-gme ;; *) repl=nes ;; esac
			echo "ERROR: unknown option '$1' (removed in grm-x4y1.5) -- name the set positionally:" \
				"'$repl' instead of '$1'." >&2
			exit 2 ;;
		--repeat) [ $# -ge 2 ] || { echo "ERROR: --repeat needs a count" >&2; exit 2; }
			REPEAT="$2"; shift 2 ;;
		--raise-sample) [ $# -ge 2 ] || { echo "ERROR: --raise-sample needs a count" >&2; exit 2; }
			RAISE_SAMPLE="$2"; shift 2 ;;
		--toolchain) [ $# -ge 2 ] || { echo "ERROR: --toolchain needs a target ghidraTargetVersion" >&2; exit 2; }
			TOOLCHAIN_VERSION="$2"; shift 2 ;;
		--probe) [ $# -ge 2 ] || { echo "ERROR: --probe needs a Probe.java name" >&2; exit 2; }
				PROBE="$(basename "$2")"; shift 2 ;;
		--probe-key) [ $# -ge 2 ] || { echo "ERROR: --probe-key needs a count" >&2; exit 2; }
				PROBE_KEY="$2"; shift 2 ;;
		--probe-ignore) [ $# -ge 2 ] || { echo "ERROR: --probe-ignore needs a regex" >&2; exit 2; }
				PROBE_IGNORES+=("$2"); shift 2 ;;
		--probe-show) [ $# -ge 2 ] || { echo "ERROR: --probe-show needs a count" >&2; exit 2; }
				PROBE_SHOW="$2"; shift 2 ;;
		--probe-own) PROBE_OWN=1; shift ;;
		--romdir) [ $# -ge 2 ] || { echo "ERROR: --romdir needs a path" >&2; exit 2; }
			ROMDIRS+=("$2"); shift 2 ;;
		--keep-worktrees) KEEP_WORKTREES=1; shift ;;
		-h|--help) usage; exit 0 ;;
		-*) echo "ERROR: unknown option '$1'" >&2; usage >&2; exit 2 ;;
		*)
			# SET name (realrom-test.sh decides: `ids WORD` exits 0 and prints rows) or git ref.
			if [ -n "$("$SCRIPT_DIR/realrom-test.sh" ids "$1" 2>/dev/null)" ]; then
				SETS+=("$1")
			else
				REFS+=("$1")
			fi
			shift ;;
	esac
done

if [ -n "$ONLY_IDS" ] && [ -n "$EXCEPT_IDS" ]; then
	echo "ERROR: --only and --except are mutually exclusive (matches realrom-test.sh)" >&2
	exit 2
fi
if [ -n "$ONLY_IDS" ]; then
	n_ids=$(( $(printf '%s' "$ONLY_IDS" | tr -cd ',' | wc -c) + 1 ))
	if [ "$n_ids" -eq 1 ]; then
		echo "WARNING: --only names exactly ONE row ('$ONLY_IDS'). A single-row A/B can MASK" >&2
		echo "  order-dependent movement -- tmnt passed alone and failed with a preceding row" >&2
		echo "  in the same invocation (grm-82u3, 2026-08-28). Consider --only <other>,$ONLY_IDS" >&2
		echo "  or a wider SET instead. Proceeding anyway." >&2
	fi
fi

# --- grm-29a9 point 4: catch a --only that names ids outside the selected set(s), BEFORE ----
# either side runs. This is the actual user error grm-29a9 was filed over: --only/--except
# filter WITHIN the selected SET(s), they do not widen them, so an id that exists in some manifest
# but not in the selected set is silently "filtered out" by realrom-test.sh on every side --
# comparing nothing while still printing a verdict. The row list comes from realrom-test.sh's own
# read-only `ids` mode (grm-x4y1.5), so set resolution lives in exactly one place.
if [ -n "$ONLY_IDS" ]; then
	mapfile -t _rowflag_ids < <("$SCRIPT_DIR/realrom-test.sh" ids ${SETS[@]+"${SETS[@]}"} 2>/dev/null | LC_ALL=C sort -u)
	_unknown=()
	old_ifs="$IFS"; IFS=','
	for _id in $ONLY_IDS; do
		IFS="$old_ifs"
		_found=0
		for _sid in ${_rowflag_ids[@]+"${_rowflag_ids[@]}"}; do
			[ "$_sid" = "$_id" ] && { _found=1; break; }
		done
		[ "$_found" -eq 1 ] || _unknown+=("$_id")
		IFS=','
	done
	IFS="$old_ifs"
	if [ "${#_unknown[@]}" -gt 0 ]; then
		echo "WARNING: --only names id(s) NOT in the selected set (${SETS[*]:-core, the default}):" >&2
		echo "  ${_unknown[*]}" >&2
		echo "  --only/--except filter WITHIN the selected set(s); they do not widen it. The" >&2
		echo "  default is core (5 rows) -- an --only naming rows outside core needs a wider" >&2
		echo "  SET (nes, nes-gme, ...) too. As given, these id(s) will be filtered out by realrom-test.sh on" >&2
		echo "  EVERY side, comparing nothing for them (grm-29a9). Proceeding anyway." >&2
	fi
fi

# --- --probe: refuse early if the instrument does not exist in the invoking tree --------------
if [ -n "$PROBE" ]; then
	case "$PROBE" in *.java) ;; *) PROBE="$PROBE.java" ;; esac
	PROBE_REL="$(grm_script_rel "$PROBE")"
	if [ ! -f "$REPO_ROOT/tools/banktest/$PROBE_REL" ]; then
		echo "ERROR: --probe $PROBE: no such file $REPO_ROOT/tools/banktest/$PROBE_REL" >&2
		exit 2
	fi
	for _n in "$PROBE_KEY" "$PROBE_SHOW"; do
		case "$_n" in ''|*[!0-9]*) echo "ERROR: --probe-key/--probe-show need non-negative integers" >&2; exit 2 ;; esac
	done
	if [ "$PROBE_OWN" -eq 1 ]; then
		echo "== --probe $PROBE --probe-own: each side runs its OWN copy; a probe diff can be instrument drift if the copies differ (see the per-side notes) =="
	else
		echo "== --probe $PROBE: the invoking tree's copy (plus ProbeSupport.java) is forced onto every created worktree so both sides run the SAME instrument =="
	fi
elif [ "$PROBE_OWN" -eq 1 ]; then
	echo "ERROR: --probe-own needs --probe" >&2
	exit 2
fi

# --- resolve the side list -------------------------------------------------
# Each side is: LABEL, REF (empty for the dirty side), TOOLCHAIN (1 if this side gets the
# gradle.properties patch).
declare -a SIDE_LABEL SIDE_REF SIDE_TOOLCHAIN

if [ "$DIRTY" -eq 1 ]; then
	if [ "${#REFS[@]}" -ne 1 ]; then
		echo "ERROR: --dirty takes exactly one REF (the other side); got ${#REFS[@]}" >&2
		usage >&2
		exit 2
	fi
	SIDE_LABEL=(A B)
	SIDE_REF=("" "${REFS[0]}")
	SIDE_TOOLCHAIN=(0 0)
else
	case "${#REFS[@]}" in
		2) SIDE_LABEL=(A B); SIDE_REF=("${REFS[0]}" "${REFS[1]}"); SIDE_TOOLCHAIN=(0 0) ;;
		3) SIDE_LABEL=(BASE MID TIP); SIDE_REF=("${REFS[0]}" "${REFS[1]}" "${REFS[2]}"); SIDE_TOOLCHAIN=(0 0 0) ;;
		*)
			echo "ERROR: need 2 or 3 REFs (or --dirty REF); got ${#REFS[@]}: ${REFS[*]:-<none>}" >&2
			usage >&2
			exit 2
			;;
	esac
fi
N_SIDES="${#SIDE_LABEL[@]}"

if [ -n "$TOOLCHAIN_VERSION" ]; then
	SIDE_TOOLCHAIN[N_SIDES - 1]=1
	echo "== --toolchain: last side (${SIDE_LABEL[$((N_SIDES - 1))]}) gets ghidraTargetVersion=$TOOLCHAIN_VERSION =="
	echo "   Source is expected to be identical across sides under this flag; the identity" \
		"guard below checks the resolved Ghidra install, not the extension content."
fi

case "$REPEAT" in
	''|*[!0-9]*) echo "ERROR: --repeat must be a positive integer, got '$REPEAT'" >&2; exit 2 ;;
esac
if [ "$REPEAT" -lt 1 ]; then
	echo "ERROR: --repeat must be >= 1" >&2
	exit 2
fi

if [ -n "$RAISE_SAMPLE" ]; then
	case "$RAISE_SAMPLE" in
		''|*[!0-9]*) echo "ERROR: --raise-sample must be a positive integer, got '$RAISE_SAMPLE'" >&2; exit 2 ;;
	esac
	echo "== --raise-sample $RAISE_SAMPLE: RealRomDump.java's SAMPLE will be raised on every" \
		"side. realrom-test.sh's own PASS/FAIL against the (unraised) golden is MEANINGLESS" \
		"under this flag and will NOT be reported as a verdict below -- only this script's" \
		"dump-vs-dump diff is trustworthy here. =="
fi

# --- work area --------------------------------------------------------------
# WITHOUT a dot-leading path segment (bead grm-hhd / bd memory worktree-gate-dot-path):
# Ghidra's ProjectLocator rejects one, and grm_work_dir()'s automatic fallback only covers
# REPO_ROOT for the *invoking* worktree -- a throwaway worktree this script creates gets its
# own REPO_ROOT, so it is simplest to just never put one under a dotted path in the first
# place, matching the existing sibling-worktree convention already in use in this checkout
# (e.g. "ghidra-retro-machines-bisect2").
#
# grm-ad9s: REPO_ROOT alone is not good enough for THIS script -- REPO_ROOT is the INVOKING
# worktree, and when this script is itself run from an agent worktree under
# .claude/worktrees/<name>, "${REPO_ROOT}-${AB_TAG}" lands right back under .claude/, still
# dotted, and every headless import in both throwaway worktrees fails
# ('Path element starting with '.' is not permitted' from ProjectLocator -- reproduced
# 2026-09-19 via `ab-test.sh HEAD~1 HEAD --only smb` from a dotted worktree). The sibling
# convention needs to be a sibling of the MAIN checkout, not of whichever worktree happened to
# invoke the script. `git rev-parse --path-format=absolute --git-common-dir` resolves to
# <main-root>/.git regardless of which worktree runs it (worktrees share one common .git dir),
# so its parent IS the main worktree root; that is stable and correct where REPO_ROOT is not.
AB_TAG="ab-$$"
MAIN_GIT_DIR="$(git -C "$REPO_ROOT" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" || {
	echo "ERROR: could not resolve the main worktree's common .git dir via" \
		"'git -C \"$REPO_ROOT\" rev-parse --path-format=absolute --git-common-dir'" >&2
	exit 1
}
MAIN_ROOT="$(dirname "$MAIN_GIT_DIR")"
AB_BASE="${MAIN_ROOT}-${AB_TAG}"
# Defensive check, not merely aspirational: if the derivation above is ever wrong for some
# other worktree layout, fail loudly here rather than reproducing grm-ad9s's silent-import-
# failure symptom two layers downstream, inside Ghidra's ProjectLocator.
# _grm_path_has_dot_segment (lib/common.sh) is the same helper grm_work_dir() already uses for
# this exact check.
if _grm_path_has_dot_segment "$AB_BASE"; then
	echo "ERROR: resolved AB_BASE '$AB_BASE' has a dot-leading path component -- Ghidra's" \
		"ProjectLocator rejects this (bead grm-hhd / grm-ad9s). MAIN_GIT_DIR was" \
		"'$MAIN_GIT_DIR'; refusing to proceed rather than fail every import downstream." >&2
	exit 1
fi
mkdir -p "$AB_BASE" || { echo "ERROR: could not create $AB_BASE" >&2; exit 1; }
echo "== ab-test work area: $AB_BASE =="

CREATED_WORKTREES=()

# Removes only the git WORKTREES (the expensive/large resource); the logs and dump copies
# collected directly under $AB_BASE are left in place either way, so a failed run (guard abort
# or otherwise) is still diagnosable afterward. $AB_BASE itself is never rm -rf'd by this
# script -- it holds no checkout of its own, only logs/*.dump siblings -- so the user can clean
# it up by hand once done reading it.
# shellcheck disable=SC2329 # invoked indirectly: trap cleanup EXIT
cleanup() {
	if [ "$KEEP_WORKTREES" -eq 1 ]; then
		echo "== --keep-worktrees: leaving ${#CREATED_WORKTREES[@]} worktree(s) in place =="
		for wt in "${CREATED_WORKTREES[@]:-}"; do
			[ -n "$wt" ] && echo "   $wt"
		done
		return
	fi
	for wt in "${CREATED_WORKTREES[@]:-}"; do
		[ -n "$wt" ] || continue
		echo "== removing worktree $wt =="
		git -C "$REPO_ROOT" worktree remove --force "$wt" 2>&1 || \
			echo "  WARN: could not remove worktree $wt (left in place)" >&2
	done
	echo "== logs and dumps kept at $AB_BASE (rm -rf it yourself once done) =="
}
trap cleanup EXIT

# --- set up each side's checkout ---------------------------------------------------------
declare -a SIDE_ROOT
for i in $(seq 0 $((N_SIDES - 1))); do
	label="${SIDE_LABEL[$i]}"
	ref="${SIDE_REF[$i]}"
	if [ "$DIRTY" -eq 1 ] && [ "$i" -eq 0 ]; then
		SIDE_ROOT[i]="$REPO_ROOT"
		echo "== side $label: current working tree, UNTOUCHED ($REPO_ROOT) =="
	else
		wt="$AB_BASE/$label"
		echo "== side $label: git worktree add --detach $wt $ref =="
		if ! git -C "$REPO_ROOT" worktree add --detach "$wt" "$ref" >&2; then
			echo "ERROR: could not create worktree for ref '$ref'" >&2
			exit 1
		fi
		CREATED_WORKTREES+=("$wt")
		SIDE_ROOT[i]="$wt"
	fi

	if [ "${SIDE_TOOLCHAIN[$i]}" -eq 1 ]; then
		gp="${SIDE_ROOT[$i]}/gradle.properties"
		if ! grep -q '^ghidraTargetVersion=' "$gp"; then
			echo "ERROR: $gp has no ghidraTargetVersion= line to patch" >&2
			exit 1
		fi
		sed -i "s/^ghidraTargetVersion=.*/ghidraTargetVersion=$TOOLCHAIN_VERSION/" "$gp"
		echo "   patched $gp -> ghidraTargetVersion=$TOOLCHAIN_VERSION"
	fi

	if [ -n "$RAISE_SAMPLE" ]; then
		rd="${SIDE_ROOT[$i]}/tools/banktest/dump/RealRomDump.java"
		# A ref from before grm-isaz.4 keeps the scripts flat in tools/banktest.
		[ -f "$rd" ] || rd="${SIDE_ROOT[$i]}/tools/banktest/RealRomDump.java"
		if ! grep -qE 'SAMPLE = [0-9]+' "$rd"; then
			echo "ERROR: $rd has no 'SAMPLE = <n>' to raise" >&2
			exit 1
		fi
		sed -i -E "s/SAMPLE = [0-9]+/SAMPLE = $RAISE_SAMPLE/" "$rd"
		echo "   patched $rd -> SAMPLE = $RAISE_SAMPLE"
	fi

	if [ -n "$PROBE" ] && ! { [ "$DIRTY" -eq 1 ] && [ "$i" -eq 0 ]; }; then
		# Paths under tools/banktest (grm-isaz.4: the probe in its kind's subdirectory, the
		# support class in support/). A side checked out at a ref from before that move has the
		# flat layout and no package lines, so --probe cannot force today's probe onto it.
		for pf in "$PROBE_REL" support/ProbeSupport.java; do
			src="$REPO_ROOT/tools/banktest/$pf"
			dst="${SIDE_ROOT[$i]}/tools/banktest/$pf"
			if [ ! -f "$src" ]; then
				[ "$pf" = "$PROBE_REL" ] && exit 2
				continue
			fi
			if [ "$PROBE_OWN" -eq 1 ]; then
				if [ ! -f "$dst" ]; then
					[ "$pf" = "$PROBE_REL" ] && { echo "ERROR: --probe-own: $pf does not exist on ref '${SIDE_REF[$i]}'" >&2; exit 2; }
					state="absent on this ref (--probe-own: left absent)"
				elif cmp -s "$src" "$dst"; then
					state="identical to the invoking tree's (own copy used)"
				else
					state="DIFFERS from the invoking tree's (own copy used: a probe diff may be instrument drift)"
				fi
				echo "   probe file $pf: $state"
				continue
			fi
			if [ ! -f "$dst" ]; then
				state="absent on this ref, copied in"
			elif cmp -s "$src" "$dst"; then
				state="identical"
			else
				state="DIFFERENT on this ref, OVERRIDDEN with the invoking tree's"
			fi
			cp -f "$src" "$dst"
			echo "   probe file $pf: $state"
		done
	fi

	# Per-side cache: NOT reliably clean even though each worktree is its own tree -- the
	# --dirty side reuses the real repo's build/ dir, which may carry cache from an earlier
	# run. Clearing it unconditionally matches realrom-howto's "before blessing any
	# suspected-nondeterministic row" discipline, cheaply, on every side, every time.
	rm -rf "${SIDE_ROOT[$i]}/build/realrom-cache"

	# Belt and braces, no longer load-bearing. Writing this script exposed an ordering bug in
	# the runners: grm_settings_base_fallback() decides whether to use the isolated
	# build/ghidra-home settings dir by testing whether that directory ALREADY EXISTS, and it
	# ran BEFORE grm_ensure_extension_staged(), which is what creates it. On a brand-new
	# worktree -- this script's whole premise -- the check lost silently and realrom-test.sh
	# analyzed the SHARED %APPDATA% install instead of the isolated one that side had just
	# built. Commit 48b63ce fixed it at the source by staging first, so this mkdir is no
	# longer required; it is kept because it costs nothing and makes this script correct even
	# against an older checkout of the runners.
	mkdir -p "${SIDE_ROOT[$i]}/build/ghidra-home"
done

# --- run realrom-test.sh on each side ----------------------------------------------------
# NOTE on what grm-4t2d made redundant: the bead's sketch called for a `build-and-test.sh
# check nes-banking` per side before realrom-test.sh. realrom-test.sh now stages the
# extension itself (gradle stageExtensionForTests) before analyzing, so that separate build
# step is a no-op-with-extra-steps here and is deliberately NOT run.
declare -a ROWARGS
ROWARGS=()
[ "${#SETS[@]}" -gt 0 ] && ROWARGS+=("${SETS[@]}")
[ -n "$ONLY_IDS" ] && ROWARGS+=(--only "$ONLY_IDS")
[ -n "$EXCEPT_IDS" ] && ROWARGS+=(--except "$EXCEPT_IDS")

declare -a SIDE_EXTID SIDE_INSTALL
declare -A DUMP_HASHES   # key "$label:$id" -> space-separated list of sha256 dump hashes across repeats
declare -A SEEN_IDS
declare -A PROBE_HASHES  # key "$label:$id" -> distinct sha256 of the extracted probe output across repeats
# Only when --probe is given: otherwise an inherited REALROM_EXTRA_POSTSCRIPT keeps working as before.
[ -n "$PROBE" ] && export REALROM_EXTRA_POSTSCRIPT="$PROBE"

declare -A PROBE_EMPTY   # key "$label:$id" -> 1 if any repeat's probe output was empty

for i in $(seq 0 $((N_SIDES - 1))); do
	label="${SIDE_LABEL[$i]}"
	root="${SIDE_ROOT[$i]}"
	side_extid=""
	side_install=""
	echo
	echo "############################################################"
	echo "## side $label  (root: $root, ref: ${SIDE_REF[$i]:-<dirty>})"
	echo "############################################################"

	for r in $(seq 1 "$REPEAT"); do
		rep_work="$AB_BASE/work-$label-$r"
		mkdir -p "$rep_work"
		log="$AB_BASE/log-$label-$r.txt"
		echo "-- side $label repeat $r/$REPEAT (work dir: $rep_work, log: $log) --"
		# shellcheck disable=SC2086
		REALROM_WORK_DIR="$rep_work" \
			bash "$root/tools/banktest/realrom-test.sh" check "${ROWARGS[@]}" \
			${ROMDIRS[@]:+"${ROMDIRS[@]}"} >"$log" 2>&1
		rc=$?
		cat "$log"

		extid_line="$(grep -m1 '^== installed extension: ' "$log" || true)"
		install_line="$(grep -m1 '^== ghidra install: ' "$log" || true)"
		this_extid="$(printf '%s' "$extid_line" | sed -n 's/^== installed extension: \([^ ]*\).*/\1/p')"
		this_install="$(printf '%s' "$install_line" | sed -n 's/^== ghidra install: \([^ ]*\).*/\1/p')"

		if [ "$r" -eq 1 ]; then
			side_extid="$this_extid"
			side_install="$this_install"
		elif [ "$this_extid" != "$side_extid" ] || [ "$this_install" != "$side_install" ]; then
			echo "ERROR: side $label's installed extension/identity CHANGED between repeats" \
				"($side_extid/$side_install -> $this_extid/$this_install). Repeats of the same" \
				"side must run the SAME build; something rebuilt or reinstalled mid-repeat." >&2
			exit 1
		fi

		# Collect a dump hash per id this repeat actually produced (PASS or FAIL rows --
		# anything with a dump file present; SKIP/filtered rows have none).
		rep_dump_count=0
		for dumpfile in "$rep_work"/*.dump; do
			[ -f "$dumpfile" ] || continue
			rep_dump_count=$((rep_dump_count + 1))
			id="$(basename "$dumpfile" .dump)"
			h="$(sha256sum "$dumpfile" | cut -d' ' -f1)"
			key="$label:$id"
			SEEN_IDS["$id"]=1
			if [ -z "${DUMP_HASHES[$key]:-}" ]; then
				DUMP_HASHES["$key"]="$h"
			else
				case " ${DUMP_HASHES[$key]} " in
					*" $h "*) ;;  # already recorded
					*) DUMP_HASHES["$key"]="${DUMP_HASHES[$key]} $h" ;;
				esac
			fi
			cp -f "$dumpfile" "$AB_BASE/${label}__${id}__r${r}.dump"
			if [ -n "$PROBE" ]; then
				# Per-row section log (batched rows are split into <id>.log by realrom-test.sh).
				pf_out="$AB_BASE/${label}__${id}__r${r}.probe"
				: >"$pf_out"
				[ -f "$rep_work/$id.log" ] && python -I "$SCRIPT_DIR/py/probediff.py" extract \
					--script "$PROBE" "$rep_work/$id.log" >"$pf_out"
				if [ ! -s "$pf_out" ]; then
					PROBE_EMPTY["$key"]=1
				fi
				ph="$(sha256sum "$pf_out" | cut -d' ' -f1)"
				case " ${PROBE_HASHES[$key]:-} " in
					*" $ph "*) ;;
					*) PROBE_HASHES["$key"]="${PROBE_HASHES[$key]:+${PROBE_HASHES[$key]} }$ph" ;;
				esac
			fi
		done

		# grm-ad9s: a side that silently failed to import EVERY row (e.g. the dotted-path
		# ProjectLocator rejection this bead fixed, or any other blanket import failure) must
		# never be diffed as "no change" -- catch it here, immediately, with the log path in
		# hand, rather than waiting for the report section's much later, vaguer
		# movement=UNKNOWN. Zero dumps with a nonzero exit (realrom-test.sh's own "REALROM
		# check: FAIL"/usage-error convention) means every row that should have produced one
		# didn't -- as opposed to a CLEAN rc=0 with zero dumps, which is the legitimate
		# "every row filtered/skipped" case the existing SELECTED/COMPARED accounting below
		# already reports honestly, and which this check must not treat as a bug.
		if [ "$rep_dump_count" -eq 0 ] && [ "$rc" -ne 0 ]; then
			echo "ERROR: side $label repeat $r/$REPEAT produced ZERO dump files (work dir:" \
				"$rep_work) -- realrom-test.sh exited $rc with nothing importable. This side" \
				"silently failed rather than actually running the rows; it must not be" \
				"compared as if it had. See the log: $log" >&2
			exit 1
		fi
	done

	SIDE_EXTID[i]="$side_extid"
	SIDE_INSTALL[i]="$side_install"
	echo "== side $label summary: extension identity=${side_extid:-UNKNOWN}" \
		"ghidra install=${side_install:-UNKNOWN} =="
done

# --- THE GRM-MEJ.2 GUARD, ENFORCED ------------------------------------------------------
echo
echo "== identity guard =="
GUARD_FAILED=0
for i in $(seq 0 $((N_SIDES - 2))); do
	j=$((i + 1))
	li="${SIDE_LABEL[$i]}"; lj="${SIDE_LABEL[$j]}"
	if [ "${SIDE_TOOLCHAIN[$i]}" -eq 1 ] || [ "${SIDE_TOOLCHAIN[$j]}" -eq 1 ]; then
		# --toolchain: source is deliberately identical, so ext_identity is EXPECTED to
		# match. The thing that must differ is the resolved Ghidra install (encodes the
		# version), since that's the only knob this variant turns.
		if [ -z "${SIDE_INSTALL[$i]}" ] || [ -z "${SIDE_INSTALL[$j]}" ]; then
			echo "ABORT: side $li or $lj has an UNKNOWN ghidra install path -- cannot verify the" \
				"toolchain guard. See the logs in $AB_BASE." >&2
			GUARD_FAILED=1
			continue
		fi
		if [ "${SIDE_INSTALL[$i]}" = "${SIDE_INSTALL[$j]}" ]; then
			echo "ABORT: sides $li and $lj resolved to the SAME Ghidra install" \
				"(${SIDE_INSTALL[$i]}) under --toolchain. The two sides are not actually" \
				"comparing different toolchains -- find out why before trusting anything" \
				"below." >&2
			GUARD_FAILED=1
		else
			echo "OK: sides $li/$lj resolved to different Ghidra installs" \
				"(${SIDE_INSTALL[$i]} vs ${SIDE_INSTALL[$j]}), as --toolchain requires."
			if [ "${SIDE_EXTID[$i]}" != "${SIDE_EXTID[$j]}" ]; then
				echo "   NOTE: extension identity ALSO differs (${SIDE_EXTID[$i]} vs" \
					"${SIDE_EXTID[$j]}) even though source was meant to be identical --" \
					"double check nothing else changed between the two worktrees."
			fi
		fi
	else
		if [ -z "${SIDE_EXTID[$i]}" ] || [ -z "${SIDE_EXTID[$j]}" ]; then
			echo "ABORT: side $li or $lj has an UNKNOWN installed-extension identity -- cannot" \
				"verify the two sides actually differ. See the logs in $AB_BASE." >&2
			GUARD_FAILED=1
			continue
		fi
		if [ "${SIDE_EXTID[$i]}" = "${SIDE_EXTID[$j]}" ]; then
			echo "ABORT: sides $li and $lj installed the IDENTICAL extension" \
				"(${SIDE_EXTID[$i]}). This is the grm-mej.2 failure mode -- a comparison" \
				"between a build and itself -- and the result below, if any, MUST NOT be" \
				"trusted. Check that the two refs actually differ in source, and that" \
				"neither side silently reused a stale build." >&2
			GUARD_FAILED=1
		else
			echo "OK: sides $li and $lj installed DIFFERENT extensions" \
				"(${SIDE_EXTID[$i]} vs ${SIDE_EXTID[$j]})."
		fi
	fi
done

if [ "$GUARD_FAILED" -eq 1 ]; then
	echo
	echo "AB-TEST: ABORTED -- identity guard failed, see above. Worktrees $([ "$KEEP_WORKTREES" -eq 1 ] && echo "kept" || echo "will be removed") at $AB_BASE." >&2
	exit 1
fi

# --- report -------------------------------------------------------------------------------
echo
echo "== per-id dump comparison (dump-vs-dump, never vs. golden) =="
ANY_DIFF=0
ANY_PROBE_DIFF=0
PROBE_UNKNOWN_IDS=()
# Sort ids for stable output.
mapfile -t SORTED_IDS < <(printf '%s\n' "${!SEEN_IDS[@]}" | LC_ALL=C sort)
for id in "${SORTED_IDS[@]}"; do
	echo "-- $id --"
	for i in $(seq 0 $((N_SIDES - 1))); do
		label="${SIDE_LABEL[$i]}"
		key="$label:$id"
		hashes="${DUMP_HASHES[$key]:-}"
		if [ -z "$hashes" ]; then
			echo "   $label: no dump (row was SKIP/filtered on this side)"
			continue
		fi
		# shellcheck disable=SC2086 # $hashes is a deliberate whitespace-separated list
		n_states=$(( $(printf '%s\n' $hashes | wc -l) ))
		if [ "$n_states" -gt 1 ]; then
			echo "   $label: NONDETERMINISTIC across $REPEAT repeat(s) -- $n_states distinct" \
				"dump states observed: $hashes"
		else
			echo "   $label: $hashes (stable across $REPEAT repeat(s))"
		fi
		if [ -n "$PROBE" ]; then
			phs="${PROBE_HASHES[$key]:-}"
			# shellcheck disable=SC2086
			if [ "$(set -- $phs; echo $#)" -gt 1 ]; then
				echo "   $label: probe output NONDETERMINISTIC across $REPEAT repeat(s) -- hashes: $phs"
			fi
			[ -n "${PROBE_EMPTY[$key]:-}" ] && echo "   $label: probe output EMPTY in at least one repeat"
		fi
	done
	# Adjacent-pair dump diff, using repeat 1's copy of each side (representative; the
	# per-side NONDETERMINISTIC line above already flagged if repeat 1 isn't the whole story).
	for i in $(seq 0 $((N_SIDES - 2))); do
		j=$((i + 1))
		li="${SIDE_LABEL[$i]}"; lj="${SIDE_LABEL[$j]}"
		fi_="$AB_BASE/${li}__${id}__r1.dump"
		fj_="$AB_BASE/${lj}__${id}__r1.dump"
		if [ ! -f "$fi_" ] || [ ! -f "$fj_" ]; then
			echo "   $li vs $lj: cannot diff (row missing a dump on one side)"
			continue
		fi
		if diff -q "$fi_" "$fj_" >/dev/null 2>&1; then
			echo "   $li vs $lj: BYTE-IDENTICAL"
		else
			ANY_DIFF=1
			echo "   $li vs $lj: DIFFERS"
			diff -u "$fi_" "$fj_" | sed -n '1,40p'
		fi
		if [ -n "$PROBE" ]; then
			pi_="$AB_BASE/${li}__${id}__r1.probe"
			pj_="$AB_BASE/${lj}__${id}__r1.probe"
			if [ ! -f "$pi_" ] || [ ! -f "$pj_" ]; then
				echo "   $li vs $lj: probe output missing on one side"
				continue
			fi
			pargs=(--key "$PROBE_KEY" --show "$PROBE_SHOW" --allow-empty)
			for re in ${PROBE_IGNORES[@]+"${PROBE_IGNORES[@]}"}; do pargs+=(--ignore "$re"); done
			echo "   $li vs $lj probe ($PROBE):"
			python -I "$SCRIPT_DIR/py/probediff.py" diff "${pargs[@]}" "$pi_" "$pj_" | sed 's/^/     /'
			prc=${PIPESTATUS[0]}
			if [ ! -s "$pi_" ] || [ ! -s "$pj_" ]; then
				PROBE_UNKNOWN_IDS+=("$id($li/$lj)")
			elif [ "$prc" -eq 1 ]; then
				ANY_PROBE_DIFF=1
			fi
		fi
	done
done

echo
if [ -n "$RAISE_SAMPLE" ]; then
	echo "== --raise-sample was set: ignore any PASS/FAIL line realrom-test.sh printed above" \
		"against the golden -- it is comparing a raised-SAMPLE dump against an unraised" \
		"golden and is meaningless. Only the dump-vs-dump comparison above is trustworthy. =="
fi

# --- grm-29a9 points 1-3: never let movement=NO do double duty for "compared zero rows" ---
# COMPARED is read out of the sides' OWN realrom-test.sh logs (repeat 1), not re-derived from
# SETS/--only/--except -- that is the actual row list each side attempted, filtered rows
# excluded, so it can't drift from what really ran even if row selection changes underneath
# this script later. SELECTED is the union of ids any side attempted at all (not filtered
# out); COMPARED is the subset of those with a dump on EVERY side, i.e. what the per-id table
# above actually diffed.
declare -A SELECTED_ID_SET
for i in $(seq 0 $((N_SIDES - 1))); do
	label="${SIDE_LABEL[$i]}"
	log1="$AB_BASE/log-$label-1.txt"
	[ -f "$log1" ] || continue
	while IFS= read -r id; do
		[ -n "$id" ] && SELECTED_ID_SET["$id"]=1
	done < <(grep -E '^-- [^ ]+ \(.*\): ' "$log1" | grep -v ': filtered out$' \
		| sed -E 's/^-- ([^ ]+) \(.*$/\1/')
done
SELECTED_IDS=()
if [ "${#SELECTED_ID_SET[@]}" -gt 0 ]; then
	# Guarded: printf over an EMPTY associative array's keys emits one blank line, which
	# mapfile would turn into a phantom selected id and make the counts below over-claim by
	# one -- in exactly the nothing-was-compared case these counts exist to report honestly.
	mapfile -t SELECTED_IDS < <(printf '%s\n' "${!SELECTED_ID_SET[@]}" | LC_ALL=C sort)
fi
N_SELECTED="${#SELECTED_IDS[@]}"

COMPARED_IDS=()
for id in "${SORTED_IDS[@]:-}"; do
	[ -n "$id" ] || continue
	all_present=1
	for i in $(seq 0 $((N_SIDES - 1))); do
		label="${SIDE_LABEL[$i]}"
		[ -n "${DUMP_HASHES[$label:$id]:-}" ] || { all_present=0; break; }
	done
	[ "$all_present" -eq 1 ] && COMPARED_IDS+=("$id")
done
N_COMPARED="${#COMPARED_IDS[@]}"

MISSING_IDS=()
for id in "${SELECTED_IDS[@]:-}"; do
	[ -n "$id" ] || continue
	miss=1
	for c in "${COMPARED_IDS[@]:-}"; do [ "$c" = "$id" ] && { miss=0; break; }; done
	[ "$miss" -eq 1 ] && MISSING_IDS+=("$id")
done
side_word="every side"; [ "$N_SIDES" -eq 2 ] && side_word="either side"

if [ "$N_COMPARED" -eq 0 ]; then
	echo
	echo "AB-TEST: movement=UNKNOWN (nothing compared -- $N_SELECTED id(s) selected, 0 produced" \
		"a dump on $side_word; see the per-id table above and the logs in $AB_BASE). This tier" \
		"was NOT meaningfully run; nothing about real-ROM movement was checked." >&2
	echo "Full logs and dumps kept at $AB_BASE until cleanup." >&2
	exit 2
fi

VERDICT="$([ "$ANY_DIFF" -eq 1 ] && echo YES || echo NO)"
PROBE_NOTE=""
if [ -n "$PROBE" ]; then
	if [ "${#PROBE_UNKNOWN_IDS[@]}" -gt 0 ]; then
		PV=UNKNOWN
		PROBE_NOTE=" (empty probe output for: ${PROBE_UNKNOWN_IDS[*]} -- the probe failed or printed nothing; if the logs show it failed to compile on an older ref, retry with --probe-own)"
	else
		PV="$([ "$ANY_PROBE_DIFF" -eq 1 ] && echo YES || echo NO)"
	fi
	PROBE_NOTE=" probe-movement=$PV [$PROBE]$PROBE_NOTE;"
fi
if [ "$N_COMPARED" -lt "$N_SELECTED" ]; then
	echo "AB-TEST: identity guard OK; movement=$VERDICT;$PROBE_NOTE (compared $N_COMPARED of $N_SELECTED" \
		"id(s); ${MISSING_IDS[*]} had no dump on $side_word)." \
		"Full logs and dumps kept at $AB_BASE until cleanup."
else
	echo "AB-TEST: identity guard OK; movement=$VERDICT.$PROBE_NOTE" \
		"Full logs and dumps kept at $AB_BASE until cleanup."
fi
exit 0
