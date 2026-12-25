#!/usr/bin/env bash
# C64 + C128 + NES banking-analyzer regression suite driver (bead grm-wzl, extended
# to NES by grm-5tl.17).
#
# Usage: run-banktest.sh [check|bless] [--force-criteria] [--no-build] [--batch-size N] [chunk ...]
#
#   check (default)  Generate the test PRGs, import each with analyzeHeadless
#                    using the C64PrgLoader, run VerifyBankTest.java, and fail
#                    if any criterion fails or the normalized behavior dump
#                    differs from the golden copies in expected/.
#   bless            Same run, but (re)capture the dumps into expected/ --
#                    EXCEPT for a fixture whose criteria failed, which is
#                    refused and left byte-identical (bead grm-aqi).
#   --force-criteria bless a fixture even though its criteria failed. Only
#                    meaningful with bless; reports every row it forced.
#   --no-build       skip the pre-flight build/install (see GRM_SKIP_BUILD below).
#   --batch-size N   import up to N plain fixtures per analyzeHeadless JVM (bead grm-w9ev.5).
#                    N=1 means unbatched; N<1 or a non-integer is a usage error.
#
# Chunks (default: all):
#   c64-banking   banktest through banktest4
#   c64-loader    arbitrary-address PRGs, ROM loading, and symbol toggle
#   c64-recovery  emulation and decrypt/recovery fixtures
#   basic-petscii c64basictest
#   basic-dialects PET BASIC 4/C128 BASIC 7 token dialects, plus C64 BASIC 2 regression
#   pet-loader    PET 4032 descriptor, PRG placement, IO types, and fixed ROM slots
#   snes-loader   SNES cartridge loader: header detection, static LoROM/HiROM layout,
#                 byte-mapped mirrors, IO typing, and the reset entry point; plus the
#                 SPC700 .spc snapshot loader (grm-c9d.4)
#   c128-loader   C128 native BASIC PRG placement, fixed ROM slots, and MMU IO
#   apple-fs      Apple DOS 3.3 (Dos33FileSystem) and ProDOS (ProdosFileSystem) images drilled into with -recursive
#   apple-loader  Apple II program loader: BIN/SYS/BAS, AppleSingle, DOS 3.3 B, raw, ROM slot
#   atari-loader  Atari binary load files: INIT/RUN, overlapping segments, RAM under the OS, 130XE
#   ti-loader     TI-99/4A cartridge ROMs and program files: header, entry table, page switches, memory images, object code, refused files
#   nes-banking   all NES banking/MMC fixtures
#   petscii-strings PetsciiStringAnalyzer C64 PRG fixture
#   nes-text      NES + SNES .tbl text-table loader option + TblStringAnalyzer fixtures
#   descriptors   per-game overlay descriptor (user settings dir) + DescriptorAnnotationAnalyzer one-shot
#   all           every chunk above
#
#   --list-chunks  print the available chunk names and exit
#
# Environment overrides:
#   GHIDRA_HEADLESS         path to analyzeHeadless(.bat)
#   PYTHON                  python interpreter to use for mkbanktest.py
#   BANKTEST_SETTINGS_BASE  if set, relocate Ghidra's user settings dir (and
#                            therefore where it looks for installed
#                            Extensions) to this directory via
#                            -Dapplication.settingsdir, so the run reads a
#                            per-worktree isolated Extensions install instead
#                            of the shared %APPDATA%/ghidra one. Also sets
#                            -Dapplication.cachedir under the same tree. Set
#                            by build-and-test.sh. Left unset, this script now
#                            DEFAULTS to the same isolated tree (grm-4t2d) --
#                            see the fallback call below for why that changed.
#   GRM_SHARED_GHIDRA_INSTALL=1
#                           opt out of that default and read the shared
#                            %APPDATA%/ghidra install instead -- the manual
#                            GUI-adjacent flow. Rarely what you want: results
#                            from it cannot be attributed to this working
#                            tree's source, because only tools/install-gui.ps1
#                            ever writes that install. Note BANKTEST_SETTINGS_BASE=
#                            (explicitly empty) does NOT do this; the fallback
#                            treats empty as unset, so this flag is the way.
#   GRM_BATCH=0             fully unbatched (one analyzeHeadless per fixture), for A/B and
#                            debugging. Batching (bead grm-w9ev.5) queues plain fixtures and
#                            imports up to a batch of them per JVM; see "batched imports" below.
#   GRM_BATCH_SIZE=N        batch size (default GRM_BATCH_SIZE_DEFAULT); --batch-size N wins.
#   GRM_SKIP_BUILD=1        same opt-out as --no-build, for scripted callers that would
#                            rather set an env var than thread a flag through. Either form
#                            is a no-op when GRM_EXTENSION_BUILT_THIS_RUN=1 is already set
#                            (build-and-test.sh just built for this run) -- see below.
#
# BUILD-BY-DEFAULT (bead grm-4t2d option (e)). This script used to analyze with whatever
# extension was already sitting in build/ghidra-home -- the fast inner loop, and therefore
# the script most likely to silently test a build older than the working tree (grm-mej.2,
# grm-mlp2/grm-7rct; see AGENTS.md and the which-script-builds-the-extension bd memory). It
# now runs `gradle stageExtensionForTests` (build.gradle) before analyzing, unless
# --no-build/GRM_SKIP_BUILD opts out, or GRM_EXTENSION_BUILT_THIS_RUN=1 says build-and-test.sh
# already did it for this run. The task has real Gradle inputs/outputs, so the common case
# (nothing relevant changed) costs a few seconds, not a full rebuild.
#
# Note: analyzeHeadless.bat chokes on parentheses in filenames -- keep every
# generated path free of them.
set -u

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Establishes REPO_ROOT and GRM_TARGET_VERSION, and defines native() etc.
. "$SCRIPT_DIR/lib/common.sh"
EXPECTED_DIR="$SCRIPT_DIR/expected"
# Default headless path derives from gradle.properties' ghidraTargetVersion (single source of
# truth for the targeted Ghidra version, bead grm-9r7); GHIDRA_HEADLESS still overrides.
grm_default_headless

usage() {
	echo "usage: $0 [check|bless] [--force-criteria] [--no-build] [--batch-size N] [chunk ...]" >&2
	echo "       $0 --list-chunks" >&2
}

list_chunks() {
	printf '%s\n' "${GRM_HEADLESS_CHUNKS[@]}" all
}

if [ "${1:-}" = "--list-chunks" ]; then
	if [ $# -ne 1 ]; then
		usage
		exit 2
	fi
	list_chunks
	exit 0
fi

MODE=check
if [ $# -gt 0 ] && { [ "$1" = check ] || [ "$1" = bless ]; }; then
	MODE="$1"
	shift
fi

# --force-criteria/--no-build are parsed as leading flags rather than chunk names so the
# chunk validator below keeps rejecting typos outright.
FORCE_CRITERIA=0
NO_BUILD=0
BATCH_SIZE_ARG=""
while [ $# -gt 0 ]; do
	case "$1" in
		--batch-size=*) BATCH_SIZE_ARG="${1#--batch-size=}"; shift ;;
		--batch-size)
			if [ $# -lt 2 ]; then echo "--batch-size needs a value" >&2; usage; exit 2; fi
			BATCH_SIZE_ARG="$2"; shift 2 ;;
		--force-criteria) FORCE_CRITERIA=1; shift ;;
		--no-build) NO_BUILD=1; shift ;;
		--) shift; break ;;
		*) break ;;
	esac
done
# Batch size. Measured back to back 2026-10-14 (after the c3eb122 reorder): size 10 = 196s and 20
# batches, size 30 = 181s and 17. The plain C64 (29) and plain NES (25) groups each fit in one
# batch, and per-program cost did not grow with batch size (29 C64 fixtures: 20s in one batch vs
# 30s in three). Single runs vary widely with machine load (one size-30 run took 333s), so A/B
# back to back before changing this. Larger means a bigger crash-fallback re-run and a longer
# shared log. Precedence: --batch-size, then GRM_BATCH_SIZE, then this.
GRM_BATCH_SIZE_DEFAULT=30
# Headless timeout (bead grm-w9ev.5): one hung fixture must not stall the gate forever. A
# headless invocation importing n programs gets GRM_HEADLESS_TIMEOUT_BASE + n *
# GRM_HEADLESS_TIMEOUT_PER_PROGRAM seconds. Normal cost is ~3.3s startup + ~0.7-1.5s per program
# (29 C64 fixtures: ~20s; one fixture: ~5s), so 120s + 10s/program is 25x a single fixture and
# ~20x the biggest batch -- machine load (one run was 70% slower) can never trip it, while a real
# hang is still cut off in minutes. GRM_HEADLESS_TIMEOUT=S overrides the whole figure with a flat
# S seconds per invocation; 0 disables the timeout. BASE/PER are also env-overridable.
grm_headless_timeout_init 120 10
BATCH_SRC="default"
BATCH_N="$GRM_BATCH_SIZE_DEFAULT"
if [ -n "$BATCH_SIZE_ARG" ]; then
	BATCH_N="$BATCH_SIZE_ARG"; BATCH_SRC="--batch-size"
elif [ -n "${GRM_BATCH_SIZE:-}" ]; then
	BATCH_N="$GRM_BATCH_SIZE"; BATCH_SRC="env"
fi
case "$BATCH_N" in
	''|*[!0-9]*|0|0[0-9]*)
		echo "invalid batch size '$BATCH_N' ($BATCH_SRC): must be a positive integer (1 = unbatched)" >&2
		usage
		exit 2
		;;
esac
if [ "${GRM_BATCH:-1}" = 0 ] || [ "$BATCH_N" -le 1 ]; then
	BATCH_ON=0
	BATCH_BANNER="off"
else
	BATCH_ON=1
	BATCH_BANNER="size $BATCH_N ($BATCH_SRC)"
fi

# A check run writes no goldens, so the flag could only mislead there -- refuse
# it rather than accept a no-op that reads as "and bless the failures too".
if [ "$FORCE_CRITERIA" -eq 1 ] && [ "$MODE" != bless ]; then
	echo "--force-criteria is only meaningful with bless" >&2
	usage
	exit 2
fi
CHUNKS=("$@")
if [ ${#CHUNKS[@]} -eq 0 ]; then
	CHUNKS=(all)
fi

# Validate every requested chunk before creating a work directory or generating
# fixtures, so a typo cannot leave partial output behind.
for chunk in "${CHUNKS[@]}"; do
	if [ "$chunk" != all ] && ! grm_chunk_in "$chunk" "${GRM_HEADLESS_CHUNKS[@]}"; then
		echo "unknown chunk: $chunk" >&2
		usage
		exit 2
	fi
done

selected() {
	local wanted="$1" chunk
	for chunk in "${CHUNKS[@]}"; do
		[ "$chunk" = all ] || [ "$chunk" = "$wanted" ] && return 0
	done
	return 1
}

PYTHON="${PYTHON:-}"
if [ -z "$PYTHON" ]; then
	if command -v python3 >/dev/null 2>&1; then PYTHON=python3; else PYTHON=python; fi
fi

# Relocate the user settings dir (and therefore the Extensions dir) to the per-worktree
# isolated install; see lib/common.sh for the mechanism.
#
# THIS SCRIPT USED TO BE THE ODD ONE OUT, and it was not a decision so much as a leftover
# (bead grm-4t2d, 2026-08-25). History: grm-r3h (71c043c) introduced the isolated install with
# this script as the MECHANISM and build-and-test.sh as the POLICY that sets the base, so
# "unset" here meant "the GUI flow" and was reasonable when build-and-test.sh was the only
# caller. Then realrom-test.sh (grm-zai) and measure-overlay-scale.sh (grm-6a7.3) arrived as
# STANDALONE runners, needed the isolated install, and grm-9mw (29ce77f) factored
# grm_settings_base_fallback out for them -- without revisiting this script, which kept its
# original behaviour by default rather than by intent.
#
# THE COST OF LEAVING IT: a direct `run-banktest.sh check <chunk>` read
# %APPDATA%/ghidra/<ver>/Extensions, the GUI install, which ONLY tools/install-gui.ps1 ever
# writes -- a manual step agents are told never to run. So nothing in the normal loop refreshed
# it and it drifted without bound, while every run still succeeded normally. Measured
# 2026-08-25: that install was three days stale and predated aea1021, which is what made
# grm-mlp2's "clean tree baseline" execute genuinely older analysis code, cost a three-point
# bisect, and produce a P1 filed against main in error (grm-7rct, retracted). Unlike a stale
# isolated install, nothing an agent may do could ever correct it.
#
# All four runners now default to the same isolated tree. The GUI-install flow is still
# reachable, but you have to ask for it.
# Build-by-default preflight, settings base, EXT_ID/TOOLCHAIN_ID: grm_preflight in lib/common.sh
# (bead grm-4t2d option (e); its staging-before-fallback order is load-bearing and documented there).
grm_preflight "${CHUNKS[0]}"

# Retention (bead grm-uqhd): drop old kept-on-failure work dirs and stale cache entries BEFORE
# this run makes its own. Knobs: GRM_WORK_KEEP_DAYS/GRM_WORK_KEEP_FAILURES/GRM_CACHE_KEEP_DAYS.
grm_prune_work_dirs
grm_prune_cache "$REPO_ROOT/build/banktest-cache"
WORK="$(grm_work_dir banktest)"
fail=0
# Rows bless_candidate refused (criteria failed) or forced through anyway, so the
# end-of-run summary can name them instead of leaving them in the scrollback.
REFUSED=()
FORCED=()

# --- candidate-dump cache (bead grm-lne) --------------------------------
# The review-then-bless loop runs `check` (imports every fixture and diffs its
# dump against the golden) and then `bless` (which otherwise re-imports every
# fixture just to recapture the identical dump). analyzeHeadless import is the
# expensive step, so `check` stashes each freshly produced dump in a
# content-addressed cache and `bless` reuses it -- but ONLY when the cache key
# still matches the current inputs, so a stale candidate is never blessed.
#
# The key folds in everything that can change a dump: the row name, the fixture's
# file name and bytes, the
# loader name, the loader options (each existing-file argument replaced by its
# own hash so a volatile per-run mktemp path does not perturb the key), the
# VerifyBankTest dump script, the installed extension's identity, and the
# identity of the Ghidra install that will run the analysis (bead grm-kt44). If
# either identity cannot be established (run standalone against the shared %APPDATA%
# install with no isolated Extensions tree) or sha256sum/unzip are unavailable,
# caching is disabled and bless re-imports as before -- correctness over speed.
CACHE_DIR="$REPO_ROOT/build/banktest-cache"

# EXT_ID and TOOLCHAIN_ID come from grm_preflight (empty => caching disabled for this run).
grm_print_identity_banners bisect fixture
echo "== batching: $BATCH_BANNER =="
echo "== headless timeout: $TIMEOUT_BANNER =="

normalize_opts() {
	# Echo the loader-opts string with each existing-file argument replaced by
	# its sha256, so ROM-content changes invalidate the key but the volatile
	# mktemp path prefix does not. $1 is intentionally word-split like $extra.
	local out="" tok
	for tok in $1; do
		if [ -f "$tok" ]; then
			out="$out $(sha256sum "$tok" | cut -d' ' -f1)"
		else
			out="$out $tok"
		fi
	done
	printf '%s' "$out"
}

cache_key() {
	# args: name fixture loader extra hargs pargs  ->  sha256 key on stdout, or empty if disabled
	local name="$1" fixture="$2" loader="$3" extra="$4" hargs="${5:-}" pargs="${6:-}"
	command -v sha256sum >/dev/null 2>&1 || { printf ''; return 0; }
	[ -n "$EXT_ID" ] || { printf ''; return 0; }
	[ -n "$TOOLCHAIN_ID" ] || { printf ''; return 0; }
	{
		# The row name and the fixture's file NAME, not only its bytes (bead grm-k160): a loader
		# can read the file name (the Apple NAME#TTAAAA type suffix), so two rows over identical
		# bytes produce different dumps, and without these terms the second row's bless reused the
		# first row's candidate. The row name also keeps two rows that differ only in a term this
		# key does not see from ever sharing an entry.
		printf 'name:%s\n' "$name"
		printf 'fixturename:%s\n' "$(basename "$fixture")"
		printf 'fixture:'; sha256sum "$fixture" | cut -d' ' -f1
		printf 'loader:%s\n' "$loader"
		printf 'opts:%s\n' "$(normalize_opts "$extra")"
		printf 'dumpscript:'; sha256sum "$SCRIPT_DIR/verify/VerifyBankTest.java" | cut -d' ' -f1
		# VerifyBankTest's criteria live in companion classes (VerifyBase, Verify*Criteria; bead
		# grm-rx1i.17) that the script bundle compiles with it -- an edit to one changes the dump
		# and the verdicts just as an edit to VerifyBankTest.java does, so each must move the key.
		# Globbed, so a companion added later is covered the day it is added.
		for companion in "$SCRIPT_DIR"/verify/VerifyBase.java "$SCRIPT_DIR"/verify/Verify*Criteria.java; do
			[ -f "$companion" ] || continue
			printf 'dumpcompanion:%s:' "$(basename "$companion")"
			sha256sum "$companion" | cut -d' ' -f1
		done
		printf 'ext:%s\n' "$EXT_ID"
		# Files that shape the run without being the fixture or a loader option -- today the
		# overlay descriptor YAML planted into the settings dir (grm-hb6.15). Set by the caller
		# for one run_one and unset after, so it costs every other fixture nothing.
		for tok in ${GRM_KEY_INPUTS:-}; do
			printf 'keyinput:'; sha256sum "$tok" | cut -d' ' -f1
		done
		# The TOOLCHAIN, not just the extension (bead grm-kt44): swapping decompile.exe, or
		# pointing GHIDRA_HEADLESS at another install, changes every dump this key claims to
		# describe while leaving every other term identical. See toolchain_identity().
		printf 'toolchain:%s\n' "$TOOLCHAIN_ID"
		# The optional analysis thread pin (lib/common.sh; off by default since grm-uioc), as
		# realrom_cache_key() already keys it: without this term a GRM_THREAD_PIN=1 diagnostic
		# `check` stashes its candidate under the normal key, and a later `bless` would reuse it.
		printf 'threadpin:%s\n' "${GRM_THREAD_PIN:-0}"
		# Only fixtures that pass extra headless args run one of the repo's ghidra_scripts/
		# scripts (via the installed extension), or a tools/banktest/-local postScript of their
		# own (pargs), so fold those inputs in ONLY for them -- an unconditional term would
		# invalidate every other fixture's cached candidate on any script edit. The term
		# survives grm-9mw's move to the shared loose-inclusive ext_identity, which DOES now
		# cover the installed ghidra_scripts/*.java, because it hashes a different thing: the
		# SOURCE tree copy. Editing a script without rebuilding leaves EXT_ID untouched, so only
		# this term forces the conservative re-import.
		if [ -n "$hargs" ] || [ -n "$pargs" ]; then
			printf 'hargs:%s\n' "$hargs"
			printf 'pargs:%s\n' "$pargs"
			printf 'repo_scripts:'
			cat "$REPO_ROOT"/ghidra_scripts/*.java 2>/dev/null | sha256sum | cut -d' ' -f1
			# pargs names scripts that live in THIS directory, not ghidra_scripts/, and so are
			# covered by neither the repo_scripts term above nor dumpscript (which hashes only
			# VerifyBankTest.java) -- without a term of their own, an edit to one would be
			# invisible to the cache and a stale candidate would be served. Derived from the
			# pargs tokens rather than naming a script literally, so a future post-verify script
			# is covered the day it is added instead of the day someone remembers to edit this.
			# Silent on a token that names no file here (a script argument, or one not yet
			# created): a missing file must degrade to "no contribution", never break the key.
			for tok in $pargs; do
				case "$tok" in
				*.java)
					[ -f "$SCRIPT_DIR/$tok" ] || continue
					printf 'pargscript:%s:' "$tok"
					sha256sum "$SCRIPT_DIR/$tok" | cut -d' ' -f1
					;;
				esac
			done
		fi
	} | sha256sum | cut -d' ' -f1
}

generate() {
	local generator="$1" destination="$2"
	"$PYTHON" "$SCRIPT_DIR/fixtures/$generator" "$destination" || {
		echo "FAIL: $generator" >&2
		exit 1
	}
}

if selected c64-banking; then generate mkbanktest.py "$WORK/prg"; fi
if selected c64-loader; then
	generate mkromtest.py "$WORK/prg"
	generate mkprgloadtest.py "$WORK/prg"
	generate mkd64test.py "$WORK/prg"
	generate mkeabootd64test.py "$WORK/prg"
fi
if selected c64-recovery; then
	# copybankedrom needs kernal.bin, which mkromtest.py generates. Only the c64-loader branch
	# above asks for it, so this chunk would fail when selected on its own; generate is
	# idempotent, so selecting both chunks simply runs it twice.
	generate mkromtest.py "$WORK/prg"
	generate mkemutest.py "$WORK/prg"
	generate mkdecrypttest.py "$WORK/prg"
	generate mkforthtest.py "$WORK/prg"
	generate mkrollingtest.py "$WORK/prg"
	generate mksuspecttest.py "$WORK/prg"
	generate mkcopytest.py "$WORK/prg"
fi
if selected basic-petscii && ! selected basic-dialects; then
	generate mkbasictest.py "$WORK/prg"
fi
if selected basic-dialects; then
	generate mkbasictest.py "$WORK/prg"
	generate mkdialectbasictest.py "$WORK/prg"
fi
if selected pet-loader; then generate mkpettest.py "$WORK/prg"; fi
if selected snes-loader; then
	generate mksnestest.py "$WORK/snes"
	generate mkspctest.py "$WORK/spc"
fi
if selected c128-loader; then generate mkc128test.py "$WORK/prg"; fi
if selected apple-fs; then
	generate mkdos33test.py "$WORK/apple"
	generate mkprodostest.py "$WORK/apple"
fi
if selected apple-loader; then generate mkappletest.py "$WORK/apple"; fi
if selected atari-loader; then generate mkataritest.py "$WORK/atari"; fi
if selected ti-loader; then generate mkticarttest.py "$WORK/ti"; fi
if selected nes-banking; then
	generate mknesbanktest.py "$WORK/nes"
	generate mknescopytest.py "$WORK/nes"
fi
if selected petscii-strings; then generate mkpetsciistringtest.py "$WORK/prg"; fi
if selected nes-text; then
	generate mknestbltest.py "$WORK/nes"
	generate mksnestbltest.py "$WORK/snes"
fi
if selected descriptors; then
	# nesmmc1varytest (grm-ic5) runs in this chunk but its .nes and planted .yaml come from
	# mknesbanktest.py; without this a descriptors-only run had no image to import (grm-q8mp).
	if ! selected nes-banking; then generate mknesbanktest.py "$WORK/nes"; fi
	generate mkdescoverlaytest.py "$WORK/nes"
	generate mkdescbankhinttest.py "$WORK/nes"
	generate mkc64descrtest.py "$WORK/prg"
fi

# The ENTIRE tail of a bless, shared by the cached fast path and the fresh-import
# path below (bead grm-aqi). Both used to carry their own copy of this, and the two
# drifted -- only the cached one showed the golden diff, and they flagged failed
# criteria on opposite sides of the copy. Anything a bless decides belongs here, so
# "cached and uncached behave the same" holds by construction rather than by review.
#
#   bless_candidate <name> <candidate-dump> <criteria-ok 0|1>
#
# The criteria verdict arrives as a plain flag because its SOURCE differs -- the
# cached path reads a stored .crit, the fresh path the live headless output -- while
# the decision made from it must not.
bless_candidate() {
	local name="$1" candidate="$2" crit_ok="$3"
	local golden="$EXPECTED_DIR/$name.dump"
	mkdir -p "$EXPECTED_DIR"

	# Print the diff BEFORE the gate: on a refusal this is what you would have
	# blessed, which is the thing worth seeing.
	if [ -f "$golden" ]; then
		diff -u <(tr -d '\r' <"$golden") "$candidate" \
			&& echo "no change vs golden: $name"
	else
		echo "no existing golden for $name -- creating it"
	fi

	# Fail closed. A criteria failure says the fixture's own asserted invariants are
	# violated -- a different claim from "the dump moved", which is what bless exists
	# to accept. It also leaves no trace in the artifact: the golden holds only the
	# BANKDUMP section, never the SUITE verdict, so a blessed-over-a-failure oracle is
	# indistinguishable from a good one afterwards and `git diff` cannot show it.
	if [ "$crit_ok" -ne 1 ] && [ "$FORCE_CRITERIA" -ne 1 ]; then
		echo "REFUSED: criteria failed for $name -- golden left unchanged"
		echo "         re-run with --force-criteria to bless it anyway"
		fail=1
		REFUSED+=("$name")
		return
	fi

	# Publish atomically (grm-aqi acceptance criteria; grm_atomic_publish shared with
	# grm-z34, lib/common.sh): write a sibling temp and rename, so an interrupted or
	# out-of-space run leaves the old oracle intact rather than a truncated one.
	if ! grm_atomic_publish "$candidate" "$golden"; then
		echo "FAIL: could not write $golden"
		fail=1
		return
	fi

	if [ "$crit_ok" -ne 1 ]; then
		echo "FORCED bless over failed criteria: $golden"
		FORCED+=("$name")
	else
		echo "blessed $golden"
	fi
}

# --- batched imports (bead grm-w9ev.5) -----------------------------------
# ~70% of a fixture's 4.7s is JVM/Ghidra startup, so plain fixtures are queued by run_one and
# imported together by flush_batch: ONE analyzeHeadless with several -import args (same -loader,
# options, -scriptPath, -postScript; the postScript runs once per program). The queue is flushed
# (in order) before anything that is not a plain queued import -- a non-batchable run_one,
# run_reject, run_census, a cache hit, a step that reads a fixture's log -- and at the end of
# the run. A sub-queue (see KEYED QUEUES below) is also flushed on its own when a basename
# would repeat in it (program names must be unique in a project) and at the batch size. Every flush prints "BATCH n=<k> flush=<reason>".
# Failure isolation: a batch that exits non-zero, or leaves a fixture without its section, is
# re-run fixture by fixture through run_one_import, so a crash is attributed to its fixture.
# run_headless_timed lives in lib/common.sh (shared with realrom-test.sh, grm-x4y1.2).

#
# KEYED QUEUES (bead grm-949h, proposal 4). One JVM takes one -loader and one option set, so
# the queue holds one sub-queue per (loader, options) pair, and a fixture with different
# options joins (or opens) its own sub-queue instead of flushing the others. Before this, one
# odd-options fixture between two plain ones split them into separate JVMs. That was 23 of
# the gate's batch boundaries, each costing a ~4s JVM start. flush_batch still drains EVERY
# sub-queue, in the order each was opened. So the ordering rule is unchanged: every queued
# fixture is imported before the next side-effecting or log-reading step
# (batched-banktest-flush-before-side-effects). Only plain imports between two flush points
# can change order relative to each other, and those share no state. Size cap and duplicate
# basename apply per sub-queue (each is its own project).
BQ_NAME=()
BQ_FIX=()
BQ_BASE=()
BQ_KEY=()
BQ_Q=()          # sub-queue index of each entry
BQ_QLOADER=()    # per sub-queue: loader
BQ_QEXTRA=()     # per sub-queue: loader options
BATCH_SEQ=0

# Drain every sub-queue (see above).
flush_batch() {
	local reason="${1:-unspecified}" q
	for q in "${!BQ_QLOADER[@]}"; do
		flush_subqueue "$q" "$reason"
	done
	BQ_NAME=(); BQ_FIX=(); BQ_BASE=(); BQ_KEY=(); BQ_Q=(); BQ_QLOADER=(); BQ_QEXTRA=()
}

# Import sub-queue $1's entries in one analyzeHeadless and remove them from the queue.
flush_subqueue() {
	local q="$1" reason="${2:-unspecified}" i
	local names=() fixes=() bases=() keys=()
	local kn=() kf=() kb=() kk=() kq=()
	for i in "${!BQ_NAME[@]}"; do
		if [ "${BQ_Q[$i]}" = "$q" ]; then
			names+=("${BQ_NAME[$i]}"); fixes+=("${BQ_FIX[$i]}")
			bases+=("${BQ_BASE[$i]}"); keys+=("${BQ_KEY[$i]}")
		else
			kn+=("${BQ_NAME[$i]}"); kf+=("${BQ_FIX[$i]}")
			kb+=("${BQ_BASE[$i]}"); kk+=("${BQ_KEY[$i]}"); kq+=("${BQ_Q[$i]}")
		fi
	done
	BQ_NAME=(${kn[@]+"${kn[@]}"}); BQ_FIX=(${kf[@]+"${kf[@]}"}); BQ_BASE=(${kb[@]+"${kb[@]}"})
	BQ_KEY=(${kk[@]+"${kk[@]}"}); BQ_Q=(${kq[@]+"${kq[@]}"})
	local n=${#names[@]}
	[ "$n" -gt 0 ] || return 0
	local loader="${BQ_QLOADER[$q]}" extra="${BQ_QEXTRA[$q]}"
	BATCH_SEQ=$((BATCH_SEQ + 1))
	local seq=$BATCH_SEQ i
	echo "BATCH n=$n flush=$reason"
	if [ "$n" -eq 1 ]; then
		run_one_import "${names[0]}" "${fixes[0]}" "$loader" "$extra" "" "" "${keys[0]}"
		return 0
	fi

	local proj="$WORK/proj_batch$seq" blog="$WORK/batch$seq.log"
	mkdir -p "$proj"
	echo "== batch $seq: importing ${names[*]} via analyzeHeadless ($loader) =="
	local imports=()
	for i in "${!names[@]}"; do imports+=(-import "$(native "${fixes[$i]}")"); done
	# $extra is intentionally unquoted (multi-token loader options), as in run_one_import.
	# shellcheck disable=SC2086 # $extra is a deliberate multi-token option list (see above)
	run_headless_timed "$n" "batch $seq" "$blog" "$(native "$proj")" \
		"$GHIDRA_HEADLESS" "$(native "$proj")" headless \
		"${imports[@]}" \
		-loader "$loader" \
		$extra \
		-scriptPath "$(native "$SCRIPT_DIR")" \
		-postScript verify/VerifyBankTest.java
	local status=$?

	# Split the batch log into one file per fixture at each "IMPORTING: file:///.../<basename>"
	# line (analysis output for a program follows its IMPORTING line, so it stays with it);
	# anything before the first import (startup) goes to the first fixture.
	local pairs=""
	for i in "${!names[@]}"; do
		# Forward slashes: awk -v would eat the backslashes of a Windows-style $WORK.
		pairs="$pairs ${bases[$i]}=${WORK//\\//}/${names[$i]}.log"
		rm -f "$WORK/${names[$i]}.log"
	done
	grm_split_batch_log "$blog" "$pairs"

	local lognote
	for i in "${!names[@]}"; do
		local nm="${names[$i]}" sec="$WORK/${names[$i]}.log" why=""
		lognote=" [fixture $nm in batch $seq log: $blog]"
		if why="$(grm_batch_fallback_reason "$status" "$sec")"; then
			:
		elif ! grep -qF "=== FIXTURE ${bases[$i]} ===" "$sec"; then
			why="no FIXTURE marker (VerifyBankTest did not run for it)"
		elif ! grep -qF '=== BANKDUMP END ===' "$sec"; then
			why="no BANKDUMP END"
		fi
		if [ -n "$why" ]; then
			echo "NOTE: batch $seq FALLBACK -- re-running $nm individually ($why; batch log: $blog)"
			run_one_import "$nm" "${fixes[$i]}" "$loader" "$extra" "" "" "${keys[$i]}"
		else
			finish_fixture "$nm" "$sec" 0 "${keys[$i]}" "$lognote"
		fi
	done
}

# Imports $2 (a .prg or .nes fixture) via $3 (the loader name), runs VerifyBankTest.java,
# extracts the normalized dump, and check|bless's it against expected/$1.dump.
#
#   run_one <name> <fixture> <Loader> ["extra loader opts"] ["extra headless args"] ["post-verify args"]
#
# $4 carries loader options (-loader-xxx ...); $5 carries analyzeHeadless arguments that are
# NOT loader options -- today only "-preScript <script> <args...>", which is how the manual
# run-from-elsewhere front-end (grm-1.7.1.1) gets exercised. They are separate parameters
# because normalize_opts hashes $4's file arguments for the candidate cache, which is
# meaningless (and would mangle key:value script args) for $5.
#
# $6 carries analyzeHeadless arguments placed AFTER "-postScript verify/VerifyBankTest.java" --
# today only "-postScript verify/AssertBankOrderIndependence.java" (bead grm-q39f). This slot has to
# come after the dump, never before it: a postScript running here perturbs the program (it
# retracts and re-derives bank comments to test order-independence), and VerifyBankTest's dump
# is the golden-compared artifact -- it must observe the program exactly as every OTHER
# fixture's postScript chain leaves it, not as this one leaves it mid-perturbation.
run_one() {
	local name="$1" fixture="$2" loader="$3" extra="${4:-}" hargs="${5:-}" pargs="${6:-}"
	local key cached
	key="$(cache_key "$name" "$fixture" "$loader" "$extra" "$hargs" "$pargs")"
	# GRM_NO_CACHE=1 (set by the caller around one run_one): this run PRODUCES a file a later row
	# consumes (descexporttest's exported YAML, grm-hb6.17), so a cached candidate -- which skips
	# the import and therefore the file -- must never stand in for it, in check or in bless. An
	# empty key already means "no caching" everywhere below.
	[ -n "${GRM_NO_CACHE:-}" ] && key=""
	cached="$CACHE_DIR/$key.dump"

	# bless fast path: a prior check already produced the exact candidate for
	# these inputs -- reuse it (reprint its criteria, show the golden diff) and
	# skip the expensive re-import. The bless itself is bless_candidate's, exactly
	# as on the fresh path, so the two cannot decide differently.
	if [ "$MODE" = bless ] && [ -n "$key" ] && [ -f "$cached" ]; then
		flush_batch "cache-hit:$name"
		echo "== $name: reusing cached candidate from prior check (no re-import) =="
		grm_touch_cache_entry "$CACHE_DIR/$key"	# LRU (grm-uqhd): a hit keeps the entry alive
		[ -f "$CACHE_DIR/$key.crit" ] && cat "$CACHE_DIR/$key.crit"
		# A .crit that is missing (or empty, which is what the `|| true` on its
		# writer leaves when the run produced no verdict at all) counts as a
		# failure, not as a pass: the cache lives under build/ and is disposable,
		# so the cost of that is one re-check, and the alternative is blessing on
		# the strength of an absent record.
		local crit_ok=0
		grep -q '^SUITE PASS$' "$CACHE_DIR/$key.crit" 2>/dev/null &&
			! grep -q '^SUITE FAIL$' "$CACHE_DIR/$key.crit" && crit_ok=1
		bless_candidate "$name" "$cached" "$crit_ok"
		return
	fi

	# Batched path (bead grm-w9ev.5): only a plain import -- no pre/post-script arguments, no
	# key inputs, no produced file (GRM_NO_CACHE) -- is queued; everything else flushes the queue
	# first (so ordering and side effects hold) and runs on its own.
	# -recursive (a .d64 drilled into) is never queued: its programs are named after the disk's
	# members, not the fixture's basename, so the batch log never splits back into per-fixture
	# sections and every such batch fell back to solo runs, one JVM wasted per batch.
	if [ "$BATCH_ON" -eq 1 ] && [ -z "$hargs" ] && [ -z "$pargs" ] &&
		[ -z "${GRM_KEY_INPUTS:-}" ] && [ -z "${GRM_NO_CACHE:-}" ] &&
		[[ " $extra " != *" -recursive "* ]]; then
		local base q="" i cnt=0
		base="$(basename "$fixture")"
		for i in "${!BQ_QLOADER[@]}"; do
			if [ "${BQ_QLOADER[$i]}" = "$loader" ] && [ "${BQ_QEXTRA[$i]}" = "$extra" ]; then
				q="$i"; break
			fi
		done
		if [ -z "$q" ]; then
			q=${#BQ_QLOADER[@]}
			BQ_QLOADER+=("$loader"); BQ_QEXTRA+=("$extra")
		fi
		for i in "${!BQ_NAME[@]}"; do
			if [ "${BQ_Q[$i]}" = "$q" ] && [ "${BQ_BASE[$i]}" = "$base" ]; then
				flush_subqueue "$q" "duplicate-basename:$name"
				break
			fi
		done
		BQ_NAME+=("$name")
		BQ_FIX+=("$fixture")
		BQ_BASE+=("$base")
		BQ_KEY+=("$key")
		BQ_Q+=("$q")
		for i in "${BQ_Q[@]}"; do [ "$i" = "$q" ] && cnt=$((cnt + 1)); done
		if [ "$cnt" -ge "$BATCH_N" ]; then flush_subqueue "$q" "size-cap"; fi
		return
	fi
	flush_batch "non-batchable:$name"
	run_one_import "$name" "$fixture" "$loader" "$extra" "$hargs" "$pargs" "$key"
}

# The unbatched import: one analyzeHeadless for one fixture, then finish_fixture.
run_one_import() {
	local name="$1" fixture="$2" loader="$3" extra="${4:-}" hargs="${5:-}" pargs="${6:-}" key="${7:-}"
	local proj="$WORK/proj_$name"
	mkdir -p "$proj"
	local log="$WORK/$name.log"
	echo "== $name: importing $(basename "$fixture") via analyzeHeadless ($loader) =="
	# $extra, $hargs and $pargs are intentionally unquoted so multi-token arguments (e.g.
	# "-loader-kernalRom <path>", "-preScript X.java k:v") word-split into separate arguments.
	#
	# -scriptPath names ONLY this harness dir, deliberately. The repo's own ghidra_scripts/ is
	# not added: HeadlessOptions.setScriptDirectories appends the install's default script
	# directories (GhidraScriptUtil's Application.findModuleSubDirectories("ghidra_scripts")),
	# and build-and-test.sh has already installed the extension -- ghidra_scripts and all --
	# into the isolated Ghidra home, so a shipped script is found there as the SHIPPED artifact.
	# That is also the only workable form: -scriptPath's ';'-separated list
	# (HeadlessOptions.java:266-269) cannot survive analyzeHeadless.bat, which re-tokenizes its
	# arguments and splits a quoted "path1;path2" back into two ("Bad argument: <path2>").
	# shellcheck disable=SC2086 # $extra/$hargs/$pargs are deliberate multi-token lists (see above)
	run_headless_timed 1 "fixture $name" "$log" "$(native "$proj")" \
		"$GHIDRA_HEADLESS" "$(native "$proj")" headless \
		-import "$(native "$fixture")" \
		-loader "$loader" \
		$extra \
		$hargs \
		-scriptPath "$(native "$SCRIPT_DIR")" \
		-postScript verify/VerifyBankTest.java \
		$pargs
	local status=$?
	if [ "$status" -eq 124 ]; then
		echo "FAIL: analyzeHeadless timed out for $name (log: $log)"
		fail=1
		return
	fi
	finish_fixture "$name" "$log" "$status" "$key" ""
}

# Everything after the headless run for one fixture, shared by the unbatched path and the
# batched one (flush_batch) so the two cannot drift: carve, criteria, verdict, cache, golden.
#
#   finish_fixture <name> <log> <headless-status> <cache-key> <log-note>
#
# <log> holds ONLY this fixture's output (for a batch, its slice of the batch log); <log-note>
# is appended inside FAIL messages' "(log: ...)" to point at the batch log.
finish_fixture() {
	local name="$1" log="$2" status="$3" key="$4" lognote="${5:-}"
	local cached="$CACHE_DIR/$key.dump"

	# Headless wraps script println output as
	#   "INFO  VerifyBankTest.java> <msg> (GhidraScript)  "
	# -- strip the prefix, the " (GhidraScript)" suffix, trailing whitespace and
	# CRs, then cut the normalized dump out by its markers.
	local stripped="$WORK/$name.out"
	sed 's/\r$//; s/^.*VerifyBankTest\.java> //; s/ (GhidraScript)[[:space:]]*$//' \
		"$log" >"$stripped"
	awk '/^=== BANKDUMP BEGIN ===$/{f=1;next} /^=== BANKDUMP END ===$/{f=0} f' \
		"$stripped" >"$WORK/$name.dump"
	# Same shape the cached path replays from .crit (and the same regex that writes
	# it below), so a fresh bless and a cached one print the same thing -- including
	# the SUITE verdict line, which a fresh run used to swallow.
	grep -E '^(CRITERION |SUITE (PASS|FAIL))' "$stripped" || true

	if [ "$status" -ne 0 ]; then
		echo "FAIL: analyzeHeadless exited $status for $name (log: $log$lognote)"
		fail=1
		return
	fi
	local errs
	if errs=$(grm_script_errors "$log"); then
		# Headless analyzes on past a script that threw, so the dump below would look fine (grm-h649).
		echo "FAIL: a script or an analyzer threw during $name's import (log: $log$lognote):"
		printf '  %s\n' "$errs"
		fail=1
		return
	fi
	if ! grep -q '^=== BANKDUMP END ===$' "$stripped"; then
		echo "FAIL: no BANKDUMP section for $name -- did VerifyBankTest run? (log: $log$lognote)"
		fail=1
		return
	fi
	local crit_ok=1
	# One container can hold several programs, each with its own verdict: all must pass.
	if ! grep -q '^SUITE PASS$' "$stripped" || grep -q '^SUITE FAIL$' "$stripped"; then
		crit_ok=0
		# In bless mode the verdict is bless_candidate's to act on (refuse, or force
		# and report). Flagging the suite here as well would make --force-criteria
		# unable to exit 0, i.e. an override that does not actually override.
		if [ "$MODE" != bless ]; then
			echo "FAIL: criteria failed for $name (log: $log$lognote)"
			fail=1
		fi
	fi

	# Stash this valid candidate (and its criteria verdict) so a follow-up bless
	# can reuse it without re-importing. Keyed by inputs, so a later
	# rebuild/edit misses and forces a fresh import.
	#
	# This cache lives under build/ and is disposable (a miss just costs one re-import), so
	# a write failure here (grm-z34) does not fail the run -- but it also must not leave a
	# torn/partial entry for a LATER run to read back as valid, nor silently claim success.
	# grm_atomic_publish[_stdin] publish via a sibling temp + rename, so a half-written
	# .dump/.crit never lands; on failure the entry is simply left absent (equivalent to a
	# cache miss) and reported, matching the existing "caching disabled" degrade path used
	# when EXT_ID/sha256sum/unzip are unavailable.
	if [ -n "$key" ]; then
		if ! mkdir -p "$CACHE_DIR"; then
			echo "NOTE: could not create $CACHE_DIR -- candidate cache disabled for $name" >&2
		elif ! grm_atomic_publish "$WORK/$name.dump" "$cached"; then
			echo "NOTE: could not write candidate cache for $name -- skipping" >&2
			rm -f "$cached"
		elif ! grep -E '^(CRITERION |SUITE (PASS|FAIL))' "$stripped" | grm_atomic_publish_stdin "$CACHE_DIR/$key.crit"; then
			echo "NOTE: could not write criteria cache for $name -- invalidating candidate cache entry" >&2
			rm -f "$cached" "$CACHE_DIR/$key.crit"
		fi
	fi

	if [ "$MODE" = bless ]; then
		bless_candidate "$name" "$WORK/$name.dump" "$crit_ok"
	else
		if [ ! -f "$EXPECTED_DIR/$name.dump" ]; then
			echo "FAIL: missing golden $EXPECTED_DIR/$name.dump (run bless first)"
			fail=1
		elif diff -u <(tr -d '\r' <"$EXPECTED_DIR/$name.dump") "$WORK/$name.dump"; then
			echo "dump matches golden: $name"
		else
			echo "FAIL: dump differs from golden for $name"
			fail=1
		fi
	fi
}

# Imports a fixture expected to be REJECTED by the loader (bead grm-gea): asserts the
# log both names the expected rejection reason and reports "Import failed", and that
# the per-fixture project holds no saved Program (no partial layout left behind by the
# aborted import). Unlike run_one there is no golden dump to diff -- a rejected import
# produces none -- so this has no bless mode; check and bless both just verify the same
# invariants.
#
# NOT exit-status-based: analyzeHeadless logs a per-file "ERROR REPORT" and an
# "Import failed for file:" line for a Loader.load() exception, but still exits 0 for
# the overall (multi-file-capable) run -- confirmed empirically against this exact
# fixture. The log content is therefore the only reliable signal.
#
# "No partial layout" is asserted by absence of a saved-domain-file (*.db) under the
# project directory: every project.rep/ directory carries its own bookkeeping
# (idata/~index.dat, project.prp, ...) whether or not anything was imported, but only a
# *committed* Program adds a numbered idata/<NN>/ folder holding a ~NNNNNNNN.db --
# confirmed empirically by diffing a successful project directory against this one.
run_reject() {
	local name="$1" fixture="$2" loader="$3" expect_msg="$4" extra="${5:-}"
	flush_batch "run_reject:$name"
	local proj="$WORK/proj_$name"
	mkdir -p "$proj"
	local log="$WORK/$name.log"
	echo "== $name: importing $(basename "$fixture") via analyzeHeadless ($loader), expecting rejection =="
	# shellcheck disable=SC2086 # $extra is a deliberate multi-token option list
	"$GHIDRA_HEADLESS" "$(native "$proj")" headless \
		-import "$(native "$fixture")" \
		-loader "$loader" \
		$extra \
		</dev/null >"$log" 2>&1

	if ! grep -qF "$expect_msg" "$log"; then
		echo "FAIL: $name log does not mention the expected rejection reason ($expect_msg) (log: $log)"
		fail=1
		return
	fi
	if ! grep -q '^ERROR REPORT: Import failed for file:' "$log"; then
		echo "FAIL: $name log does not report an import failure (log: $log)"
		fail=1
		return
	fi
	if find "$proj" -iname '*.db' 2>/dev/null | grep -q .; then
		echo "FAIL: $name left a partial Program layout (*.db found under $proj)"
		fail=1
		return
	fi
	echo "PASS: $name rejected as expected ($expect_msg), no partial layout"
}

# ANALYZER-OFF CENSUS (bead grm-8uaz). Imports the SAME image TWICE, once with "NES Bank
# State" left at its default (on) and once with it forced off via SetAnalyzerEnabled.java as a
# -preScript, both times running BaseSpaceCensus.java as a -postScript, and asserts the property
# that motivates this fixture: enabling our analyzer must never REDUCE how much base-space code
# Ghidra's OWN pipeline disassembles. grm-nems is why this exists and is not hypothetical: tmnt
# measured 3426 base-space instructions / 117 functions with the analyzer off and only 2006 / 67
# with it on, on a cold cache -- turning the analyzer ON made stock disassembly produce LESS
# code. Nothing anywhere asserted that until now.
#
#   run_census <name> <fixture> <Loader>
#
# Deliberately outside run_one's cache/candidate machinery and NOT gated on $MODE: there is no
# golden here to bless. run_one's cache and bless_candidate both exist to answer "did the
# recorded BEHAVIOR change since last time", which presupposes a recorded behavior worth
# preserving byte-for-byte -- exactly what this fixture does NOT have, on purpose. Its property
# is a pure INEQUALITY (on >= off) that must hold on every run, not a value to pin and diff
# against; a golden file would just be two numbers someone could "bless" past without ever
# looking at whether the inequality still holds, which is precisely the false-green failure mode
# grm-nems fell into (nothing was asserting this at all). So both "check" and "bless" invocations
# run the same two imports and the same assertion.
run_census() {
	local name="$1" fixture="$2" loader="$3"
	flush_batch "run_census:$name"

	local proj_on="$WORK/proj_${name}_census_on"
	local proj_off="$WORK/proj_${name}_census_off"
	mkdir -p "$proj_on" "$proj_off"
	local log_on="$WORK/${name}_census_on.log"
	local log_off="$WORK/${name}_census_off.log"

	echo "== $name: census import #1/2 (analyzer ON, default) via analyzeHeadless ($loader) =="
	"$GHIDRA_HEADLESS" "$(native "$proj_on")" headless \
		-import "$(native "$fixture")" \
		-loader "$loader" \
		-scriptPath "$(native "$SCRIPT_DIR")" \
		-postScript census/BaseSpaceCensus.java \
		</dev/null >"$log_on" 2>&1

	echo "== $name: census import #2/2 (analyzer OFF, via SetAnalyzerEnabled.java) via analyzeHeadless ($loader) =="
	"$GHIDRA_HEADLESS" "$(native "$proj_off")" headless \
		-import "$(native "$fixture")" \
		-loader "$loader" \
		-preScript setup/SetAnalyzerEnabled.java analyzer:NES_Bank_State enabled:false \
		-scriptPath "$(native "$SCRIPT_DIR")" \
		-postScript census/BaseSpaceCensus.java \
		</dev/null >"$log_off" 2>&1

	# Headless wraps script println output as "INFO  <Script.java>> <msg> (GhidraScript)" --
	# strip that the same way run_one does, so the CENSUS lines below can be grepped plainly.
	local stripped_on="$WORK/${name}_census_on.out"
	local stripped_off="$WORK/${name}_census_off.out"
	sed 's/\r$//; s/^.*\(BaseSpaceCensus\|SetAnalyzerEnabled\)\.java> //; s/ (GhidraScript)[[:space:]]*$//' \
		"$log_on" >"$stripped_on"
	sed 's/\r$//; s/^.*\(BaseSpaceCensus\|SetAnalyzerEnabled\)\.java> //; s/ (GhidraScript)[[:space:]]*$//' \
		"$log_off" >"$stripped_off"

	local analyzer_on analyzer_off instrs_on instrs_off functions_on functions_off
	local removed_instrs removed_functions
	analyzer_on="$(grep -m1 '^CENSUS analyzer ' "$stripped_on" | sed 's/^CENSUS analyzer //')"
	analyzer_off="$(grep -m1 '^CENSUS analyzer ' "$stripped_off" | sed 's/^CENSUS analyzer //')"
	instrs_on="$(grep -m1 '^CENSUS instrs.baseSpace ' "$stripped_on" | awk '{print $3}')"
	instrs_off="$(grep -m1 '^CENSUS instrs.baseSpace ' "$stripped_off" | awk '{print $3}')"
	functions_on="$(grep -m1 '^CENSUS functions.baseSpace ' "$stripped_on" | awk '{print $3}')"
	functions_off="$(grep -m1 '^CENSUS functions.baseSpace ' "$stripped_off" | awk '{print $3}')"
	# grm-z0d7.1: base-space artifacts our analyzer removed on purpose (wrong-bank functions and
	# decode rooted only by a retargeted call), counted from its own bookmarks on the ON leg.
	removed_instrs="$(grep -m1 '^CENSUS removed.instrs ' "$stripped_on" | awk '{print $3}')"
	removed_functions="$(grep -m1 '^CENSUS removed.functions ' "$stripped_on" | awk '{print $3}')"
	removed_instrs="${removed_instrs:-0}"
	removed_functions="${removed_functions:-0}"

	# ANTI-VACUITY GUARD, and the reason it is essential rather than a nicety: if the two runs'
	# CENSUS analyzer lines do not actually differ (on-run "true", off-run "false"), then
	# SetAnalyzerEnabled.java did not resolve/flip the analyzer that run's census reported on,
	# and the comparison below is analyzer-on vs analyzer-on -- it PROVES NOTHING about the
	# property this fixture exists to check. A typo'd analyzer name would otherwise yield a
	# fixture that reports green forever while asserting nothing, exactly the failure mode this
	# whole bead is a response to.
	local verdict="OK"
	if [ -z "$instrs_on" ] || [ -z "$instrs_off" ] || [ -z "$functions_on" ] || [ -z "$functions_off" ]; then
		echo "FAIL: $name census produced no CENSUS lines on one or both legs (bead grm-8uaz) --" >&2
		echo "      on-run log: $log_on" >&2
		echo "      off-run log: $log_off" >&2
		fail=1
		verdict="VACUOUS"
	elif [ "$analyzer_on" != "NES Bank State=true" ] || [ "$analyzer_off" != "NES Bank State=false" ]; then
		echo "FAIL: $name census is VACUOUS (bead grm-8uaz) -- the on-run and off-run CENSUS" >&2
		echo "      analyzer lines do not show the expected true/false split, so this never" >&2
		echo "      compared analyzer-on against analyzer-off and proves nothing:" >&2
		echo "      on-run:  CENSUS analyzer $analyzer_on" >&2
		echo "      off-run: CENSUS analyzer $analyzer_off" >&2
		fail=1
		verdict="VACUOUS"
	elif [ $((instrs_on + removed_instrs)) -lt "$instrs_off" ] || [ $((functions_on + removed_functions)) -lt "$functions_off" ]; then
		echo "FAIL: $name violates the analyzer-off census property (bead grm-8uaz) --" >&2
		echo "      enabling \"NES Bank State\" REDUCED how much base-space code Ghidra's own" >&2
		echo "      pipeline disassembled, which means the analyzer is perturbing Ghidra's" >&2
		echo "      disassembly pipeline rather than only annotating what it already found." >&2
		echo "      (accounted removals: $removed_instrs instrs, $removed_functions functions)" >&2
		echo "      See bead grm-nems for the real-ROM incident this guards against." >&2
		fail=1
		verdict="VIOLATION"
	fi

	echo "CENSUS $name: instrs on=$instrs_on off=$instrs_off delta=$((instrs_on - instrs_off)); " \
		"functions on=$functions_on off=$functions_off delta=$((functions_on - functions_off)); " \
		"removed instrs=$removed_instrs functions=$removed_functions; " \
		"verdict=$verdict"
}

# ---- Fixture order (bead grm-w9ev.5 reorder) -------------------------------------------
# run_one queues plain imports and flush_batch runs them in ONE analyzeHeadless per
# (loader, loader options) tuple, so fixtures are listed here grouped by tuple, not by chunk.
# Each chunk still selects exactly the same fixtures: a chunk's rows are spread over several
# `if selected <chunk>` blocks below, each guarded by that same chunk. Hard ordering that must
# survive any edit: a log-grep step stays after its fixture's flush; the overlay plant/unplant
# wraps descoverlaytest and is preceded by a flush; descoverlayctltest runs after the unplant;
# descexporttest before descreimporttest; each cp-derived alias after its cp. Tuples that differ
# only by a per-fixture loader option cannot share a batch (copybankedsrcrom, copybankedinplacerom,
# symtoggle, pet4032test, c128nativebasic7test, snestbltest, nestbltest*, nesmmc1/3overridetest).

if selected c64-banking; then
	for name in banktest banktest2 banktest3 banktest4; do
		run_one "$name" "$WORK/prg/$name.prg" C64PrgLoader
	done
fi

if selected basic-petscii && ! selected basic-dialects; then
	run_one c64basictest "$WORK/prg/c64basictest.prg" C64PrgLoader
fi

if selected basic-dialects; then
	# Keep the broad BASIC 2 fixture in this cross-dialect chunk, then prove the
	# same token ranges select BASIC 2, 4, and 7 semantics per machine.
	run_one c64basictest "$WORK/prg/c64basictest.prg" C64PrgLoader
	run_one c64basic2tokentest "$WORK/prg/c64basic2tokentest.prg" C64PrgLoader
	run_one c64basicoverflowtest "$WORK/prg/c64basicoverflowtest.prg" C64PrgLoader
fi

if selected c64-recovery; then
	run_one emurecoverytest "$WORK/prg/emurecoverytest.prg" C64PrgLoader
	run_one decryptloop "$WORK/prg/decryptloop.prg" C64PrgLoader
	run_one rollingdecrypt "$WORK/prg/rollingdecrypt.prg" C64PrgLoader
	run_one suspectdecrypt "$WORK/prg/suspectdecrypt.prg" C64PrgLoader
	# grm-430b: up-counting decryptors (constant key falling through; Summer Games self-patched).
	run_one upcountconst "$WORK/prg/upcountconst.prg" C64PrgLoader
	run_one selfpatchdecrypt "$WORK/prg/selfpatchdecrypt.prg" C64PrgLoader
	run_one copyloop "$WORK/prg/copyloop.prg" C64PrgLoader
	run_one copydata "$WORK/prg/copydata.prg" C64PrgLoader
	run_one copyoverlay "$WORK/prg/copyoverlay.prg" C64PrgLoader
	# grm-k5m: the evidence gate's program-wide half. copyfar's caller sits before the loop
	# (the reference exists on first sight); copychain's caller is inside ANOTHER copy that is
	# only materialized later, so the declined loop has to be re-admitted on a later round.
	# grm-arbi.2: the Forth thread analyzer; its config arrives through a Program-Info property set
	# by a -preScript (the descriptor route is grm-arbi.3).
	run_one forthtest "$WORK/prg/forthtest.prg" C64PrgLoader "" \
		"-preScript setup/SetProgramInfo.java key:Retro_Machines.Forth_Config file:$(native "$WORK/prg/forthtest.forth.json")"
	run_one copyfar "$WORK/prg/copyfar.prg" C64PrgLoader
	run_one copychain "$WORK/prg/copychain.prg" C64PrgLoader

	# grm-bqs: a copy loop landing UNDER the KERNAL window. The base-space block at $E000 is
	# the window's home occupant (KERNAL), but the write reaches RAM_E000, so the copy must be
	# carved inside that overlay and KERNAL must survive whole. Run BOTH ways -- no ROM and
	# ROM supplied -- because the placement has to be identical either way: which occupant a
	# write reaches is a hardware fact, not a fallback for an uninitialized ROM block. That is
	# also what hid the bug, since a supplied dump made KERNAL initialized and refused the
	# carve for the wrong reason. Same copyhinttest/copyhintnorom pattern used below.
	run_one copybanked "$WORK/prg/copybanked.prg" C64PrgLoader

	# grm-9a0: the mirror case -- a copy loop whose SOURCE is a banked, NON-HOME occupant (the
	# character ROM, banked in over $D000 by the fixture's own LDA #$33 / STA $01), with an
	# ordinary base-space RAM destination so only the read is banked. Run BOTH ways for the
	# opposite reason to copybanked above: here the two runs MUST DIFFER, and that difference is
	# the whole demonstration. With no chargen dump the source occupant is uninitialized, so
	# TransferMaterializer's gate 0 refuses and materializes nothing; with the dump supplied the
	# copy lands carrying the character ROM's own bytes. Before the fix the recognizer named the
	# base-space $D000 -- the IO home occupant -- in BOTH runs, so supplying the dump changed
	# nothing and the character ROM's bytes were never reached. chargen.bin comes from
	# mkromtest.py, already generated for this chunk above.
	run_one copybankedsrc "$WORK/prg/copybankedsrc.prg" C64PrgLoader

	# grm-cpj: the SAME-BASE cross-occupant copy -- LDA $A000,X / STA $A000,X, reading the BASIC
	# ROM and writing the RAM underneath it. Load and store share a base address, which the
	# recognizer used to reject outright as an in-place transform; it is a copy because the two
	# sides resolve to different occupants. Run both ways like copybankedsrc: no dump refuses at
	# gate 0 (BASIC uninitialized), the dump materializes the BASIC bytes inside RAM_A000.
	run_one copybankedinplace "$WORK/prg/copybankedinplace.prg" C64PrgLoader
fi

if selected c64-loader; then
	# Arbitrary-address PRG placement (grm-dvx): base RAM, RAM beneath the three
	# banked windows, 16-bit wrapping through P6510, and base-space emulation at $C000.
	run_one prgplacementtest "$WORK/prg/prgplacementtest.prg" C64PrgLoader
	run_one prgwraptest "$WORK/prg/prgwraptest.prg" C64PrgLoader
	run_one c000emutest "$WORK/prg/c000emutest.prg" C64PrgLoader

	# grm-gea: exhaustive size/wrap-boundary coverage, following up grm-dvx. The
	# implementation already enforces every one of these; these fixtures close the
	# acceptance-test coverage gap identified in grm-dvx's final review.
	run_one prgnowraptest "$WORK/prg/prgnowraptest.prg" C64PrgLoader
	run_one prgwrap1test "$WORK/prg/prgwrap1test.prg" C64PrgLoader
	run_one prgfulltest "$WORK/prg/prgfulltest.prg" C64PrgLoader

	# grm-z15.2: 0x101-byte payload at $FF00 wraps 1 byte to $0000, straddling the
	# P6510 R6510 struct's memory-block boundary (DDR initialized, PORT not).
	run_one prgstraddletest "$WORK/prg/prgstraddletest.prg" C64PrgLoader

	# grm-z15.1: entry point in a non-executable block, and a zero-payload PRG.
	run_one prgentrytest "$WORK/prg/prgentrytest.prg" C64PrgLoader

	# grm-w0j7: autostart entry points from vectors the PRG overwrites (RAM vector $0326,
	# stack-page fill, hardware vectors $FFFA in the RAM_E000 overlay).
	run_one autostartvectest "$WORK/prg/autostartvectest.prg" C64PrgLoader
	run_one autostartstacktest "$WORK/prg/autostartstacktest.prg" C64PrgLoader
	run_one autostarthwtest "$WORK/prg/autostarthwtest.prg" C64PrgLoader

	# grm-t3n.5: a PRG loading over the KERNAL LOAD store pointer $AE/$AF redirects itself.
	run_one kloadredirecttest "$WORK/prg/kloadredirecttest.prg" C64PrgLoader

	# grm-t3n.2: a synthetic .d64 drilled into with -recursive. Proves the extension jar's
	# D64FileSystem is discovered in the isolated install and C64PrgLoader imports the PRG member
	# (the program is named after the member, "D64FSTEST.prg", which is also the fixture name
	# VerifyBankTest dispatches on); the SEQ member is not a program.
	run_one D64FSTEST "$WORK/prg/d64fstest.d64" C64PrgLoader "-recursive"

	# grm-t3n.6: a synthetic EA-style boot disk. The loader is a USR member (not imported); the
	# only program is the synthetic "EA_BOOT_0810.prg" -- raw T1S0.. sectors decrypted with the
	# key the loader implies, checksum-verified, placed at $0800 and entered at $0810 (named by
	# the entry the loader computes, grm-z4va).
	run_one "EA_BOOT_0810" "$WORK/prg/eabootd64test.d64" C64PrgLoader "-recursive"

	cp -f "$WORK/prg/romload.prg" "$WORK/prg/copyhintnorom.prg"
	run_one copyhintnorom "$WORK/prg/copyhintnorom.prg" C64PrgLoader
fi

if selected petscii-strings; then
	run_one petsciistringtest "$WORK/prg/petsciistringtest.prg" C64PrgLoader
fi

if selected c64-loader; then
	run_reject prgoverflowtest "$WORK/prg/prgoverflowtest.prg" C64PrgLoader \
		"16-bit CBM image may contain at most 65536 bytes"
fi

if selected c64-recovery; then
	# The MANUAL run-from-elsewhere front-end (grm-1.7.1.1): the shipped
	# ghidra_scripts/RunFromElsewhereTransfer.java driven as a -preScript, which is the only
	# regression path the manual front-ends have (the GUI plugin is untestable here -- see
	# docs/testing.md). Deliberately reuses copyloop.prg rather than generating a fixture: its
	# $200E payload is a known 8 bytes and its $C000-$CFFF RAM block is uninitialized, so a
	# hand-specified $200E -> $C800 transfer exercises the same carve-in-place path with
	# arguments that came from a person instead of a recognizer. Copied to a distinct name
	# because VerifyBankTest dispatches on the program name (a file still called copyloop.prg
	# would take checkCopyLoop's branch), the same trick symtoggle uses.
	#
	# Running BEFORE auto-analysis also proves the two front-ends do not collide: the manual
	# COPY_c800 carve happens first, then CopyLoopAnalyzer carves COPY_c000 out of what is left
	# of RAM_C000.
	cp -f "$WORK/prg/copyloop.prg" "$WORK/prg/rfemanual.prg"
	run_one rfemanual "$WORK/prg/rfemanual.prg" C64PrgLoader "" \
		"-preScript RunFromElsewhereTransfer.java src:200e dst:c800 len:8 disassemble:false"
	# The script's own verdict line, which lives outside the dump markers so VerifyBankTest
	# cannot assert on it. Skipped when bless reused a cached candidate: that path runs no
	# import, so there is no fresh log to read.
	if [ -f "$WORK/rfemanual.log" ] &&
		! grep -q 'RFE placement IN_PLACE block COPY_c800' "$WORK/rfemanual.log"; then
		echo "FAIL: RunFromElsewhereTransfer did not report an in-place COPY_c800 placement"
		fail=1
	fi
fi

if selected c64-recovery; then
	cp -f "$WORK/prg/copybanked.prg" "$WORK/prg/copybankedrom.prg"
	run_one copybankedrom "$WORK/prg/copybankedrom.prg" C64PrgLoader \
		"-loader-kernalRom $(native "$WORK/prg/kernal.bin")"
fi

if selected c64-loader; then
	# Descriptor copied_from boot-copy hint (bead grm-1.7.1.2): machines/c64.yaml declares
	# CHRGET as 0x18 bytes of KERNAL $E3A2 copied to $0073. With the synthetic KERNAL supplied
	# the hint must materialize in the base space holding $A2..$B9; with NO ROM option the
	# directive must be ignored outright (no block, no overlay fallback) -- the ROM-gated rule
	# of docs/smc-inplace-vs-overlay.md section 6. Reuses romload.prg as an ordinary C64 PRG.
	cp -f "$WORK/prg/romload.prg" "$WORK/prg/copyhinttest.prg"
	run_one copyhinttest "$WORK/prg/copyhinttest.prg" C64PrgLoader \
		"-loader-kernalRom $(native "$WORK/prg/kernal.bin")"
fi

if selected c64-loader; then
	# A zero-payload PRG places no bytes anywhere, so with no ROM images supplied the
	# whole memory map would stay uninitialized and analyzeHeadless refuses to import
	# ("No memory blocks were defined") before VerifyBankTest ever runs. Supply the
	# same synthetic ROMs romload.prg uses so there is initialized memory to import,
	# while still exercising the zero-payload PRG placement path under test.
	run_one prgemptytest "$WORK/prg/prgemptytest.prg" C64PrgLoader \
		"-loader-kernalRom $(native "$WORK/prg/kernal.bin") -loader-basicRom $(native "$WORK/prg/basic.bin") -loader-chargenRom $(native "$WORK/prg/chargen.bin")"

	# ROM loading (bead grm-mbm): import with synthetic ROM paths via the loaders'
	# command-line options (-loader-<arg>), asserting the ROM blocks come back
	# initialized. Exercises the same command-line option path a headless user would use.
	run_one romload "$WORK/prg/romload.prg" C64PrgLoader \
		"-loader-kernalRom $(native "$WORK/prg/kernal.bin") -loader-basicRom $(native "$WORK/prg/basic.bin") -loader-chargenRom $(native "$WORK/prg/chargen.bin")"
fi

if selected c64-recovery; then
	cp -f "$WORK/prg/copybankedsrc.prg" "$WORK/prg/copybankedsrcrom.prg"
	run_one copybankedsrcrom "$WORK/prg/copybankedsrcrom.prg" C64PrgLoader \
		"-loader-chargenRom $(native "$WORK/prg/chargen.bin")"

	cp -f "$WORK/prg/copybankedinplace.prg" "$WORK/prg/copybankedinplacerom.prg"
	run_one copybankedinplacerom "$WORK/prg/copybankedinplacerom.prg" C64PrgLoader \
		"-loader-basicRom $(native "$WORK/prg/basic.bin")"
fi

if selected c64-loader; then
	# Symbol-set toggle (bead grm-zlj): import with the basic-zeropage checkbox on (a
	# default-off set) and assert it -- and only it -- was applied. Reuses any valid C64 PRG.
	cp -f "$WORK/prg/romload.prg" "$WORK/prg/symtoggle.prg"
	run_one symtoggle "$WORK/prg/symtoggle.prg" C64PrgLoader \
		"-loader-symbols-basic-zeropage true"
fi

if selected basic-dialects; then
	run_one petbasic4test "$WORK/prg/petbasic4test.prg" PetPrgLoader
fi

if selected pet-loader; then
	run_one pet4032test "$WORK/prg/pet4032test.prg" PetPrgLoader \
		"-loader-basicRom $(native "$WORK/prg/pet-basic.bin") -loader-editorRom $(native "$WORK/prg/pet-editor.bin") -loader-kernalRom $(native "$WORK/prg/pet-kernal.bin")"
fi

if selected basic-dialects; then
	run_one c128basic7test "$WORK/prg/c128basic7test.prg" C128PrgLoader
fi

if selected apple-fs; then
	# grm-1.10.5: a synthetic DOS 3.3 image in each sector order, drilled into with -recursive.
	# Proves the extension jar's Dos33FileSystem is discovered in the isolated install, detects
	# the order from content, and exposes the B member as NAME#062000 with its header stripped.
	# These two stay on the stock BinaryLoader so they test the file system alone (the Apple
	# loader's own rows are the apple-loader chunk); the program is named after the member
	# ("DOS33FSTEST#062000").
	run_one DOS33FSTEST "$WORK/apple/dos33fstest.dsk" BinaryLoader \
		"-recursive -processor 6502:LE:16:default"
	run_one DOS33FSTESTPO "$WORK/apple/dos33fstestpo.po" BinaryLoader \
		"-recursive -processor 6502:LE:16:default"
	# grm-1.10.6: ProdosFileSystem, imported by the Apple loader so the SYS/BIN type and aux type
	# from the member name decide the load address. A 140K DOS-order floppy with the SYS file in a
	# subdirectory, an 800K volume in a 2IMG wrapper, and an 800K raw .po.
	run_one PRODOSDSKTEST "$WORK/apple/prodosdsk.dsk" AppleProgramLoader "-recursive"
	run_one PRODOS2MGTEST "$WORK/apple/prodos2mg.2mg" AppleProgramLoader "-recursive"
	run_one PRODOSPOTEST "$WORK/apple/prodospo.po" AppleProgramLoader "-recursive"
fi

if selected apple-loader; then
	# grm-1.10.4: AppleProgramLoader. The first row also dumps the whole IIe map: every block, the
	# $C0xx labels and the six still-empty ROM slots (grm-1.10.3's deferred acceptance).
	run_one applebintest "$WORK/apple/applebintest#060900" AppleProgramLoader
	run_one applesystest "$WORK/apple/applesystest#FF0000" AppleProgramLoader
	# grm-1.10.39: SmartPort is modelled on the IIc only (slot 5, $C50D), so this row imports as a IIc.
	run_one applemlitest "$WORK/apple/applemlitest#FF0000" AppleProgramLoader \
		"-processor 6502:LE:16:65c02 -loader-machine iic"
	# grm-1.10.8: soft-switch bank state; references resolve to the live language-card/aux occupant.
	run_one applebanktest "$WORK/apple/applebanktest#FF0000" AppleProgramLoader
	# grm-1.10.12: Apple II high-bit text (zero-terminated, DCI, bare, ProDOS pathname) beside code.
	run_one applestrtest "$WORK/apple/applestrtest#FF0000" AppleProgramLoader
	run_one applebastest "$WORK/apple/applebastest#FC0801" AppleProgramLoader
	# The 65C02 spec: enhanced IIe, and the AppleSingle framing (cc65's output form).
	run_one applesingletest "$WORK/apple/applesingletest.as" AppleProgramLoader \
		"-processor 6502:LE:16:65c02"
	# A raw image is never claimed: the user names the loader and the address, and may pick the IIc.
	run_one applerawtest "$WORK/apple/applerawtest.bin" AppleProgramLoader \
		"-processor 6502:LE:16:65c02 -loader-loadAddress 6000 -loader-machine iic"
	# A DOS 3.3 B file pulled out of a .dsk by Dos33FileSystem, imported by the Apple loader.
	run_one APPLEDSKTEST "$WORK/apple/appledsktest.dsk" AppleProgramLoader "-recursive"
	# grm-1.10.13: IIgs map; 65816 evidence at the entry picks the IIgs with no language given.
	run_one applegstest "$WORK/apple/applegstest#060900" AppleProgramLoader
	# The synthetic 16 KiB IIe ROM fills all six targets (grm-1.10.25 acceptance).
	run_one appleromtest "$WORK/apple/appleromtest#060900" AppleProgramLoader \
		"-loader-romRom $(native "$WORK/apple/applerom.bin")"
	# Unclaimed: an unsupported ProDOS type, and a file with no framing at all, both refused
	# for want of a load address.
	# (-processor is needed: a raw-file spec is never preferred, so headless will not pick a language.)
	run_reject applenegtype "$WORK/apple/applenegtest#040000" AppleProgramLoader \
		"is not AppleSingle" "-processor 6502:LE:16:nmos"
	run_reject applenegtext "$WORK/apple/applenegtest.txt" AppleProgramLoader \
		"is not AppleSingle" "-processor 6502:LE:16:nmos"
fi

if selected atari-loader; then
	# grm-1.11.3: AtariProgramLoader. An INIT routine that a later segment overwrites, RAM under the OS,
	# and a register write; then 130XE evidence with a segment loaded behind a bank switch.
	run_one atarixextest "$WORK/atari/atarixextest.xex" AtariProgramLoader
	run_one atarixetest "$WORK/atari/atarixetest.xex" AtariProgramLoader
	# grm-1.11.6: $D301 bank tracking on the 800XL, then on the 130XE.
	run_one ataribanktest "$WORK/atari/ataribanktest.xex" AtariProgramLoader
	run_one atarixebanktest "$WORK/atari/atarixebanktest.xex" AtariProgramLoader
	# grm-1.11.4: the first row's program again, pulled out of an .atr by AtariDiskFileSystem.
	run_one ATRTEST "$WORK/atari/atrtest.atr" AtariProgramLoader "-recursive"
	# grm-1.11.5: a boot disk with no file system: its boot sectors, and (grm-1.11.21) the
	# program its boot loader reads. Two programs, so the dump holds both.
	run_one BOOTSECTORS "$WORK/atari/atrboot.atr" AtariProgramLoader "-recursive"
	# grm-1.11.15: the same disk booted by AtariDiskBootLoader, to its first and to its second stage.
	cp -f "$WORK/atari/atrboot.atr" "$WORK/atari/atariboot1.atr"
	cp -f "$WORK/atari/atrboot.atr" "$WORK/atari/atariboot2.atr"
	run_one atariboot1 "$WORK/atari/atariboot1.atr" AtariDiskBootLoader "-loader-bootStages 1"
	run_one atariboot2 "$WORK/atari/atariboot2.atr" AtariDiskBootLoader "-loader-bootStages 2"
	# grm-1.11.16: a cassette whose boot record reads the program through the OS's C: device.
	run_one ataritape "$WORK/atari/ataritape.cas" AtariDiskBootLoader
	# grm-1.11.24: interrupt handlers from SETVBV and stored vectors.
	run_one atariirqtest "$WORK/atari/atariirqtest.xex" AtariProgramLoader
	run_one ataridltest "$WORK/atari/ataridltest.xex" AtariProgramLoader
	run_one atariciotest "$WORK/atari/atariciotest.xex" AtariProgramLoader
	run_one ataribasic "$WORK/atari/ataribasic.bas" AtariProgramLoader
	# grm-1.11.11: standard cartridges, raw and in a .car, and a type that is not mapped refused.
	run_one ataricart8 "$WORK/atari/ataricart8.rom" AtariProgramLoader
	run_one ataricart16 "$WORK/atari/ataricart16.car" AtariProgramLoader
	# grm-1.11.22: 128K bank-switched cartridge; the banks follow stores to $D500-$D5FF.
	run_one ataricart128 "$WORK/atari/ataricart128.car" AtariProgramLoader
	run_one ataricartcopy "$WORK/atari/ataricartcopy.car" AtariProgramLoader
	run_reject ataricartneg "$WORK/atari/ataricartneg.car" AtariProgramLoader \
		"Unsupported Atari cartridge: cartridge type 13"
	run_reject atarineg "$WORK/atari/atarineg.xex" AtariProgramLoader \
		"Malformed Atari binary load file: segment 6"
fi

if selected ti-loader; then
	# grm-1.12.5: TiCartridgeLoader. A headered ROM; a ROM with an entry table, whose second page and
	# GROM are found beside it (the GROM is a second Program, grm-1.12.7); the same kind of cartridge as a package; and refused files.
	run_one ticart8 "$WORK/ti/ticart8.bin" TiCartridgeLoader
	run_one titable "$WORK/ti/titable.c" TiCartridgeLoader
	run_one tiinline "$WORK/ti/tiinline.bin" TiCartridgeLoader  # grm-1.12.23
	run_one tilinks "$WORK/ti/tilinks.bin" TiCartridgeLoader  # grm-1.12.14
	run_one titext "$WORK/ti/titext.bin" TiCartridgeLoader  # grm-1.12.16
	run_one tigtext "$WORK/ti/tigtext.g" TiGromLoader  # grm-1.12.16
	run_one tiwork "$WORK/ti/tiwork.bin" TiCartridgeLoader  # grm-1.12.11
	run_one tiports "$WORK/ti/tiports.bin" TiCartridgeLoader  # grm-1.12.13
	run_one tihelper "$WORK/ti/tihelper.bin" TiCartridgeLoader  # grm-1.12.24
	run_one tihook "$WORK/ti/tihook.bin" TiCartridgeLoader  # grm-1.12.15
	run_one tipack "$WORK/ti/tipack.rpk" TiCartridgeLoader
	run_one tipage16 "$WORK/ti/tipage16.bin" TiCartridgeLoader  # grm-1.12.10
	run_one tijump "$WORK/ti/tijump.bin" TiCartridgeLoader  # grm-1.12.37
	run_one tifar "$WORK/ti/tifar.bin" TiCartridgeLoader  # grm-1.12.33
	run_one tipage12 "$WORK/ti/tipage12.c" TiCartridgeLoader  # grm-1.12.10
	run_one ticode "$WORK/ti/ticode.c" TiCartridgeLoader  # grm-1.12.29
	run_one tiimage1 "$WORK/ti/tiimage1.tfi" TiProgramLoader  # grm-1.12.8
	run_one tiobject "$WORK/ti/tiobject.v9t" TiProgramLoader  # grm-1.12.8
	run_one tibasic "$WORK/ti/tibasic.tfi" TiProgramLoader  # grm-1.12.17
	run_one tixbasic "$WORK/ti/tixbasic.tfi" TiProgramLoader  # grm-1.12.17
	run_one tixhidden "$WORK/ti/tixhidden.tfi" TiProgramLoader  # grm-1.12.39
	run_one tixload "$WORK/ti/tixload.tfi" TiProgramLoader  # grm-1.12.41
	# grm-1.12.9: the program of tiimage1 on a disk. Its second file is also imported on its own.
	run_one TIDISK1 "$WORK/ti/tidisk.dsk" TiProgramLoader "-recursive"
	run_one tigrom "$WORK/ti/tigrom.g" TiGromLoader  # grm-1.12.7
	# (-processor is needed: a bad file's spec is never preferred, so headless will not pick a language.)
	run_reject tineglist "$WORK/ti/tineglist.bin" TiCartridgeLoader \
		"its program list, from the address >9000, leaves the ROM" "-processor TMS9900:BE:16:retro"
	run_reject tinegsize "$WORK/ti/tinegsize.c" TiCartridgeLoader \
		"8191 bytes is not the size of a cartridge ROM" "-processor TMS9900:BE:16:retro"
	run_reject tinegcut "$WORK/ti/tinegcut.tfi" TiProgramLoader \
		"the TIFILES header says 262 bytes, and there are 256" "-processor TMS9900:BE:16:retro"
fi

if selected c128-loader; then
	run_one c128nativebasic7test "$WORK/prg/c128nativebasic7test.prg" C128PrgLoader \
		"-loader-basicLoRom $(native "$WORK/prg/c128-basic-lo.bin") -loader-basicHiRom $(native "$WORK/prg/c128-basic-hi.bin") -loader-editorRom $(native "$WORK/prg/c128-editor.bin") -loader-kernalRom $(native "$WORK/prg/c128-kernal.bin")"
fi

if selected snes-loader; then
	# The pair is deliberate: identical cartridges, one behind a 512-byte copier header, so a
	# regression in copier detection (which shifts every offset in the image) cannot hide.
	run_one snestest "$WORK/snes/snestest.smc" SnesRomLoader
	run_one snestestcopier "$WORK/snes/snestestcopier.smc" SnesRomLoader
	# grm-9nxj.19: an interleaved HiROM image; Auto must de-interleave it (header at logical
	# $FFC0, stored at $7FC0) -- the reset code is at FILE offset 0, shown as fileOffset=0 at C0:8000.
	run_one snestestinterleaved "$WORK/snes/snestestinterleaved.smc" SnesRomLoader
	# grm-9nxj.5.3: the code after a JSR to a width-setting helper, and a callee every caller
	# reaches at 8-bit A, both re-decoded at the width they really run at.
	run_one sneswidth "$WORK/snes/sneswidth.smc" SnesRomLoader
	# grm-9nxj.5.4: a JSR (abs,X) table capped by AND #$03 (a decoy fifth word must not be
	# taken) and a JMP (abs,X) table that ends at its own lowest target, all decoded 8-bit.
	run_one snesjtab "$WORK/snes/snesjtab.smc" SnesRomLoader
	# grm-9nxj.5.6: native NMI vector -> RAM $0108 (JML $008040 written by the reset code); the
	# analyzer must recover $8040 from the constant stores as the NMI handler.
	run_one snestramp "$WORK/snes/snestramp.smc" SnesRomLoader
	# grm-9nxj.5.6: two handlers installed into one trampoline, an RTL store and a RAM-target group.
	run_one snestramp2 "$WORK/snes/snestramp2.smc" SnesRomLoader
	# grm-c9d.4: SPC700 .spc snapshot loader. The header PC ($0410) is mid-driver; the second
	# run overrides it to the real entry ($0400); the third has the IPL mapped in (CONTROL bit 7).
	run_one spcsnaptest "$WORK/spc/spcsnaptest.spc" SpcSnapshotLoader
	run_one spcsnapentry "$WORK/spc/spcsnapentry.spc" SpcSnapshotLoader "-loader-entry 0400"
	run_one spcsnapipl "$WORK/spc/spcsnapipl.spc" SpcSnapshotLoader
	# grm-c9d.9: the call chain recovered from the stack page (3 real frames, 1 decoy), and the
	# same file with recovery switched off.
	run_one spcsnapstack "$WORK/spc/spcsnapstack.spc" SpcSnapshotLoader
	run_one spcsnapnostack "$WORK/spc/spcsnapnostack.spc" SpcSnapshotLoader "-loader-stack false"
fi

if selected nes-text; then
	# grm-s3wo: the same option on the SNES loader (LoROM, mirror at $80:8000).
	run_one snestbltest "$WORK/snes/snestbltest.smc" SnesRomLoader "-loader-tblFile $WORK/snes/snestbltest.tbl"
fi

if selected nes-text; then
	# grm-pqk: the .tbl text-table loader option (-loader-tblFile) + TblStringAnalyzer. The
	# table is passed as a loader option, so normalize_opts folds its sha256 into the cache key.
	run_one nestbltest "$WORK/nes/nestbltest.nes" NesRomLoader "-loader-tblFile $WORK/nes/nestbltest.tbl"
	# grm-a6n0: 16 KiB PRG, PRG_HI at $C000 re-exposes the same file bytes; no duplicate annotations.
	run_one nestbltest16 "$WORK/nes/nestbltest16.nes" NesRomLoader "-loader-tblFile $WORK/nes/nestbltest.tbl"
fi

if selected nes-banking; then
	run_one nesmmc1overridetest "$WORK/nes/nesmmc1overridetest.nes" NesRomLoader \
		"-loader-placement W8000:5"

	# grm-iqq: the override must fire on a PARTIALLY-known bank field, not only a fully
	# unknown one (grm-v6o's predicate). MMC1's serial shift cannot build a partial field;
	# MMC3's select/data can. WA000 is r7's window, mode-invariant, so the pinned overlay is
	# the hoisted WA000_B5. See make_prg_mmc3_override().
	run_one nesmmc3overridetest "$WORK/nes/nesmmc3overridetest.nes" NesRomLoader \
		"-loader-placement WA000:5"
fi

if selected descriptors; then
	# grm-hb6.15: the user-directory overlay (grm-hb6.2), end to end through
	# Application.getUserSettingsFiles and NesRomLoader. The overlay is planted under the
	# RELOCATED settings dir (-Dapplication.settingsdir = $BANKTEST_SETTINGS_BASE) at
	# retro-machines/games/, imported once WITH it, then removed and the SAME bytes imported
	# again as a negative control (so a leaked overlay fails loudly, not silently).
	if [ -z "${BANKTEST_SETTINGS_BASE:-}" ]; then
		echo "FAIL: descriptors chunk needs the isolated settings dir (BANKTEST_SETTINGS_BASE);" \
			"refusing to write an overlay into the shared %APPDATA%/ghidra install" >&2
		fail=1
	else
		# Ghidra appends <user>/<version> under -Dapplication.settingsdir; the effective settings
		# dir is the one holding the staged Extensions/ (the overlay must go beside it). Scope to
		# the targeted version: a worktree that predates a retarget keeps the old version's dir
		# (and its Extensions/) beside the new one, and only the targeted one is live.
		overlay_settings="$(find "$BANKTEST_SETTINGS_BASE" -maxdepth 4 -type d -name Extensions \
			-path "*/ghidra_${GRM_TARGET_VERSION}_*" -printf '%h\n' 2>/dev/null)"
		if [ "$(printf '%s\n' "$overlay_settings" | grep -c .)" -ne 1 ]; then
			echo "FAIL: cannot locate the single effective settings dir under $BANKTEST_SETTINGS_BASE" \
				"(found: ${overlay_settings:-none}); overlay not planted" >&2
			fail=1
			overlay_settings=
		fi
	fi
	if [ -n "${BANKTEST_SETTINGS_BASE:-}" ] && [ -n "${overlay_settings:-}" ]; then
		overlay_dir="$overlay_settings/retro-machines/games"
		overlay_files=(descoverlaytest.yaml descoverlaybad.yaml)
		# plant_overlay/unplant_overlay take an optional file list (basenames under $WORK/nes);
		# with none they use $overlay_files, the grm-hb6.15 pair.
		plant_overlay() {
			local f; local -a fs=("$@"); [ ${#fs[@]} -gt 0 ] || fs=("${overlay_files[@]}")
			mkdir -p "$overlay_dir"
			for f in "${fs[@]}"; do cp -f "$WORK/nes/$f" "$overlay_dir/$f"; done
		}
		unplant_overlay() {
			local f; local -a fs=("$@"); [ ${#fs[@]} -gt 0 ] || fs=("${overlay_files[@]}")
			for f in "${fs[@]}"; do rm -f "$overlay_dir/$f"; done
		}
		# A previous interrupted run could have left files behind; start clean either way.
		# Nothing queued may run while an overlay descriptor is planted: drain the queue first.
		flush_batch "dependency:overlay-plant"
		unplant_overlay
		plant_overlay
		GRM_KEY_INPUTS="$WORK/nes/descoverlaytest.yaml $WORK/nes/descoverlaybad.yaml"
		run_one descoverlaytest "$WORK/nes/descoverlaytest.nes" NesRomLoader
		unset GRM_KEY_INPUTS
		unplant_overlay
		# The log lines fall outside the dump, so grep them (check only: a bless that reused a
		# cached candidate ran no import and has no fresh log).
		if [ -f "$WORK/descoverlaytest.log" ]; then
			if ! grep -q "game descriptor resolved: .*descoverlaytest\.yaml ('descoverlaytest')" \
				"$WORK/descoverlaytest.log"; then
				echo "FAIL: loader did not log resolving the overlay descriptor (grm-hb6.15)"
				fail=1
			fi
			if ! grep -q "Skipping overlay game descriptor: .*descoverlaybad\.yaml" \
				"$WORK/descoverlaytest.log"; then
				echo "FAIL: the malformed overlay was not skipped with a logged error (grm-hb6.15)"
				fail=1
			fi
		fi

		# grm-hb6.17: export -> overlay -> re-import round trip through the SHIPPED script.
		# Phase A imports descexporttest, SeedExportAnnotations.java adds user labels/comments
		# (plus an analyzer-source label that must not travel), then ExportGameDescriptor.java
		# (headless key:value path + GameDescriptorExporter.defaultRequest) writes the YAML.
		# Phase B plants that YAML and imports the same bytes as descreimporttest.
		# Phase A runs with GRM_NO_CACHE: it produces the YAML, so a cached candidate (which
		# skips the import, hence the export) must never be served in check or bless. Phase B's
		# cache key covers the exported YAML (GRM_KEY_INPUTS), so it is cacheable but cannot be
		# stale. The out: path uses forward slashes and no whitespace (script-arg rules).
		export_yaml="$WORK/nes/descexportedtest.yaml"
		rm -f "$export_yaml"
		unplant_overlay descexportedtest.yaml
		GRM_NO_CACHE=1 run_one descexporttest "$WORK/nes/descexporttest.nes" NesRomLoader "" "" \
			"-postScript setup/SeedExportAnnotations.java -postScript ExportGameDescriptor.java out:$(native "$export_yaml") id:descexportedtest note:exported_by_descexporttest overwrite:true"
		if [ -f "$WORK/descexporttest.log" ]; then
			if ! grep -q "SEEDEXPORT ok=true" "$WORK/descexporttest.log"; then
				echo "FAIL: SeedExportAnnotations did not complete (grm-hb6.17)"
				fail=1
			fi
			if ! grep -q "Wrote .*descexportedtest\.yaml: 3 label(s), 6 comment(s)" \
				"$WORK/descexporttest.log"; then
				echo "FAIL: ExportGameDescriptor did not report 3 labels + 6 comments (grm-hb6.17, grm-hb6.18):"
				grep -i "ExportGameDescriptor\|not carried" "$WORK/descexporttest.log" || true
				fail=1
			fi
		fi
		if [ ! -s "$export_yaml" ]; then
			echo "FAIL: ExportGameDescriptor wrote no YAML at $export_yaml; cannot run phase B (grm-hb6.17)"
			fail=1
		else
			for expect in "user_main" "user_data" "banked_routine"; do
				grep -q "$expect" "$export_yaml" || { echo "FAIL: exported YAML lacks $expect (grm-hb6.17)"; fail=1; }
			done
			for absent in "analyzer_guess" "analyzer prose" "bank ->"; do
				grep -q "$absent" "$export_yaml" && { echo "FAIL: exported YAML carries analyzer content '$absent' (grm-hb6.17)"; fail=1; }
			done
			plant_overlay descexportedtest.yaml
			GRM_KEY_INPUTS="$export_yaml"
			run_one descreimporttest "$WORK/nes/descreimporttest.nes" NesRomLoader "" "" \
				"-postScript verify/AssertExportedAnnotations.java"
			unset GRM_KEY_INPUTS
			unplant_overlay descexportedtest.yaml
			if [ -f "$WORK/descreimporttest.log" ]; then
				if ! grep -q "game descriptor resolved: .*descexportedtest\.yaml ('descexportedtest')" \
					"$WORK/descreimporttest.log"; then
					echo "FAIL: loader did not log resolving the exported descriptor (grm-hb6.17)"
					fail=1
				fi
				if ! grep -q 'DESCEXPORT verdict=PASS' "$WORK/descreimporttest.log"; then
					echo "FAIL: exported annotations did not round-trip (grm-hb6.17):"
					grep 'DESCEXPORT' "$WORK/descreimporttest.log" || echo "  (no DESCEXPORT line at all)"
					fail=1
				fi
			fi
		fi

		# grm-hb6.23 (+ grm-hb6.22): switch_sites bank: VALUE hints end to end. Each image is
		# imported with its own overlay planted; the criteria (VerifyBankTest.checkDescBankHint*)
		# pin the "(game descriptor hint)" comment suffix, the WINS warning, the not-applied
		# warning, and the retargets the hinted banks drive. The descriptor-control leak check
		# below (descoverlayctltest) covers these overlays too: it runs after they are removed.
		bankhint_files=(descbankhinttest.yaml descbankhintmmc3test.yaml)
		flush_batch "dependency:bankhint-overlay-plant"
		unplant_overlay "${bankhint_files[@]}"
		plant_overlay "${bankhint_files[@]}"
		GRM_KEY_INPUTS="$WORK/nes/descbankhinttest.yaml $WORK/nes/descbankhintmmc3test.yaml"
		run_one descbankhinttest "$WORK/nes/descbankhinttest.nes" NesRomLoader
		run_one descbankhintmmc3test "$WORK/nes/descbankhintmmc3test.nes" NesRomLoader
		unset GRM_KEY_INPUTS
		flush_batch "dependency:bankhint-overlay-unplant"
		unplant_overlay "${bankhint_files[@]}"

		# grm-ic5: `banking: layout_mode_varies: true` in a planted game yaml opts an MMC1 image out
		# of the assumed power-on layout mode, so every mode's blocks are kept. The bytes are
		# nesmmc1test's; nesmmc1mismatchtest (nes-banking chunk, nothing planted) imports the same
		# bytes afterwards and doubles as the leak check -- it asserts no descriptor resolved.
		flush_batch "dependency:layoutvary-overlay-plant"
		unplant_overlay nesmmc1varytest.yaml
		plant_overlay nesmmc1varytest.yaml
		GRM_KEY_INPUTS="$WORK/nes/nesmmc1varytest.yaml"
		run_one nesmmc1varytest "$WORK/nes/nesmmc1varytest.nes" NesRomLoader
		unset GRM_KEY_INPUTS
		flush_batch "dependency:layoutvary-overlay-unplant"
		unplant_overlay nesmmc1varytest.yaml

		# grm-hb6.30: C64 per-game descriptor, keyed on the PRG member's own content sha256. The
		# same bytes are imported loose and as a .d64 member with the overlay planted; the
		# control (c64hintentryctltest, below) imports them with nothing planted.
		flush_batch "dependency:c64hint-overlay-plant"
		unplant_overlay c64hintentrytest.yaml
		cp -f "$WORK/prg/c64hintentrytest.yaml" "$WORK/nes/c64hintentrytest.yaml"
		plant_overlay c64hintentrytest.yaml
		GRM_KEY_INPUTS="$WORK/nes/c64hintentrytest.yaml"
		run_one c64hintentrytest "$WORK/prg/c64hintentrytest.prg" C64PrgLoader
		run_one HINTD64 "$WORK/prg/c64hintd64test.d64" C64PrgLoader "-recursive"
		unset GRM_KEY_INPUTS
		flush_batch "dependency:c64hint-overlay-unplant"
		unplant_overlay c64hintentrytest.yaml
		for f in c64hintentrytest HINTD64; do
			if [ -f "$WORK/$f.log" ] &&
				! grep -q "C64 game descriptor resolved: .*c64hintentrytest\.yaml ('c64hintentrytest'" 					"$WORK/$f.log"; then
				echo "FAIL: $f did not log resolving the C64 game descriptor (grm-hb6.30)"
				fail=1
			fi
		done
	fi

	# grm-hb6.16: DescriptorAnnotationAnalyzer re-run one-shot on an already-imported program.
	# AssertDescriptorReanalysis.java (post-verify, so the golden is the pre-mutation import)
	# deletes/replaces descriptor labels and asserts the analyzer restores / leaves them.
	run_one descannotationtest "$WORK/nes/descannotationtest.nes" NesRomLoader "" "" \
		"-postScript verify/AssertDescriptorReanalysis.java"
	if [ -f "$WORK/descannotationtest.log" ]; then
		if ! grep -q 'DESCREANALYSIS verdict=PASS' "$WORK/descannotationtest.log"; then
			echo "FAIL: DescriptorAnnotationAnalyzer one-shot check failed (grm-hb6.16):"
			grep 'DESCREANALYSIS' "$WORK/descannotationtest.log" || echo "  (no DESCREANALYSIS line at all)"
			fail=1
		fi
	fi
fi

if selected descriptors && [ -n "${BANKTEST_SETTINGS_BASE:-}" ] && [ -n "${overlay_settings:-}" ]; then
	# Control import: runs after the overlay was unplanted (D block above), joins the NES batch.
	run_one descoverlayctltest "$WORK/nes/descoverlayctltest.nes" NesRomLoader
	# grm-hb6.30 control: the same C64 bytes, nothing planted (also the C64 overlay leak check).
	run_one c64hintentryctltest "$WORK/prg/c64hintentryctltest.prg" C64PrgLoader
fi

if selected nes-banking; then
	run_one nesbanktest "$WORK/nes/nesbanktest.nes" NesRomLoader
	run_one nesbanktest2 "$WORK/nes/nesbanktest2.nes" NesRomLoader
	run_one nesuxhelpertest "$WORK/nes/nesuxhelpertest.nes" NesRomLoader

	# grm-mej.2 increment 2 (Tier 3): bank-MIRROR derive/observe/consume/annotate/retarget
	# end-to-end, plus the SS2d requiresOnEntry guard -- see make_prg_mirrortest()'s docstring.
	run_one nesmirrortest "$WORK/nes/nesmirrortest.nes" NesRomLoader

	# grm-913: interrupt-entry bank state. An NMI/IRQ handler must NOT be seeded with
	# banking.initial_state fully known -- see make_prg_nmi()'s docstring for the megaman /
	# wizwarr shape it reproduces, and for the RESET-path control that keeps the fix from
	# reading as "weaken everything".
	run_one nesnmitest "$WORK/nes/nesnmitest.nes" NesRomLoader

	# grm-wul: PATH FORKING. Two constants merging before the switch must resolve BOTH arms and
	# retarget both refs (nesforktest); the same shape with five arms -- one over the per-block
	# fork cap -- must decline with the MULTI_VALUED_AT_MERGE warning instead (nesforkbudgettest).
	# See make_prg_fork()/make_prg_forkbudget()'s docstrings for the blmaster c9a4 shape.
	run_one nesforktest "$WORK/nes/nesforktest.nes" NesRomLoader
	# grm-bfb: the SURVIVAL sibling -- one arm resolves to the HOME bank, so the stale
	# base-space reference at the retargeted site must survive (as a secondary) rather than
	# be retired. See make_prg_forkhome()'s docstring.
	run_one nesforkhometest "$WORK/nes/nesforkhometest.nes" NesRomLoader
	# grm-fj4m: a base-space call INTO ITS OWN window, bank pinned to a non-home bank whose
	# overlay copy of the callee is a bare RTS while the home (base) copy is a helper -- helper
	# resolution must follow the overlay. See make_prg_intrawin()'s docstring.
	run_one nesintrawintest "$WORK/nes/nesintrawintest.nes" NesRomLoader
	run_one nesforkbudgettest "$WORK/nes/nesforkbudgettest.nes" NesRomLoader
fi

if selected descriptors; then
	flush_batch "dependency:descoverlayctltest-log-check"
	if [ -f "$WORK/descoverlayctltest.log" ] &&
		grep -q "game descriptor resolved" "$WORK/descoverlayctltest.log"; then
		echo "FAIL: control import resolved a game descriptor -- overlay leaked (grm-hb6.15)"
		fail=1
	fi
	if [ -f "$WORK/c64hintentryctltest.log" ] &&
		grep -q "C64 game descriptor resolved" "$WORK/c64hintentryctltest.log"; then
		echo "FAIL: C64 control import resolved a game descriptor -- overlay leaked (grm-hb6.30)"
		fail=1
	fi
fi

if selected nes-banking; then
	# The fork-summary checks below read each fixture's own log, so the batch holding them must
	# have run: flush first. (They sit here, not beside their run_one calls, so those calls
	# can share a batch with their neighbours -- bead grm-w9ev.5.)
	flush_batch "dependency:fork-summary-log-checks"
	# The analyzer's per-program fork summary line is the MEASUREMENT the owner's ruling asks for
	# (it is what the real-ROM tally tabulates), and it lives in the headless log, outside the
	# dump markers -- so pin it here, the way nesskiptest pins its SKIPFIX line. Skipped when
	# bless reused a cached candidate: that path runs no import, so there is no fresh log.
	if [ -f "$WORK/nesforktest.log" ] &&
		! grep -q 'path forking: forks created=2 (sites 1) collapsed=0 (sites 0, address collapses 0) max live at one block=2' \
			"$WORK/nesforktest.log"; then
		echo "FAIL: nesforktest's fork summary did not report 2 forks at 1 site with 2 live (grm-wul)"
		grep 'path fork' "$WORK/nesforktest.log" >&2 || true
		fail=1
	fi
	if [ -f "$WORK/nesforkhometest.log" ] &&
		! grep -q 'path forking: forks created=2 (sites 1) collapsed=0 (sites 0, address collapses 0) max live at one block=2' \
			"$WORK/nesforkhometest.log"; then
		echo "FAIL: nesforkhometest's fork summary did not report 2 forks at 1 site with 2 live (grm-bfb)"
		grep 'path fork' "$WORK/nesforkhometest.log" >&2 || true
		fail=1
	fi
	if [ -f "$WORK/nesforkbudgettest.log" ] &&
		! grep -q 'path forking: forks created=0 (sites 0) collapsed=5 (sites 1, address collapses 0) max live at one block=1' \
			"$WORK/nesforkbudgettest.log"; then
		echo "FAIL: nesforkbudgettest's fork summary did not report 5 arms denied at 1 site (grm-wul)"
		grep 'path fork' "$WORK/nesforkbudgettest.log" >&2 || true
		fail=1
	fi
fi

if selected nes-banking; then
	# grm-7e5o: an 8 KiB NROM PRG -- SMALLER than either 16 KiB window, so the image
	# mirrors four times across $8000-$FFFF. Synthetic stand-in for Galaxian (J) and
	# Controller Test Program (J), which cannot be shipped. See make_prg_nromsub().
	run_one nesnromsubtest "$WORK/nes/nesnromsubtest.nes" NesRomLoader

	run_one nesmodetest "$WORK/nes/nesmodetest.nes" NesRomLoader
	run_one nesmmc3test "$WORK/nes/nesmmc3test.nes" NesRomLoader
	run_one nesmmc3test2 "$WORK/nes/nesmmc3test2.nes" NesRomLoader
	# grm-gipk.45: a JMP (P) dispatch through (bank, lo, hi) records, the bank committed by a helper
	# from a RAM cell (Astyanax e07f); plus a negative site whose helper has a branch (declines).
	run_one nesbankrecdisptest "$WORK/nes/nesbankrecdisptest.nes" NesRomLoader
	# grm-70ih: known-layout-mode window suppression (unanimous) and its decline (split vote)
	run_one nesmmc3modetest "$WORK/nes/nesmmc3modetest.nes" NesRomLoader
	run_one nesmmc3splittest "$WORK/nes/nesmmc3splittest.nes" NesRomLoader
	run_one nesserialtest "$WORK/nes/nesserialtest.nes" NesRomLoader
	# grm-ic5: this image commits prg_mode 2 at runtime, so it must keep every mode's blocks --
	# MMC1 assumes its power-on mode (3) by default, so opt out through the loader option.
	run_one nesmmc1test "$WORK/nes/nesmmc1test.nes" NesRomLoader "-loader-assumeLayoutMode false"
	# grm-ic5: the SAME bytes with DEFAULT options: mode 3 is assumed, only its (unqualified)
	# blocks exist, and the analyzer's mode lock bookmarks a "Layout mode mismatch" WARNING.
	# Also the negative control for nesmmc1varytest's planted yaml: nothing may resolve here.
	run_one nesmmc1mismatchtest "$WORK/nes/nesmmc1mismatchtest.nes" NesRomLoader

	# grm-sen5: bank-mirror read-back on a SELECT-DATA board, resolved PER WINDOW (MMC3's
	# R6/R7 own different windows), plus the per-site effectDependsOnPriorState guard in
	# both directions. The MMC3 sibling of nesmirrortest -- see make_prg_mmc3_mirror().
	run_one nesmmc3mirrortest "$WORK/nes/nesmmc3mirrortest.nes" NesRomLoader

	# grm-km4f: the (bank-1)/2 identifying byte -- rcransom's non-identity ROM_IDENTIFYING
	# shape (shift=1/low=1, a 3-bank verified floor, the two-highest-bank EXEMPT tolerance).
	# Separate fixture from nesmmc3mirrortest so THAT golden stays byte-identical -- see
	# make_prg_mmc3_id()'s docstring.
	run_one nesmmc3idtest "$WORK/nes/nesmmc3idtest.nes" NesRomLoader

	# grm-2dr increment 1: pass-through-wrapper recognition (a fallthrough-only function
	# whose last instruction lands exactly on a real bank-switch helper's entry). Separate
	# fixture from nesmmc1test so that one stays byte-identical -- see make_prg_wrapper()'s
	# docstring for the real-ROM shapes (Castlevania 2, TMNT) it models.
	run_one neswrappertest "$WORK/nes/neswrappertest.nes" NesRomLoader

	# grm-2dr increment 2: call-edge-wrapper recognition (a function that reaches its
	# helper by an interior JSR rather than by falling through). Separate again from
	# neswrappertest, so THAT golden staying byte-identical remains the proof increment 2
	# left increment 1 alone -- see make_prg_relay()'s docstring for blmaster's FUN_e61b.
	run_one nesrelaytest "$WORK/nes/nesrelaytest.nes" NesRomLoader

	run_one nesbandaitest "$WORK/nes/nesbandaitest.nes" NesRomLoader

	# grm-tas: MMC2 board (machines/nes-mmc2.yaml, iNES mapper 9) -- PRG bank select at
	# $A000-$AFFF plus the CHR0-register decoy proving the mechanism does not also claim
	# $B000-$BFFF. See make_prg_mmc2()'s docstring.
	run_one nesmmc2test "$WORK/nes/nesmmc2test.nes" NesRomLoader

	# grm-fxm: MMC5 board (machines/nes-mmc5.yaml, iNES mapper 5) -- the first shipped board
	# with NO register-less PRG window in ANY mode, and the only one whose registers live
	# outside the $8000-$FFFF PRG space entirely ($5100/$5114-$5117), so no PRG window needs
	# on_write: mechanism and there is no bus-conflict hazard. The fixture exercises both
	# axes: an ordinary within-mode bank switch, then a PRG MODE change (3 -> 0) whose
	# window set is a different shape, not just a different bank. See make_prg_mmc5().
	run_one nesmmc5test "$WORK/nes/nesmmc5test.nes" NesRomLoader

	# grm-p25h: MMC5 BANK-NUMBER WRAPPING (banking.bank_wrap: image). A bank register is
	# wider than any one cartridge decodes, so the hardware truncates and games rely on it
	# (rtk2 writes 96/97/126 to a 32-bank cart, meaning 0/1/30). Separate fixture from
	# nesmmc5test so that golden stays byte-identical and a moved line here cannot be
	# confused with the mode-change axis. See make_prg_mmc5wrap().
	run_one nesmmc5wraptest "$WORK/nes/nesmmc5wraptest.nes" NesRomLoader

	# grm-1.7.6: CopyLoopAnalyzer is gated on the descriptor + a 6502/6510 language, not on
	# the C64 loader, so it fires on NES ROMs too. This is the only fixture where the copy
	# loop runs from a bank overlay and stores into base-space PRG RAM -- i.e. the only
	# coverage of that widened gate, and the only fixture where a recognized copy's
	# destination has to cross out of an overlay space to be carved in place.
	run_one nescopytest "$WORK/nes/nescopytest.nes" NesRomLoader
fi

if selected nes-banking; then
	run_census nesbanktest "$WORK/nes/nesbanktest.nes" NesRomLoader
	# A second board, deliberately: on UxROM (nesbanktest) the loader places almost all PRG into
	# overlay windows, so base space holds only a handful of instructions and the inequality has
	# very little to bite on. MMC3 keeps a FIXED bank, which lands in base space -- the same shape
	# tmnt has, and tmnt is the row grm-nems measured the violation on.
	run_census nesmmc3test "$WORK/nes/nesmmc3test.nes" NesRomLoader
fi

if selected nes-banking; then
	# The 6502 SKIP-IDIOM front-end (bead grm-pfp): the shipped
	# ghidra_scripts/FixSkipInstructions.java driven as a -postScript, which is the only
	# regression path that script has -- and it MUST be a postScript, because the conflict it
	# repairs (a BIT whose operand bytes are themselves an instruction, so the offcut entry can
	# be neither disassembled nor made a function) does not exist until after disassembly.
	# See make_prg_skip()'s docstring for the fixture's three sites and what each one proves;
	# the shape is Wizards & Warriors (U) $BC05/$BC08.
	#
	# $5 is run_one's slot for non-loader headless arguments and is placed BEFORE
	# -postScript verify/VerifyBankTest.java, so the repair happens first and VerifyBankTest observes
	# the repaired program. function:true is the default, stated explicitly because S6 asserts
	# on it: a recovered entry that is not a function belongs to no body and is never analyzed.
	#
	# $6 is run_one's slot for POST-verify headless arguments -- AssertBankOrderIndependence.java
	# (bead grm-q39f), which retracts this round's bank comments and re-derives them in one pass
	# to check that the result does not depend on having gone through the repair-then-reanalyze
	# sequence above. It runs after VerifyBankTest's dump on purpose (see run_one's docstring),
	# so it perturbs the program only after the golden-compared artifact has already been taken.
	run_one nesskiptest "$WORK/nes/nesskiptest.nes" NesRomLoader "" \
		"-postScript FixSkipInstructions.java function:true" \
		"-postScript verify/AssertBankOrderIndependence.java"
	# The script's own verdict line, which lives outside the dump markers so VerifyBankTest
	# cannot assert on it -- and it is the only place the WEAK candidate is visible at all,
	# since not applying it leaves nothing in the program to observe. The counts pin the whole
	# classification: three carriers found, one per confidence tier, and only the two confident
	# ones acted on. Skipped when bless reused a cached candidate: that path runs no import, so
	# there is no fresh log to read.
	if [ -f "$WORK/nesskiptest.log" ] &&
		! grep -q 'SKIPFIX summary candidates=3 referenced=1 strong=1 weak=1 applied=2 failed=0' \
			"$WORK/nesskiptest.log"; then
		echo "FAIL: FixSkipInstructions did not report 3 candidates (1/1/1) with 2 applied"
		fail=1
	fi
	# grm-q39f: bank-comment order-independence. A program analyzed once over its final
	# structure must produce the same bank-comment set as one analyzed, perturbed by
	# FixSkipInstructions above, and re-analyzed -- which is what every fixture here actually
	# measures. AssertBankOrderIndependence.java's own verdict line is what proves it; a MATCH
	# means the two paths agreed, and anything else (including VACUOUS, which means the
	# comparison never actually exercised retraction) is a genuine finding, not noise. Same
	# cached-candidate caveat as the SKIPFIX check above: skipped when bless reused a cached
	# candidate, since that path runs no fresh import.
	if [ -f "$WORK/nesskiptest.log" ] &&
		! grep -q 'ORDERINDEP .* verdict=MATCH' "$WORK/nesskiptest.log"; then
		echo "FAIL: bank-comment order-independence check failed (bead grm-q39f) -- a program" >&2
		echo "      analyzed once over its final structure produced a DIFFERENT bank-comment" >&2
		echo "      set than one analyzed, perturbed, and re-analyzed. See the ORDERINDEP" >&2
		echo "      line(s) below for the verdict and any differing addresses:" >&2
		grep 'ORDERINDEP' "$WORK/nesskiptest.log" >&2 || true
		fail=1
	fi
fi


flush_batch "end-of-run"

# Name the rows bless_candidate acted unusually on. A bless over a whole chunk
# scrolls, and both of these are exactly the lines you must not miss.
if [ ${#REFUSED[@]} -gt 0 ]; then
	echo "REFUSED to bless (criteria failed, goldens unchanged): ${REFUSED[*]}"
fi
if [ ${#FORCED[@]} -gt 0 ]; then
	echo "FORCED bless over failed criteria (--force-criteria): ${FORCED[*]}"
fi

if [ $fail -ne 0 ]; then
	echo "SUITE FAILED (work dir kept for inspection: $WORK)"
	exit 1
fi
rm -rf "$WORK"
echo "SUITE OK ($MODE)"
