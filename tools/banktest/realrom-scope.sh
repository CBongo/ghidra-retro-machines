#!/usr/bin/env bash
# Change-scoped real-ROM set selection (bead grm-949h.12; proposal 3 of grm-949h).
#
# Maps changed repo paths to the real-ROM sets they can move, using the single table
# realrom/scope-map.tsv (first matching row wins; the last row sends anything unclassified to
# `all`). Normally reached through realrom-test.sh:
#
#   realrom-test.sh scope [--base <ref>] [--explain] [paths...]   print the selection, run nothing
#   realrom-test.sh scope --self-test                             check the map against scope-selftest.tsv
#   realrom-test.sh check changed [--base <ref>] [--no-build]...  run the selected sets
#
# Changed paths, when none are given: `git diff --name-only` from the merge-base of --base
# (default origin/main, then main) to the working tree, so committed, staged and unstaged edits,
# plus untracked files. Renames are listed as a delete and an add, so both sides classify.
#
# Output: with no --explain, ONE line on stdout, the selected sets (or `none`). With --explain,
# each path with its sets and the map row that chose them, then each set with the paths that
# pulled it in, then `SELECTED: <sets>`. If `all` is selected the sets it covers are dropped, but
# opt-in sets (which `all` excludes) are kept by name.
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAP="$HERE/realrom/scope-map.tsv"
CASES="$HERE/realrom/scope-selftest.tsv"
SETS_TSV="$HERE/realrom/sets.tsv"

BASE=""
EXPLAIN=0
SELFTEST=0
PATHS=()
while [ $# -gt 0 ]; do
	case "$1" in
		--base)
			[ $# -ge 2 ] || { echo "ERROR: --base needs a git ref" >&2; exit 2; }
			BASE="$2"; shift 2 ;;
		--base=*) BASE="${1#--base=}"; shift ;;
		--explain) EXPLAIN=1; shift ;;
		--self-test) SELFTEST=1; shift ;;
		--) shift; PATHS+=("$@"); break ;;
		-*) echo "ERROR: unknown option '$1'" >&2; exit 2 ;;
		*) PATHS+=("$1"); shift ;;
	esac
done

[ -f "$MAP" ] || { echo "ERROR: missing $MAP" >&2; exit 2; }

# Rows of the map as parallel arrays, in file order.
PATS=(); SETSV=(); WHYS=()
while IFS=$'\t' read -r pat sets why; do
	case "$pat" in ""|pattern|"#"*) continue ;; esac
	PATS+=("$pat"); SETSV+=("$sets"); WHYS+=("$why")
done < <(tr -d '\r' < "$MAP")
[ "${#PATS[@]}" -gt 0 ] || { echo "ERROR: $MAP has no rows" >&2; exit 2; }

# Opt-in sets (sets.tsv opt_in=yes): `all` does not cover them.
OPTIN=" $(awk -F'\t' 'NR > 1 && $6 == "yes" { printf "%s ", $1 }' "$SETS_TSV") "

# classify <path> -> sets in CLASS_SETS, row number in CLASS_ROW. A row's pattern is `|`-separated
# globs (case alternation does not survive variable expansion, so it is split here).
classify() {
	local p="$1" i alt
	local -a alts
	for i in "${!PATS[@]}"; do
		IFS='|' read -r -a alts <<<"${PATS[$i]}"
		for alt in "${alts[@]}"; do
			# shellcheck disable=SC2254 # the glob is data from the map: that is the point
			case "$p" in
				$alt)
					CLASS_SETS="${SETSV[$i]//,/ }"
					CLASS_ROW="$i"
					return 0
					;;
			esac
		done
	done
	CLASS_SETS="all"; CLASS_ROW=-1
}

# normalize <sets...> -> sorted unique words; `none` dropped; `all` swallows the sets it covers.
normalize() {
	local w out="" haveall=0
	for w in "$@"; do
		case "$w" in
			none|"") ;;
			all) haveall=1 ;;
			*) out="$out $w" ;;
		esac
	done
	if [ "$haveall" = 1 ]; then
		local keep=""
		for w in $out; do
			case "$OPTIN" in *" $w "*) keep="$keep $w" ;; esac
		done
		out="all$keep"
		out="${out# }"
		printf '%s\n' "${out# }" | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//'
		return
	fi
	[ -n "$out" ] || { echo none; return; }
	printf '%s\n' "${out# }" | tr ' ' '\n' | sort -u | tr '\n' ' ' | sed 's/ $//'
}

# selection <paths...>: sets the globals SELECTED and, when EXPLAIN, prints the report.
select_for() {
	local p all="" lines="" s
	declare -A by_set=()
	for p in "$@"; do
		classify "$p"
		all="$all $CLASS_SETS"
		if [ "$CLASS_ROW" -ge 0 ]; then
			lines="$lines$p -> $CLASS_SETS   [row $((CLASS_ROW + 1)): ${PATS[$CLASS_ROW]}]"$'\n'
		else
			lines="$lines$p -> all   [no row matched]"$'\n'
		fi
		for s in $CLASS_SETS; do
			[ "$s" = none ] && continue
			by_set[$s]="${by_set[$s]:-}${by_set[$s]:+, }$p"
		done
	done
	# shellcheck disable=SC2086 # word-split on purpose
	SELECTED="$(normalize $all)"
	if [ "$EXPLAIN" = 1 ]; then
		printf '%s' "$lines"
		for s in $(printf '%s\n' "${!by_set[@]}" | sort); do
			printf 'set %-18s <- %s\n' "$s" "${by_set[$s]}"
		done
		echo "SELECTED: $SELECTED"
	else
		echo "$SELECTED"
	fi
}

if [ "$SELFTEST" = 1 ]; then
	[ -f "$CASES" ] || { echo "ERROR: missing $CASES" >&2; exit 2; }
	fail=0; n=0
	while IFS=$'\t' read -r cpath cexp _; do
		case "$cpath" in ""|path|"#"*) continue ;; esac
		n=$((n + 1))
		# shellcheck disable=SC2086 # word-split on purpose
		want="$(normalize $cexp)"
		EXPLAIN=0 select_for "$cpath" >/dev/null
		if [ "$SELECTED" != "$want" ]; then
			echo "FAIL  $cpath: got '$SELECTED', want '$want'" >&2
			fail=$((fail + 1))
		fi
	done < <(tr -d '\r' < "$CASES")
	# Every map row must be exercised, or a typo'd row can rot unseen.
	for i in "${!PATS[@]}"; do
		hit=0
		while IFS=$'\t' read -r cpath _; do
			case "$cpath" in ""|path|"#"*) continue ;; esac
			classify "$cpath"
			[ "$CLASS_ROW" = "$i" ] && { hit=1; break; }
		done < <(tr -d '\r' < "$CASES")
		if [ "$hit" = 0 ]; then
			echo "FAIL  map row $((i + 1)) (${PATS[$i]}) is hit by no self-test case" >&2
			fail=$((fail + 1))
		fi
	done
	# .gitignore ignores manifest-*.tsv unless a line re-includes it, so a new set's manifest is easily
	# left out of its commit; the set then works on this machine and nowhere else.
	while IFS= read -r m; do
		if ! git -C "$HERE/realrom" ls-files --error-unmatch "$m" >/dev/null 2>&1; then
			echo "FAIL  sets.tsv names $m, which git does not track (see .gitignore)" >&2
			fail=$((fail + 1))
		fi
	done < <(tr -d '\r' < "$SETS_TSV" | awk -F'\t' 'NR > 1 { gsub(",", "\n", $3); print $3 }' | sort -u)
	if [ "$fail" -eq 0 ]; then
		echo "SCOPE self-test: OK ($n cases, ${#PATS[@]} map rows)"
		exit 0
	fi
	echo "SCOPE self-test: FAIL ($fail problems)" >&2
	exit 1
fi

if [ "${#PATHS[@]}" -eq 0 ]; then
	# This script's own checkout, which need not be the current directory's (another worktree).
	ROOT="$(git -C "$HERE" rev-parse --show-toplevel)" || exit 2
	if [ -z "$BASE" ]; then
		for cand in origin/main main; do
			git -C "$ROOT" rev-parse --verify -q "$cand" >/dev/null && { BASE="$cand"; break; }
		done
	fi
	[ -n "$BASE" ] || { echo "ERROR: no origin/main or main to diff against; pass --base <ref>" >&2; exit 2; }
	mb="$(git -C "$ROOT" merge-base "$BASE" HEAD)" || { echo "ERROR: no merge-base of '$BASE' and HEAD" >&2; exit 2; }
	while IFS= read -r line; do
		[ -n "$line" ] && PATHS+=("$line")
	done < <({ git -C "$ROOT" diff --name-only --no-renames "$mb"; git -C "$ROOT" ls-files --others --exclude-standard; } | sort -u)
	[ "$EXPLAIN" = 1 ] && echo "SCOPE base: $BASE (merge-base ${mb:0:10}), ${#PATHS[@]} changed paths incl. working tree" >&2
fi

if [ "${#PATHS[@]}" -eq 0 ]; then
	[ "$EXPLAIN" = 1 ] && echo "(no changed paths)"
	[ "$EXPLAIN" = 1 ] && echo "SELECTED: none" || echo none
	exit 0
fi

select_for "${PATHS[@]}"
