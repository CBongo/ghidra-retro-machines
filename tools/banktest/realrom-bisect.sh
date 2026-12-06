#!/usr/bin/env bash
# Bisect a real-ROM row's drift to the commit that caused it (bead grm-c9d.12).
#
# Usage:
#   bash tools/banktest/realrom-bisect.sh GOOD_REF BAD_REF ROW_ID [SET ...]
#   bash tools/banktest/realrom-bisect.sh --probe REF ROW_ID [SET ...]
#
# Pass/fail at each commit is "realrom-test.sh check [SET ...] --only ROW_ID" at that commit,
# judged against the golden checked out AT THAT COMMIT. So GOOD_REF is normally the commit that
# last blessed the row, and the bisect is only meaningful while the golden is unchanged across
# GOOD_REF..BAD_REF. The script refuses to start otherwise.
#
# --probe runs one ref and prints PASS/FAIL, with no bisect. Run it on GOOD_REF first: the
# decompiler and the Ghidra install are NOT versioned with the repo, so an old commit can fail
# today for reasons outside git. A FAIL there means a git bisect cannot find the cause.
#
# Every step runs in one throwaway worktree, build/realrom-bisect-wt (its own isolated
# build/ghidra-home, rebuilt at each step by realrom-test.sh's default staging). The worktree is
# removed at the end. A commit whose run cannot decide (a usage error, a SKIP, a build failure)
# is reported to git bisect as "skip" (exit 125).
set -euo pipefail

REPO=$(git rev-parse --show-toplevel)
WT="$REPO/build/realrom-bisect-wt"

if [ "${1:-}" = "--step" ]; then
	# Internal: one git-bisect-run step, executed inside $WT. git bisect run exports GIT_DIR (and
	# friends), which breaks the runners' own git calls with exit 2: drop them.
	unset GIT_DIR GIT_PREFIX GIT_EDITOR GIT_WORK_TREE
	shift
	row=$1
	shift
	log="${GRM_BISECT_LOG:-$(mktemp)}"
	set +e
	bash tools/banktest/realrom-test.sh check "$@" --only "$row" >"$log" 2>&1
	rc=$?
	set -e
	sha=$(git rev-parse --short HEAD)
	if grep -q "REALROM check: OK" "$log" && ! grep -q "PARTIAL" "$log"; then
		echo "realrom-bisect: $sha PASS"
		rm -f "$log"
		exit 0
	fi
	if grep -qE "^ *$row +FAIL" "$log" || grep -q "REALROM check: FAIL" "$log"; then
		echo "realrom-bisect: $sha FAIL (rc=$rc)"
		rm -f "$log"
		exit 1
	fi
	echo "realrom-bisect: $sha UNDECIDED (rc=$rc), skipping; log tail:"
	tail -5 "$log"
	rm -f "$log"
	exit 125
fi

make_wt() {
	git -C "$REPO" worktree remove --force "$WT" 2>/dev/null || true
	git -C "$REPO" worktree prune
	if [ -e "$WT" ]; then
		# Usually a Gradle daemon started inside it still holds files: ./gradlew --stop, then rm -rf.
		echo "ERROR: $WT still exists and is not a worktree; remove it first." >&2
		exit 2
	fi
	git -C "$REPO" worktree add -q --detach "$WT" "$1" >/dev/null
}

cleanup() {
	git -C "$WT" bisect reset >/dev/null 2>&1 || true
	# Each step's realrom-test.sh leaves a Gradle daemon rooted in $WT, which keeps it from
	# being deleted on Windows.
	(cd "$WT" 2>/dev/null && ./gradlew --stop -q >/dev/null 2>&1) || true
	git -C "$REPO" worktree remove --force "$WT" 2>/dev/null || true
}

if [ "${1:-}" = "--probe" ]; then
	[ $# -ge 3 ] || { echo "usage: $0 --probe REF ROW_ID [SET ...]" >&2; exit 2; }
	ref=$2
	row=$3
	shift 3
	trap cleanup EXIT
	make_wt "$ref"
	cp -f "$0" "$WT.step.sh"
	(cd "$WT" && bash "$WT.step.sh" --step "$row" "$@") || true
	rm -f "$WT.step.sh"
	exit 0
fi

[ $# -ge 3 ] || { echo "usage: $0 GOOD_REF BAD_REF ROW_ID [SET ...]" >&2; exit 2; }
good=$1
bad=$2
row=$3
shift 3

if [ -n "$(git -C "$REPO" log --format=%h "$good..$bad" -- "tools/banktest/realrom/expected/$row.dump")" ]; then
	echo "ERROR: the $row golden changed between $good and $bad; pass/fail is not comparable." >&2
	exit 2
fi

trap cleanup EXIT
make_wt "$bad"
# The step script must live outside the worktree: every bisect checkout rewrites the tree.
cp -f "$0" "$WT.step.sh"
git -C "$WT" bisect start "$bad" "$good" >/dev/null
(cd "$WT" && git bisect run bash "$WT.step.sh" --step "$row" "$@")
git -C "$WT" bisect log | grep -E "^# first bad commit" || true
rm -f "$WT.step.sh"
