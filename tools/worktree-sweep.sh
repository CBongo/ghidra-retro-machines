#!/usr/bin/env bash
# Remove git worktrees whose work is provably on main; report the rest (bead grm-2a2a, 2026-12-08).
#
# Subagent worktrees (.claude/worktrees/agent-*) are auto-removed by the harness only when the
# subagent changed nothing. The rest stay behind after the orchestrator integrates their diff,
# often reworded or rebased, so their commits do not match main by hash. Removing them right away
# also tends to fail on Windows while a process still holds files there.
# So: mark at integration time, and sweep later.
#
#   bash tools/worktree-sweep.sh mark <worktree-path> [main-commit]
#       Record that this worktree's work is on main (written to its private git dir, invisible to
#       git status). The next sweep removes it without further checks.
#   bash tools/worktree-sweep.sh [sweep] [--dry-run]
#       For every worktree except the main one:
#         locked (git worktree lock)                      -> skipped, never touched
#         marked                                          -> removed, with its branch
#         clean, and every commit on main by content      -> removed, with its branch
#           (git cherry: a rebased or reworded copy counts)
#         anything else                                   -> REPORTED, never removed: each changed
#           file shown as same-as-main / differs / not-in-main, and any commit not on main
#       A removal that fails (a process holds files) is reported and retried by the next sweep;
#       the worktree is marked so that retry needs no checks.
#
# Run it during session wrap-up (AGENTS.md "Session Completion", step 5). Exit 0 always, unless
# the arguments are wrong: it is a tidier, not a gate.
set -u

MAIN_REF=main
MARK=grm-integrated

die() { echo "worktree-sweep: $*" >&2; exit 2; }

gitdir_of() { git -C "$1" rev-parse --absolute-git-dir 2>/dev/null; }

do_mark() {
	local wt=$1 commit=${2:-}
	[ -d "$wt" ] || die "no such worktree: $wt"
	local gd
	gd=$(gitdir_of "$wt") || die "not a git worktree: $wt"
	[ -n "$commit" ] || commit=$(git rev-parse --short "$MAIN_REF")
	printf 'integrated-as %s %s\n' "$commit" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$gd/$MARK"
	echo "marked $wt (integrated-as $commit)"
}

# Changed files of a worktree, each compared with main's working copy at the repo root.
report_dirty() {
	local wt=$1 root=$2 line f
	git -C "$wt" status --porcelain | while IFS= read -r line; do
		f=${line:3}
		if [ ! -e "$wt/$f" ]; then
			echo "    deleted-here   $f"
		elif [ ! -e "$root/$f" ]; then
			echo "    not-in-main    $f"
		elif diff -q --strip-trailing-cr "$wt/$f" "$root/$f" >/dev/null 2>&1; then
			echo "    same-as-main   $f"
		else
			echo "    differs        $f"
		fi
	done
}

remove_wt() {
	local wt=$1 branch=$2 dry=$3 why=$4
	if [ "$dry" = 1 ]; then
		echo "WOULD REMOVE $wt ($why)"
		return
	fi
	local err
	if err=$(git worktree remove --force "$wt" 2>&1); then
		if [ -n "$branch" ]; then
			git branch -D "$branch" >/dev/null 2>&1 || true
		fi
		echo "removed $wt ($why)"
	elif ! git worktree list --porcelain | grep -qxF "worktree $wt"; then
		# Measured 2026-12-08: when a process holds the directory (its cwd), git deletes the
		# contents AND unregisters the worktree, and only the held, empty directory survives.
		# The work is gone from git's view either way, so finish the job on the branch.
		if [ -n "$branch" ]; then
			git branch -D "$branch" >/dev/null 2>&1 || true
		fi
		echo "removed $wt ($why); the directory itself is held by a process and was left behind"
		echo "    empty orphan directories under .claude/worktrees are deleted by a later sweep"
	else
		# Keep (or set) the mark so the next sweep retries without re-checking.
		local gd
		gd=$(gitdir_of "$wt")
		if [ -n "$gd" ] && [ ! -f "$gd/$MARK" ]; then
			printf 'integrated-as unknown %s (sweep: %s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$why" >"$gd/$MARK"
		fi
		echo "REMOVE FAILED $wt ($why): ${err##*$'\n'}"
		echo "    likely a process still holds files there; the next sweep retries it"
	fi
}

do_sweep() {
	local dry=$1
	local root wt="" branch="" locked=0 first=1 n_removed=0 n_kept=0
	root=$(git rev-parse --show-toplevel) || die "not in a git repository"
	git rev-parse --verify -q "$MAIN_REF" >/dev/null || die "no $MAIN_REF branch"
	# Porcelain blocks are separated by a blank line; a sentinel blank line flushes the last one.
	while IFS= read -r line; do
		case $line in
			"worktree "*) wt=${line#worktree }; branch=""; locked=0 ;;
			"branch refs/heads/"*) branch=${line#branch refs/heads/} ;;
			locked*) locked=1 ;;
			"")
				[ -n "$wt" ] || continue
				if [ "$first" = 1 ]; then
					first=0
				elif [ "$locked" = 1 ]; then
					echo "skipped $wt (locked)"
				elif [ ! -d "$wt" ]; then
					: # missing directory: git worktree prune below unregisters it
				else
					local gd ref dirty unmerged
					gd=$(gitdir_of "$wt")
					ref=${branch:-$(git -C "$wt" rev-parse HEAD)}
					dirty=$(git -C "$wt" status --porcelain | wc -l)
					unmerged=$(git cherry "$MAIN_REF" "$ref" 2>/dev/null | grep -c '^+')
					if [ -n "$gd" ] && [ -f "$gd/$MARK" ]; then
						remove_wt "$wt" "$branch" "$dry" "marked: $(cut -d' ' -f1-2 "$gd/$MARK")"
						n_removed=$((n_removed + 1))
					elif [ "$dirty" -eq 0 ] && [ "$unmerged" -eq 0 ]; then
						remove_wt "$wt" "$branch" "$dry" "clean, all commits on $MAIN_REF"
						n_removed=$((n_removed + 1))
					else
						echo "KEPT $wt (${branch:-detached}): $dirty changed file(s), $unmerged commit(s) not on $MAIN_REF"
						report_dirty "$wt" "$root"
						git cherry -v "$MAIN_REF" "$ref" 2>/dev/null | grep '^+' | cut -c1-110 |
							sed 's/^/    commit /'
						echo "    if this work is on $MAIN_REF: bash tools/worktree-sweep.sh mark '$wt'"
						n_kept=$((n_kept + 1))
					fi
				fi
				wt=""
				;;
		esac
	done < <(git worktree list --porcelain; echo)
	[ "$dry" = 1 ] || git worktree prune
	# Orphans: directories under .claude/worktrees that git no longer registers (a removal that a
	# process lock cut short, see remove_wt). Deleted only if they hold no files at all.
	local d registered
	registered=$(git worktree list --porcelain | sed -n 's/^worktree //p')
	for d in "$root"/.claude/worktrees/*/; do
		[ -d "$d" ] || continue
		d=${d%/}
		if printf '%s\n' "$registered" | grep -qxF "$d"; then
			continue
		fi
		if [ -n "$(find "$d" -type f -print -quit 2>/dev/null)" ]; then
			echo "ORPHAN $d: not a registered worktree but still holds files; review by hand"
			n_kept=$((n_kept + 1))
		elif [ "$dry" = 1 ]; then
			echo "WOULD REMOVE orphan $d (empty)"
		elif rm -rf "$d" 2>/dev/null && [ ! -e "$d" ]; then
			echo "removed orphan $d (empty)"
		else
			echo "orphan $d is empty but still held by a process; a later sweep retries it"
		fi
	done
	echo "worktree-sweep: ${n_removed} removable/removed, ${n_kept} kept for review"
}

case ${1:-sweep} in
	mark) shift; [ $# -ge 1 ] || die "usage: mark <worktree-path> [main-commit]"; do_mark "$@" ;;
	sweep) shift || true; dry=0; [ "${1:-}" = --dry-run ] && dry=1; do_sweep "$dry" ;;
	--dry-run) do_sweep 1 ;;
	-h|--help) sed -n '2,26p' "$0" ;;
	*) die "unknown command: $1 (mark | sweep [--dry-run])" ;;
esac
