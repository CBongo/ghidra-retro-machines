# Upstream drafts: the bead is the master copy, between `---8<---` markers

Read this before writing or refreshing a draft of an upstream Ghidra issue or PR. `AGENTS.md`
points here and repeats only the rules that must always be in view.

**Any change to the Ghidra codebase itself MUST follow [ghidra-conformance.md](ghidra-conformance.md)**
(Ghidra's CONTRIBUTING.md and coding standards, summarized): one squashed commit per independent
change, smallest diff, no title `#` or issue number in the title, tests only into existing files,
Eclipse-profile formatting. Read it before drafting any upstream PR or issue.

Agents draft upstream issues and PRs; the owner posts them (see "Anything needing the user's
identity" in `AGENTS.md`). **Keep the draft on the owning bead** — its description, or a new comment when
refreshing one (the last block wins) — so it syncs with `bd dolt push` and survives a fresh clone.
Never keep the only copy in a file: `docs/drafts/` is gitignored, so it exists on one machine.
Mark it exactly like this, each marker on its own line:

```
---8<--- TITLE ---8<---
One-line title
---8<--- BODY ---8<---
Markdown body
---8<--- END ---8<---
```

**Never hard-wrap text bound for GitHub — one line per paragraph.** GitHub renders every single
newline in an issue body, PR description, comment or discussion post as a line break, so prose
wrapped at 100 columns (this repo's habit for files and beads) posts as ragged half-lines. This
applies to every draft above and to anything an agent writes through `gh` or the GitHub API.
Separate paragraphs with a blank line; list items, headings, tables and fenced code keep their
own lines as usual. The rest of a bead (context, decision notes) can stay wrapped; only the
text between the markers is what gets pasted. Re-verify version-specific
claims against the current target before calling a draft ready. Search upstream for duplicates in
**issues, pull requests and discussions**, open and closed. GitHub searches each of the three by
itself: the GitHub MCP server has `search_issues` and `search_pull_requests`, and for discussions
fetch `https://github.com/NationalSecurityAgency/ghidra/discussions?discussions_q=<words>`. Say on
the bead what was searched. (#10669 was posted while PR #10097, open for eight weeks, already made
the change it suggests.) The owner runs
`python -I tools/upstream-draft.py <bead>`, which writes `docs/drafts/<bead>.md` (a throwaway
copy) and puts the title, a blank line, then the body on the clipboard.

**Writing or refreshing a draft is not done until the owner's TODO points at it.** In the same
session, add (or update) the bead's row in `docs/human-research-todo.md` section 5a, "Drafted,
waiting for you to post": bead, draft title, issue or PR, and anything the owner must do first
(push a branch, wait on another item). A draft that waits on an item already posted goes in that
item's row of the "Current state" table instead (e.g. a follow-up gated on a maintainer's
answer). **A PR draft is ready only when its row says what to push and where**, as the exact
command (`git -C <clone> push <remote> <branch>`) or as the clone, branch and remote by name. It is
also ready only when that branch is actually pushable: it exists, holds only the PR's commit(s)
on a freshly fetched upstream base (one squashed commit per independent change, per
`docs/ghidra-conformance.md`), has nothing uncommitted that belongs in it, and the remote is the
owner's fork. Verify that in the session that marks the row ready. A PR without such a branch is
still a draft in progress, and its row says what is missing. Then run `python -I tools/upstream-draft.py --audit`, which
lists every drafted bead the TODO never names and must report 0. One draft per bead: the tool
posts the LAST block, so a second, independent draft goes on its own bead. When the owner says an
item is posted, move its row to the "Current state" table with the link; if they decline it,
retire it to `## Answered` with the reason.
