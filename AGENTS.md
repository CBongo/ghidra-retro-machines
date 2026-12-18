# Agent Instructions

**This file is the always-on instruction core for EVERY agent on this project** — Claude Code,
Codex/ChatGPT, or anything else. Nothing here is optional and nothing here is agent-specific.
`CLAUDE.md` imports this file and adds the Ghidra/build/test detail that only Claude Code loads;
if you are reading `CLAUDE.md` and not this file, read this file too.

This project uses **bd** (beads) for issue tracking. Run `bd prime` for full workflow context.

> **Architecture in one line:** Issues live in a local Dolt database
> (`.beads/dolt/`); cross-machine sync uses `bd dolt push/pull` (a
> git-compatible protocol), stored under `refs/dolt/data` on your git
> remote — separate from `refs/heads/*` where your code lives.
> There is no committed JSONL export: bd 1.3.x made auto-export opt-in,
> the old `.beads/issues.jsonl` went stale unnoticed, and it was removed
> and gitignored (grm-2a2a.13). Run `bd export -o <file>` for a snapshot.
>
> See [SYNC_CONCEPTS.md](https://github.com/gastownhall/beads/blob/main/docs/SYNC_CONCEPTS.md)
> for the one-screen overview and anti-patterns (don't treat JSONL as the
> source of truth; don't `bd import` during normal operation; don't
> reach for third-party Dolt hosting before trying the default).

## Shell choice: git bash by default, WSL and PowerShell only for their one job each

**Git bash is the normal shell for this project — reach for the Bash tool first.** The deciding
reason is *where the toolchain lives*: the JDK, Gradle, the Ghidra install, the locally patched
`decompile.exe` the real-ROM tier fingerprints by sha256, and `bd` with its Dolt database are all
Windows-side, and the tooling that drives them is POSIX shell (`tools/banktest/*.sh`, the gradle
invocations, `bd`). Every command line in this file is written for git bash. A second reason
survives auto mode: the committed permission allowlist is tuned for this route, and a call that
matches an allow rule skips the auto-mode classifier entirely, while an unmatched one can be
blocked by it. Do not drift to PowerShell just because a host lists it as the primary shell.

Pick by task, and keep to it — consistency across sessions is the point (re-ruled 2026-10-10 when
the project moved to auto mode):

| Task | Use |
|---|---|
| File reads/edits/searches | The agent's own file tools; otherwise git bash |
| Gradle, `build-and-test.sh`, `realrom-test.sh`, JUnit | **git bash** |
| `git`, `bd` | **git bash only** |
| Building the shipped `decompile.exe` (MinGW, `make ghidra_opt`) | **git bash** — it is a Windows binary |
| POSIX-only native work: `decomp_test_dbg`, decompiler datatests | **WSL**, in a copy under the WSL home dir |
| Junctions (`mklink /J`), `%APPDATA%`, `tools/install-gui.ps1`, registry, ACLs | **PowerShell** |

WSL rules — it is reachable only nested (`wsl -e bash -lc '…'` from the Bash tool), and it has
none of this project's toolchain (no JDK, no `bd`):

- **WSL never runs `git`, `gradle`, or `bd` against the Windows checkout.** Two gits on one working
  tree disagree about line endings, file mode, and stat data (phantom modifications); Linux build
  output would mix into `build/`; a Linux `bd` would contend for the Dolt lock.
- **Work in a copy under the WSL home dir, not under `/mnt/<drive>`.** The 9P bridge to Windows
  drives is far slower than WSL's native filesystem.
- **A Linux Ghidra run is not this project's test.** It would load the stock Linux decompiler, not
  the patched Windows binary, and `megaman`/`wizwarr` would fail as a fake regression.

Three practical consequences for git bash:

- **Never prefix a command with `cd` to the repo root.** Your shell already starts at the repo
  root and its working directory persists between calls, so `cd <repo root> && <cmd>` is pure
  overhead — and it *costs* you, because the `cd` turns an otherwise-allowlisted command into a
  compound one the permission matcher can no longer clear. This was measured at ~200 needless
  prompts across 50 sessions, the single largest source of them. Just run `<cmd>`. When you
  genuinely need a different directory, prefer a tool that takes one (`git -C <dir> …`,
  `bash tools/… <path>`) over `cd`.
- **Long or multi-line arguments go in a file, not on the command line.** Prompts to approve a
  wall of inline text get rejected. Write the text to a scratchpad file and pass it by path:
  `bd comment <id> --file notes.txt`, `git commit -F msg.txt`. **This includes scripts:** any
  multi-line Python/awk/sed program, or an edit script containing quotes, `$` or backticks, is
  written to the scratchpad with the file-write tool and run by path (`python -I <file>`), never
  passed as a heredoc. Nested quoting through the agent harness and git bash fails unpredictably
  (a quoted `<<'EOF'` heredoc that a later, near-identical one survived was rejected for an
  unmatched quote), and a failed heredoc costs a retry plus a rewrite.
- PowerShell is the right tool only for the Windows-shaped rows in the table above. Use it there
  and nowhere else.

## Stop and ask when a human would be more efficient

**If you hit work where human analysis is likely cheaper or better than spending agent tokens,
STOP and ASK before proceeding.** State what you'd do, roughly what it would cost, what the
human alternative is, and let the user choose. They may take it on themselves, hand it back, or
split it. Do not silently grind through it, and do not silently skip it.

This is not a suggestion to be timid — most work is yours to do. It is about a specific class of
task where the economics genuinely invert:

- **Hand reverse-engineering a specific ROM.** Answering "where does the bank number at this
  store come from?" costs a human with a disassembler minutes, and costs an agent a
  build/measure/interpret cycle per question — with a worse answer, because the human can also
  say what the game is *doing*. The `grm-8iy.5` def-use passes are the worked example.
- **Ground truth that needs an emulator.** "Is bank 6 actually live at `$9067` at runtime?" is
  one breakpoint for a human and unanswerable by static analysis.
- **A yes/no that needs a handful of addresses read — UNLESS it is a static question about a
  real-ROM row.** "Does Ghidra create a function at `c183`?", "what is at `X`?", "can routine `A`
  reach `B` through direct flow?" are now agent work: keep the row's project and query it through
  pyghidra-mcp (`tools/ghidra-mcp/README.md`, bead `grm-haj3`) — minutes, not a probe. Do not
  build a bespoke probe instead — but DO reuse an existing narrow probe when one already answers
  the question, especially when you are running the row anyway: they cost one postScript, with no
  kept project or server (table under "Narrow probes" in `tools/banktest/realrom/README.md`).
  Always `serve.sh stop` when done. Report what the walk could not
  see (indirect jumps, banked-window targets) with the answer; deciding those is still the
  human's, as are the runtime and hand-RE rows above.
- **Licensing, sourcing, and product judgment.** Which community disassembly to ingest, submodule
  vs. committed artifacts, whether a board is worth shipping. These need a decision, not analysis.
- **Anything needing the user's identity.** Upstream GitHub issues and PRs, CLA agreements.
- **A measure/interpret loop that isn't converging.** Two rounds of "run the probe, read the
  numbers, still unclear" is the signal. Say so and ask rather than starting round three.

When the user takes a task on, record the result with `bd comment` on the owning bead and note
open human-side work in `docs/human-research-todo.md` — that file is the running TODO for work
that is deliberately *not* agent work.

`docs/human recon notes.txt` is the user's own raw record of hand reverse-engineering, kept to
share with others. **Agents must NEVER modify it** — read it, quote it into beads, ask questions
about it, but leave the file alone. Read its preamble before using anything in it: the notes were
collected over time, may not match current code, and are a basis for questions to the user rather
than ground truth.

**Never edit it, but always commit it when it has changed.** If `git status` shows it modified,
stage it with whatever you are committing anyway — it rides along in your commit, it does not need
a commit of its own, and it is never a reason to hold back or work around a commit (or a
`git pull --rebase`). Commit it exactly as the user left it.

**When one of those items comes back answered, retire it — do not check it off.** Delete the item
from its section and add a row to the `## Answered` table at the bottom of that file. Never mark it
`- [x]`: the numbered sections hold only open questions, and a checked box both reads as open work
and loses the finding from the archive. The file's own preamble states the procedure; read it
before editing, and read to the bottom of the file so you see the table's format.

Counter-signal, so this does not become an excuse: implementation, refactoring, test writing,
running the gates, reading this codebase, and tracing existing code are agent work. Do them.

## The runners build by default — `run-banktest.sh`/`realrom-test.sh` included (grm-4t2d)

**As of `grm-4t2d` option (e), `run-banktest.sh` and `realrom-test.sh` build too.** Before this,
only `build-and-test.sh` built and installed the extension; the other two — the fast inner loop
and the real-ROM tier, the two scripts people reach for most — analyzed with whatever was
already installed in the isolated per-worktree `build/ghidra-home`, and a stale result there was
in the flattering direction every time: an A/B whose two sides ran the same binary came back
byte-identical and read as "my change moved nothing"; a stale build imitated a genuine regression
convincingly, and could also produce a false pass. Documenting the hazard was tried first and
did not hold (see the `which-script-builds-the-extension` bd memory's incident list); the fix
was structural instead.

**The mechanism:** `build.gradle`'s `stageExtensionForTests` task installs the built extension
into `build/ghidra-home` with real Gradle inputs/outputs (the compiled classes, `data/`,
`ghidra_scripts/`, the packaging manifest), so it is genuinely `UP-TO-DATE` when nothing relevant
changed and genuinely rebuilds when it has — no hand-rolled stamp file. `run-banktest.sh` and
`realrom-test.sh` now run `gradle stageExtensionForTests` before analyzing, unless:

- `--no-build` / `GRM_SKIP_BUILD=1` opts out for that one invocation, or
- `GRM_EXTENSION_BUILT_THIS_RUN=1` is already set, meaning `build-and-test.sh` built and staged
  for this run and the wrapped script must not do it a second time.

`build-and-test.sh` itself is unaffected in shape: it still builds, and now also depends on the
same `stageExtensionForTests` task rather than hand-unzipping the dist zip. `measure-overlay-scale.sh`
is **not** wrapped by this change and still does not build — it stays the one exception, so treat
a result from it the way you used to treat all three.

Every runner still prints the installed extension's identity (`grm_installed_extension_note`),
now saying which of the above states applied, so a surprising result can still be attributed at a
glance rather than reconstructed. See `which-script-builds-the-extension` and
`realrom-ab-needs-rebuild` (both revised for this change) and `grm-4t2d`.

### Long gates: background them, then WAIT for the notification -- never poll

**One rule for every agent, orchestrator and subagent alike:** launch `build-and-test.sh`,
`realrom-test.sh` and sweeps with `run_in_background: true`, then wait for the harness's
completion notification and read the result once it arrives. **Do not poll** the output file,
do not loop on `sleep`, and do not chain short checks to stay under a time limit -- the host's own
Bash-tool instructions forbid that, and every poll is a turn of agent effort spent on nothing.
If you want events *during* a run (a FAIL row as it lands), use `Monitor` with a filter that
matches every terminal state (`SUITE OK|SUITE FAIL|REALROM check:|FAIL|Exception`), not only
success: a filter that greps only the happy path is silent on a crash, and silence looks like
"still running".

Why not "foreground with a long timeout", which this section used to require: **it does not
hold.** The Bash tool moves any command past its time limit to the background and returns, and
on 2026-10-31 two subagents passing `timeout: 600000` were each still auto-backgrounded after
about 180 s on every gate (grm-gipk.14, grm-gipk.10). Both then polled in loops to stay under the
limit -- the behaviour this rule now forbids. Backgrounding happens either way, so do it on
purpose and wait properly.

**Subagents: ending your turn while a gate runs is now safe, but your REPORT is not done until
you have read the result.** The harness re-invokes a subagent when its background work completes
(observed 2026-10-31). The orchestrator meanwhile gets a notification marked "waiting on its own
background work ... the result may be interim" -- **orchestrators, that is not the report**: wait
for the subagent's final hand-back, and only resume it with `SendMessage` if none arrives well
after the gate's expected wall time. (Before the harness labelled these, a parked subagent and a
finished one looked identical -- grm-ft8, 2026-08-27, three spurious completions -- which is what
the old foreground rule was working around.) Never report a gate result you did not observe.

**Enforced by a hook (grm-qell).** `tools/hooks/block-wait-loops.py`, a PreToolUse hook on Bash and
PowerShell (`.claude/settings.json`, `.codex/hooks.json`), blocks a `while`/`until`/`watch` loop that
sleeps unless it has a bound (`timeout N`, a `$SECONDS`/`date +%s` deadline, an attempt counter such as
`for i in $(seq 1 N)`) or catches a termination event (`kill -0`, `pgrep`, `wait`, `tasklist`, or a
marker grep whose alternation includes `FAIL|Exception|ERROR|died`). There is no exemption comment.
A single `sleep` and `for x in LIST` loops are never blocked. `python -I tools/hooks/block-wait-loops.py
--self-test` runs its fixtures; it fails open on its own errors.

Both gates run in **minutes, not hours** -- measured 2026-08-31 on the 33-row NES corpus, four
consecutive `realrom-test.sh check nes` (then spelled `--all`, since removed) runs took
6m10s–6m36s (median 7s per row), and a full `build-and-test.sh check` about 4 minutes since
grm-w9ev.5 batched the synthetic fixtures into shared headless runs (230s measured 2026-10-14;
6m53s and 11m30s for `check` and `realrom-test.sh check all` on 2026-10-31). The `core` floor a
bare `realrom-test.sh check` runs (bead grm-ughg) is 5 rows, measured 46s.

**Do not inflate that figure.** This sentence previously said the real-ROM tier "is hours", which
was never measured and was ~50x high; it rested in turn on a `~1min+` per-import estimate that was
roughly the *worst* row stated as typical. A wrong cost estimate in an instruction file changes
agent *decisions*, not just agent prose — the measured case is written up in `grm-yfma`, where an
agent declined the one 6-minute run that would have settled a question and substituted four cheap
probes that pointed the wrong way. When a full `check nes` run is the decisive
experiment, just run it.
Re-measure before quoting a number: these are one machine's timings, and the rows are hash-pinned
but the hardware is not.

## Upstream drafts: the bead is the master copy, between `---8<---` markers

**Any change to the Ghidra codebase itself MUST follow [docs/ghidra-conformance.md](docs/ghidra-conformance.md)**
(Ghidra's CONTRIBUTING.md and coding standards, summarized): one squashed commit per independent
change, smallest diff, no title `#` or issue number in the title, tests only into existing files,
Eclipse-profile formatting. Read it before drafting any upstream PR or issue.

Agents draft upstream issues and PRs; the owner posts them (see "Anything needing the user's
identity" above). **Keep the draft on the owning bead** — its description, or a new comment when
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
claims against the current target before calling a draft ready. The owner runs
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

## Machine-specific paths belong in local settings, never in a committed file

This is a public repository. Future contributors will not have your directory layout, so **no
committed file may hardcode an absolute path** — not this file, not `CLAUDE.md`, not `docs/`, not
`tools/`. Refer to "the repo root", or name the environment variable or gradle property that
resolves the path, and let each machine supply the value.

Per-machine values live in gitignored local settings, alongside the committed portable config:

| Agent | Committed (portable) | Per-machine (gitignored) |
|---|---|---|
| Claude Code | `.claude/settings.json` | `.claude/settings.local.json` |
| Codex | `.codex/hooks.json` | `.codex/*.local.json` |

That is where `GRM_ROM_DIR`, `GRM_SPC700_VECTORS`, `GRM_SPC700_DIS_CORPUS`, and
`GRM_GHIDRA_INSTALL` are set — and where any new machine-dependent value belongs. Ghidra's own
install location resolves the same way, from `ghidraInstallRoot` in your machine-local
`~/.gradle/gradle.properties` composed with `gradle.properties`' `ghidraTargetVersion`; never
paste a resolved install path into the repo.

If you find an absolute path in a committed file, treat it as a bug and generalize it.

## Persistent memory: run `bd memories` first; the index is not the memory

**The session-start hook injects NO memories at all — not bodies, not even the index** (bead
`grm-uuji`, 2026-10-10). **Run `bd memories` yourself at the start of every session, and again
after a compaction**, before starting real work. It prints the index of every memory: a key and a
truncated first line, which is a *pointer* — nothing more until you fetch it.

Why it is not in the hook: hosts cap each hook output string at 10,000 characters (Claude Code's
documented cap; over it, only a 2,000-character preview is injected and the rest goes to a file
nobody is told to read). On 2026-10-10 `bd prime --no-memories` was 5,799 characters and the
index alone 10,081 — over the cap by itself, and growing ~160 characters per memory. Every
session was getting prime's first 2 KB and no index. The hooks now run only
`bd prime --no-memories`, which fits with room to spare. **Do not add `bd memories` back to a
hook**, and re-measure `bd prime --no-memories | wc -m` after any bd upgrade.

It did inject every body in full until then, and that was the problem: measured 2026-09-02 at
115,504 bytes, of which 110,823 were memory bodies. Hosts truncate that to a ~2 KB preview and
spill the rest to a file, so everything after the first memory alphabetically was silently absent
from every session — for Codex as much as for Claude, since `.codex/hooks.json` and
`.claude/settings.json` run the same command. The fix, since bd 1.3.0 (bead `grm-9t2g`,
2026-09-26), is `--no-memories` on the hook's `bd prime`. (That bead paired it with
`bd memories` and measured the pair at 15,233 bytes — already past the 10,000 cap, so the index
was in fact being truncated away from then until `grm-uuji`.) **Keep `--no-memories` on both
hooks** — without it, 1.3.x appends every body again (~165 KB) and the truncation returns silently.

(From 2026-09-02 to 2026-09-26 this was done by a custom `.beads/PRIME.md`, which on 1.2.x
overrode prime output entirely. It was deleted in `grm-9t2g`: 1.3.x appends memories after a
custom template anyway, and its other job — carrying this repo's push-mandatory close protocol
against upstream's conservative default — is now `agent.profile: team-maintainer` in
`.beads/config.yaml`. Do not recreate it; if upstream's generated text ever contradicts the
Session Completion rules below, fix the profile or those rules, not a pinned copy.)

Three commands, and the distinction between them matters:

```bash
bd memories              # compact index of every memory: key + a TRUNCATED first line
bd memories <search>     # same index, filtered by keyword
bd recall <key>          # the FULL body of one memory
```

The index line is a hard truncation that can stop mid-word. **It is a pointer, not a summary — do
not act on it as if it were the whole memory.** If a key looks relevant to what you are doing,
`bd recall` it and read the body. Several memories in this store exist specifically to stop a
class of expensive mistake, and their first line does not tell you which class. This mattered
before the index change and matters more after it: `bd recall` is now the ONLY way a body reaches
you, so "I saw it in `bd prime`" is no longer a thing that can happen.

Write new knowledge with `bd remember` (see the Rules section below); do not create memory files.

## Non-Interactive Shell Commands

**ALWAYS use non-interactive flags** with file operations to avoid hanging on confirmation prompts.

Shell commands like `cp`, `mv`, and `rm` may be aliased to include `-i` (interactive) mode on some systems, causing the agent to hang indefinitely waiting for y/n input.

**Use these forms instead:**
```bash
# Force overwrite without prompting
cp -f source dest           # NOT: cp source dest
mv -f source dest           # NOT: mv source dest
rm -f file                  # NOT: rm file

# For recursive operations
rm -rf directory            # NOT: rm -r directory
cp -rf source dest          # NOT: cp -r source dest
```

**Other commands that may prompt:**
- `scp` - use `-o BatchMode=yes` for non-interactive
- `ssh` - use `-o BatchMode=yes` to fail instead of prompting
- `apt-get` - use `-y` flag
- `brew` - use `HOMEBREW_NO_AUTO_UPDATE=1` env var

## Shell scripts: run ShellCheck on what you edit

Run `shellcheck <file>` on any `.sh` you edit (`shellcheck $(git ls-files '*.sh')` must exit 0; config in `.shellcheckrc`). A new finding is fixed or justified with a narrow `# shellcheck disable=SCxxxx # reason`, never left (bead `grm-rszf`).

## Python: run ruff on what you edit

Run `ruff check <file>` on any `.py` you edit (`ruff check .` must exit 0; rules F/E9/B only, config in `ruff.toml`). It is a bug-finder, not a formatter: never run `ruff format`. A new finding is fixed or justified with a narrow `# noqa: XXXX  # reason`, never left (bead `grm-l9s7`).

## Analysis scripts: look in `tools/` first, and keep what you write

**Before writing a one-off script, check `tools/` for one that already does the job, and extend it
if one does.** Read `tools/README.md` first: it indexes every tool, with a "which tool answers my
question" table. Then run `git ls-files 'tools/*.py' 'tools/*.sh'` and read the docstrings. The usual
duplicates are a 6502 disassembler (`tools/banktest/py/dis6502.py` decodes any pinned row's bytes:
`--find <row-id>`, any bank window, word tables) and ROM-corpus scanners under `tools/recon/`.
Two agents in one session have each written their own scratchpad disassembler, and a third
script broke because it parsed the other's opcode table out of a file that was later
overwritten.

**Keep one-offs unless they truly have no possible future value** (owner, 2026-11-08). A scanner,
a cross-bank comparator or a cell-writer finder written for one bead is usually the next bead's
starting point, and the scratchpad does not survive the session. Move it into `tools/` (corpus
and ROM recon under `tools/recon/`), give it a usage docstring that names the bead it was written
for, take paths from arguments or `GRM_ROM_DIR` rather than hardcoding them (see
"Machine-specific paths" above), import shared helpers rather than copying an opcode table, and
run ruff on it. Only throwaway glue, such as a single `print` of one address, stays in the
scratchpad.

## Java: keep javac lint at zero warnings

`build.gradle` compiles with `-Xlint:all` minus two Ghidra-induced categories, plus the Error Prone plugin (`grm-tl0o`) minus the style checks its comment lists, and the build is kept at **zero** warnings from both. The owner decided against `-Werror` (`grm-uv3l`), and against letting Error Prone's ERROR-severity checks fail the build (`allErrorsAsWarnings`, `grm-tl0o`), for the same reason. So nothing enforces this but you. After changing Java, run `./gradlew compileJava --rerun compileTestJava --rerun compileGdtBuilderJava --rerun 2>&1 | grep -c "warning: \["`, which must print 0. Both tools print `warning: [Name]`, so the one count covers both. Use `--rerun` because an incremental or `UP-TO-DATE` compile skips unchanged files and hides their warnings. A new warning is fixed, or suppressed with a narrow `@SuppressWarnings("xxx")` on the smallest element plus a one-line reason, never left. Disable an Error Prone check project-wide only by adding it to the `build.gradle` list with its reason.

**Style for new and edited Java here is RECOMMENDED, not required:** Ghidra's coding standards
as summarized in Part 2 of [docs/ghidra-conformance.md](docs/ghidra-conformance.md). Apply them to
code you write or touch; never reformat untouched code to match.

## Testing

**Read [docs/testing.md](docs/testing.md) before writing or hunting for tests.** Short
version: the end-to-end golden-image suite (`bash tools/banktest/build-and-test.sh check`)
is the acceptance gate. A JUnit layer (`gradle test`, `src/test/java`) also exists as of
`grm-32f.1` for pure logic and `ProgramBuilder` fixtures — but it is opt-in and does not
replace the E2E gate. Don't add a bespoke `main()`+`JavaExec` verifier when a JUnit `@Test`
fits; don't `bless` a golden diff you haven't reviewed.

<!-- BEGIN BEADS INTEGRATION v:1 profile:minimal hash:7510c1e2 -->
## Beads Issue Tracker

This project uses **bd (beads)** for issue tracking. Run `bd prime` to see full workflow context and commands.

### Quick Reference

```bash
bd ready              # Find available work
bd show <id>          # View issue details
bd update <id> --claim  # Claim work
bd close <id>         # Complete work
```

### Rules

- Use `bd` for ALL task tracking — do NOT use TodoWrite, TaskCreate, or markdown TODO lists
- Run `bd prime` for detailed command reference and session close protocol
- Use `bd remember` for persistent knowledge — do NOT use MEMORY.md files

### A bead that waits on a condition says so in bd, not only in its prose

`bd ready` is where agents look for work, and it cannot read sentences like "do this only when a
second title appears". A bead whose work waits on a condition must be filed with the mechanism that
matches the condition. That way `bd ready` drops it until the condition is met. On 2026-12-08,
21 of 95 ready beads carried such wording, and `grm-gipk.40` was offered as work against its own
"do this only when" line. Pick by what the bead waits for:

| Waits for | Mechanism |
|---|---|
| Something we will observe in evidence (a second title with the shape, a wrong bank seen) | `bd defer <id> --reason="TRIGGER: <checkable condition>. Check: <command or where to look>"` (indefinite, until `bd undefer`) |
| An outside event to re-check from time to time (an upstream release, issue or PR) | `bd defer <id> --until=<date> --reason="TRIGGER: ..."`, a snooze that returns to `ready` on that date. If the event has not happened, snooze it again |
| Another bead in this repo | `bd dep add <id> <blocker>`; it shows in `bd blocked` |
| The owner: a decision, review, hand RE, an emulator check, or their identity | `bd label add <id> blocked-on-human`, **and** an item in `docs/human-research-todo.md` naming the bead |

- **`blocked-on-human` beads are not agent work.** Propose work from
  `bd ready --exclude-label blocked-on-human`. A `blocked-on-human` bead with no item in
  `docs/human-research-todo.md` is invisible to the owner, so the label and the item go in
  together, in the same session. When the owner answers, retire the item as that file's preamble
  says, remove the label, and record the answer with `bd comment`. To audit: every id that
  `bd list --label blocked-on-human --status=open,in_progress,blocked,deferred` prints must appear,
  in backticks, above the file's `## Answered` heading. A bead where only one item waits on the
  owner (`grm-gipk.15` item 2) gets a TODO item but no label, so its agent work stays visible.
- **When a condition is met, release the bead in the same session**: `bd undefer`, close the
  blocker, or remove the label. Then comment on what met it.
- `bd list --status=deferred` is the icebox. Re-read the triggers there when a related bead
  closes.

**Architecture in one line:** issues live in a local Dolt DB; sync uses `refs/dolt/data` on your git remote; no JSONL export is committed (`bd export` on demand). See https://github.com/gastownhall/beads/blob/main/docs/SYNC_CONCEPTS.md for details and anti-patterns.

## Session Completion

**When ending a work session**, you MUST complete ALL steps below. Work is NOT complete until `git push` succeeds.

**MANDATORY WORKFLOW:**

1. **File issues for remaining work** - Create issues for anything that needs follow-up
2. **Run quality gates** (if code changed) - Tests, linters, builds
3. **Update issue status** - Close finished work, update in-progress items
4. **PUSH TO REMOTE** - This is MANDATORY:
   ```bash
   git pull --rebase
   git push
   git status  # MUST show "up to date with origin"
   ```
5. **Clean up** - Clear stashes, prune remote branches, and run `bash tools/worktree-sweep.sh`.
   It removes every worktree whose work is provably on `main` and reports the rest. When you
   integrate a subagent's worktree, run `bash tools/worktree-sweep.sh mark <path>` right away.
   Do not try to delete it yourself: on Windows a process that still holds the directory makes
   the removal fail, and the sweep retries it in a later session.
6. **Verify** - All changes committed AND pushed
7. **Hand off** - Provide context for next session

**CRITICAL RULES:**
- Work is NOT complete until `git push` succeeds
- NEVER stop before pushing - that leaves work stranded locally
- NEVER say "ready to push when you are" - YOU must push
- If push fails, resolve and retry until it succeeds
<!-- END BEADS INTEGRATION -->

<!-- BEGIN BEADS CODEX SETUP: generated by bd setup codex -->
## Beads Issue Tracker

Use Beads (`bd`) for durable task tracking in repositories that include it. Use the `beads` skill at `.agents/skills/beads/SKILL.md` (project install) or `~/.agents/skills/beads/SKILL.md` (global install) for Beads workflow guidance, then use the `bd` CLI for issue operations.

### Quick Reference

```bash
bd ready                # Find available work
bd show <id>            # View issue details
bd update <id> --claim  # Claim work
bd close <id>           # Complete work
bd prime                # Refresh Beads context
```

### Rules

- Use `bd` for all task tracking; do not create markdown TODO lists.
- Run `bd prime` when Beads context is missing or stale.
- Keep persistent project memory in Beads via `bd remember`; do not create ad hoc memory files.
<!-- END BEADS CODEX SETUP -->
