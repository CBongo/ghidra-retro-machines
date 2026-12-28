---
paths:
  - "src/main/java/**"
  - "ghidra_scripts/**"
  - "tools/banktest/**"
  - "data/**"
---

# Real-ROM tier: sets, staleness, ROM dirs, patched decompiler

<!-- Moved verbatim from CLAUDE.md (grm-yaat). Loaded only when a file matching the paths above is read. -->

**Selection is by positional SET NAME, like `build-and-test.sh`'s chunks (bead grm-ughg).** Sets
**compose** and are deduplicated by id, so naming several is safe:

| name | rows | what |
|---|---|---|
| `core` | 5 | Always-run floor: the two stable grm-mu7 victims and three controls. **The default for a bare `check`.** |
| `nes-curated` | 17 | Curated NES board-representative set (one title per shipped board) |
| `nes-gme` | 20 | NES game-music-extraction titles of interest |
| `snes-cart` | 13 | SNES alt-board cartridge loader sample (loader layout only, `-noanalysis`) |
| `snes-spc` | 9 | SNES SPC700 sound-driver upload recovery (65816 emulated against the IPL handshake; hashes of recovered blocks, `-noanalysis`) |
| `snes-analysis` | 7 | SNES 65816 auto-analysis width census (analysis ON; `W65816WidthDump.java`: instructions by M/X/E context, desync opcodes, vector coverage, call-width disagreements; grm-9nxj.5) |
| `snes-spc-analysis` | 15 | **OPT-IN**: SNES SPC700 auto-analysis census (the recovered upload is materialized in memory and analysed from the script, `SpcAnalysisRealRomDump.java`: instructions, functions, computed jumps with target counts, RET-trick sites and targets, Error bookmarks; cartridge imported `-noanalysis`; grm-gipk.10). In no group and not in `all`; run only by naming it. |
| `c64-prg` | 19 | C64 `.prg` real programs (owner kept the first 10 in grm-t3n.1, three more ACS rows G/B/O added in grm-arbi.3 for the Forth layer, plus the first CONTAINER row `c64_acs_kernel` (grm-t3n.3: the decrypted Forth kernel member of ACS1.D64; grm-i5zg: `c64_bt1_main`, an EA fast-loader chain member of a `.g64`; grm-xmd8: `c64_mom_kernel` and `c64_rds_kernel`, the EA boot images of Mail Order Monsters and the Racing Destruction Set crack, `c64_7cg_kernel`, the boot image of Seven Cities of Gold's rebuilt loader, and `c64_acs_music`, the music driver M that the ACS kernel decrypts after loading it), data/memory-image files included as loader-placement coverage) (`C64PrgLoader`, analysis ON, `C64RealRomDump.java`); ROM dirs from `GRM_C64_ROM_DIR` (`;`-separated); does not refresh the NES staleness stamp |
| `apple2` | 5 | Apple II real programs from 4am-crack zips (Ultima IV side A `U_LT4`, Ultima V disk 1A `STARTUP`, Archon's boot sectors `BOOT0` from a disk with no file system, grm-1.10.7, the stage they load `BOOT1_A806`, grm-1.10.41, and the game image that stage loads `BOOT2_5FF8`, found by running the loader, grm-1.10.42; nested member `zip-entry::file`, grm-1.10.18) (`AppleProgramLoader`, analysis ON, `Apple2RealRomDump.java`); ROM dirs from `GRM_APPLE2_ROM_DIR` (`;`-separated); no staleness stamp |
| `apple2gs` | 4 | Apple IIgs OMF load files from `.2mg` disk images: World Games (`LDATA`), and from the GS/OS disk of Lemmings a tool set (`Tool014`), a desk accessory (`Calculator`) and a file system translator (`Pro.FST`) (`AppleOmfLoader`, analysis ON, `Apple2RealRomDump.java`; grm-1.10.46). Same ROM dirs as `apple2` |
| `atari8` | 12 | Atari 8-bit real programs: Jumpman and Summer Games side A as the program their boot loader reads (`BOOTSTAGE.xex`, `AtariBootRun`, grm-1.11.21), Ballblazer (a protected `.atx`, grm-1.11.23) likewise, M.U.L.E. (the game behind its interactive title, grm-1.11.30) and The Last V8 (a `.cas` tape, grm-1.11.16) likewise, Laser Chess and Ancient Empire (SAVEd BASIC, grm-1.11.28), Seven Cities of Gold side A as its boot sectors (`BOOTSECTORS.boot`, grm-1.11.5), Boulder Dash (a binary load file), Congo Bongo (16K `.car`), River Raid (raw 8K cartridge, grm-1.11.11) and Flight Simulator II (128K bank-switched `.car`, grm-1.11.22) (`AtariProgramLoader`, analysis ON, `AtariRealRomDump.java`); ROM dirs from `GRM_ATARI8_ROM_DIR` (`;`-separated). Every row is staged as `<id>.boot`, because the loader reads a file name only to accept boot sectors; the other kinds are told by their bytes. |
| `atari8-boot` | 2 | **OPT-IN**: Archon and Archon II (protected `.atx` disks that check the OS ROM and decrypt themselves), booted by the import with the owner's ROM and stopped at a fixed stage (`AtariDiskBootLoader`, analysis ON, `AtariRealRomDump.java`; grm-1.11.31). ROM dirs from `GRM_ATARI8_ROM_DIR`; also needs `GRM_ATARI8_OS_ROM` (blessed on the 10K 400/800 OS Rev B NTSC, sha256 `63973d5e...`), named in the rows as an `@VAR` option. In no group and not in `all`; run only by naming it. Run it after changing `AtariBootRun`, `AtariOsRom`, `AtxImage` or `AtariDiskBootLoader`. |
| `ti99` | 9 | TI-99/4A cartridge ROMs: Parsec, Alpiner, Popeye, Burger Builder, the first page of Extended BASIC v110, and with both ROM pages Dig Dug, Computer War, Pac-Man and Extended BASIC v110 (`TiCartridgeLoader`, analysis ON, `TiRealRomDump.java`: workspaces, marks, words after calls, port comments, interrupt hook; grm-1.12.19). ROM dirs from `GRM_TI99_ROM_DIR` (`;`-separated, depth 1). A row stages one file, so the GROM is not found beside it; a paged row names its second page with an `@zip:` option word (grm-1.12.34) |
| `ti99-grom` | 4 | TI-99/4A cartridge GROMs in GPL: Parsec, Alpiner, Popeye and Extended BASIC v110 (`TiGromLoader`, analysis ON, `TiGromRealRomDump.java`: header entries, argument bytes of each `CALL`, `CASE` rows, the machine code of each `XML`; grm-1.12.25). Same ROM dirs as `ti99` |
| `spc-snap` | 11 | **OPT-IN**: real `.spc` sound-state snapshots from the owner's corpus (`SpcSnapshotLoader`, analysis ON, `SpcSnapRealRomDump.java`: block inventory, ID666 game title, header registers, entry source, recovered stack-chain frames and their stop reason, SPC_ENTRY/SPC_RET_n/SPC_CALLEE_n seeds with decoded mnemonic, instruction/function/Error counts, whether the outermost frame sits in a loop; grm-c9d.9). ROM dirs from `GRM_SPC_SNAP_DIR` (`;`-separated, indexed at depth 1, `.spc` only). In no group and not in `all`; run only by naming it. Run it after changing `SpcSnapshotLoader` or `SpcStackChain`. |
| `c64-vsf` | 4 | **OPT-IN**: VICE 3.x C64 `.vsf` snapshots from the owner's machine (`C64VsfSnapshotLoader`, analysis ON, `C64VsfRealRomDump.java`: blocks, `EMUSTATE.*` Program Info, entry + plate comment, counts; first Program only -- headless analyzes and dumps only the primary, the 1541 drive Program is JUnit-tested; grm-hqa). ROM dirs from `GRM_C64_VSF_DIR` (`;`-separated, depth 1, `.vsf` only). In no group and not in `all`; run only by naming it. Run it after changing `C64VsfSnapshotLoader`, `AbstractC64StateLoader`, `EmuState` or `VsfSnapshot`. |
| `c64-boot` | 4 | **OPT-IN**: C64 disks booted by the import and stopped at a fixed stage (`C64DiskBootLoader`, analysis ON, `C64VsfRealRomDump.java`; first Program only, the drive Program is JUnit-tested; grm-5c93.5). ROM dirs from `GRM_C64_ROM_DIR`; also needs `GRM_C64_KERNAL` (blessed on 901227-03) and `GRM_C64_BASIC` (901226-01), named in the rows as `@VAR` options. In no group and not in `all`; run only by naming it. Run it after changing `C64BootRun`, `C64BootState`, `C64SerialDrive`, `Cbm1541Dos`, `C64DiskBootLoader`, `AbstractC64StateLoader` or `Nmos6502`. |
| `nes` | 37 | platform group: every NES set (`nes-curated` + `nes-gme`) |
| `snes` | 29 | platform group: every SNES set (`snes-cart` + `snes-spc` + `snes-analysis`; the latter two are `snes-*` sub-platforms because each needs its own dump script) |
| `all` | 119 | every set on every platform EXCEPT opt-in sets (`sets.tsv` `opt_in=yes`; today `snes-spc-analysis`, `spc-snap`, `c64-vsf`, `c64-boot` and `atari8-boot`) |

**Change-scoped selection (bead grm-949h.12).** `realrom-test.sh check changed [--base <ref>]` is a pseudo-set: it
diffs the merge-base of `--base` (default `origin/main`, then `main`) to the working tree, adds untracked files, and
maps each path to sets through the ONE table `realrom/scope-map.tsv` (first matching row wins; `*` crosses `/`; `|`
separates globs; the last row sends anything unclassified to `all`, so a new file fails toward running more). It
composes with named sets and works for `coverage`/`ids`. `realrom-test.sh scope [--explain] [paths...]` prints the
selection without running anything (one line, or the path behind each set with `--explain`); `scope --self-test`
checks the map against `realrom/scope-selftest.tsv` and fails on any map row no case exercises, so add a case with
every row. `none` (docs, tracker, JUnit-only, probes) prints `NOTHING SELECTED` and runs nothing, stamp untouched;
runner and driver-table edits select `core`. **The scoped run suffices during development and before commit; `all`
selections (shared code) still owe a full `check all` before push.** Never add a row to make a run cheaper; narrow a
path only after checking what it can reach.

After changing any SPC700 analyzer or `data/languages/spc700*.sinc`, run `realrom-test.sh check snes-spc-analysis`: nothing else in the real-ROM tier analyzes SPC700. The shared `dispatch/`, `flow/` and `dataflow/` code runs on the SPC700 too, so `check changed` adds the opt-in SPC700 sets for it; a plain `check all` does not (grm-jq6i).

**Bistability: `realrom-test.sh repeat N [SET ...] --only <ids>` (bead grm-2a2a.11).** Imports each row
N times solo (fresh, never cached, batch size 1) and reports per row the distinct dump sha256s with
counts and whether each matches the golden; keeps one dump per variant in the work dir to diff;
exit 0 only if every row has exactly 1 distinct dump. `--only` is mandatory, the build is staged
like `check` (`--no-build` honoured), and the staleness stamp is not refreshed (not a gate). Use it
instead of hand loops. A clean streak alone still does not close a bistable bead, because the
states are sticky. A quiet period does: no flip for 30+ days across 10+ full-tier runs that include
the row (owner ruling 2026-12-08; `bistable-golden-sticky-states` has the rule and the reasoning).

**A bare `check` now runs `core`, not the curated NES set** — the owner's ruling on grm-ughg.
`core` is a *new* always-run floor, not a renamed manifest: it is a cross-manifest subset of
existing rows (kicarus, cv2, tmnt, smb, zelda), assembled to be cheap (about a minute: ~50s measured 2026-10-14) so there is
no longer an excuse to run nothing. It does **not** satisfy the full-tier requirement below —
see that paragraph.

`ab-test.sh` takes the same positional SET names and forwards them to `realrom-test.sh`;
`realrom-test.sh ids [SET ...]` prints a set's row ids (read-only, instant).

**Skips and timeouts (bead grm-x4y1.2).** A run with SKIPped rows still exits 0 but prints
`REALROM check: OK (PARTIAL: N skipped)`; the opt-in `--require-all` flag makes any skip exit
nonzero. Every row's `analyzeHeadless` runs under the shared `run_headless_timed` (`lib/common.sh`):
default 200s + 90s/program (`GRM_HEADLESS_TIMEOUT=S` flat, `0` off, `GRM_HEADLESS_TIMEOUT_BASE` /
`_PER_PROGRAM`); a timeout FAILs the row and kills only that row's java processes.

**Batched imports (bead grm-x4y1.3).** `realrom-test.sh` imports rows several per `analyzeHeadless`
JVM: `--batch-size N` / `GRM_REALROM_BATCH_SIZE` (flag wins; `1` = one JVM per row, the old
behaviour; default 20; `check all` 537s -> 376s). Imports stay serial inside a JVM. Rows share a
batch only with identical platform and loader-opts; `--keep-project` forces size 1. A batch crash or
timeout re-runs its rows solo; a batched row whose dump differs from its golden stays FAIL and gets
up to `GRM_REALROM_SOLO_RERUNS` (default 3) solo diagnostic reruns (bead grm-u7cy), labelled
`BATCH-DEPENDENT` if every one passes (a batch-sensitivity bug: file a bead — the owner ruling is
that shared JVMs are fine and such a row is a bug to fix, `realrom-shared-jvm-ok`), `FLAKY` if they
disagree (nondeterministic even solo — *not* a batch leak; stops at the first disagreement), or
`genuine diff` if every one fails, with `NONDETERMINISTIC` appended when the dumps differ from each
other. One rerun used to decide this, and it misfiled grm-pwuh's flaky row as a leak. `bless`
refuses a batched dump a solo import does not reproduce. `ab-test.sh`
inherits `GRM_REALROM_BATCH_SIZE`; `coverage` is unaffected.

**Multi-platform runs now work in one invocation.** `all` runs NES and SNES rows together;
every per-row parameter (ROM-dir env var, image extensions indexed, loader, dump script,
import args, whether the row refreshes the staleness stamp) is resolved per row from
`tools/banktest/realrom/platforms.tsv` rather than fixed once per invocation, so adding a
platform is a table row, not a code change. A platform whose ROM-dir variable is unset SKIPs its
rows loudly rather than killing the run — `all` is usable by someone holding only one platform's
images — but if *no* platform has any dirs the run still refuses outright with a nonzero exit;
this tier never reports a clean gate for something that did not execute.

The `snes-cart` and `snes-spc` rows still import with `-noanalysis`: they are LOADER rows (block inventory,
byte-mapped mirrors, IO typing, entry point), nothing `SnesRealRomDump.java` emits depends on
auto-analysis, and skipping it is both much faster on a 4–6 MB cartridge and immune to the
analysis-order sensitivity that used to make some NES rows unstable (fixed at the root by grm-kon2/grm-uioc; none is known to be unstable now). For the same reason a SNES row never
refreshes the `REALROM STALENESS:` stamp described below (`platforms.tsv` declares
`stamps_staleness=no` for it) — that stamp answers "has anyone checked real-ROM *analysis*
regressions at this commit", which a `-noanalysis` loader pass answers not at all.

`nominate` is NES-only and refuses SNES rows rather than emitting garbage (it decodes iNES
headers). Select SNES rows from the `grm-9nxj.13` corpus survey's
`build/snes-rom-corpus/roms.tsv` instead, which carries name, size, sha256 and every parsed
header field — that is where the thirteen rows and their hashes came from.


Both `realrom-test.sh` and `build-and-test.sh check` print a `REALROM STALENESS:` line naming the
commit (or "absent") of the last real-ROM run *that actually verified rows*, and, as of grm-ughg,
a third line naming which sets that run resolved — including a run that ended `FAIL` on the
known-baseline rows below, since the point is "did anyone run this lately", not "did it pass";
only a run that matched no ROMs at all leaves the stamp untouched. A `core`-only run reports
that plainly ("sets: core... does NOT satisfy the full-tier requirement for analysis changes"),
and a stamp written before grm-ughg reads as "unknown (pre-grm-ughg stamp)" rather than guessing
its scope. A gate that never ran that tier, or ran only its floor, says so out loud instead of
reporting a quiet green. Do not treat a stale/absent/floor-only stamp as informational only — if
it names a commit behind changes you are about to commit that touch analysis behaviour, run
`check changed` before committing (for NES/6502 analysis that includes the required `nes` set).

**A run that did not cover its sets in full is stamped `PARTIAL`, with counts** — because naming
the sets is a *more specific* claim than the pre-grm-ughg stamp made, and would be a wronger one
if the run only touched some of their rows. Both causes count, and the second is the dangerous
one: `--only`/`--except` filtering is partial on purpose and the caller knows it, whereas a
**SKIPPED** row means the ROM was not found, which is usually a wrong dir list rather than a
missing image (see the `GRM_ROM_DIR` paragraph below). Counting only the deliberate cause would
have left a run where 6 of 33 rows ran and 27 ROMs went unfound stamping identically to a clean
full-tier pass. The stamp may under-claim; it must never over-claim. It stays a *whole-run*
signal, though — it cannot say WHICH rows are stale. For that, use the per-row mode (`grm-eawl`):

```bash
bash tools/banktest/realrom-test.sh coverage [SET ...] [--only|--except <ids>] [--no-build]
```

It is **read-only**: no imports, no ROM dirs needed, no state file, never fails a run (seconds, plus
the usual `stageExtensionForTests` preflight). For each selected row it computes `realrom_cache_key()`
and reports `ran` if `build/realrom-cache/<key>.dump` exists, else `--`. Decisions worth knowing:
(1) **it stages the build first, like `check`** (honouring `--no-build`/`GRM_SKIP_BUILD`), because
`EXT_ID` is in the key and must be the build a `check` would use right now — under `--no-build` it
reports against whatever is installed, and the banner names that identity; (2) **it uses the
manifest's pinned ROM sha256**, not a hash of the file: a cache entry only exists if the dump's own
sha matched that pin, so the two are equivalent and no ROM is found or hashed; a row whose ROM is
absent just reads `--`. **`ran` means imported and cached, NOT matched-its-golden** — a failing row
(`megaman`, `wizwarr`, or any drifting golden) also reads `ran`, deliberately, per grm-6kv. The key
also includes `REALROM_EXTRA_PRESCRIPT`, `GRM_THREAD_PIN` and the toolchain id, so run it with the
same environment as the `check` you are asking about. The cache is per worktree, so a fresh
worktree reads `--` everywhere.

`GRM_ROM_DIR` is set per machine (`.claude/settings.local.json`, gitignored) and holds **several
space-separated dirs**, because the curated manifest is split across more than one and the driver
indexes each at **depth 1 only**. A value with no `;` splits on any whitespace, with no
escaping. **A value containing `;` splits on `;` only** (surrounding whitespace trimmed), which is
how a dir whose own name has a space is written: `H:/emulators/nes/roms;H:/All NES Roms/USA`
(bead grm-3rel; `GRM_SNES_ROM_DIR` and the `snes-rom-corpus` tier read it the same way). On the
command line each argument is one dir regardless of its contents. Before grm-3rel that was false
even though this file claimed it: positional dirs were space-joined and re-split. The SKIP note
lists every dir it *tried*, flagging any that is not a directory. So:
**never conclude "this machine doesn't have the ROM" from a `SKIP`** — suspect the dir list first,
and look at the dirs the driver prints beside the skip count. `smb3` was blessed 2026-08-16 once a
hand pass established that its two remaining warnings are honest (`FUN_c542` really is a
bank-switch helper — `c5f5` is inside its body — so the output was right and the golden was two
lines stale). The long-standing "golden correct, output wrong; never bless it" rule was written
before `grm-67g` closed the `ca23`/`ca2e` half of that diff, and no longer applies.

**The install carries a LOCALLY PATCHED `decompile.exe`, and the real-ROM tier says which build
it ran on** (`grm-qp5x.3`). Stock Ghidra (GP-6936, upstream issue #9655, still present in 12.2)
rewrites every 6502 `JSR`'s return-address store into a join varnode and destroys bank-argument
recovery on `megaman` and `wizwarr`, whose goldens are blessed on the patched build. Stock 12.2
also caps a decompile at 4 bad-data flows (GP-6945), and switch analysis then abandons functions
that flow into unresolved bank windows (real code lost on tmnt/ff1/cv3/contra). No program or tool
option reaches that cap, so the local build sets `max_baddata` unlimited (`grm-6m24`). The rest of
the patch stack improves jump-table recovery and switch labels.

The installed build is **candidate 26** (`bbc3a590…`, `grm-w2sn`). What each
candidate adds is in `grm_decompiler_build_name` (`tools/banktest/lib/common.sh`), one patch script
per change is in `tools/decompiler/` (build with `build-candidate.sh`), and the source diffs are in
`build/decompiler-candidates/`. Do not install a build carrying unguarded `apply-hf5h31.py`: it
regresses w_ff3 `c21b02`. Earlier builds are kept beside the installed one as `decompile.exe.<suffix>`:
`stock-12.2`, `gp6936-nocap` (ff1834fc), `gipk25` (candidate 1), `hf5h9` (7), `hf5h4` (8),
`hf5h13` (9), `hf5h15` (10), `hf5h20` (14), `hf5h21` (17), `hf5h36` (19), `949h11` (22),
`hf5h39c` (23c), `hf5h40` (25).

Every runner prints `== decompiler: … ==` naming the build by sha256, and the `REALROM STALENESS`
stamp records it, so **a `megaman`/`wizwarr` failure whose banner says `stock` is the missing
patch, not a regression**. The candidate cache keys on the same hash, so a swap can never serve the
other build's dump. See `grm-qp5x`, and the **`realrom-current-fails`** bd
memory for the current, authoritative row list — that memory is the single place a row's status
lives, is revised as rows get fixed or reclassified, and supersedes any older summary including
this one. It holds current state only. **A bless is recorded in its commit, not in a file**
(grm-c8mv): paste the block `realrom-test.sh bless` prints (count movement per row plus one
`Realrom-Bless: <id>` trailer each) into the commit message and say why the row moved;
`git log -p -- tools/banktest/realrom/expected/<id>.dump` is that row's history.
`docs/realrom-bless-history.md` keeps only what no commit carries (flaps, held rows, owner
rulings about the tier) plus the frozen pre-grm-c8mv archive. (It replaced `realrom-expected-baseline-fails`, which was only half-authoritative: it
was never itself updated when a *later* memory superseded its `megaman` paragraph, so it named a
jitter signature that no longer applies while still calling itself current. Its durable method
content — invocation, manifest-set semantics, cache and A/B mechanics — now lives in
`realrom-howto`, which carries no row-status content and so cannot rot the same way.) To
decide whether some *other* movement is yours, use **`tools/banktest/ab-test.sh`** (grm-5jjs)
rather than the older hand-run stash/rebuild/diff dance: it puts each side in its own throwaway
`git worktree` (so each side gets its own isolated `build/ghidra-home` and "forgot to rebuild
between sides" is structurally impossible), enforces that the two sides actually differ before
trusting anything, and diffs the two sides' dumps directly. See `tools/banktest/ab-test.sh
--help` and the `realrom-ab-needs-rebuild`/`realrom-howto` memories, revised for it.
**Known caveat:** the script's own "sides differ" check is based on `ext_identity()`, which was
measured (2026-08-29) to differ across two builds of the *same* commit built in two different
worktree paths, even though the resulting dumps were byte-identical — almost certainly build
output (e.g. a Ghidra GDT archive) embedding something path/build-instance-specific. Treat an
`ext_identity()` mismatch as informative, not proof of a real source difference; the dump-vs-dump
diff `ab-test.sh` prints is the reliable signal regardless.

**Editing the decompiler's C++ (`$GRM_GHIDRA_SRC/.../src/decompile/cpp`) to rebuild that patched
binary? Enable the `clangd-lsp` plugin first** — it is off by default on purpose. `bd recall
cpp-decompiler-work-enable-clangd-lsp` has the switch, the `compile_flags.txt` contents (MinGW
target; they come from the Makefile's `ghidra_opt` target, NOT `buildNatives.gradle`), how to
re-derive them, and which clangd errors are real.

When none of the selected sets' platforms have a ROM-dir variable set (`GRM_ROM_DIR` for NES,
`GRM_SNES_ROM_DIR` for SNES) and no romdir is passed, `realrom-test.sh` refuses to run (nonzero
exit, loud stderr message naming the variable(s) it wanted) rather than silently doing nothing —
it never reports a clean gate for a tier that did not execute. A multi-platform run with only
*some* dirs set still executes; it SKIPs the platform it can't see rather than refusing.
