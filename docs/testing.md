# Testing strategy

**If you are an agent looking for JUnit: read this first.** For most of this project's
history there was **no JUnit and no `gradle test`**, and agents repeatedly burned time
hunting for scaffolding that did not exist. That has changed as of `grm-32f.1` (a JUnit unit
layer now exists), but the **end-to-end golden-image suite remains the acceptance
authority** — it is what gates commits and issue acceptance. Know both, and know which tier
a given test belongs in.

## The three tiers

| Tier | What | How it runs | Use it for |
|---|---|---|---|
| **1. Pure JUnit** | `@Test` on pure logic, no Ghidra runtime | `gradle test` (`src/test/java`) | Logic with no `Program`/`Instruction`: `BankState` algebra, `MapCompiler` descriptor parsing, bit math |
| **2. Program-fixture JUnit** | `AbstractGenericTest` + `ProgramBuilder` | `gradle test` (`src/test/java`) | Loader/analyzer/strategy logic that needs a real `Program`/`Instruction` but not the full import pipeline |
| **3. E2E golden image** | Real loaders + `analyzeHeadless` + behavior-dump diff | `tools/banktest/build-and-test.sh` (bash, out-of-process) | Acceptance: the real import + analysis pipeline end to end. **The gate.** |

Tiers 1–2 are **additive**, not a replacement for Tier 3: `gradle test` runs them directly,
and `build-and-test.sh` also runs them as part of the acceptance gate via the `unit` chunk
(pulled in by `unit` or `all`; see status below). Tier 3 is the authority and always runs. A
change is not accepted until Tier 3 is green.

The project **used** to carry a set of bespoke `main()`+`System.exit` verifiers
(`verifyBitAlgebra`, `verifyMapCompiler`, `verifyDescriptorComposition`, `verifyPetsciiMapper`,
`verifyCharsets`) wired as `JavaExec` tasks. As of `grm-32f.4` they are **all migrated to
JUnit** `@Test` classes under `src/test/java` (`BitAlgebraEquivalenceTest`, `MapCompilerTest`,
`DescriptorCompositionTest`, `PetsciiMapperTest`, `RetroCharsetProviderTest`) and run by the
`test` task, which gives per-assertion reporting instead of first-mismatch `System.exit`. Add
new pure checks as Tier-1 JUnit — do not reintroduce a bespoke `main()` verifier.

## How long the gates actually take

Measured 2026-08-31 on the 33-row real-ROM corpus (bead `grm-yfma`). Quote these rather than
guessing, and **re-measure before quoting them elsewhere** — they are one machine's numbers, and
while the rows are hash-pinned the hardware is not.

| Gate | Wall clock | Notes |
|---|---|---|
| `build-and-test.sh check` (all chunks) | ~5–6½ min | includes the `unit` JUnit suite |
| `realrom-test.sh check nes` (33 rows) | ~6–6½ min | four consecutive runs: 6m36s, 6m13s, 6m10s, 6m21s (measured under the pre-grm-ughg `--all` spelling, same 33 rows) |
| `realrom-test.sh check` / `check core` (5 rows) | ~46s | the always-run floor added by grm-ughg; not a substitute for `check nes` before a NES/6502 analysis commit, or for `check changed` on other CPUs |
| one real-ROM row | median **7s**, mean 10s, max 52s | from dump timestamps across one full run |

**Both gates are minutes, not hours.** This section exists because the opposite was written down
and believed: `AGENTS.md` said the real-ROM tier "is hours" (~50x high), resting on a `~1min+`
per-import figure repeated in four places that was approximately the *worst* row stated as typical.
Neither was ever measured.

That mattered in practice, which is why the correction is recorded rather than quietly applied. A
wrong cost estimate inside an instruction file changes what agents *do*: faced with an ambiguous
result whose decisive experiment was one more `--all` run, an agent priced that run at "multi-hour",
declined it, and substituted four cheap targeted probes — which all landed on the same side of what
turned out to be a coin flip and nearly caused a row to be misfiled. The run it declined would have
cost six minutes. **When a full run is the decisive experiment, run it.**

The corollary for the opt-in tiers: the real-ROM tier being ~6 minutes is why
`realrom-test.sh check nes` (what the removed `--all` flag meant; see "Set selection"
below) is a *required local step* before committing analysis-behaviour changes rather than a
ceremonial occasional check, and why the SPC700 vector tier (~15s) is routine verification rather
than a final gate. The `core` floor a bare `check` now runs (5 rows, ~46s) is cheap enough to
have no excuse not to run, but it is a floor *beneath* that requirement, not a replacement for it.

## Tier 3 — the E2E golden-image suite (the acceptance authority)

This is the load-bearing suite. It lives in `tools/banktest/` and works like this:

1. **Generators** (`tools/banktest/fixtures/mk*.py`, e.g. `mknesbanktest.py`, `mkbanktest.py`,
   `mkpetsciistringtest.py`) synthesize small test PRGs/ROMs with known, hand-designed
   banking/loader behavior.
2. **`build-and-test.sh check`** builds the extension (`gradle buildExtension`, which also
   runs the bespoke verifiers), stages it via `gradle stageExtensionForTests` into a
   **per-git-worktree isolated** Ghidra user-settings dir under `build/ghidra-home`
   (gitignored; never touches the shared `%APPDATA%/ghidra` install, so an open GUI or a
   parallel agent can't clobber it), then runs the fixtures. As of bead `grm-4t2d`,
   `run-banktest.sh` and `realrom-test.sh` stage the extension themselves too (build by
   default, with a `--no-build`/`GRM_SKIP_BUILD` opt-out) rather than requiring a prior
   `build-and-test.sh` run — see AGENTS.md's "The runners build by default" section.
3. Each fixture imports its ROM headless with the **real loader** (`analyzeHeadless -loader
   NesRomLoader` etc.), runs default auto-analysis, and executes `VerifyBankTest.java` as a
   post-script. Plain fixtures are **batched** (bead `grm-w9ev.5`): `run-banktest.sh` queues
   them and imports up to N per `analyzeHeadless` JVM (startup is ~70% of a fixture's cost),
   splitting the log per fixture on headless's `IMPORTING:` line (so each program's analysis
   output stays with it) and checking each slice for the `=== FIXTURE <name> ===` line
   `VerifyBankTest` prints first. Order is preserved: the queue flushes before any unbatched step
   and before anything that writes shared state, such as the overlay plant. Each flush prints
   `BATCH n=<k> flush=<reason>`; a batch that fails is re-run fixture by fixture (a `NOTE: batch
   N FALLBACK` line), so a crash still names its fixture. Size: `--batch-size N`, else
   `GRM_BATCH_SIZE`, else `GRM_BATCH_SIZE_DEFAULT` (30; measured against 10 back to back, see its comment);
   `1` or `GRM_BATCH=0` means unbatched (for A/B and debugging); `0`/non-integer is an error.
   The banner shows `== batching: size N (default|env|--batch-size) ==` or `off`.
   Every headless run, batched or single, has a **timeout**: `GRM_HEADLESS_TIMEOUT_BASE` (120s)
   plus `GRM_HEADLESS_TIMEOUT_PER_PROGRAM` (10s) per program, or a flat `GRM_HEADLESS_TIMEOUT=S`
   (`0` = off). A timed-out batch falls back to single runs, and a timed-out single run FAILs that
   fixture and the gate continues. The kill goes through `tools/banktest/lib/kill-headless.ps1`,
   which matches only `java.exe`/`cmd.exe` whose command line contains that run's own project dir
   and kills them by PID. **Never use `taskkill /T` for this**: it walks stale parent PIDs and can
   reach unrelated processes (it is suspected of having killed an agent session).
   `GRM_HEADLESS_KILL_DRYRUN=1` prints what would be killed and kills nothing.
4. **`VerifyBankTest.java`** asserts per-fixture `CRITERION` checks and emits a normalized
   behavior **dump** (blocks, overlay references, switch comments, bookmarks) that is diffed
   against the committed golden in `tools/banktest/expected/<name>.dump` — one golden per
   fixture; new fixtures land often enough that a count here would drift, so count them
   directly: `ls tools/banktest/expected/*.dump | wc -l`.

Run the full gate before every commit and for issue acceptance:

```bash
bash tools/banktest/build-and-test.sh check
```

### Bless discipline (important)

`bless` regenerates selected golden dumps:

```bash
bash tools/banktest/build-and-test.sh bless c64-banking
```

**A diff in `expected/*.dump` is a behavior change that needs review — never an
auto-accept.** Read the diff first and confirm the new behavior is intended; only then
bless, and only the specific chunk you reviewed. Blessing to make a red suite green without
understanding the diff defeats the entire suite.

For a real-ROM dump diff, run `python -I tools/banktest/py/dumpdiff.py <row-id> <candidate.dump>` first
(or `--commit REV <row-id>` on a past bless): it separates count movement and sample-window cap
slide (`sample.*` lines that fell off or came in at the cap boundary, proved from the dump's
`.truncated N of M` marker) from the real content changes, and prints those in full with a verdict
(`grm-2a2a.12`).

> **`bless` fails closed on criteria failures (`grm-aqi`).** A fixture whose `SUITE PASS`
> criteria failed is **refused**: its golden is left byte-identical, the row is named in a
> `REFUSED to bless` summary line, and the suite exits nonzero. The other rows in the same
> run still bless normally. Both routes — a fresh import and a reused cached candidate —
> take the same code path (`bless_candidate`), so they cannot decide differently.
>
> The reasoning is worth knowing, because it is *not* "failures are bad". `bless` exists to
> accept **dump movement**, a judgment you form while reading the diff. A criteria failure is
> a different claim — the fixture's own asserted invariants are violated — and one you
> probably never evaluated when you typed `bless`. It also leaves **no trace in the
> artifact**: the golden holds only the `BANKDUMP` section, never the `SUITE` verdict, so a
> blessed-over-a-failure oracle is indistinguishable from a good one afterwards and `git
> diff` cannot reveal it. The pre-`grm-aqi` mitigations (prints FAIL, exits nonzero) all
> lived in terminal scrollback.
>
> Override with `--force-criteria`, which blesses anyway and reports every row it forced.
> The legitimate use is a criterion that has gone *stale* because you deliberately changed
> what it asserts, and you intend to fix the criterion separately:
>
> ```bash
> bash tools/banktest/build-and-test.sh bless --force-criteria nes-banking
> ```
>
> Structural failures (headless exited nonzero, no `BANKDUMP` section) have always refused
> and still do — `--force-criteria` does not reach them, since there is no trustworthy dump
> to bless. Golden writes are atomic (temp + rename), so an interrupted bless leaves the old
> oracle intact rather than a truncated one.

> **Candidate cache (`grm-lne`).** A `check` run stashes each freshly imported dump in a
> content-addressed cache under `build/` (gitignored), and a following `bless` reuses it
> instead of re-running the `analyzeHeadless` import — so the normal
> review-then-bless loop imports once, not twice (biggest win on the real-ROM tier, where a
> full 33-row run is ~6 min; see "How long the gates actually take" below).
> The cache key folds in the fixture bytes, loader + options, the dump script, a
> **content** fingerprint of the installed extension jar (CRC-based, not an mtime, since
> gradle rewrites the dist zip every build), and -- since `grm-kt44` -- a fingerprint of the
> **Ghidra toolchain** that runs the analysis (sha256 of the install's `decompile`/`sleigh`
> binaries plus its release identity, resolved from `GHIDRA_HEADLESS`). That last term closes
> the case where every repo-side input is identical and only the install differs, which is
> exactly a native A/B: before it, five arms differing only in `decompile.exe` shared one key,
> and the cache served one arm's dump for another. Both runners now print
> `== ghidra toolchain: <id> ==`; on such an A/B that line must differ between the two sides
> while the extension identity must not. Any keyed input changing forces a fresh import, so
> a stale candidate is never blessed; `bless` still prints the `expected/*.dump` diff before
> accepting. It is a pure speedup with no workflow change — clear it any time with
> `rm -rf build/banktest-cache build/realrom-cache`.

### Chunks (partitioning — `grm-32f.2`)

A row fails when a script or an analyzer throws during its import, even if its golden still matches
(`grm_script_errors` in `tools/banktest/lib/common.sh`; beads `grm-h649`, `grm-6uhk`). Ghidra logs such an
exception and goes on. `realrom-test.sh` does the same.

For the dev loop, run only the chunk(s) relevant to your change; the **full suite still gates
final acceptance and commits**. `build-and-test.sh --list-chunks` prints the current set:

| Chunk | Covers |
|---|---|
| `c64-banking` | C64 `banktest`–`banktest4` fixtures |
| `c64-loader` | C64 PRG placement/wrapping, ROM loading, symbol toggles |
| `c64-recovery` | C64 emulation and decrypt/recovery fixtures |
| `basic-petscii` | C64 BASIC headless fixture |
| `basic-dialects` | PET BASIC 4 / C128 BASIC 7 token dialects + C64 BASIC 2 regression |
| `apple-fs` | Apple DOS 3.3 file system (`mkdos33test.py`): a synthetic one-member image in each sector order (DOS, ProDOS), drilled into with `-recursive` and imported by the stock `BinaryLoader` so the file system is tested alone; `VerifyAppleCriteria` checks the member name `NAME#062000` and its header-stripped bytes. ProDOS (`mkprodostest.py`, grm-1.10.6): a 140K DOS-order floppy with a SYS file in a subdirectory, an 800K `.2mg` and an 800K `.po` with a BIN each, imported by `AppleProgramLoader` (rows `PRODOSDSKTEST`, `PRODOS2MGTEST`, `PRODOSPOTEST`) |
| `apple-loader` | `AppleProgramLoader` (`mkappletest.py`, `VerifyAppleCriteria.checkAppleProgram`/`checkAppleRom`): a ProDOS BIN `#060900` (its golden also dumps every IIe block, the `$C0xx` labels and the six empty ROM slots), a SYS `#FF0000` (loads and starts at `$2000`), a BAS `#FC0801` (label only), an AppleSingle `.as` imported with `-processor 6502:LE:16:65c02` (enhanced IIe), a raw `.bin` with `-loader-loadAddress 6000 -loader-machine iic`, a DOS 3.3 B member pulled out of a `.dsk` with `-recursive`, a synthetic 16 KiB IIe ROM (`-loader-romRom`) filling all six `targets:` blocks, and two refused inputs (a `#04` TXT and plain text, which `run_reject` expects to fail for want of a load address). The JUnit side (`AppleProgramLoaderTest`) covers name and AppleSingle parsing and the claim rules without an import |
| `atari-loader` | `AtariProgramLoader` (`mkataritest.py`, `VerifyAtariCriteria`, grm-1.11.3): `ataridltest`, a display list with screen addresses, an interrupt bit and a jump, beside zeros that are not a list (grm-1.11.12), and each form of Atari text beside graphics that read as letters (grm-1.11.10); `ataribasic.bas`, a SAVEd BASIC program that calls machine code in each way `USR` allows (grm-1.11.9); `ataricartcopy.car`, a cartridge that runs from RAM it filled (grm-1.11.25); `atariciotest`, OS input/output calls, three of which must stay without a comment (grm-1.11.8); `atarixextest`, an INIT routine that a later segment overwrites (kept in overlay `SEG1`, with its call resolved inside it), a segment under the OS ROM, a segment that writes a hardware register, and a RUN address; `atarixetest`, an INIT that stores `$E3` in `$D301`, which picks the 130XE and flags the `$4000` segment after it; a truncated file, refused; and (grm-1.11.6) `ataribanktest` and `atarixebanktest`, `$D301` bank tracking on the 800XL (OS off and on by `DEC` and `INC`, code under the OS, BASIC, self-test) and on the 130XE (extended banks, a `DEC` inside a called routine); and (grm-1.11.4) `ATRTEST`, the `atarixextest` program pulled out of a double-density `.atr` with `-recursive` (disk layouts and damaged disks: `AtariDosImageTest`; protected `.atx` disks: `AtxImageTest`); and (grm-1.11.5) `BOOTSECTORS`, the boot sectors of a disk with no file system (`AtariBootSectorsTest`), and in the same row (grm-1.11.21) `BOOTSTAGE.xex`, the program two loader stages later (`AtariBootRunTest`); and (grm-1.11.15) `atariboot1` and `atariboot2`, the same disk booted by `AtariDiskBootLoader` to its first and second stage (`AtariDiskBootLoaderTest`); and (grm-1.11.16) `ataritape`, a cassette whose boot record reads the program through `C:` (`AtariTapeTest`; a boot with an OS ROM, grm-1.11.31: `AtariOsRomTest`, on a made-up ROM, and the real-ROM set `atari8-boot`); and (grm-1.11.11) `ataricart8` and `ataricart16`, a raw 8K and a `.car` 16K cartridge, and (grm-1.11.22) `ataricart128`, a 128K `.car` whose banks follow stores to `$D500-$D5FF`, with an unmapped type refused (`AtariCartridgeTest`); and (grm-1.11.24) `atariirqtest`, interrupt handlers from `SETVBV` and a stored vector (`AtariInterruptAnalyzerTest`). The JUnit side (`AtariProgramLoaderTest`) covers parsing, the load plan, the machine evidence and the claim rules |
| `ti-loader` | `TiCartridgeLoader` (`mkticarttest.py`, `VerifyTiCriteria`, grm-1.12.5): `ticart8`, a header with two programs, one at an odd address, an interrupt routine and a power-up word that must be ignored; `titable`, a ROM with an entry table and no header, whose second page and GROM are found beside it; `tipack`, the same cartridge as a `.rpk`; `tiinline` (grm-1.12.23), argument words after `BL` and `BLWP` (`TmsInlineWordsTest`); `tiwork` (grm-1.12.11), two workspaces, a `BLWP` routine that uses its caller's registers, and a jump table (`TmsWorkspaceAnalyzerTest`, `TmsCallerRegistersTest`); `tiports` (grm-1.12.13), each port and the CRU with constant values, which get a comment, and with others, which do not (`TmsPortsTest`); `tihelper` (grm-1.12.24), the same through helper routines, where the comment is on the call; `tihook` (grm-1.12.15), the interrupt hook with a constant, a computed value and 0; `tigrom` (grm-1.12.7), a GROM of two chips loaded by `TiGromLoader`, with GPL calls, `MOVE`, `CASE`, `FMT` and `XML`; `tipage16` (grm-1.12.10), code that switches its own page and goes on in the other one, and a routine that both pages have; `tipage12`, the Extended BASIC layout, where calls from the fixed 4K go to the page that was selected; `tijump` (grm-1.12.37), a jump through a table (`TmsJumpTableTest`); `tibasic`, `tixbasic`, `tixhidden` and `tixload` (grm-1.12.17, grm-1.12.39, grm-1.12.41), a BASIC program in each file form, with `CALL LINK` to machine code, with code that it copies to low RAM, and with an object file beside it (`TiBasicProgramTest`); `tifar` (grm-1.12.33), calls through far-call routines that take an address or a number in a table (`TiFarCallTest`); `ticode` (grm-1.12.29), a cartridge whose GROM copies machine code to the scratchpad and to >A000 and starts it; `tiimage1` (grm-1.12.8), a program split over two TIFILES files, loaded by `TiProgramLoader`; `TIDISK1` (grm-1.12.9), the same program on a disk image, the first file in two pieces, whose second file is also imported on its own (`TiDiskImageTest`); `tiobject`, object code with relocation and `REF`s; and three refused files: a program list outside the ROM, a wrong size and a cut TIFILES file. JUnit: `TiCartridgeLoaderTest`, `TiPagesTest`, `TiProgramLoaderTest`, `TmsInlineWordsAnalyzerTest`, `AddressLatchBankSwitchStrategyTest`, `GplLanguageTest`, `GplDecodeCasesTest` (cases from `tools/recon/ti99/gpl_cases.py`, which also compares them with xdt99, grm-1.12.28; rerun it with `--xdt99` after changing `gpl.slaspec`) |
| `pet-loader` | PET 4032 descriptor, PRG placement, IO types, fixed ROM slots |
| `snes-loader` | SNES cartridge loader: header detection (plain and copier-headered twins of the same image), static LoROM layout, byte-mapped mirrors, IO typing, reset entry point; also the `.spc` snapshot loader (`SpcSnapshotLoader`, `mkspctest.py`: three synthetic snapshots covering the DSP register block, `$F0-$FF` names, the `$FFC0` window with the IPL off/on, the header-PC entry and the `-loader-entry` override) |
| `c128-loader` | C128 native BASIC PRG placement, fixed ROM slots, MMU IO |
| `nes-banking` | NES banking and MMC fixtures |
| `petscii-strings` | `PetsciiStringAnalyzer` C64 PRG fixture |
| `nes-text` | NES `.tbl` text-table loader option (`-loader-tblFile`) + `TblStringAnalyzer` (`nestbltest`; PRE comments + bookmarks; the parser itself is JUnit `TblTableTest`) |
| `descriptors` | per-game descriptor tier, headless: `descoverlaytest` plants an overlay YAML under the relocated settings dir (`<settings>/retro-machines/games/`, removed after) and asserts it wins at import via `Application.getUserSettingsFiles` + `NesRomLoader` (a malformed sibling must be skipped with a logged error); `descoverlayctltest` imports the same bytes with nothing planted (negative control and leak check); `descannotationtest` re-runs `DescriptorAnnotationAnalyzer` one-shot after `AssertDescriptorReanalysis.java` deletes/replaces labels (restored; `USER_DEFINED` untouched; a declined symbol set stays declined). `descexporttest` + `descreimporttest` (grm-hb6.17) are the export round trip: `SeedExportAnnotations.java` adds `USER_DEFINED` labels/EOL comments (and an analyzer-source label that must not travel) to an import, the shipped `ghidra_scripts/ExportGameDescriptor.java` (headless `key:value` path, `GameDescriptorExporter.defaultRequest`) writes the YAML, which is planted as an overlay for a re-import of the same bytes; `AssertExportedAnnotations.java` checks the labels/comments came back as `IMPORTED` (incl. a bank-qualified one) and the analyzer label did not. The export row runs with `GRM_NO_CACHE` (it produces a file, so a cached candidate must never stand in for it); the re-import row's cache key hashes the exported YAML. `descbankhinttest` (UxROM) and `descbankhintmmc3test` (MMC3) (grm-hb6.23, grm-hb6.22) import with their own overlay planted, carrying `switch_sites` `bank:` value hints: a RAM-fed store the hint fills, a hint that contradicts the recovered bank and WINS with a `Game descriptor bank hint` warning, a bank the window cannot hold (not applied, warns), and an MMC3 `$8001` write after select 6 hinted for R6 alone. Each is checked through its `(game descriptor hint)` comment suffix and the retarget the hinted bank drives. `c64hintentrytest` / `HINTD64` / `c64hintentryctltest` (grm-hb6.30) import the same C64 PRG with a C64 game overlay planted (loose, and as a `.d64` member: identity is the member content sha256) and with nothing planted; hinted `entries:` (game-level overridden by member-level) become labels/entry points/functions, a `kind: label` entry stays label-only, the control has none. Curated shadowing is not covered: curated descriptors are keyed on real-ROM hashes, so no synthetic image can match one |
| `unit` | the JUnit `gradle test` suite (all `src/test/java`; no extension build/install needed alone) |
| `spc700-vectors` | exhaustive SPC700 p-code vector regression, 1000 cases/opcode (256,000 total) vs. the `unit` chunk's 32/opcode sample (`gradle spc700VectorTest`); needs `GRM_SPC700_VECTORS`, refuses loudly otherwise; opt-in, **not** included by `all` (see below), but routine (not just ceremonial) whenever the env var is configured — same standing as the real-ROM tier — and worth an explicit run after any SPC700 `.sinc` change, since the sample chunk can and does miss narrow edge cases (page-boundary wraps and the like) that the full suite catches |
| `spc700-dis-corpus` | SPC700 *disassembly text* differential against nine hand-annotated `.dis` listings of real drivers (`gradle spc700DisCorpusTest`); needs `GRM_SPC700_DIS_CORPUS`, Assume-skips otherwise; opt-in, **not** included by `all`. A reporting tier, not a gate — the listings are leads, not an oracle. See its own section below |
| `spc-ipl-corpus` | static scan of the corpus ROMs for "SPC700 IPL format" upload streams (`gradle spcIplCorpusTest`); needs `GRM_SPC700_DIS_CORPUS`, Assume-skips otherwise; opt-in, **not** included by `all`. A reporting tier with a few ground-truth assertions (F-Zero, FF2, Lemmings). See its own section below |
| `w65816-vectors` | exhaustive W65816 p-code vector regression, 10,000 cases/opcode/mode (5,120,000 total, both native and emulation mode) vs. the `unit` chunk's sample of 8 cases per opcode and mode (`gradle w65816VectorTest`); needs `GRM_W65816_VECTORS`, refuses loudly otherwise; opt-in, **not** included by `all`. See its own section below — in particular, the known-unverified `p` bits and the cases excluded from the ratios |
| `snes-rom-corpus` | `SnesRomHeader.parse` survey over a large local SNES cartridge collection (`gradle snesRomCorpusTest`); needs `GRM_SNES_ROM_DIR`, Assume-skips otherwise; opt-in, **not** included by `all`. A reporting tier, not a gate — the distribution it measures is per-machine and must never be pinned. See its own section below |
| `6502-vectors` | exhaustive NMOS 6502 p-code vector regression, 10,000 cases/opcode (2,560,000 total) vs. the `unit` chunk's 32/opcode sample (`gradle mos6502VectorTest`); needs `GRM_6502_VECTORS`, refuses loudly otherwise; opt-in, **not** included by `all`. See its own section below |
| `65c02-vectors` | exhaustive 65C02 p-code vector regression for `6502:LE:16:65c02`, 10,000 cases/opcode (2,560,000 total) against the `synertek65c02/` set of the same clone (`gradle mos65c02VectorTest`); needs `GRM_6502_VECTORS`, refuses loudly otherwise; opt-in, **not** included by `all`. See the 65C02 section below |
| `tms9900-vectors` | exhaustive TMS9900 p-code vector regression, 1500 cases for each of 67 instructions vs. the `unit` chunk's 32 (`gradle tms9900VectorTest`); needs a set made with MAME by `tools/vectors/ti9900-vectors.py`, refuses loudly otherwise; opt-in, **not** included by `all`. See its own section below |
| `all` | every chunk (the default when no chunk is given) — **except** `spc700-vectors`, `spc700-dis-corpus`, `spc-ipl-corpus`, `snes-rom-corpus`, `w65816-vectors`, `6502-vectors`, `65c02-vectors`, and `tms9900-vectors`, which must be named explicitly |

**The C64 boot run (`C64BootRunTest`, bead `grm-5c93.4`) and its loader (`C64DiskBootLoaderTest`,
`grm-5c93.5`) need real ROMs.** They run in the `unit` chunk, but their
runs skip unless `GRM_C64_KERNAL` and `GRM_C64_BASIC` name an 8K KERNAL and BASIC image (VICE ships both). The
real-disk cases also look in `GRM_C64_ROM_DIR`. A skip is not a pass: set both after changing `C64BootRun`,
`C64SerialDrive`, `Cbm1541Dos` or `Nmos6502`, and run `realrom-test.sh check c64-boot` too.

**The shipped `ghidra_scripts/` front-ends are regression-tested inside these chunks, and nowhere
else.** The GUI plugins are untestable here (see below), so a headless fixture that drives the
script as a `-preScript`/`-postScript` is the only coverage either one has — which also means the
chunk holding it is not the one you would guess from the script's subject:

| Script | Fixture | Chunk | Driven as |
|---|---|---|---|
| `RunFromElsewhereTransfer.java` | `rfemanual` | `c64-recovery` | `-preScript` (before auto-analysis, so the manual carve precedes `CopyLoopAnalyzer`'s) |
| `FixSkipInstructions.java` | `nesskiptest` | `nes-banking` | `-postScript` (the offcut conflict it repairs does not exist until after disassembly) |
| `tools/banktest/verify/AssertBankOrderIndependence.java` | `nesskiptest` | `nes-banking` | second `-postScript`, run POST-verify (after `VerifyBankTest.java`'s dump) so it perturbs the program only once the golden-compared artifact is already taken (bead grm-q39f) |
| `tools/banktest/setup/SetAnalyzerEnabled.java` | `nesbanktest` (via `run_census`) | `nes-banking` | `-preScript`, forces "NES Bank State" off before auto-analysis on the census's "off" leg (bead grm-8uaz) |
| `tools/banktest/census/BaseSpaceCensus.java` | `nesbanktest` (via `run_census`) | `nes-banking` | `-postScript`, on BOTH of `run_census`'s imports, counting base-space instructions/functions and reporting the analyzer's current on/off state |

Each also asserts on the script's own verdict line by grepping the headless log, because that line
falls outside the `BANKDUMP` markers and so is invisible to `VerifyBankTest`.
`AssertBankOrderIndependence.java` is the one exception to the "shipped `ghidra_scripts/`" framing
above: it lives in `tools/banktest/` alongside `VerifyBankTest.java`, not in `ghidra_scripts/`,
because it is a test-only assertion over `BankCommentProvenance`'s order-independence property
rather than a user-facing front-end — but it is wired into `nesskiptest` the same way, via
`run_one`'s new post-verify argument slot, and is listed here for the same reason.
`SetAnalyzerEnabled.java` and `BaseSpaceCensus.java` are the same kind of test-only pair, living
in `tools/banktest/` for the same reason.

### The ANALYZER-OFF CENSUS (`run_census`, bead grm-8uaz) — a property, not a golden

`run_census` (in `run-banktest.sh`, wired into `nes-banking` as `run_census nesbanktest ...`)
imports the SAME image TWICE — once with "NES Bank State" left at its default (on), once with it
forced off via `SetAnalyzerEnabled.java` as a `-preScript` — running `BaseSpaceCensus.java` as a
`-postScript` on both, and asserts an inequality: enabling our analyzer must never REDUCE how
much *base-space* code Ghidra's own pipeline disassembled (instructions and functions counted
outside any overlay space). This is not hypothetical — `grm-nems` measured `tmnt` reaching 3426
base-space instructions / 117 functions with the analyzer disabled and only 2006 / 67 with it
enabled, on a cold cache, and nothing anywhere asserted that regression before this fixture
existed.

**There is deliberately no golden file and no `bless` for this fixture.** Every other golden in
this suite pins a recorded BEHAVIOR that should stay byte-identical until someone deliberately
reviews and accepts a diff. This fixture's property is the opposite shape: a pure inequality
(`instrs_on >= instrs_off`, `functions_on >= functions_off`) that must hold on every run, not a
value to capture once and diff against forever. A golden here would invite exactly the failure
mode `grm-nems` fell into — a stale, blessed pair of numbers nobody is checking the *relationship*
between — so `run_census` runs its own two imports and its own assertion unconditionally, in both
`check` and `bless` mode, outside `run_one`'s cache/candidate machinery entirely.

The fixture also guards against its own vacuity: it fails loudly, distinctly from a property
violation, if the two runs' `CENSUS analyzer` lines do not actually show `true` on the "on" leg
and `false` on the "off" leg — without that check, a typo'd analyzer name would silently compare
analyzer-on against analyzer-on and report a permanently green result that proves nothing.

```bash
bash tools/banktest/build-and-test.sh check nes-banking c64-banking   # dev loop subset
```

There is deliberately **no `quick` alias and no cache-backed mode**: headless projects are
created fresh (a correct cache would need explicit invalidation rules). Use targeted chunks
instead. See the project `CLAUDE.md` "Build & Test" section for the parallelization rules
(one agent per git worktree; the shared Ghidra install is read-only to the loop).

## Tiers 1–2 — the JUnit unit layer (`grm-32f.1`)

`gradle test` runs a standard JUnit4 suite under `src/test/java`, using **Ghidra's own
shipped test scaffolding** — no GhidraDev/Eclipse tooling required. It runs headless against
the binary install. Reference tests from the spike:

- `src/test/java/retromachines/banking/BankStateTest.java` — Tier 1, pure logic, zero Ghidra imports.
- `src/test/java/gdtbuilder/MapCompilerTest.java` — Tier 1, `MapCompiler` via
  `TemporaryFolder` + `assertThrows` (the migrated `verifyMapCompiler`); its sibling
  `DescriptorCompositionTest`, plus `BitAlgebraEquivalenceTest`, `PetsciiMapperTest`, and
  `RetroCharsetProviderTest`, are the other migrated verifiers (`grm-32f.4`).
- `src/test/java/retromachines/banking/strategy/BankStrategyProgramTest.java` — Tier 2, `AbstractGenericTest`
  + `ProgramBuilder`, exercising the real `RegisterWriteBankSwitchStrategy` →
  `StoredValueScanner` path against a built `LDA #imm ; STA $01` fixture.

```bash
gradle test
```

(With `ghidraInstallRoot` set in `~/.gradle/gradle.properties` per the README's "Building"
section, the install dir resolves from `ghidraTargetVersion` — no env var or `-P` needed.)

### Constraints (do not rediscover these the hard way)

- **Use a shipped language: `new ProgramBuilder("Test", "6502:LE:16:default")`. Do NOT use
  `ToyProgramBuilder`** — its `Toy:*:builder` language is source-only and absent from the
  binary install (`LanguageNotFoundException`).
- **JUnit 4** (not 5): `import org.junit.*`; the Gradle task uses `useJUnit()`, not
  `useJUnitPlatform()` (wrapper: Gradle 9.7.1, since grm-arkj; Java 21 or 25).
- The `test` source set gets its own classpath in `build.gradle` (mirrors the `gdtBuilder`
  pattern): `testImplementation` = Ghidra `fileTree` (carries `AbstractGenericTest`,
  `ProgramBuilder`, and gson) + `sourceSets.main.output` + `sourceSets.gdtBuilder.output` +
  `org.yaml:snakeyaml` (Ghidra ships none; `MapCompiler` needs it) + `junit` + `hamcrest`.
- Tier-2 tests bootstrap Ghidra's `Application` (~1.5 s/class); Tier-1 pure tests are ~instant.
- Extend `AbstractGenericTest` (headless). Avoid `AbstractGuiTest`/`TestEnv` (headed) and
  `TestResources`-backed helpers (`getTestDataDir()`) — that module isn't in the install.

### Status

The `test` suite **is run by `build-and-test.sh`** (it replaced the retired `verify*`
`JavaExec` tasks in `grm-32f.4`). As of `grm-32f.5` it has its **own chunk, `unit`**: run
`build-and-test.sh check unit` to run just `gradle test` (no extension build/install), and the
full `all` gate runs it alongside every headless fixture. Headless chunks (`basic-petscii`,
`nes-banking`, …) run **only** their fixtures — they no longer drag in the JUnit suite — so a
targeted dev loop stays fast. `test` itself is still monolithic (the whole `src/test/java`
suite runs whenever `unit`/`all` is selected); the suite is small and fast (~seconds; one
`AbstractGenericTest` class bootstraps `Application`), so finer per-`--tests` scoping was
deliberately skipped. It stays **out of `buildExtension`'s `dependsOn`** — `buildExtension` is
packaging-only and the gate invokes `test` explicitly. Tier 3 remains the acceptance
authority; the JUnit suite is an additional gate, not a replacement.

### P-code semantic vector harness (`grm-c9d.2`)

`src/test/java/retromachines/vectors/` is a language-agnostic harness that steps Ghidra's
interpreted `PcodeEmulator` one instruction at a time and compares the resulting
register/memory state against a SingleStepTests-shaped JSON vector (`VectorCase`/
`VectorParser`/`VectorRunner`). Its first consumer is SPC700 (vendored in `grm-c9d.1`); `grm-o9k`
reuses it against the 65x02 suites for the ADC/RRA flag bug.

Because it is meant to report — not hide — failures against a spec known to be broken while it
is being fixed, it does not use plain JUnit assertions for the SPC700 opcode-by-opcode result:
it compares against a committed per-opcode baseline (`OpcodeBaseline`,
`src/test/resources/spc700-vector-baseline.txt`), this project's bless idiom applied to a defect
list instead of a golden dump. A baseline `FAIL` row is not a test failure; only a *regression*
(an opcode moving `PASS` → `FAIL`) or the harness measuring fewer opcodes / zero failures than
the baseline expects is. See `OpcodeBaseline`'s class doc for the exact rules, and its own
header comment for how to regenerate it.

Two SPC700 test classes split by cost and gating, each with its own committed baseline (the
per-opcode PASS/FAIL ratios differ at different case counts, so the two files cannot share one —
see `Spc700VectorExhaustiveTest`'s class doc):

- `Spc700VectorSampleTest` (the `unit` chunk) runs the vendored 8192-case sample
  (`src/test/resources/spc700-vectors/`, 32 cases/opcode; provenance in that directory's
  `MANIFEST.txt` and in `NOTICE`) against `spc700-vector-baseline.txt`. Regenerate with
  `gradle test -Dgrm.spc700.regenerateBaseline=true --tests '*Spc700VectorSampleTest'`.
- `Spc700VectorExhaustiveTest` (its own `spc700-vectors` chunk, **not** included by `all`) runs
  the full upstream suite — 1000 cases/opcode, 256,000 cases total (measured directly across all
  256 upstream files) — against a full clone named by `GRM_SPC700_VECTORS`, comparing against
  `spc700-vector-baseline-exhaustive.txt`. Refuses loudly (fails, does not skip) when that
  variable is unset, mirroring `tools/banktest/realrom-test.sh`'s "never report a clean gate for
  a tier that did not execute" rule. Regenerate the clone with `git clone --depth 1
  https://github.com/SingleStepTests/spc700 <dir>`; regenerate the vendored sample with
  `python3 tools/vectors/sample-vectors.py --cpu spc700 --source <dir>`; regenerate this baseline with
  `gradle spc700VectorTest -Dgrm.spc700.regenerateExhaustiveBaseline=true` (a *different* `-D`
  property from the sample test's, forwarded to this task's own forked worker in `build.gradle` —
  Gradle does not forward `-D` properties across Test tasks automatically, only within one task's
  own config block, so each baseline-regeneration switch needs its own explicit forwarding line).

  **Routine, not ceremonial** (grm-c9d.3 increment 6): now that a full vector clone is cheap to
  keep around locally and the run itself takes on the order of 15 seconds (measured at ~58
  µs/case), reach for this tier as part of routine local verification whenever
  `GRM_SPC700_VECTORS` is configured — the same standing as the real-ROM tier
  (`tools/banktest/realrom-test.sh`), not only as a final check before closing out a body of work.
  It stays out of `all` for the same reason the real-ROM tier does: it needs a large, user-supplied
  clone this repo cannot ship, so it cannot be a hard CI gate. The sample tier's 32 cases/opcode
  (3.2% of the full suite) is what runs by default and in CI; it is fast but can and does miss
  narrow edge cases the full suite catches — e.g. `dp=0xFF` page-wrap behavior occurs in only 11
  of `BA`'s 1000 upstream cases, so a 32-case sample has under a 1-in-3 chance of ever exercising
  it. When in doubt whether a change is fully correct rather than merely sample-clean, run this
  tier.

Both SPC700 test classes Assume-skip (green, not red) rather than fail while the SPC700
language itself is unavailable in a given worktree — see their class docs. `VectorHarness6502Test`
(also `unit`) proves the harness mechanics — including that it actually detects a corrupted
expectation — against Ghidra's stock `6502:LE:16:default`, with no dependency on SPC700 at all.

### W65816 vector harness (`grm-9nxj.3`)

`W65816VectorHarnessSupport`/`W65816VectorSampleTest`/`W65816VectorExhaustiveTest` are the
65816 analogue of the SPC700 classes just above, against
`https://github.com/SingleStepTests/65816` (256 opcodes x native/emulation mode, 10,000
cases/opcode/mode, 5,120,000 cases total). Reusing the same generic `VectorRunner` for a
context-sensitive, bank-addressed CPU needed two additions to `VectorRunner` itself (bead
grm-wrmf's `withContextProvider`, and grm-9nxj.3's sibling `withCounterAddressProvider`) plus
per-case adaptation in `W65816VectorHarnessSupport` — see that class's Javadoc for the full
reasoning; the essentials:

- **Context is per-case, not static.** `658xx.sinc` decodes on `ctx_MF`/`ctx_XF`/`ctx_EF`, not
  program registers, and the corpus carries the case's mode in `p`'s bits 5/4 plus a separate
  `e` scalar. `W65816VectorHarnessSupport` derives the decode context from those per case. In
  emulation mode (`e=1`) it FORCES `ctx_MF=ctx_XF=1` rather than trusting `p`'s bits 5/4 — real
  hardware cannot be in emulation mode with a 16-bit accumulator or index registers, so this
  only guards against ever asking the decoder for a combination no genuine 65816 state produces.
- **The program counter is banked.** Confirmed directly against the real corpus: a case's `ram`
  entries are keyed at the full 24-bit address `(pbr<<16)|pc`, not at `pc` alone. Feeding
  `pc` alone to the decoder (as `VectorRunner` always did before this bead) would fetch from
  bank 0 every time regardless of `pbr` — wrong for nearly every case, since the corpus
  randomizes `pbr`. `withCounterAddressProvider` fixes this.
- **`p` cannot be compared wholesale.** The language models N/V/D/I/Z/C as separate registers
  (`NF VF DF IF ZF CF`) with no packed status register at all — like SPC700 since grm-c9d.10 (its `PSW`
  is only the packed push/pop form), and its harness splits `psw` the same way.
  `W65816VectorHarnessSupport` splits each case's `p` into synthetic
  `p_n/p_v/p_d/p_i/p_z/p_c` fields that map onto those real registers before handing the case to
  `VectorRunner`. **Bits 5 (M) and 4 (X in native mode / B in emulation mode) are NEVER
  compared** — M has no program register in this language at all (only a context field, which
  the interpreted `PcodeEmulator` has no post-step read-back for), and bit 4's meaning is
  mode-dependent in a way a single static field mapping cannot switch per case. This is a
  permanent, documented gap (see the class's Javadoc), not an oversight — an unverified bit that
  looks verified would be worse than stating the gap.
- **Register mapping**, verified against `658xx.sinc`'s `define register` lines rather than
  assumed: `pc->PC`, `s->SP`, `a->C` (the corpus's accumulator field is the full 16-bit
  register — `A`/`B` are only its 8-bit halves), `x->X`, `y->Y`, `dbr->DBR`, `d->DP`, `pbr->PBR`.
  All eight names exist in the language.
- **`OpcodeBaseline` rows are keyed `<OPCODE-HEX>.<N|E>`**, one row per (opcode, mode) rather
  than one row per opcode — the corpus partitions native and emulation mode into separate case
  populations (grm-wrmf's point 2), so e.g. `A9.N` and `A9.E` are independent rows with
  independent pass ratios.
- `WAI` (`0xCB`) and `STP` (`0xDB`) are `NOT_APPLICABLE_OPCODES`, mirroring SPC700's
  `SLEEP`/`STOP` — both legitimately halt the processor with no correct post-single-step state.
- `MVN` (`0x54`) and `MVP` (`0x44`) WERE `NOT_APPLICABLE` (`grm-9nxj.4`) because the old corpus capped
  those cases at 100 cycles, leaving a *partial* block transfer as the "final" state. Upstream PR #12
  (2026-10, `grm-9nxj.21`) replaced them with 100 non-truncated cases per file (initial `A` capped at
  999), so they are checked like any other opcode and pass 100/100 in both modes. The harness compares
  registers and memory, not cycles, so the language's one-step block move matches.
- The **break flag is seeded but never compared.** In emulation mode `p` bit 4 is `B`, which the
  language does back with a real register (`BF`), and `PHP`/`BRK` push it into memory where the
  corpus *does* compare it — so it must be seeded. It is deliberately left out of the comparison:
  `XCE` in native mode *ends* emulated, so a final state carrying `p_b` would demand a flag the
  initial state never seeded. Which `p` bits are verifiable is mode-dependent per **state**, not
  per case.

**FULL OPCODE COVERAGE, at fewer cases each than SPC700's sample.** `Spc700VectorSampleTest`
samples all 256 SPC700 opcodes at 32 cases per file; `W65816VectorSampleTest` samples all 256
65816 opcodes in BOTH modes (512 files) at **8 cases per file** — 4,096 cases, 4.9 MB, close to
the SPC700 sample's 6.5 MB footprint. The trade is deliberate: 65816 cases are roughly 4x larger
(more registers, 24-bit addresses), and now that a full clone drives `w65816-vectors`, DEPTH
comes from the exhaustive tier while the always-on sample buys BREADTH. Regenerate with
`--opcodes` naming all 256 and `--n 8`; `MANIFEST.txt` records the exact list and count.

(Until `grm-9nxj.4`'s second pass this sample covered only 17 opcodes, and the caveat here read
"an opcode absent from the baseline is untested, not passing." That caveat is retired: every
opcode is now in the baseline. The lesson it taught is not — a *missing* row and a *passing* row
look identical if you only skim the tally.)

**Neither baseline has a `FAIL` row**, only the `N/A` rows for `WAI` and `STP`. The gate fails
when a row moves `PASS` → `FAIL` or goes missing (`OpcodeBaseline.compare`), but not when only a
ratio or exclusion count changes. Read the diff when you regenerate, and explain any such change.

**Measured runtime, 2026-09-05.** A full `w65816-vectors` run — all 512 files, 5,120,000 cases —
takes **4m47s** at the task's `2g` heap, on the same machine where the SPC700 exhaustive tier
takes ~15s for 256,000 cases. Cloning the corpus costs 50s and 3.2 GB checked out (481 MB
packed). These are one machine's numbers; re-measure before quoting them.

**How to read the exhaustive baseline.** The current status is the file itself,
`src/test/resources/w65816-vector-baseline-exhaustive.txt` (512 rows, one per opcode and mode); no
tally is copied here, because a copy goes stale. It has no `FAIL` rows, and its only `N/A` rows are
`WAI` and `STP`. Some cases are left out of a row's ratio and counted in the open instead:

| Token | What it excludes |
|---|---|
| `(N bank-wrap)` | the instruction meets the end of its program bank (below) |
| `(N unmodelled)` | a native-mode stack access crosses the 16-bit `S` boundary; `SP` is linear in the language (`grm-9nxj.44`, `W65816VectorHarnessSupport#unmodelledReason`) |
| `(N corpus-defect)` | a named case the corpus itself gets wrong (below) |
| `(N decode-boundary)` | a harness artifact, see `VectorRunner#isDecodeBoundaryCase` |

**Bank-wrap cases.** The 65816's program counter wraps inside its 64 KiB program bank while
`658xx.sinc` models it as a flat 24-bit `PC_FULL`, so an instruction ending at `$xx:FFFF` steps
into the next bank instead of back to `$xx:0000`, and the case would report a `PBR` mismatch. The
vendored spec's own header says as much: *"UNSUPPORTED: correct behaviour when an instruction and
its operand(s) wrap at the end of the program bank"*. That is one structural limitation, not a bug
per case, and it is not fixable in the language — see `VectorRunner#isBankWrapCase` for the two
candidate fixes and why both were rejected. A uniformly placed `pc` predicts one or two such cases
per 10,000-case file, which is what the baseline shows.
`W65816VectorHarnessSupport.BANK_WRAP_CAP` fails the run if the total ever exceeds 400, so the
classification cannot quietly widen to cover an unrelated regression. **The exclusion is
structural, not a verdict about the case**: it applies whether the case would have passed or
failed.
Classifying by symptom instead — "the case failed and `PBR` was its only mismatched field" — is
cheaper and was rejected, because it would hide a genuine `PBR` defect in the language forever.

**`E1.E`'s one failing case was a corpus defect, now fixed upstream (`grm-9nxj.20`, `grm-9nxj.21`).**
The case was `e1 e 8669`: emulation mode, `D=$F400` (DL=0), `LL+X=$FF`. The language reads the pointer
from `$F4FF` then `$F400`, wrapping within the direct page (Bruce Clark's 65C816 opcodes tutorial
§5.11, higan/bsnes); the old corpus read `$F4FF` then `$F500`, because TomHarte/CLK's
`OperationConstructDirectIndexedIndirect` left the second fetch's increment mask at `0x00FFFF`.
Upstream PR #11 (2026-10) corrected the case; its `CORPUS_DEFECT_CASES` entry was dropped and the row
now reads `PASS 10000/10000`. The mechanism stays: `W65816VectorHarnessSupport.CORPUS_DEFECT_CASES`
excludes a named case and the baseline counts it in a `(N corpus-defect)` token. Leaving a row
`FAIL 9999/10000` instead was rejected, because `OpcodeBaseline.compare` only catches `PASS → FAIL`:
a row that is already red can fall to 0/10,000 without the gate noticing. Two tripwires keep the list
honest: a listed case that starts **passing** fails the run (upstream fixed it, or someone changed the
language to match the defect), and a listed case that is not found at all also fails it. **Keep that
map narrow: one named case per entry, with the evidence, never a pattern.**

**`FC.E`'s 43 failing cases are corpus defects too (`grm-fl65`).** They are exactly the 43
`fc.e.json` cases whose initial S is `$0100`. Every one of them expects `JSR (a,x)` to push PCH to
`$0100` and PCL to `$01FF`, wrapping within page 1. `JSR (a,x)` is new on the 65816, and the new
opcodes do not wrap the stack in emulation mode: the language pushes PCL to `$00FF` (`push16_native`)
and then forces SH back to 1, and bsnes agrees. Upstream SingleStepTests/65816 issue #6 / PR #7
(open) edit exactly those 43 cases. The equality is measured, not assumed: with the 43 names listed,
neither tripwire fires and the row reads `PASS 9956/9956 (1 bank-wrap) (43 corpus-defect)`, so
every failure was a listed case and no listed case passes. PR #7 does not update the cases'
`cycles` arrays. This harness does not compare cycles, so if PR #7 merges, the passing tripwire
fires anyway: drop the 43 entries and regenerate.

**Rank a new failing row by its pass fraction before believing it is a bug.**

Regenerate the vendored sample with `python3 tools/vectors/sample-vectors.py --cpu w65816 --source
<full-clone-dir>` (or, for the loose one-file-at-a-time flow used the first time, `--source
<scratch-dir> --loose`); regenerate `w65816-vector-baseline.txt` with `gradle test
-Dgrm.w65816.regenerateBaseline=true --tests '*W65816VectorSampleTest'`; regenerate the
exhaustive baseline with `gradle w65816VectorTest -Dgrm.w65816.regenerateExhaustiveBaseline=true`
against `GRM_W65816_VECTORS`.

### NMOS 6502 vector harness (`grm-hzv8`)

`Mos6502VectorHarnessSupport`/`Mos6502VectorSampleTest`/`Mos6502VectorExhaustiveTest` are the
NMOS 6502 analogue of the SPC700/W65816 classes above, against the NMOS-6502-with-decimal-mode
corpus in `https://github.com/SingleStepTests/65x02`'s `6502/v1/` directory (256 opcodes, 10,000
cases/opcode, 2,560,000 cases total). Targets this module's bundled `6502:LE:16:undoc` language
(`data/languages/6502undoc.slaspec` = `6502core.sinc` + `6510_illegal.sinc`) — NMOS 6502 with
decimal mode and the documented illegal/undocumented opcodes. The sibling `nes6502/` directory
(no decimal mode — the NES's 2A03) and the 65c02 variants are out of scope: the NES corpus in
this repo used stock Ghidra's `6502:LE:16:default` when this bead was written; since grm-yvmw it
loads as `6502:LE:16:2a03`, built from the same `6502core.sinc` with `NO_DECIMAL`, so this tier
reaches it too (decimal off).

Unlike SPC700/W65816, `6502:LE:16:undoc` is bundled and has shipped since before this bead, so
neither test class Assume-skips on a missing language — a resolution failure is a real problem.

- **The packed `p` field has no backing register**, exactly like W65816's own `p`:
  `6502core.sinc` defines `N V B D I Z C` as separate one-byte registers (offset 0x30, listed
  MSB→LSB, so `N`=bit 7 down to `C`=bit 0; bit 5 is unused and skipped entirely).
  `Mos6502VectorHarnessSupport` splits each case's `p` into synthetic `p_n/p_v/p_d/p_i/p_z/p_c`
  fields that map onto those real registers before handing the case to `VectorRunner`.
- **The break flag (`B`, bit 4) is seeded into the initial state only, never compared** — the
  same asymmetry `W65816VectorHarnessSupport` documents for its own break flag, for the same
  reason: `PHP`/`BRK` push it into the stack byte the corpus's RAM comparison DOES check, but
  nothing in this instruction set restores it from a pulled status byte into a tracked register
  to verify against a final value.
- **The stack pointer's hardwired high byte (`SH`) is forced, and IS compared in both
  directions.** `6502core.sinc` defines `S` (the corpus's `s` field) as the low byte of a 2-byte
  `SP` register, with `SH` the high byte — confirmed directly against the `define register`
  lines (`offset=0x20 size=1 [ PCL PCH S SH ]`). Real NMOS 6502 hardware hardwires the stack to
  page 1; the corpus's vectors say nothing about a high byte at all. The harness adds a synthetic
  `sh` field, forced to `1`, to BOTH the initial and final register maps of every case — unlike
  the break flag, comparing it in the final state is meaningful and useful: on real hardware `SH`
  never changes across any single instruction, so a language that ever left it at something else
  after a step would be a genuine, catchable bug.
- **The twelve JAM/KIL opcodes (`02 12 22 32 42 52 62 72 92 B2 D2 F2`) are
  `NOT_APPLICABLE_OPCODES`**, mirroring SPC700's `SLEEP`/`STOP` and W65816's `WAI`/`STP`: real
  NMOS 6502 hardware genuinely locks up on these, and `6510_illegal.sinc` implements every one as
  an unconditional `goto inst_start;` — a jump back to the instruction's own start, forever.
  Verified directly (grm-hzv8) rather than assumed: stepping opcode `0x02` through a standalone
  probe does **not** hang the interpreter — it throws `DecodePcodeExecutionException` ("Unknown
  disassembly error") immediately, the same exception type SPC700's `SLEEP`/`STOP` entries
  document, from a different underlying cause (a decode-time rejection of the infinite-loop
  construct itself, rather than a callout with no registered behavior). All twelve share one
  Sleigh constructor differing only in which `op` value selects it, so the representative
  verification stands for all twelve.

**Regenerate the vendored sample** with `python3 tools/vectors/sample-vectors.py --cpu mos6502 --source
<full-clone-dir>` (writes `src/test/resources/mos6502-vectors/`, 32 cases/opcode, 256 files,
8192 cases; see that directory's `MANIFEST.txt` for upstream provenance). **Regenerate
`mos6502-vector-baseline.txt`** with `gradle test -Dgrm.mos6502.regenerateBaseline=true --tests
'*Mos6502VectorSampleTest'`. **Regenerate the exhaustive baseline** with `gradle
mos6502VectorTest -Dgrm.mos6502.regenerateExhaustiveBaseline=true` against `GRM_6502_VECTORS` (a
full clone of `https://github.com/SingleStepTests/65x02`, ~5.8 GB).

**Measured runtime and heap (2026-09-12).** A full `6502-vectors` run — all 256 files, 2,560,000
cases — completed cleanly against `mos6502VectorTest`'s `1g` heap in **1m11s** wall clock on this
project's dev machine. `1g` was the first value tried and passed outright, so (unlike
`spc700VectorTest`'s measured 128m/64m pass/OOM pair) no lower boundary was probed. Re-measure
before quoting these numbers elsewhere — one machine's, and the corpus is hash-pinned but the
hardware is not.

**How to read the baselines.** The current status is the files themselves,
`src/test/resources/mos6502-vector-baseline-exhaustive.txt` and the sample's
`mos6502-vector-baseline.txt` (256 rows each, one per opcode); no tally is copied here, because a
copy goes stale. Neither has a `FAIL` row, and the only `N/A` rows are the JAM/KIL opcodes. Every
scored ADC, SBC (both encodings), RRA, ISC and ARR case passes in every addressing mode, and since
the corpus randomizes `D`, that is the
decimal-mode paths in `6502core.sinc`'s `adcNmos`/`sbcNmos` and `6510_illegal.sinc`'s ARR being
validated against silicon-derived truth, not hand reasoning.

The harness earned its keep on its first run, before those rows were clean: it found two bugs
inherited from stock Ghidra's `6502.slaspec` (which `6502core.sinc` copies), both fixed in the
same change because they blocked the ADC/SBC verdicts:

1. **`subtraction_flags1` assigned BORROW to `C`.** The 6502's carry after a subtraction is
   NOT-borrow, so every `SBC`/`ISC` case failed on `P_C` alone with an exact polarity flip, in
   binary and decimal mode alike (decimal SBC recomputes only `A`). Stock Ghidra has the same
   bug; the NES boards now load as `6502:LE:16:2a03` (grm-yvmw), built from this core with
   `NO_DECIMAL`, and no longer have it.
2. **Zero-page indirect pointers did not wrap within page zero.** `(zp,X)`/`(zp),Y` fetched the
   pointer with one `*:2` read, so a pointer at `$FF` took its high byte from `$0100` instead of
   `$00` -- ~1/256 of cases for every opcode using either mode. Now `readZpPointer` in
   `6502core.sinc` (used by `OP1`), and upstream's equivalent `illegalReadZpPointer` in the
   vendored `6510_illegal.sinc` (used by `OP3`, `SAX`, `LAX` and `SHA`) since grm-gtmp
   re-synced that file to deity-informant 0.6.0, which absorbed these fixes (PR #359).

**`grm-m9nu` (2026-10-22) cleared the last 14 `FAIL` rows**, by fixing the language or excluding
named cases:

- **Fixed in `6502core.sinc`.** `JSR` pushes the address of its own last byte (`inst_next - 1`)
  and `RTS` adds 1, which is the hardware convention and the one the 65816 language here already
  used. `BRK` pushes `PC+2`. `PHP`/`BRK` push B and bit 5 as 1. `JMP ($xxFF)` reads its high byte
  from `$xx00`, through a separate `ADDRI` constructor, so every other pointer keeps the plain
  `*:2` export that reference analysis needs. The full gate's C64/C128/PET goldens did not move.
- **Excluded per case as `(N unmodelled)`.** This is a sixth `OpcodeBaseline` category with the
  same "out of the ratio, counted in the open" contract as decode-boundary. It covers three
  kinds of case, each named in `Mos6502VectorHarnessSupport#unmodelledReason`:
  - A push or pull that wraps `S` past `$00`/`$FF`, about 1/256 of each stack opcode's cases.
    The language deliberately keeps stock's linear arithmetic on the 2-byte `SP`. A wrap-correct
    version that writes `S` alone was tried, and it broke `CalleeRegisterSummary` (26 tests) and,
    by construction, every other analysis here that models the stack as `EntrySP + k`.
  - The one `JSR` whose return-address push overwrites its own operand.
  - `SHA`/`SHX`/`SHY`/`TAS` with a page-crossing index. Measured over all 50,000 cases, the
    no-cross cases match the vendored formula 25,168/25,168. The cross cases all follow the
    "stored value replaces the target's high byte" rule, which the vendored file declines to
    model and which stays byte-identical to upstream.

Treat any new FAIL row, or a change in an existing row's ratio or unmodelled count, as a
regression to explain. That is what the baseline is for.

### 65C02 vector harness (`grm-1.10.2`)

`Mos65c02VectorExhaustiveTest` runs the same harness (`Mos6502VectorHarnessSupport`, now
parametrized by a `Profile`: language id, N/A opcodes, stack-effect table, must-not-decode flag)
against the **`synertek65c02/v1/`** set of the same `GRM_6502_VECTORS` clone, for the bundled
`6502:LE:16:65c02` language (`6502core.sinc` with `CMOS` defined, plus `65c02.sinc`). Why the
Synertek set: the clone's READMEs say it "adds `P[H/L][X/Y]`, `STZ`, `TRB`, `TSB` and the `(zp)`
addressing mode to the 6502" (the 65SC02), with no Rockwell `RMB/SMB/BBR/BBS` (`rockwell65c02/`)
and no WDC `WAI/STP` (`wdc65c02/`) -- the opcode set of the NCR/GTE parts in the Apple IIc and
enhanced IIe. Its decimal-mode ADC/SBC are the 65C02 ones (N and Z valid).

- **78 opcodes are N/A rows by design**: the `$x3`, `$x7`, `$xB`, `$xF` columns, `$02 $22 $42 $62
  $82 $C2 $E2`, `$44 $54 $D4 $F4` and `$5C $DC $FC`. On silicon they are NOPs (or Rockwell/WDC
  bit ops, WAI, STP); the language gives them no constructor so disassembly stops on data. Each row
  carries its reason, and the harness **proves** each is undecoded (it throws if the language
  decodes any of them), because the vectors cannot say so.
- The stack-wrap and `JSR`-overwrites-operand exemptions are the NMOS tier's (plus `PHX/PHY/PLX/
  PLY`); the NMOS unstable-store page-cross exemption is skipped (`$9C/$9E` are `STZ` here).
- Baseline `mos65c02-vector-baseline-exhaustive.txt`: **178 PASS, 0 FAIL, 78 N/A**, every ADC and
  SBC row (all modes, `(zp)` included) 10000/10000 with `D` randomized. Regenerate with `gradle
  mos65c02VectorTest -Dgrm.mos65c02.regenerateExhaustiveBaseline=true`, `GRM_6502_VECTORS` set.
- Run it, with `6502-vectors`, after any change to `6502core.sinc` or `65c02.sinc`.

### TMS9900 vector harness (`grm-1.12.3`)

No published vectors for this processor were found, so `tools/vectors/ti9900-vectors.py` makes them: it runs random
instructions on an installed MAME (0.285 was used) and logs the bus. Its Lua half supplies all of memory, loads each case's
WP, PC and ST with `RTWP` and gets them back with `XOP 1`, so it never sets a register from outside and reads no ROM byte.
A full set of 1500 cases for each of 67 instructions takes about 15 seconds and is the same for the same `--seed`.

```bash
python -I tools/vectors/ti9900-vectors.py --mame <mame.exe> --rompath <dir with ti99_4a.zip>  # build/tms9900-vectors
bash tools/banktest/build-and-test.sh check tms9900-vectors
```

- **Two rows per instruction.** `A000` is the exact model (registers in RAM at WP), `A000.R` the register-file model that
  programs are analyzed with. `BLWP`, `RTWP` and `XOP` have only the first.
- **`(N corpus-defect)`:** MAME differs from TI's data manual, and the language follows the manual. `JH` and `JLE` test
  "equal" too, and `RSET` clears the interrupt mask.
- **`(N unmodelled)`,** register-file rows only: a register reached by its address, an odd word address or branch target
  held in a register, and the "equal" bit in `JH` and `JLE`.
- **Not covered:** `X`, `IDLE` and `XOP 1`; bits 4-8 of the status register, which the language does not have.

The arithmetic, status bits and CRU operations agreed on the first run. What did not was bit 0 of WP and of a branch
target, which the chip lacks and the exact model kept. Run the chunk after any change to `tms9900.slaspec`. New baselines:
`gradle test -Dgrm.tms9900.regenerateBaseline=true --tests '*Tms9900VectorSampleTest'` and `gradle tms9900VectorTest
-Dgrm.tms9900.regenerateExhaustiveBaseline=true`; the sample is the first 32 cases of each file (`--sample`).

### Disassembly-text corpus differential (`grm-uy9s`)

The vector harness above covers SPC700 *semantics* and says nothing about the decode side —
which mnemonic, which operand form, which length. `Spc700DisCorpusTest` (its own
`spc700-dis-corpus` chunk, **not** included by `all`) covers that half, against ten
hand-annotated disassembly listings of real shipped SPC700 drivers in the project owner's
game-music-extraction working tree, named by `GRM_SPC700_DIS_CORPUS`:

```bash
GRM_SPC700_DIS_CORPUS=<snes dir> bash tools/banktest/build-and-test.sh check spc700-dis-corpus
```

**These listings are not an oracle, and this must never become a golden-file test over them.**
The 2000–2001 disassembler that produced them is not presumed more accurate than Ghidra's, so a
disagreement is a question with both sides open, not a failure — the opposite of the vector
tier, where SingleStepTests *is* an oracle because its expected state is machine-generated. The
class therefore reports (per-row TSVs under `build/spc700-dis-corpus/`) and asserts only what is
ours to get right regardless of who is correct about the mnemonics: that every byte sequence the
listings call code disassembles at all, and that the parse stays sound. It Assume-skips when the
variable is unset rather than refusing loudly, because unlike the vector tier there is no green
here worth protecting.

The comparison is seeded from each listing's own code/data separation — the seed set is exactly
the addresses it marks as instructions, with `followFlow` off — so row-to-row alignment stays
exact and the disassembler never wanders into a pointer table. That makes it a test of the
decode table rather than of flow recovery. `DisListing`'s doc has the line grammar; the
normalizer's doc in `Spc700DisCorpusTest` records exactly which spelling differences are folded
(radix, the `!` absolute marker, bit-index punctuation, the tool's `<d>`/`<s>` annotations) and
why each is a spelling difference rather than a decode dispute.

Across all ten listings: **31,404 instructions compared, 254 of 256 opcodes exercised, 55
residual disagreements, none of them ours.** Six of the ten listings agree on every single
instruction. The residue is 13 deliberate overlapping-instruction sites (a short opcode whose
immediate operand *is* the next instruction, used to skip it — the ff3 listing annotates these
by hand as "pseudo op to skip instruction") and 42 errors in the listings themselves, all of
them in `ff2spc.txt` and `ff3spc.dis`.

That concentration is the finding, not a coincidence: **the two earliest titles were produced by
an earlier, buggier version of the same disassembler, and the corpus dates the fixes.** ff2 (May
2000) reverses the operand order of every `dp,dp` form — its own `<d>`/`<s>` annotations make
the claim explicit and unambiguous, and the vector suite settles it (case `09 0000` writes the
*second* operand byte's address, which is what we print). ff3 (Feb 2001) has that right but
still prints the bit instructions' raw 16-bit operand instead of splitting it into a 3-bit index
and 13-bit address; the project owner confirms the correctly-split lines in that file are his own
hand corrections. Both files compute a short branch with offset exactly `0x7F` one page low — a
sign test written `>= 0x7F` instead of `>= 0x80` — while getting `0x7E` and every negative offset
right, and by fzero (Aug 2001) that is fixed too. ff2 additionally mis-decodes a handful of
individual opcodes (`5A` as `MOVW` rather than `CMPW`, `3B` as `ROR` rather than `ROL`, `BE` as
`DAS YA` rather than `DAS A`, `A7` dropping the `+X`) that no later listing gets wrong.

`tools/spc700/extract-upload-blocks.py` pulls the driver's upload stream straight out of a SNES
ROM — the `length, address, data…` block format nearly every SNES driver hands the SPC700,
terminated by a zero length and the execution address. It writes the stream verbatim, matching
the `*spc.bin` convention already in that tree, or `--image` for the flat 64K SPC memory image.
ff2 has no `.bin` of its own, so its listing was checked against a fresh extraction from
`ff2.smc` (block table at `04/8683`, per that title's `work.txt`): eight blocks matching the
title's `notes.txt` exactly, and 4,521 bytes of listing agreeing with the ROM byte for byte with
zero disagreements.

A by-product worth as much as the comparison: `<title>-datamap.tsv` extracts each listing's
code/data map — contiguous data regions with the section heading that introduces them and the
per-entry index labels (`vcmd dispatch table (D2-FF)`, `table for CPU cmds 80-8F and F0-FF`,
`opcode length table`). A fresh Ghidra import of an SPC image has nothing like it.

### SPC700 IPL-format upload scan (`grm-1.7.3`, static tier)

`SpcIplCorpusTest` (its own `spc-ipl-corpus` chunk, **not** included by `all`) runs
`SpcIplScanner` over one ROM per title directory under `GRM_SPC700_DIS_CORPUS` (the same
variable as the `.dis` tier) and writes `build/spc-ipl-corpus/candidates.tsv`:

```bash
GRM_SPC700_DIS_CORPUS=<snes dir> bash tools/banktest/build-and-test.sh check spc-ipl-corpus
```

The scanner (`SpcIplFormat` parses, pure Java; `SpcIplScanner` finds and ranks) looks for the
"SPC700 IPL format" at every byte offset: `[u16 len][u16 addr][data]…`, then `len == 0` and a
`[u16 entry]`. It Assume-skips when the variable is unset. The `.bin` extracts and ROMs are read
in place and never copied into the repo. Assertions are limited to what the owner's scripts and
notes establish: F-Zero's seven-block stream at stripped `0x8000` (bytes equal to the `fzspc-*.bin`
files), FF2's eight blocks at `04/8683` (`notes.txt`), and Lemmings' block at `0x467D7` (equal to
`lemspc.bin`). Everything else is *reported*, not asserted.

**Precision is weak and the report shows it:** the format has little redundancy and ROM data is
full of zero words, so each title yields hundreds of chance candidates; the plausibility rules and
ranking (documented on `SpcIplScanner`) float the genuine streams (F-Zero, FF2 and Lemmings all first since `grm-1.7.7`; Lemmings
was 17th): the top signal is whether flow from the entry reaches a DSP write
(`SpcDriverStart`, TSV column `driverStart`; 40 of 4999 candidates do), then a non-degenerate
payload (`dominantByteShare`). But a lone candidate is a lead, not a finding. Som and FF3 keep the
destination out of line (`[len][data]` with the address elsewhere) and are invisible to this tier by
construction; that is what the emulation tier is for.

### SNES ROM header corpus survey (`grm-9nxj.13`)

`SnesRomCorpusTest` (its own `snes-rom-corpus` chunk, **not** included by `all`) runs
`SnesRomHeader.parse` over every file in the directories named by `GRM_SNES_ROM_DIR` and writes a
report:

```bash
GRM_SNES_ROM_DIR=<rom dir> bash tools/banktest/build-and-test.sh check snes-rom-corpus
```

`GRM_SNES_ROM_DIR` holds one or more **space-separated** directories indexed at **depth 1 only** —
the same convention `GRM_ROM_DIR` uses for the real-ROM tier, including its escape for a directory
whose own name contains a space: a value containing `;` is split on `;` only, PATH-style
(`grm-3rel`). It **Assume-skips** when the variable is unset or names nothing
that exists, following the `.dis` corpus rather than the vector tiers: this class asserts weak
invariants and exists to produce a report, so there is no green here worth protecting.

**Why it exists.** `SnesRomHeader`'s detection heuristic was validated by hand against eleven ROMs
(`grm-9nxj.6`) — 6 LoROM / 5 HiROM, ten of the eleven copier-headered. The reference corpus is
~84x larger and differently shaped in exactly the dimensions the heuristic depends on: 921
cartridge images, 899 accepted (LoROM 729 / HiROM 163 / ExHiROM 2 / UNKNOWN 5), and only 120
copier-headered — the copier ratio is *inverted*, and copier detection is by file size alone and
shifts every later offset.

**What it asserts** — only invariants that hold for *any* corpus, since the corpus is user-supplied
and differs per machine:

- `parse` is total. Every regular file is fed to it, not just the cartridge extensions
  (`.sfc .smc .fig .swc`) — save states, IPS patches, screenshots, zero-length files. It must
  return a header or `null`, never throw. Cheap real fuzz coverage.
- Every image whose checksum/complement pair validates is **accepted**. This is the load-bearing
  one: `CHECKSUM_BONUS` (40) over `MIN_SCORE` (12) makes it true by construction, so a reordering
  of the scoring breaks it. The test locates the pair itself rather than reading back
  `header.checksumValid()`, which would be circular.
- Structural self-consistency of an accepted header (offset is one of the three candidates,
  `dataOffset()` agrees with the size rule, the header fits in the file), and determinism.

**Everything else is reported, never asserted**, to `build/snes-rom-corpus/roms.tsv` (per image,
with a sha256 — `grm-9nxj.15` picks hash-pinned sample rows out of it) and `summary.txt` (the
distribution, plus the full refusal and disagreement lists). In particular the 13 checksum-valid
images whose `mapTypeMatchesLocation()` is false — 5 of them `MapType.UNKNOWN`, and so refused by
the loader today — are `grm-9nxj.14` material, not build failures. **This tier must never grow
pinned counts or golden-file assertions over the corpus.**

Two rows land in a report section of their own: images carrying a copier header that the
`size % 0x400 == 0x200` rule cannot see, because the underlying image is itself not a whole number
of 1 KB blocks (`NHL94USA.smc`, truncated 41 bytes short of 1 MB) or is trimmed such that the two
remainders cancel (`oml-megamanx.sfc`). Both are refused today, and are bead `grm-9nxj.16`'s
subject rather than this tier's. That section exists so a genuine
copier-detection regression — which would move dozens of rows into it at once — is visible rather
than silent.

Run it occasionally, after a change to `SnesRomHeader`'s detection or scoring; it is not a
per-commit step.

## Scratch retention and `clean.sh` (`grm-uqhd`)

`build/banktest-work`, `build/banktest-cache`, `build/realrom-cache` and `build/kept-projects`
used to grow without bound (1.7 GB / 218 run dirs measured). Now:

- `run-banktest.sh` removes its work dir on success (as before); `realrom-test.sh` now does too.
  A failing real-ROM run keeps logs, dumps and diffs but deletes the ROM copies and `proj_*`
  dirs. A dir named by `REALROM_WORK_DIR` is caller-owned and never deleted.
- At the start of each runner, `grm_prune_work_dirs` (lib/common.sh) deletes kept-on-failure
  dirs under the work base older than `GRM_WORK_KEEP_DAYS` (default 7), always keeping the newest
  `GRM_WORK_KEEP_FAILURES` (default 3) per runner tag. The age floor protects a concurrent run.
- Candidate-cache entries (`*.dump`/`*.crit` only) are touched on a hit and deleted when
  untouched for `GRM_CACHE_KEEP_DAYS` (default 14). `build/realrom-cache/.last-verified` (the
  staleness stamp) is never pruned.
- `bash tools/banktest/clean.sh [--dry-run]` reports sizes and wipes all of the above (the stamp
  and `build/ghidra-home` survive). Use `--dry-run` first.

## Trace switches (`grm-2a2a.6`)

When you need to see inside an analyzer, look for a trace switch before adding a print, and if none
answers the question, add one and **commit it**. Temporary prints were written, used once and
reverted on five beads, twice for the same question.

| Variable | Prints | From |
|---|---|---|
| `GRM_BANK_STATE_TRACE` = sites | `BST `: the final bank state before each site, and what the engine made of a switch or a switching call there; names a site it never reached | `BoardBankAnalyzer` |
| `GRM_SLOT_TRACE` = sites of save-slot loads | `SLOT-TRACE `: why a save-slot proof declined | `SaveSlotForwarding` |
| `GRM_HAR_CALL_TRACE=1` | `GRM_HAR_CALL`, `GRM_HLW_CALL`, in application.log | `HelperArgumentRecovery` |
| `GRM_DP_SUMMARY_TRACE` = sites (call targets) | `DPS `: each direct-page call summary, and why it failed | `W65816DirectPageAnalyzer` |
| `GRM_DP_ALIGN_TRACE=1` | each direct-page writer the page-alignment proof fails at | `W65816DirectPageAnalyzer` |
| `GRM_WIDTHFX_TRACE` = sites (routine entries) | `WIDTHFX `: every exit of a width summary, and what made a flag unknown | `W65816WidthEffects` |
| `GRM_RETPROOF_TRACE=1`, `GRM_FARCALL_TRACE=1`, `GRM_NOWRAP_TRACE=1` | why the return proof, the far-call continuation or the no-wrap re-decode gave up | the class with the matching name |
| `GRM_INTERP_TRACE` = sites (dispatching jumps) | `INTERP `: each dispatch on a stream byte, reported or not, and what every handler does to the stream pointer (`INTERP-OP`); `INTERP-FETCH` (every place that fetches its next opcode); then the streams: `INTERP-START`, `INTERP-CMD` (one per command, as commented) and `INTERP-STOP` (why one was not followed further); and `INTERP-NATIVE` (each native routine a stream calls that was not a function yet, and what became of it); and `INTERP-DOES` (what each opcode does, its name, and what is not worked out); `INTERP-FOR` (each sound or picture register an interpreter writes, with the handlers and fetches that lead there); `INTERP-REGS` (the cells that are registers of a virtual machine, or null); `INTERP-NOTES` (the bytes outside the table that are notes, rests and ties, and how pitch and duration are packed in them, or `-`); `INTERP-FADE` (what the code of every tick adds to a value while a counter that an opcode stores runs down, which makes a fade or a slide); and `INTERP-STATE` (the voices, and each field and cell with who writes `W` and reads `R` it) | `BytecodeInterpreterAnalyzer` |
| `GRM_SHADOW_TRACE=1` | `SHADOW yes`/`no`: each RAM cell that holds, or nearly holds, a copy of a hardware register, with the counts that decided | `HardwareShadowAnalyzer` (grm-nnrx) |
| `GRM_VECTOR_TRACE` = baseline row keys | `VEC `: the first 5 failing cases of each row, whole (needs `--rerun`, Gradle does not see the variable) | the 6502, SPC700 and 65816 vector harnesses |

*Sites* are `all`, or hex offsets such as `e01a,$b0d1,3d2b9`; an offset up to `$FFFF` matches in every
bank. Set `REALROM_WORK_DIR=<dir>` on a `realrom-test.sh` run to keep the `<id>.log` files that hold
the lines; a passing run deletes them otherwise.

Rules for a new switch: name it `GRM_<WHAT>_TRACE`; read a list of sites with
`retromachines.support.TraceSites.fromEnv`; start every line with one fixed tag, so that `grep` and
`probediff.py` can use it; change nothing in the program; cost one test when off; add a row here.

## When to add which

- **Pure function, no `Program`/`Instruction`** (mask algebra, descriptor parsing, string
  tables) → **Tier 1** JUnit in `src/test/java`.
- **Logic over a `Program`/`Instruction`/`Listing`** but not the whole import pipeline (a
  strategy's `computeSwitch`, an analyzer method, `StoredValueScanner` recovery) → **Tier 2**
  `AbstractGenericTest` + `ProgramBuilder`.
- **The real loader + import + auto-analysis pipeline end to end**, or anything whose value is
  out-of-process fidelity (overlay realization, reference retargeting across the real
  analyzer schedule, dump-level regression) → **Tier 3**: a generator + fixture + criteria in
  `VerifyBankTest.java` + a golden dump. Tier 3 is **not** replaceable by in-JVM fixtures and
  stays the acceptance authority.
- **Reworking behavior of an existing fixture** → change the code, run the chunk, review the
  `expected/*.dump` diff, and bless it deliberately.

## Analysis thread count: unpinned since `grm-uioc`, `GRM_THREAD_PIN=1` to pin

**Current state (2026-10-13, `grm-uioc`):** the runners use Ghidra's default analysis thread pool
(one thread per core). `GRM_THREAD_PIN=1` restores the old single-thread pin
(`-Dcpu.core.override=1`, applied by `grm_apply_settings_base` in `tools/banktest/lib/common.sh`)
for one invocation. That is a diagnostic: if a row moves between runs or between machines, check
whether it also moves pinned. `GRM_THREAD_PIN` is part of both runners' candidate-cache keys, so a
pinned run never serves a dump to an unpinned `bless`.

**Why the pin could go:** after `grm-kon2`, `check nes` gave 34/34 byte-identical dumps across
pinned runs and unpinned runs at 12, 4 and 2 threads, and the synthetic gate was `SUITE OK`
unpinned. The pin no longer cost wall clock either (pinned 480s, unpinned 470–478s). Every
pinned-vs-unpinned difference measured along the way was an order race in our own analyzers
(`grm-4nr`, `grm-eyn`, `grm-v60.1`, `grm-kon2`), and the pin had only shifted which order usually
won. A single debug print once flipped a pinned row. So pinning never guaranteed determinism: it
made races rarer and harder to see. **A row that differs by thread count is a bug to fix, not a
reason to restore the pin.**

The rest of this section is the history of why the pin existed (`grm-nems`, 2026-09).

**Why it was added:** with the default pool, *the amount of code Ghidra disassembles for a given ROM
varies between runs.* Measured on `tmnt` (bead `grm-nems`): the same binary and the same
input yield either 2006 or 3426 base-space instructions, and the smaller outcome loses 44
overlay references, 103 overlay instructions and 6 bank comments from the dump. That is not
noise around the edges of a golden — it is a different analysis.

**What it bought, measured over three full `check --all` runs:** `tmnt` and `lwings` became
stable and were re-blessed (both gained recovered code; `tmnt` also picked up the `grm-daix`
format lines in the same re-bless). The synthetic gate did not move at all — `build-and-test.sh
check` was `SUITE OK` before and after — so this is a real-ROM-tier effect in practice. Cost is
roughly 10% wall clock: 6m42 versus the ~6m10–6m36 baseline.

**What it did NOT fix, and do not expect it to:** `dodge`, `ff1`, `rcproam` and `dragonpower`
still vary run to run with the pool pinned. That is a *separate* mechanism (`grm-4nr`,
`grm-g73`) and pinning the pool is not evidence about it either way.

**It is a mitigation, not a fix.** The underlying defect is that merely *enabling* our analyzer
flips a race in Ghidra's own disassembly — the shortfall happens before our analyzer is ever
invoked, and our analyzer neither deletes nor suppresses anything. `grm-nems` carries the
measurements and the open mechanism question.

Running `analyzeHeadless` by hand against a golden no longer needs `-Dcpu.core.override=1`.

A useful general check when a row moves unexpectedly, and the one that produced the finding: run
it with `NES Bank State` disabled (a `-preScript` calling
`setAnalysisOption(currentProgram, "NES Bank State", "false")`) and compare base-space
instruction and function counts against the enabled run. **Enabled should never be lower.**

## Optional real-ROM tier (`grm-zai`, hash-pinned)

Tiers 1–3 use synthetic inputs so the whole gate ships in-repo. The **real-ROM tier** is a
separate, opt-in regression net that runs the shipped NES board descriptors against *actual
commercial cartridges* — the fidelity check synthetic fixtures can't give (real games pass
bank numbers through tables/helpers, hit ~191 overlays, etc.). It is **not** part of the
default gate: ROM binaries are copyrighted and user-supplied, so nothing here runs in CI and
it is never a `run-banktest.sh` chunk (whose `all` would otherwise pull it in).

- **Driver:** `tools/banktest/realrom-test.sh check|bless [SET ...] [--only|--except <ids>]
  [--no-build] <romdir> [<romdir> …]` and `tools/banktest/realrom-test.sh nominate <romdir> …`
  (romdirs otherwise come from `GRM_ROM_DIR` and `GRM_SNES_ROM_DIR`, one per platform). Lives
  alongside `measure-overlay-scale.sh` and reuses the same `build/ghidra-home` isolation. As
  of bead `grm-4t2d` it stages the extension itself (build by default) before analyzing, so
  no prior `build-and-test.sh` run is required; `measure-overlay-scale.sh` is the one script
  in this family that still needs one, since it was not in scope for that change.
- **Set selection is positional (bead `grm-ughg`), not a flag per platform.** `realrom/sets.tsv`
  names five sets (`core`, `nes-curated`, `nes-gme`, `snes-cart`, `snes-spc`); `realrom/platforms.tsv` derives
  two platform groups (`nes`, `snes` — every set on that platform) and the driver adds `all`
  (every set on every platform). Sets **compose** and are deduplicated by id, so
  `check core nes-gme` is a valid, if redundant, invocation. `--list-sets` prints the table.
  This replaced a design where a flag (`--gme`/`--all`/`--snes`) selected a platform-specific
  subset, and where a bare `check` silently meant "the curated NES set, one-third of the tier".
  Those flags were deprecated aliases until grm-x4y1.5 removed them; they now exit 2 with a hint
  (`--gme`→`nes-gme`, `--all`→`nes` — both NES manifests, 37 rows today — `--snes`→`snes`). The
  *bare word* `all` is the one that changed meaning: before grm-ughg there was no such word, and
  now it spans every platform (119 rows today).
- **A bare `check` now runs `core`, not the curated NES set.** `core` (`realrom/sets.tsv`) is a
  new always-run floor — five rows (kicarus, cv2, tmnt, smb, zelda) drawn across both NES
  manifests, measured at ~46s — added beneath the full-tier requirement below for changes that
  previously owed the tier nothing at all. It is not a substitute for `check nes` on a
  NES/6502 analysis change, or for `check changed` on other CPUs; see "How long the gates actually take" for both numbers.
- **`check changed` runs only the sets the changed paths can move (bead `grm-949h.12`).** The map is
  the one table `realrom/scope-map.tsv` (first match wins; unclassified paths select `all`);
  `realrom-test.sh scope --explain` prints the selection and the path behind each set without running
  anything, `scope --self-test` checks the map against `realrom/scope-selftest.tsv`. It suffices
  while developing and before commit (it keeps the `grm-6kv` rule: NES/6502 analysis selects `nes`),
  but anything it sends to `all` (shared code: `BankContext`, `JumpTable*`, `BadDataCap*`, or any
  unclassified `src/`/`data/` path) still needs a full `check all` before push. Docs and JUnit-only
  changes select nothing; runner and driver-table edits select `core`.
- **Several romdirs are normal, and a `SKIP` usually means one is missing.** Dirs are indexed at
  **depth 1 only** — a title one directory down is invisible — so a collection split across two
  places needs both named, and the curated set on the primary dev machine does. `GRM_ROM_DIR`
  holds them space-separated (or `;`-separated, when a dir's own name has a space) and is the
  intended way to supply them; set it once per machine
  (it is machine-local, so it belongs in your environment or `.claude/settings.local.json`,
  never committed) and every invocation below can then omit the paths entirely. **Read a `SKIP`
  as "this run did not look everywhere" before reading it as "this machine lacks the ROM"** —
  the driver prints the dir list it actually used alongside the skip count for exactly this
  reason, and the `gme-rom-location` bd memory records where each set lives.
- **Four row sets across two platforms, composed not exclusively chosen.** `realrom/manifest.tsv`
  is the curated NES minimum (one representative title per shipped board, set `nes-curated`);
  `realrom/manifest-gme.tsv` is an expanded NES reference set of titles of interest to the
  parent game-music-extraction project (set `nes-gme`); `nes` runs both; `realrom/manifest-snes.tsv`
  (bead `grm-9nxj.15`) is the SNES loader set (set `snes-cart`, platform group `snes`). The
  expanded NES set is deliberately not a gate: a reference point for planning and an occasional
  thorough check, since each row costs a headless import (~7s median, worst ~52s — see "How
  long the gates actually take"). Ids must be unique across *every* manifest — checked
  repo-wide regardless of which sets a run selected — because an id names a golden *and* names
  the ROM copy the import sees, so a duplicate would let one row silently overwrite another's
  golden, and `expected/` is one directory shared by both platforms.
- **`nes` (the old `--all`) does not include `snes`, and a SNES row does not refresh the
  staleness stamp.** Both are deliberate. The SNES rows come from `GRM_SNES_ROM_DIR` rather than
  `GRM_ROM_DIR`, run `SnesRomLoader` rather than `NesRomLoader`, and emit a different dump — so
  folding them into the NES platform group would make "the NES tier" silently SKIP thirteen rows
  on a machine with NES ROMs and no SNES ones. Multi-platform composition instead lives in the
  explicit `all` set, which runs both and SKIPs loudly whichever platform's dirs are absent
  (refusing outright only if *no* platform has any). And the `REALROM STALENESS:` stamp answers
  one specific question, "has anyone checked real-ROM *analysis* regressions at this commit";
  the SNES rows import with `-noanalysis` and answer none of it, so `realrom/platforms.tsv`
  declares `stamps_staleness=no` for the SNES platform and a SNES-only run leaves the stamp
  alone and says so in its output rather than marking the analysis tier freshly verified. The
  stamp also now records, as a third line, which sets a run resolved — a `core`-only run says so
  plainly, and a pre-grm-ughg stamp reads as "unknown (pre-grm-ughg stamp)" rather than guessing.
- **The SNES set is a LOADER tier, with its own dump script.** Thirteen hash-pinned cartridges
  covering the alt-board axis the NES GME corpus does not — SA-1, SuperFX 1/2, DSP-1 in
  both LoROM and HiROM form, S-DD1, CX4, the corpus's one genuine ExHiROM, and a clean/copier
  **pair** on each of two titles (Pilotwings and Star Fox), which is the real-ROM form of what
  the synthetic `snestest`/`snestestcopier` fixtures encode: a copier-detection regression
  shifts every offset in the image, so it cannot pass by matching one golden of a pair.
  Pilotwings is the cleaner control — its two goldens differ *only* in the program name, the
  sha256 and `copier=true` — because the Star Fox pair is also a revision pair.
  `SnesRealRomDump.java` emits the parsed header, the ten CPU vectors, a sorted block inventory
  with each byte-mapped block's mirror source and a per-mirror boolean saying whether reading
  through it yields the source's bytes, the counts, and the reset entry point. It is separate
  from `RealRomDump.java` (whose overlay/cross-bank counters would read zero forever on a
  loader that creates no overlays) and, more importantly, from `VerifyBankTest.java`, which
  dispatches on fixture *name* and falls through to the C64 default on an unrecognized one —
  printing plausible nonsense instead of failing. Two rows pin a *disagreement* rather than a
  success: `marioearlyyears`, whose declared HiROM map mode contradicts its `$7FC0` header
  location and which the loader reports-and-proceeds on rather than refusing; and `tofphant`,
  whose golden pins the known-incomplete ExHiROM handling past 4 MiB (blocks wrap to bank `$00`
  and swallow the IO windows) so that fixing it shows up as a reviewable diff. `Super Adventure
  Island` is deliberately *excluded*: it parses as `MapType.UNKNOWN` and the loader refuses it,
  so it needs a rejection-shaped row — `analyzeHeadless` exits 0 on a loader refusal — which
  belongs to bead `grm-9nxj.14`.
- **Candidate cache correctness.** `bless` may reuse a candidate a prior `check` imported.
  Its key must cover *everything that can change the dump*: the row id (it becomes the ROM
  copy name and lands in the dump as `REALROM program <id>.nes`, or `.sfc` on the SNES set),
  the ROM hash, the loader options, **whichever dump script the row uses** (`RealRomDump.java`
  or `SnesRealRomDump.java` — hardcoding the former would let a SNES golden be served from a
  cache entry predating a change to the latter), and the installed extension — where "extension" includes the
  **loose `data/machines/*.map` descriptors**, not just the jars, since a board descriptor
  edit changes the very layout the dump records. A reused candidate is additionally asserted
  to name this row and this ROM before it is accepted, so the next key omission fails loudly
  instead of blessing a stale dump.
- **`snes-spc` (bead `grm-1.7.3`) is a real-ROM row set for SPC700 sound-driver upload recovery,
  not a loader set.** Each of its nine rows (F-Zero, Super Mario World, Final Fantasy II/III,
  Chrono Trigger, Secret of Mana, Lemmings, Gradius III, Lufia; clean `(USA).sfc` dumps, from
  `GRM_SNES_ROM_DIR`) runs `SpcUploadRecovery` -- the 65816 under p-code emulation against the
  `SpcIplModel` SPC700 IPL handshake on `$2140-$2143` -- via `SpcUploadRealRomDump.java`, and
  pins which entry strategy produced the result (reset vector; or, for Secret of Mana, a
  routine found by the `#$BBAA` handshake signature), the stop reason, the SPC700 entry
  address, and per uploaded block the destination, length, 65816 issuer address and
  **SHA-256** -- never bytes, so the golden carries nothing copyrighted. A `snes-spc` row is
  its own platform (`platforms.tsv` row `snes-spc`: same `GRM_SNES_ROM_DIR`, same loader,
  `-noanalysis`, no staleness stamp) because a platform carries the dump script; the driver
  lets the group name `snes` cover every `snes-*` platform, so `check snes` runs both sets (22
  rows). The goldens are the regression net for the emulation model (M/X/E context fix-ups,
  interrupt injection, mapped-block loading); the unit tier (`SpcIplModelTest`,
  `SpcUploadRecoveryProgramTest`) covers the protocol and a synthetic uploader. Cross-check
  against the owner's game-music-extraction corpus reference extracts is manual and opt-in,
  not part of the gate.
- **`nominate` is NES-only** and refuses SNES rows rather than emitting garbage, since a
  SNES cartridge has no iNES header and no `machines/nes-*.yaml` claims it. SNES rows are
  selected from the `grm-9nxj.13` corpus survey (`build-and-test.sh check snes-rom-corpus` →
  `build/snes-rom-corpus/roms.tsv`), which already emits name, size, sha256 and every parsed
  header field per image. `nominate` hashes a ROM dir, decodes each iNES mapper (mirroring `NesRomLoader`'s NES 2.0
  and `DiskDude!`-archaic handling) and resolves the claiming board from the shipped
  descriptors' `ines_mappers`, emitting paste-ready rows. It needs no Ghidra install. A mapper
  no descriptor claims is reported as a **board gap** — the most useful signal the expanded
  set produces, and a candidate for a new descriptor rather than a test failure.
- **Row selection:** `--only`/`--except` take comma-separated manifest ids. `--except` is the
  one that earns its keep: this tier's recurring shape is *one title held back at a known-good
  golden while every other title needs re-blessing* — `megaman` has been that title twice
  (grm-g73, then grm-hum), and blessing it would erase the record the bead depends on. An id not
  in the manifest is a hard **error**, never a silent no-op, because a typo in
  `--except megman` must not bless megaman. Filtered rows are reported as `filtered=N`, not as
  `SKIP` — `SKIP` means the ROM was absent, which is a different fact.
- **`megaman` and its history (resolved).** `megaman` was this tier's long-running problem row,
  and the lesson it left is still the rule: a golden whose diff you can trust is what the tier is
  *for*, so the harness never retries a row or tolerates a delta. It was bistable on 12.1.2
  (grm-g73: two dumps differing only in `refs.intoOverlay 1704 <-> 1703` and
  `instrs.inOverlay 7429 <-> 7431`); on stock 12.1.3 it failed every run, with `refs` ~1744 and an
  unstable `bankComments` of 160/161/162 (the grm-9wl6 A/B, 2026-08-22, which held source
  byte-identical and flipped only `ghidraTargetVersion`); since 2026-09-20 (grm-qp5x.3) the
  reference install runs a locally patched `decompile.exe` carrying the GP-6936 fix (upstream
  #9655), and `megaman` and `wizwarr` are blessed on it. The remaining analysis-order bistability
  of megaman and the other formerly bistable rows (`dodge`, `ff1`, `rcproam`, `dragonpower`,
  `lwings`) was bistable until grm-kon2 and grm-uioc (2026-10-13), which fixed the order races at
  the root; `check all` has since been byte-identical across repeated runs and batch sizes
  (grm-x4y1.3, 2026-10-14). A row that moves between runs now is a determinism bug to file, not a
  known flap.

  Every runner prints `== decompiler: <build> (<sha256>) ==` and the staleness stamp's fourth line
  records the same, so on a *stock* install `megaman` and `wizwarr` fail with the 12.1.3 signature
  and the banner says why. Goldens blessed on the patched build are reproducible only on it,
  which is the accepted cost of the ruling, stated here so nobody bisects the repo for it. 12.1.4
  changed no decompiler source, so the patched binary carried over unchanged (grm-rap8); 12.2 did
  change it, so the same patch was rebuilt on the 12.2 tag (grm-75ey) with a fourth hunk lifting
  12.2's GP-6945 bad-data cap, which otherwise costs banked ROMs real code (grm-6m24); the build
  recipe is in the `ghidra-12-1-3-native-regression-gp6936` bd memory and the known hashes live in
  `grm_decompiler_build_name` (`tools/banktest/lib/common.sh`).

  Expected pass/fail counts go stale faster than anything else in this document, so they are not
  stated here. The `realrom-current-fails` bd memory holds the tier's *current* state (last verified
  result, known failing rows, if any). A bless's own record is its commit message (grm-c8mv):
  `realrom-test.sh bless` prints the count movement and a `Realrom-Bless: <id>` trailer per row to
  paste in, and `git log -p -- tools/banktest/realrom/expected/<id>.dump` is a row's history.
  `docs/realrom-bless-history.md` holds what no commit carries (flaps, held rows, owner rulings)
  plus the frozen pre-grm-c8mv archive, including the retired 12.1.3-toolchain and flap-hash
  records; `realrom-howto` holds the method. See also `grm-qp5x`.
- **Scripted A/B (`tools/banktest/ab-test.sh`, grm-5jjs):** attributing a real-ROM row's
  behaviour to a specific commit (or to a Ghidra toolchain change, via `--toolchain`) used to be
  a hand-run stash/rebuild/diff procedure with an easy-to-forget rebuild step in the middle.
  `ab-test.sh` scripts it: each side gets its own throwaway `git worktree` and therefore its own
  isolated `build/ghidra-home`, so a stale-build comparison is structurally impossible rather
  than a discipline to remember. It asserts the two sides' installed-extension identities differ
  before trusting the comparison, supports `--repeat N` for sticky/nondeterministic rows
  (`bistable-golden-sticky-states`), `--raise-sample N` for line-level attribution, and warns
  against single-row `--only` selections that can mask order-dependent movement (`grm-82u3`,
  the `tmnt` case above). Run `tools/banktest/ab-test.sh --help` for the full flag reference.
  One caveat found while verifying it: its identity guard uses `ext_identity()`
  (`lib/common.sh`), which was observed to differ across two builds of the *same* commit built
  in two different worktree paths even though the resulting dumps were byte-identical — so an
  `ext_identity()` mismatch does not by itself prove the sides differ in source. The
  dump-vs-dump diff the script prints is the trustworthy signal; treat the identity line as a
  sanity check, not a proof.

  The cause is **grm-eyn**: Ghidra's switch recovery over-reads several of this ROM's jump
  tables, planting spurious computed-jump targets that act as disassembly seeds. Because 6502
  instruction alignment is 1, a spurious seed and the legitimate instruction flow produce two
  different, self-consistent decodings of the same bytes, and whichever lands first wins. There
  is no configuration workaround — forcing single-threaded analysis
  (`-Dcpu.core.override=1`) changes the values and lowers the rate but does not remove it.
  Diagnose with `tools/banktest/probe/DeterminismProbe.java`.
- **Hash-pinned identity:** `tools/banktest/realrom/manifest.tsv` — documented in
  `tools/banktest/realrom/README.md`, which also explains why the manifest carries no `#`
  preamble — pins each title by whole-file
  **SHA-256**. The driver hash-indexes the supplied dir(s) and matches by content, so it is
  filename-independent (sidesteps the parenthesis-rename and bad-dump-header traps) and a ROM
  that is absent or a *different* dump **SKIPs** — never a spurious FAIL. Only a present,
  hash-matched ROM whose dump differs from its golden FAILs. A run that matches nothing exits 0
  (`SKIPPED`), so the tier is safe to ship for users without ROMs.
- **Copyright-safe goldens:** `RealRomDump.java` (name-agnostic, read-only) emits only *derived*
  metadata — block/overlay layout, overlay-space/ref/comment/warning counts, the program
  SHA-256, the SHA-256 of the **PRG slice** alone (the per-game identity key a curated
  descriptor is written against), and a bounded, sorted **sample** of `bank -> …` comments,
  cross-bank overlay refs, and warning bookmarks. **No ROM bytes and no disassembled
  instructions**, so `expected/*.dump` is committable though the ROMs are not. The `bank ? …`
  **gap comments** an unresolved switch site carries beside its bookmark (grm-3ou part 2) are
  deliberately *not* sampled here — `count bankComments` means resolved sites and stays that
  way — so they are pinned only by the synthetic `COMMENT` lines and by the 1:1 pairing with a
  bookmark that `BankGapCommentProgramTest` asserts.
- **Bless discipline:** same as Tier 3 — regenerate with `bless`, review the `expected/*.dump`
  diff, commit deliberately. Because ROMs aren't in the repo, only someone with the pinned dump
  can re-bless.
