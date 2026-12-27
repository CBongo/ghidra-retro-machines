# Hash-pinned real-ROM regression set

`manifest.tsv` is the row list for the optional real-ROM tier — a regression net that runs
the shipped NES board descriptors against *actual commercial cartridges*, the fidelity
check synthetic fixtures can't give. `manifest-snes.tsv` (bead `grm-9nxj.15`) does the same
job for the **SNES cartridge loader**, from a different environment variable and against a
different platform. Neither is part of the default gate. See
[`docs/testing.md`](../../../docs/testing.md) for where this tier sits among the others,
and `../realrom-test.sh` for the driver.

**ROM binaries are not committed.** They are copyrighted and user-supplied; you point the
driver at directories you already have:

```bash
bash tools/banktest/realrom-test.sh check [SET ...] [--only|--except <ids>] <romdir> [<romdir> ...]
bash tools/banktest/realrom-test.sh bless [SET ...] [--only|--except <ids>] <romdir> [<romdir> ...]
```

(or set `GRM_ROM_DIR`/`GRM_SNES_ROM_DIR`).

A run with SKIPped rows (ROM not found) still exits 0, but prints `REALROM check: OK (PARTIAL: N
skipped)` rather than a bare `OK`; pass `--require-all` to make any skip exit nonzero. Every
`analyzeHeadless` row runs under a timeout (default 200s + 90s per program; `GRM_HEADLESS_TIMEOUT=S`
sets a flat limit, `0` disables, `GRM_HEADLESS_TIMEOUT_BASE`/`_PER_PROGRAM` tune it); a timeout
FAILs that row (bead grm-x4y1.2).

**Batching (bead `grm-x4y1.3`).** Rows are imported several to a JVM: `--batch-size N` (or
`GRM_REALROM_BATCH_SIZE`; the flag wins; `1` = one `analyzeHeadless` per row; default 20,
measured: `check all` 537s per-row vs 376s batched) runs one `analyzeHeadless` with several `-import` args and the dump postScript once per
program. Imports stay serial inside the JVM; only JVM startup is shared. Rows share a batch only
if their import is identical apart from the file (same platform, same loader-opts column);
`--keep-project` forces size 1. The output keeps its per-row `-- id (title): importing ...` /
`PASS` lines, with `BATCH n=<k> flush=<reason>` lines between batches, and the timeout scales with
the batch (200s + 90s per program). Failure handling differs for two cases on purpose:

- a batch that crashes or times out, or a row whose section or `REALROM END` is missing, is
  re-run **solo** (crash attribution) — a `NOTE: batch N FALLBACK` line says so;
- a row whose batched dump simply **differs from its golden** is *not* silently replaced by a solo
  result. It stays FAIL; up to `GRM_REALROM_SOLO_RERUNS` (default 3) solo reruns are made as a
  diagnostic (bead grm-u7cy) and the row is labelled `BATCH-DEPENDENT` (every solo rerun passes:
  a batch-sensitivity bug, file a bead), `FLAKY` (they disagree: nondeterministic even solo, not a
  batch leak) or `genuine diff` (every one fails; `NONDETERMINISTIC` is appended if the dumps
  differ from each other). One sample cannot tell batch-dependent from flaky. `bless` refuses to write a batched dump that a solo import does not reproduce
  (it makes that solo import only when the dump would change the golden).

The goldens under `expected/` — our derived,
copyright-safe analysis metadata, never ROM bytes or disassembly — *are* committed.

## The sets

Row selection is by **positional set name** (bead `grm-ughg`), not a flag per platform. Sets
are declared in [`sets.tsv`](sets.tsv), and platform groups (every set on one platform, plus
the driver's own `all`, every set on every platform) are derived from
[`platforms.tsv`](platforms.tsv) — see "`sets.tsv` and `platforms.tsv`" below. `--list-sets`
prints the resolved table. Sets **compose** and are deduplicated by id, so naming several is
safe.

| set | platform | manifest(s) | rows | what |
| --- | --- | --- | --- | --- |
| `core` | nes | both | kicarus, cv2, tmnt, smb, zelda | Always-run floor (about a minute, ~50s measured 2026-10-14): the two stable grm-mu7 victims and three controls. **The default for a bare `check`.** |
| `nes-curated` | nes | `manifest.tsv` | every row | The curated NES minimum: one representative title per shipped board, plus fuller coverage of the boards where a single title proves least — Bandai FCG (mappers 16/157/159), the newest addition when the set was assembled. |
| `nes-gme` | nes | `manifest-gme.tsv` | every row | The expanded NES reference set: titles of interest to the parent game-music-extraction project. Deliberately *not* a gate — a reference point for planning and an occasional thorough check. |
| `snes-spc` | snes-spc | `manifest-snes-spc.tsv` | every row | SNES SPC700 sound-driver upload recovery (bead `grm-1.7.3`): the 65816 is emulated against the SPC700 IPL handshake model and the dump pins, per title, which entry strategy produced the result, the SPC700 entry address and each uploaded block's destination, length, 65816 issuer address and SHA-256 -- hashes only, never bytes. Imports with `-noanalysis`, like `snes-cart`. |
| `snes-spc-analysis` | snes-spc-analysis | `manifest-snes-spc-analysis.tsv` | every row | **OPT-IN** (`sets.tsv` `opt_in=yes`: in no platform group and not in `all`; run `check snes-spc-analysis`). SPC700 AUTO-ANALYSIS census (bead `grm-gipk.10`): `SpcAnalysisRealRomDump.java` recovers the upload, materializes the SPC700 program in memory, runs auto-analysis on it and pins instruction and function counts, every computed jump/call with its resolved-target count, RET/RETI sites a RET-trick analyzer resolved (with targets) and the Error bookmark count -- counts and addresses only. The cartridge imports `-noanalysis`. After changing any SPC700 analyzer or `data/languages/spc700*.sinc`, run `realrom-test.sh check snes-spc-analysis`: nothing else in the real-ROM tier analyzes SPC700. Does not refresh the NES staleness stamp. |
| `spc-snap` | spc-snap | `manifest-spc-snap.tsv` | every row (11: one or more per game folder -- FF2 Town and Battle, FF4, FF5, FF6, Chrono Trigger, Secret of Mana, F-Zero, Super Mario World, Gundam/GD3, Lemmings) | **OPT-IN** (`sets.tsv` `opt_in=yes`: in no platform group and not in `all`; run `check spc-snap`). Real `.spc` sound-state snapshots (bead `grm-c9d.9`), imported with `SpcSnapshotLoader` and analysis ON, so the stack-chain entry recovery (`SpcStackChain`: the live return addresses above SP, labelled `SPC_RET_n`, with each call's target `SPC_CALLEE_n`) is what is under test. `SpcSnapRealRomDump.java` pins the block inventory, header registers, entry source, recovered frames and the reason the walk stopped, the seeded labels with the decoded mnemonic, instruction/function/Error counts and a backward-flow check on the outermost frame (the main-loop signature). The corpus is the owner's; `GRM_SPC_SNAP_DIR` holds its game folders (`;`-separated, depth 1, `.spc`). Emits counts, addresses and mnemonics only -- no RAM bytes. |
| `snes-analysis` | snes-analysis | `manifest-snes-analysis.tsv` | every row | SNES 65816 AUTO-ANALYSIS width census (bead `grm-9nxj.5`): the only SNES rows imported WITH analysis. `W65816WidthDump.java` pins instruction and function counts, instructions bucketed by the (E,M,X) context they decoded under, desync opcodes (BRK/COP/WDM/STP), each CPU vector's target and whether code was decoded there, JSR/JSL whose target decoded at a different width than the caller holds, functions returning at a different width than they entered, and computed flows with/without targets -- counts and addresses only, never bytes. Every grm-9nxj.5 increment is judged by its diff here. Does not refresh the NES staleness stamp. |
| `snes-cart` | snes | `manifest-snes.tsv` | every row | The SNES loader set: cartridges covering the alt-board axis the NES GME corpus does not — SA-1, SuperFX 1/2, DSP-1 in both LoROM and HiROM form, S-DD1, CX4, the one genuine ExHiROM, a clean/copier pair on each of two titles, and one cartridge whose declared map mode contradicts its header location. |

| `c64-prg` | c64 | `manifest-c64.tsv` | every row (19; owner kept the first 10, bead `grm-t3n.1`; ACS G/B/O added by `grm-arbi.3`; container row `c64_acs_kernel` by `grm-t3n.3`; container row `c64_bt1_main` by `grm-i5zg`: member `EA_CHAIN_T21S00.prg`, the Bard's Tale I game program on track 21, of the `.g64` raw-track original; container rows `c64_mom_kernel`, `c64_rds_kernel` by `grm-xmd8`: the EA boot images of mailmons.d64 and racdesa.d64; container row `c64_7cg_kernel` by `grm-xmd8`: member `EA_BOOT_1000.prg`, the boot image of 7CITIES1.D64 (a rebuilt EA2 loader, derived by shape); container row `c64_acs_music` by `grm-xmd8`: member `EA_DECRYPTED_M.prg`, the ACS music driver the kernel decrypts after loading it) | Commodore 64 `.prg` real programs (Summer Games, Seven Cities of Gold, Marble Madness, ACS, Sidplayer), imported with `C64PrgLoader` and analysis ON, dumped by the shared `C64RealRomDump.java` (instruction/function/undefined-byte counts, BIT-skip census, decrypt/copy-loop outcome counts; `RealRomDump.java` hard-codes NES invariants). ROM dirs from `GRM_C64_ROM_DIR` (`;`-separated; depth 1 only). Does not refresh the NES staleness stamp (`stamps_staleness=no`: it says nothing about NES bank-switch analysis). `nominate` is NES-only. |
| `c64-vsf` | c64-vsf | `manifest-c64-vsf.tsv` | every row (1: `marb_0600`, Marble Madness at its game entry; bead `grm-hqa`) | **OPT-IN** (`sets.tsv` `opt_in=yes`: in no platform group and not in `all`; run `check c64-vsf`), because the `.vsf` files are the owner's own VICE captures of copyrighted programs and exist on one machine (`GRM_C64_VSF_DIR`, `;`-separated, depth 1, `.vsf` only), the same standing as `spc-snap`. `C64VsfSnapshotLoader`, analysis ON, `C64VsfRealRomDump.java`: block inventory, the `EMUSTATE.*` Program Info (VICE version, CLK, PC, banking, drive PC), the entry symbol with its mnemonic and plate comment, instruction/function/symbol/Error counts. **The dump covers only the first (C64) Program**: the headless importer analyzes and runs postScripts on the primary Program only (`HeadlessAnalyzer` TODO GP-2965) and saves the 1541 drive Program unanalyzed afterwards, so the drive Program is checked by the JUnit test, and the dump records its PC from the primary's Program Info. Run it after changing `C64VsfSnapshotLoader` or `VsfSnapshot`. |
| `c64-boot` | c64-boot | `manifest-c64-boot.tsv` | every row (4: ACS, another ACS build, Mail Order Monsters, Seven Cities of Gold; bead `grm-5c93.5`) | **OPT-IN** (needs the user's own KERNAL and BASIC images, `GRM_C64_KERNAL` and `GRM_C64_BASIC`). `C64DiskBootLoader` boots the disk and stops at the stage in the row's `loader_opts`; `C64VsfRealRomDump.java` adds one `stage` line per stage bookmark. A `loader_opts` word `@VAR` is the file that variable names: its contents are in the cache key, and a row whose file is missing SKIPs. A word `@zip:<zip sha256>:<member sha256>` is a file inside another indexed zip, staged by `py/zipmember.py` (`grm-1.12.34`: the second ROM page of a TI cartridge). The goldens were blessed on KERNAL 901227-03 and BASIC 901226-01. |
| `apple2` | apple2 | `manifest-apple2.tsv` | every row (5; bead `grm-1.10.18`) | Apple II real programs extracted from 4am-crack `.zip` containers: Ultima IV side A (`U_LT4`, a DOS 3.3 B file), Ultima V disk 1A (`STARTUP`, a ProDOS BIN) and Archon's boot stage (`BOOT0#060800`, the five sectors the Disk II boot ROM loads from a disk with no file system, via `AppleBootFileSystem`, grm-1.10.7) and the stage those sectors load (`BOOT1_A806#06A000`: the EA loader's tracks 1-2 at `$A000-$BFFF`, entered at `$A806`, via `AppleBootStages`, grm-1.10.41) and what that stage loads before it enters the game (`BOOT2_5FF8#060800`: `$0800-$95FF`, found by running the loader on `retromachines.cpu.Nmos6502` with its disk routines hooked, grm-1.10.42). The row's `member` is a nested path `zip-entry::file` (`::` separates levels, parentheses travel as `~lp~`/`~rp~` because `analyzeHeadless.bat` chokes on them); `ExtractContainerMember.java` walks Ghidra's FSRL nesting (zip -> `.dsk` via `Dos33FileSystem`/`ProdosFileSystem` -> file) and, for a `NAME#TTAAAA` file, wraps the bytes as AppleSingle (ProDOS File Info, Real Name, data fork) so the load address and the name survive the plain-file import; `member_sha256` pins that wrapped form (re-pinned when grm-1.10.7 added the Real Name entry; the data forks are unchanged). Imported with `AppleProgramLoader`, analysis ON, dumped by `Apple2RealRomDump.java` (blocks, instruction/function/string counts, soft-switch reference census, bank-comment sample; metadata only). ROM dirs from `GRM_APPLE2_ROM_DIR` (`;`-separated; depth 1 only). No staleness stamp. |
| `apple2gs` | apple2gs | `manifest-apple2gs.tsv` | every row (4; bead `grm-1.10.46`) | Apple IIgs OMF load files from `.2mg` disk images: a game, a tool set, a desk accessory and a file system translator (`AppleOmfLoader`, analysis ON) |
| `atari8` | atari8 | `manifest-atari8.tsv` | every row (12; bead `grm-1.11.14`) | Atari 8-bit real programs: Jumpman and Summer Games side A as the program their boot loader reads (`BOOTSTAGE.xex`, `AtariBootRun`, grm-1.11.21), Ballblazer (a protected `.atx` whose loader drives the serial port itself, grm-1.11.23 and grm-1.11.27) likewise, M.U.L.E. (the game behind its interactive title, grm-1.11.30) and The Last V8 (a `.cas` tape, grm-1.11.16) likewise, Laser Chess and Ancient Empire (SAVEd BASIC, grm-1.11.28), Seven Cities of Gold side A as its boot sectors (`BOOTSECTORS.boot`, grm-1.11.5), Boulder Dash (a binary load file), Congo Bongo (16K `.car`), River Raid (raw 8K cartridge, grm-1.11.11) and Flight Simulator II (128K bank-switched `.car`, grm-1.11.22) (`AtariProgramLoader`, analysis ON, `AtariRealRomDump.java`); ROM dirs from `GRM_ATARI8_ROM_DIR` (`;`-separated). Every row is staged as `<id>.boot`, because the loader reads a file name only to accept boot sectors; the other kinds are told by their bytes. |
| `atari8-boot` | atari8-boot | `manifest-atari8-boot.tsv` | every row (2; bead `grm-1.11.31`) | **OPT-IN** (needs the user's own OS ROM, `GRM_ATARI8_OS_ROM`; blessed on the 10K 400/800 OS Rev B NTSC, sha256 `63973d5e...`). Archon and Archon II (protected `.atx` disks that check the OS ROM and decrypt themselves), booted by the import with the owner's ROM and stopped at a fixed stage. `AtariDiskBootLoader`, analysis ON, `AtariRealRomDump.java`. |
| `ti99` | ti99 | `manifest-ti99.tsv` | every row (9; beads `grm-1.12.19`, `grm-1.12.34`) | TI-99/4A cartridge ROMs: Parsec, Alpiner, Popeye, Burger Builder, the first page of Extended BASIC v110, and with both ROM pages Dig Dug, Computer War, Pac-Man and Extended BASIC v110 (`TiCartridgeLoader`, analysis ON, `TiRealRomDump.java`: workspaces, marks, words after calls, port comments, interrupt hook; grm-1.12.19). ROM dirs from `GRM_TI99_ROM_DIR` (`;`-separated, depth 1). A row stages one file, so the GROM and the second page are not found beside it |
| `ti99-grom` | ti99-grom | `manifest-ti99-grom.tsv` | every row (4; bead `grm-1.12.25`) | TI-99/4A cartridge GROMs in GPL: Parsec, Alpiner, Popeye and Extended BASIC v110 (`TiGromLoader`, analysis ON, `TiGromRealRomDump.java`: header entries, argument bytes of each `CALL`, `CASE` rows, the machine code of each `XML`; grm-1.12.25). Same ROM dirs as `ti99`. Extended BASIC's errors are known (grm-1.12.30) |

Platform groups, derived from `platforms.tsv`: **`nes`** (`nes-curated` + `nes-gme`, 37 rows —
what the removed `--all` flag meant) and **`snes`** (`snes-cart` + `snes-spc`, 22
rows — what the removed `--snes` flag meant). **`all`** is the driver's own union of every set on every
platform except opt-in sets (119 rows today, including the 19 `c64-prg`, 5 `apple2`, 4 `apple2gs`, 12 `atari8`, 9 `ti99` and 4 `ti99-grom` rows) — the word that changed meaning in `grm-ughg`, since before it there was no
bare `all` at all, only the `--all` flag meaning "both NES manifests."

```bash
bash tools/banktest/realrom-test.sh check <romdir>              # core floor (default), 5 rows
bash tools/banktest/realrom-test.sh check nes-curated <romdir>  # curated NES set only
bash tools/banktest/realrom-test.sh check nes-gme <romdir>      # NES GME set only
bash tools/banktest/realrom-test.sh check nes <romdir>          # both NES manifests
bash tools/banktest/realrom-test.sh check snes <romdir>         # SNES set only
bash tools/banktest/realrom-test.sh check all <romdir>          # every set, every platform
```

**Bistability check (`grm-2a2a.11`).** `realrom-test.sh repeat N [SET ...] --only <ids>` imports each
named row N times solo (fresh import every time, never from `build/realrom-cache`, batch size 1) and
prints, per row, the distinct dump sha256s with counts and whether each equals the golden, e.g.
`contra  10 runs  1 distinct  ok` or `megaman  4 runs  2 distinct  BISTABLE  a1b2..x3  c4d5..x1`.
One dump per variant is kept in the work dir (`<id>.v<k>.dump`) to diff. Exit 0 only if every row
has exactly 1 distinct dump. `--only` is required; it stages the build like `check` (`--no-build`
honoured) and never refreshes the staleness stamp. A clean streak does not retire a bistable bead
(`bd recall bistable-golden-sticky-states`).

**The old `--gme`/`--all`/`--snes` flags were removed in grm-x4y1.5** and now exit 2 with a hint
(`--gme` → `nes-gme`, `--all` → `nes`, `--snes` → `snes`; no flag used to mean `nes-curated`). Sets
*select* rather than adding to a running total, and every run announces which sets it resolved and
the rows they expanded to — a set silently meaning "the GME set *plus* the curated set" would
be a costly surprise under `bless`, re-blessing goldens you never asked about.

**`nes` means the two NES manifests, and deliberately does *not* include `snes`.** The SNES rows
come from a different environment variable, a different loader (`SnesRomLoader`), and a
different dump script, and they assert loader *layout* rather than banking analysis — so folding
them into the NES platform group would make "the NES tier" silently SKIP thirteen rows on any
machine that has NES ROMs and no SNES ones. Reach for `all` to run both platforms in one
invocation: a platform whose ROM-dir variable is unset SKIPs its rows loudly rather than killing
the run, and only refuses outright if *no* platform has any dirs at all.

For the same reason, a `snes`-only run **does not refresh the `REALROM STALENESS:` stamp** —
`platforms.tsv` declares `stamps_staleness=no` for the SNES platform, not a check on the set's
name. That stamp answers one question — "has anyone checked real-ROM *analysis* regressions at
this commit" — and the SNES rows import with `-noanalysis`. The run says so out loud rather than
letting a loader pass mark the analysis tier freshly verified. As of `grm-ughg` the stamp also
records, as a third line, which sets a run resolved, so a `core`-only run is visibly *not* the
full-tier requirement below, and a stamp written before this change reads as "unknown
(pre-grm-ughg stamp)" rather than guessing its scope.

## `sets.tsv` and `platforms.tsv`

Two small tables carry everything that used to be a `case` block or a scattered flag check:

- **`sets.tsv`** (`set`, `platform`, `manifests`, `rows`, `description`) names each set, which
  platform it belongs to, which manifest file(s) it draws from, and which row ids it selects
  (`*` for "every row in those manifests," or a comma list for a cross-manifest subset like
  `core`). Adding a set — a new curated slice of an existing manifest, say — is a row here.
- **`platforms.tsv`** (`platform`, `rom_dir_env`, `image_exts`, `copy_ext`, `loader`,
  `dump_script`, `import_args`, `nominate`, `stamps_staleness`, `fallback_chunk`) names
  everything that differs *per platform*: the ROM-dir environment variable, the file extensions
  the sha256 index scans, the extension of the temp copy the import sees, the Ghidra loader,
  the dump post-script, extra `analyzeHeadless` arguments (`-noanalysis` for SNES), whether
  `nominate` supports the platform, whether a row on this platform refreshes the
  `REALROM STALENESS:` stamp, and which `build-and-test.sh` chunk to name in an isolation hint.
  **Adding a platform — a future PSX ISO tier, say — is a row in each table, not a code
  change**: `realrom-test.sh` resolves every per-row parameter from `platforms.tsv` rather than
  branching on platform name.

### What differs per platform

Everything platform-specific is one `case` block near the top of `realrom-test.sh`, not
branches scattered through it: the manifest, the loader, the dump `-postScript`, the ROM-dir
environment variable, the file extensions the sha256 index scans (`.nes`; or `.sfc .smc .fig
.swc` for SNES — a SNES collection uses all four interchangeably and the copier-headered rows
are precisely the `.smc` ones), the extension of the temp copy the import sees, and whether
analysis runs at all. The SNES rows import with `-noanalysis`: they are loader rows, nothing
the dump emits depends on auto-analysis, and skipping it is both much faster on a 4–6 MB
cartridge and immune to the analysis-order sensitivity that used to make some NES rows unstable.

The SNES rows use **`SnesRealRomDump.java`**, not `RealRomDump.java`, and not
`VerifyBankTest.java`. `RealRomDump` is entirely about the NES banking model — overlay
spaces, cross-bank references, bank-switch comments — and `SnesRomLoader` creates *no*
overlays at all, so every one of those counters would read zero on every row forever.
`VerifyBankTest` was the other tempting reuse and is the worse one: it dispatches on fixture
*name*, an unrecognized name falls through to the C64 default and prints plausible nonsense
instead of failing, and its `snestest` branch is written against the synthetic fixture's own
specifics (reset target `$008000`, a single `ROM_00_8000`) that no real cartridge shares.
What `SnesRealRomDump` emits instead is what a cartridge import actually establishes: the
parsed header (map type, copier flag, map-mode and chipset bytes, declared sizes, title,
FastROM, and whether the declared mapping agrees with where the header was found), the ten
CPU vectors, a sorted block inventory with each byte-mapped block's mirror source, a
per-mirror **boolean** saying whether reading through it yields its source's bytes, block and
symbol counts, and the reset entry point. No ROM bytes, ever.

### The clean/copier pairs

Two titles appear **twice**, differing only in the 512-byte copier header the dumping
hardware prepended: `pilotwings`/`pilotwingscopier` and `starfox`/`starfoxcopier`. This is
the real-ROM form of the principle the synthetic `snestest`/`snestestcopier` fixtures already
encode — a copier-detection regression shifts *every* offset in the image, so it cannot pass
by matching one golden of a pair.

`pilotwings` is the cleaner control: its two goldens differ **only** in the program name, the
sha256, and `copier=true`, because the loader strips the header and the two images are
otherwise the same cartridge. The Star Fox pair is also a *revision* pair (V1.0 vs Rev 2), so
its diff legitimately includes moved vectors and a moved entry point; useful, but it cannot
isolate the copier variable the way Pilotwings does.

### Two rows that pin a disagreement rather than a success

- **`marioearlyyears`** (Mario's Early Years - Fun with Numbers) declares HiROM but its header
  sits at `$7FC0`, where a LoROM header belongs. `SnesRomLoader` **reports and proceeds**
  rather than refusing (see its "Reported, not refused" comment) — the header validated its
  own checksum, so this is a real cartridge saying something surprising, and the map mode is
  what the hardware wires. This row pins that behaviour.
- **`tofphant`** (Tales of Phantasia) is the corpus's only genuine ExHiROM, 6 MB and
  copier-headered, and its header is likewise at `$7FC0`. Its golden pins **known-incomplete**
  ExHiROM behaviour: `SnesAddressMap` models ExHiROM only as far as HiROM arithmetic over the
  first 4 MiB, so this cartridge's blocks past 4 MB wrap to bank `$00` and swallow the
  low-RAM and IO windows (the golden shows `blocks.volatile 0` and a `ROM_00_0000` block), and
  the HiROM system-bank mirrors are created a full 64 KiB wide where hardware shows only the
  upper half. **Do not read this golden as an assertion that the layout is right.** It is a
  deterministic record of what the loader does today, so that fixing it shows up as a
  reviewable diff instead of silently.

### Deliberately excluded

**`Super Adventure Island (USA).sfc` is not here, and that is not an oversight.** Its map-mode
byte parses as `MapType.UNKNOWN`, so `SnesRomLoader` refuses it outright — it needs a
*rejection-shaped* row, not a golden. `analyzeHeadless` exits 0 even when a loader refuses
(the `headless-rejection-exit-zero` bd memory; CLAUDE.md's loader rule), so such a row must
assert on log content and on the absence of a committed program, which this driver has no
shape for. It belongs to bead `grm-9nxj.14` and becomes an ordinary positive row once the
map-type override option exists there.

Each row costs a headless import — median ~7s, worst ~52s, so a full 33-row `check nes` run
is about 6 minutes (measured 2026-08-31, bead `grm-yfma`; see docs/testing.md "How long the
gates actually take"). The expanded set is opt-in because it needs user-supplied hash-pinned
ROMs this repo cannot ship, not because it is slow. An id must be unique **across every manifest** — ids name goldens and name the ROM
copy the import sees, so a duplicate would import twice and let the second row silently
overwrite the first's golden. The driver hard-errors on that rather than letting it look
like success.

### Populating the expanded set (NES only)

`nominate` is **NES-only** and refuses SNES rows rather than emitting garbage: it decodes iNES
headers and resolves `machines/nes-*.yaml`, neither of which means anything for a SNES
cartridge. SNES rows are selected instead from the `grm-9nxj.13` corpus survey
(`bash tools/banktest/build-and-test.sh check snes-rom-corpus` produces
`build/snes-rom-corpus/roms.tsv`), which emits name, size, sha256 and every parsed header
field per image. That is where the current thirteen rows and their hashes came from;
re-deriving a hash by hand is how a wrong pin gets in.

`nominate` does the three error-prone steps for you — hashing the dump, decoding the iNES
mapper byte (including the NES 2.0 and `DiskDude!`-archaic header forms that
`NesRomLoader` special-cases), and resolving which shipped board claims that mapper:

```bash
bash tools/banktest/realrom-test.sh nominate <romdir> [<romdir> ...]
```

It emits paste-ready rows. Where a ROM sits in a per-title subdirectory, that directory
name becomes the `id`; otherwise the file's base name does. Titles already pinned in
either manifest are reported rather than re-nominated, and it needs no Ghidra install.

When several dumps of one title are present (same name once the `[...]` tags are stripped;
`(...)` region/revision groups are kept, so `(U)` and `(E)` stay separate titles), only the
best is nominated, ranked as in "Which dump each NES row pins" above: `[!]` > untagged >
`[o]` `[b]` `[a]` `[h]` `[t]` `[f]` `[p]`, the worst tag on a file deciding its tier. The
others are listed as comments. A title that is already pinned nominates nothing more, but a
dump of a better tier than the pin is flagged `BETTER ... consider retargeting` (grm-m1ub).

A mapper no shipped descriptor claims is reported as a comment rather than a row. **That
is a board gap, not a bad dump** — it is the most useful thing the expanded set surfaces,
and a candidate for a new descriptor.

## A note on `wizwarr`

`wizwarr` in game-music-extraction means **Wizards & Warriors (U)**. The row this
repository originally called `wizwarr` is its *sequel*, Ironsword — so that row is now
`ironsword`, freeing the shorthand to mean what it means everywhere else. Both are worth
keeping: Ironsword's `FUN_ffc0` drove the store-forwarding work (grm-mej.1, grm-6pi) and
exercises idioms likely to appear elsewhere.

## Why every row is pinned by hash

Each row pins one exact known-good dump by whole-file **SHA-256**, and the driver
hash-indexes the supplied directories rather than matching filenames. That makes the tier
filename-independent (sidestepping the parenthesis-rename and bad-dump-header traps) and
means a ROM that is **absent, or a different dump, SKIPs** — never a spurious FAIL. Only a
present, hash-matched ROM whose dump differs from its golden FAILs. A run that matches
nothing exits 0, so the tier is safe to ship for users with no ROMs at all.

### Which dump each NES row pins (grm-cssm)

**Pin a GoodNES-verified `[!]` dump.** An untagged clean dump comes next; an `[o#]` overdump,
`[b#]` bad dump, `[a#]` alternate, or `[h#]`/`[t#]`/`[f#]`/`[p#]` hack/trainer/fix/pirate only
if nothing better exists, and never a different region or revision silently. The `title` column
carries the GoodNES filename of the pinned file, so its tags *are* the dump tier.

As of 2026-10-16 every NES row pins a `[!]` dump. The retarget (grm-cssm) kept every
id. All rows but one had byte-identical PRG, so their goldens changed only in the `sha256` line
(and `kicarus` one byte in `prgsha256` -- its old untagged pin was V1.0 with one corrupt byte,
nothing else moved). The exception is `drmario`: its old `[o4]` pin was V1.0's 32 KiB PRG and
CHR repeated four times behind a `DiskDude!` header, which manufactured three phantom
`W8000_M0_B2/4/6` overlays; the real cartridge has one 32 KiB bank and no overlays.

`megaman` and `megaman3` were a different case: their old untagged pins (`MEGAMAN.NES`,
`MEGAMAN3.NES`) were different *builds* from the `(U) [!]` dumps, not other dumps of them, and
were moved by owner ruling (grm-n2pa). `megaman`'s golden only relocated (same counts; samples in
bank 6 shift +8, in the fixed bank -0x36). `megaman3`'s changed only its hash lines because
analysis reaches nothing but the reset stub and 8 KiB banks 22/23 (the sound engine) -- the one
byte-identical part of the two builds. That row does not exercise the main game code.

Several `[!]` pins live in `All NES Roms (GoodNES)/<region>` subdirs (`USA`, `USA-Europe`,
`Japan-USA`). The driver indexes each dir at depth 1 only, so those region dirs must be listed in
`GRM_ROM_DIR` themselves (`;`-separated, since the path contains spaces).

## Columns

The file is tab-separated with a bare header row. It carries **no `#` comment block on
purpose**: GitHub's tabular viewer has no comment syntax, so line 1 becomes the column
headers and every other line becomes a row. Notes belong here, not in the data file.

| column | meaning |
| --- | --- |
| `id` | Short key. Names the row for `--only`/`--except`, and supplies the default golden name. An id not in this file is a hard error, never a silent no-op. |
| `title` | Human-readable dump name. Display only — matching is by hash. On the SNES rows this is the **exact filename** the corpus survey recorded, so a hash miss can say *which* dump was expected rather than only that one is missing (the `grm-9nxj.15` schema note: pin the input, and let the failure name it). |
| `sha256` | Whole-file SHA-256 of the pinned dump. Compared case- and whitespace-insensitively, and re-checked against the hash Ghidra itself computed after import. |
| `mapper` | NES: iNES mapper number. SNES: the **map-mode byte**, e.g. `0x23`. **Documentation only** — parsed but never used by the driver. |
| `board` | NES: board descriptor the mapper selects. SNES: a descriptive board id (`snes_sa1`, `snes_superfx`, `snes_dsp`, `snes_sdd1`, `snes_cx4`, `snes_lorom`, `snes_hirom`, `snes_exhirom`). **Documentation only**, same as `mapper`. |
| `golden` | Golden file under `expected/`. Defaults to `<id>.dump` when empty. |
| `loader_opts` | Optional; extra `analyzeHeadless` arguments for this title. Empty on most rows. |
| `member` | Container rows only (bead `grm-t3n.3`); empty on every other row. When non-empty, `sha256` pins the **container** image (the `.d64` the ROM-dir index finds) and `member` names one file inside it, e.g. `EA_BOOT_0880.prg`, the synthetic decrypted-kernel member of grm-t3n.6 (named by the entry the EA loader computes, grm-z4va; the extractor wraps such a member as a PC64 `.P00` carrying that name, the C64 counterpart of the Apple `#TTAAAA` AppleSingle wrap, so `member_sha256` pins the wrapped form and the loader still sees the name after the runner renames the file to `<id>.prg`). The runner extracts that member with `ExtractContainerMember.java` (a program-less headless run that mounts the container through `D64FileSystem`) into the work dir and imports the extracted bytes as `<id>.prg`, so the program is named by the row id exactly as for a plain file. Chosen over importing by FSRL because headless `-import` cannot name a member, and the extracted file keeps the existing copy/batch/second-layer-hash path unchanged. The cache key carries the member, its pin and the extract script. Write `-` in `loader_opts` on such a row: the parser (`read` with a tab IFS) collapses adjacent empty fields, so an empty `loader_opts` would shift `member` left. |
| `member_sha256` | Container rows only: SHA-256 of the extracted **member** bytes. Checked right after extraction (a changed decrypt FAILs the row with `member ... sha256 X != manifest member_sha256 Y` before any import) and again against the dump's `REALROM sha256`; the golden consistency check pins this value, not the container's. Required whenever `member` is set. |

**Rows may carry up to nine fields** (`member_sha256` was appended by `grm-t3n.3`; manifests whose header lacks it never use it). A row whose trailing columns are empty (`loader_opts`,
`member`, or both) still ends in the right number of tabs. GitHub's tabular viewer wants a
uniform column count and renders ragged rows badly. The parser treats a trailing empty field and
a missing one identically, so an editor that strips trailing whitespace costs you the rendering,
never the test.

`loader_opts` is expanded **unquoted** onto the headless command line, and it is folded
into the candidate-dump cache key — so editing it forces a fresh import rather than
reusing a stale candidate.

Today only the `zelda` row uses it, to run `RunFromElsewhereTransfer.java` over a copied
code block. That string is a hand-authored per-title fact keyed by hash, living in the
test harness because the shipped extension currently has nowhere to put it;
[`docs/per-game-descriptors-design.md`](../../../docs/per-game-descriptors-design.md) §1.3
covers lifting it into a real per-game descriptor tier, after which this column can go
away.

## Adding a row

1. `sha256sum` the dump you intend to pin (a `[!]` one -- see "Which dump each NES row pins"
   above), and append a row.
2. `bash tools/banktest/realrom-test.sh check --only <id> <romdir>` — expect FAIL with a
   missing golden.
3. Review what the run reports, then `bless --only <id>` and inspect the new
   `expected/<id>.dump` before committing it.

## Diagnostics

Three read-only probes answer "why did this title resolve nothing?", run alongside a normal
import via `REALROM_EXTRA_POSTSCRIPT`. Give each its **own** invocation — the cache key does
not cover them, so a cached `bless` would skip the import they need. Their output is
diagnostic-only and never reaches a golden (the driver's awk carve extracts only the
`REALROM` block). Read the scripts' headers for details; all three are commented at length.

The probes are **independent of production but may share code with each other** (bead
grm-rx1i.16): they re-derive production's rules instead of calling `HelperDiscovery`,
`findHelpers`, `StoredValueScanner` or the descriptor classes (`WindowPlanner`,
`DescriptorExpressions`): a probe-vs-analyzer disagreement is itself a finding. Those classes
became public when grm-isaz.2 split the package, which does not relax the rule. But
the helpers the probes have in common live in `tools/banktest/support/ProbeSupport.java` -- not a
`-postScript`, and never importing a `retromachines` production class.

```bash
REALROM_EXTRA_POSTSCRIPT=BankReachProbe.java    bash tools/banktest/realrom-test.sh check --only <id> <romdir>
REALROM_EXTRA_POSTSCRIPT=HelperShapeProbe.java  bash tools/banktest/realrom-test.sh check --only <id> <romdir>
REALROM_EXTRA_POSTSCRIPT=BankConsumerProbe.java bash tools/banktest/realrom-test.sh check --only <id> <romdir>
```

`REALROM_EXTRA_POSTSCRIPT` takes several scripts separated by `;`, run in order on the one
import (`"JumpTableProbe.java;SymbolNamespaceProbe.java"`), and words after a script's name are
its arguments, as for `REALROM_EXTRA_PRESCRIPT`. Probes are read-only, so stacking them costs
one analysis instead of one per probe (grm-949h.11). `ab-test.sh --probe` still takes one.

They divide the pipeline in three, and it is worth picking the right one rather than running
all three: `BankReachProbe` asks whether the mechanism **write** was seen, `HelperShapeProbe`
asks whether the **call** into a switch helper was resolvable, and `BankConsumerProbe` asks
whether anything **consumes** the switchable window once a bank is known.

- **`BankReachProbe.java`** — separates the three reasons a bank-switch store never fired:
  never disassembled, disassembled but in no function, or reachable and in a function yet
  never annotated. Runs on `memory-latch` (UxROM/AxROM/BNROM/Bandai FCG), `serial-shift`
  (MMC1) and `select-data` (MMC3) — all three take their range from the same `start`/`end`
  params; any other strategy is reported unsupported *by name* rather than silently probed.
  Its `today=` column is production's own output (a `bank ->` EOL comment, or a
  `Bank state becomes unknown here:` warning bookmark — the Phase-3
  `Bank state requirement violated:` bookmarks are excluded, they mark call sites), so it is
  authoritative rather than re-derived. The re-implemented `writesInRange` survives as the
  `mirror.*` columns purely as a cross-check: a non-zero `count mirror.disagree` means one of
  the two is wrong and is always worth chasing (grm-8cq, grm-8iy.2).
- **`HelperShapeProbe.java`** — board-agnostic. For every warning bookmark, reports the
  containing function, its callers (distinguishing `JSR` from a tail-call `JMP`, with the
  instructions preceding each call), the instructions feeding each site, and **which sites
  carry incoming flow of their own**. That last one finds mid-body entry points — an address
  the helper model cannot describe, because `findHelpers` keys on the containing *function*
  while the real argument convention belongs to the entry actually jumped to (grm-nju).
  Its **section 5** carries a private copy of `BoardBankAnalyzer.reachableEntries` and walks
  every call through it, reporting the hop chain, whether the entry reached is mid-body, and
  whether the argument is a constant — i.e. it answers "how much would this be worth?" before
  the work is done. That is how grm-nju was sized: bionic 4 of 5 call sites constant and all 5
  hop-only, ff1 54 of 59, and cv2/blmaster/tmnt zero hops (so **not** this bead's shape —
  their zero resolution has some other cause).
- **`BankConsumerProbe.java`** — the **consumer** side, i.e. the half the other two cannot
  see. Derives the switchable/fixed offset ranges from the descriptor (not from block names —
  on MMC1 the overlay-name union is `8000-ffff`, which cannot distinguish home-mode switchable
  `8000-bfff` from home-mode fixed `c000-ffff`, and that distinction is the whole question),
  censuses every reference into a switchable range by source bucket and ref type, counts
  indirect dispatches, and walks forward from each **fully-known non-home** switch site to see
  whether the recovered bank ever reaches a consumer. Its `refs.intoOverlay.retargeted` is the
  honest fix metric that the retired `refs.intoOverlay` total is not — the latter also counted
  intra-overlay references, which dominate on a healthy title (grm-jwh).
  Used in grm-8iy to refute a consumer-side gate hypothesis and localize all six remaining
  zero-resolvers to call-site helper-argument recovery instead.

### Narrow probes: a lighter alternative to pyghidra-mcp

pyghidra-mcp (`tools/ghidra-mcp/README.md`) is the general route for static questions about a
row. It needs a `--keep-project` import, a venv, and a background server you must remember to
stop. The probes below need none of that. Each one is a single read-only postScript that runs
inside the row's normal import, and its output is fenced off the golden. **Use one when it
already answers your question, and especially when you are running the row anyway.** Use MCP
for open-ended exploration, or when the next question depends on the last answer. Reusing a
probe is not the "bespoke probe" `AGENTS.md` warns against. Writing a new one per question is.

To compare a probe's output between two builds, run `ab-test.sh <SET> --only <ids> REF_A REF_B
--probe <Name>.java` (probe env vars are inherited by both sides; the invoking tree's probe copy is
forced onto both worktrees; add `--probe-own` when the current probe cannot compile on an older
ref); it prints `probe-movement=YES|NO|UNKNOWN`. For two kept work dirs use
`python -I tools/banktest/py/probediff.py diff --script <Name> <dirA> <dirB>`.

| Probe | Answers | Input |
|---|---|---|
| `SiteStateProbe.java` | At each site: owning function, EOL comment, every outgoing and incoming ref with type and source, the instruction falling into it, and the head of its fall-through run with that head's incoming refs (what flow disassembled it) | `GRM_SITES=c183,PRG_ALL_B2::8573` (default space unless qualified) |
| `ShadowBitsProbe.java` | Why `ShadowBits` inference fixes what it does at each RAM cell: eligibility, the census's decline counts (placed indexed, RMW, assumed, unplaceable, undisassembled), each direct store's constant/preserved/unknown bits, and every raw store-shaped position still counted against the cell. One `SBP` line per cell (`grm-hb6.33`) | `GRM_SB_CELLS=100,25` (default space unless qualified) |
| `PointerCensus.java` | Any row: every pointer data item (top level and pointer-array elements), one `PTRC p` line each with its bytes, target, target kind (function entry / instruction / data / undefined / unmapped) and who references it, then `PTRC summary` by kind. For an A/B of a stock pointer option, rerun with `REALROM_EXTRA_PRESCRIPT="SetAnalyzerOption.java analyzer:Reference option:References_to_Pointers value:false"` and diff the sorted `PTRC p` lines. A pointer onto a function entry is an unknowable way in for the 65816 DP/DBR seed solvers (`grm-9nxj.62`). Run with `REALROM_EXTRA_POSTSCRIPT=PointerCensus.java REALROM_WORK_DIR=<dir>` | none |
| `SymbolNamespaceProbe.java` | Every symbol at each site with its namespace path, and whether the enclosing function's body contains the site; `ALL` dumps every symbol, for diffing two runs | `GRM_NS_SITES=…` or `ALL` |
| `JumpTableProbe.java` | Every computed jump and its recovered targets (`targets=` counts DISTINCT targets, not table slots), plus each switch's `[JumpTableBound]` comment | — |
| `FlowOverrideProbe.java` | Every instruction carrying a flow override (e.g. Shared Return Calls' `CALL_RETURN`), with its effective flow type and flow refs, for diffing which branches two runs treat as tail calls (`grm-6m24`). A `BRANCH` override on a conditional branch is ours, not stock: `ConditionalTailCallNarrowingAnalyzer` pins branches into entries with no `JSR`/pointer reference so Shared Return Calls leaves them alone (`grm-6m24.1`) | — |
| `RetargetedRefProbe.java` | EVERY base-to-overlay reference, i.e. the full population `RealRomDump` counts as `refs.intoOverlay.retargeted` but only samples, for naming the refs behind a moved count (`grm-6m24`); with `GRM_INTRAREF=1` also every overlay-to-overlay one (`refs.intoOverlay.intraOverlay`, `grm-deve`) | `GRM_INTRAREF=1` (optional) |
| `RefsIntoRangeProbe.java` | Every reference INTO an address range from OUTSIDE it, i.e. how analysis first reaches a block of code whose internal calls only point at each other (`grm-6m24`) | `GRM_RANGE=<space>::<start>-<end>` |
| `BankContextProbe.java` | Every reference whose target `BankContext.resolve` places in a DIFFERENT bank under the locally provable bank state, bucketed by consumer shape and by whether an in-run switch caused it (grm-1qi7). Existing references only: an operand with none is not checked | — |
| `DecompileSiteProbe.java` | Did the decompiler complete the function at each site, its error if not, and its BRANCHIND / jump-table counts | `GRM_DECOMPILE_SITES=<space>::<hex>,…`; `GRM_DECOMPILE_DEBUG_DIR=<dir>` (optional: also write each site's decompiler debug XML there, for `decomp_test_dbg` replay under WSL, `grm-hf5h.4`) |
| `ErrorBookmarkProbe.java` | Every Error bookmark: address, block, category and comment, and for a "flow from X" disassembly error the source instruction, its function, that function's tags (e.g. `SA1_ONLY`) and block. One `ERRBM` line each plus a total (`grm-9nxj.81`: the w_kss bookmarks are SA-1 flows into I-RAM) | — |
| `SystemCallArgProbe.java` | Apple IIgs: every decompiled Toolbox or GS/OS stack call whose arguments or result differ from the declaration of its function, 25 calls as C, and totals, in `SCARG` lines (`grm-1.10.49`) | — |
| `NoReturnProbe.java` | Every no-return function: whether stock `FindNoReturnFunctionsAnalyzer` set it (its bookmark), its thunks, how many direct and through-thunk calls lost their fall-through, and its first instructions (enough to tell a `PLA/PLA` helper or JumpEngine from a stack reset or loop). One `NORET` line each plus a total (`grm-0fzb`) | — |
| `IndexBackChainProbe.java` | The straight-line instructions leading up to each listed switch site (`<program> <address>` lines in a file, as `SwitchLabelCensus` prints them), following a block head's first incoming flow. Feed it the census's `kind=offset` sites and classify with `tools/recon/offset_label_classify.py` (`grm-hf5h.11`) | `GRM_BACKCHAIN_SITES`, `GRM_BACKCHAIN_DEPTH` |
| `NoReturnEvidenceProbe.java` | WHY stock flagged a function no-return: replays stock 12.2's `checkNonReturningIndicators` at every call into each `NOREVID_TARGET` (comma-separated hex) and prints the reason per site (function after call, falls into data, data/call ref after call) with the refs that caused it; 3 sites is stock's threshold. Run with stock OFF (`REALROM_EXTRA_PRESCRIPT="SetAnalyzerEnabled.java analyzer:Non-Returning_Functions_-_Discovered enabled:false"`), since stock's own damage repair otherwise reads as evidence (`grm-z0d7`) | `NOREVID_TARGET` |
| `ProgramInfoDump.java` | Every Program Information property, marking `HIDDEN` the dotted names Ghidra's About Program view skips (`ProgramDB.getMetadata` ignores names containing `.`); each line prefixed `PINFO ` (`grm-4x8f`) | `GRM_PINFO_WIDTH=N` (value cut width, default 160, 0 = none) |
| `InstructionCensus.java` | Per-block instruction counts and address ranges, for A/B-ing two builds or toolchains by diff | — |
| `WindowCallCoverageProbe.java` | Raw-byte coverage census: every `JSR`/`JMP abs` byte pattern in the fixed range that targets the banked window, and (optionally) every `STA`/`STX`/`STY zp` to one RAM cell, each classified `INSN` / `OPERAND` / `DATA` (with the covering data's start, type and length) / `UNDISASSEMBLED`, plus totals. An upper bound on missed sites (a table byte can look like a `JSR`), for "how much of the code that should be there was disassembled" before and after a reachability change (grm-5tl.20.5, grm-gipk.26). Output lines start `LBSCOV` / `CELLCOV` in `<REALROM_WORK_DIR>/<id>.log` | `GRM_WCC_FIXED=c000-fffd`, `GRM_WCC_WINDOW=8000-bfff` (defaults), `GRM_WCC_CELL=24` (zp hex, optional) |
| `CopyEvidenceProbe.java` | For each copy loop: why a declined one declined (refs into its destination), and what a materialized `COPY_*` block holds | — |
| `TableFamilyProbe.java` | At every pointer-quad dispatch (inline or stub form): the "same-index family" of tables read with the quad's index (raw or doubled), the tiling equations that hold (member end == member start / decoded code), the solved `(lo,hi)` and how it compares with today's extent; one `TFAM` line per site, `TFAMBANK` per bank-byte table (`grm-gipk.41.1`) | — |
| `IndexedDataRangeProbe.java` | Every register-indexed absolute data read into ROM: the index range each kind of evidence proves (`G` CMP/BCC guard, `L` immediate-initialised count-down/up loop, `F` same-index family tiling), what is at the base (instruction / inside one / data: the table-minus-k symptom), today's reference target, and disagreements; unproven loop shapes counted as `Lunk` by reason. One `IDR` line per site, `IDR summary` per row; aggregate with `tools/recon/indexed_data_range_census.py` (`grm-9nxj.41.1`) | — |
| `ParamReturnCensusProbe.java` | Parameter/return census over p-code (`grm-etbh`): per function, A/X/Y/carry/ZP inputs and outputs from the callee side, and caller reads/branches/writes around each direct call; `PRC` lines, aggregated per platform by `tools/recon/param_return_census.py <dir>`. A passing row deletes its log, so set `GRM_PRC_OUT` to keep the per-program `.prc` files. For `snes-spc-analysis` rows (in-memory program) name it in `GRM_SPC_POSTSCRIPT` instead of `REALROM_EXTRA_POSTSCRIPT` | `GRM_PRC_OUT=<dir>`, `GRM_PRC_SAMPLES=N` (sample lines per case, default 3) |
| `ParamReturnEvidenceDump.java` | What the production engine (`ParamReturnEvidence`) concludes, in the census probe's `PRC` vocabulary, plus `PROP` signature counts and, on the 65816, `WIDTH` lines: return width against how callers first use the high byte (`grm-etbh`, `grm-etbh.1`); `ZP` lines list the functions with a zero-page/direct-page input every caller sets, with the per-cell caller counts (`grm-etbh.5`); `STALE` lines, committed signatures today's evidence no longer supports | `GRM_PRC_OUT=<dir>` (writes `<program>.prc`), `GRM_PRC_SAMPLES=<n>` |
| `ParamReturnCommitCount.java` | Signatures `ParamReturnAnalyzer` committed (`grm-etbh` E2): functions tagged `grm_param_return`, split by parameter registers, return kind (A/X/Y/carry, SPC700 YA) and calling convention; one `PRCOMMIT` line per program | `GRM_PRC_OUT=<dir>` (appends `<program>.commit`), `GRM_PRC_CALLERS=<hex,...>` (list call sites of those addresses) |
| `ParamReturnDecompileDiff.java` | Before/after C of functions `ParamReturnAnalyzer` wrote (`grm-etbh` E3): decompiles with the committed signature, reverts it in a rolled-back transaction, decompiles again, and counts `in_*`/`extraout_*`/`unaff_*` names; `PRDD` lines | `GRM_PRDD_COUNT=<n>` (default 2, prefers `__dp_preserved` functions with parameters), `GRM_PRDD_SITE=<hex,...>` (functions by address), `GRM_PRDD_CALLERS=<n>` (also the listing, and the before/after C of the first n callers), `GRM_PRDD_ZP=1` (picks functions with zero-page parameters; BEFORE lacks only those, `grm-etbh.7`), `GRM_PRC_OUT=<dir>` (appends `<program>.prdd`) |
| `W65816ConflictProbe.java` | 65816 rows: every "conflicting instruction" bookmark with the E/M/X on each side (equal contexts = a bogus flow, not a width problem) and what flows into the loser; optionally sites, ranges, block heads, and E=1 islands with their native entries (grm-9nxj.5.5/.5.7) | `GRM_SITES=…`, `GRM_RANGE=s-e`, `GRM_HEADS=s-e`, `GRM_E1=1`, `GRM_JMPI=1` (also list every indirect `JMP`/`JML`) |
| `NoReturnFlagCensus.java` | Any row: every function carrying Ghidra's no-return flag, whether stock's "Non-Returning Function" bookmark set it, its call count, and a structural scan of every path (return kinds reached; push/pull, call, computed, backward features) with its first instructions; then every call that does not fall through, by target and flow override; then every call into a flagged function whose fall-through Ghidra never decoded (`NRFC undecodedAfter`, with a pseudo-disassembly of the skipped bytes: the Disassembler skips it without an override, `grm-hf5h.27`). Lines start `NRFC`. Run with `REALROM_EXTRA_POSTSCRIPT=NoReturnFlagCensus.java REALROM_WORK_DIR=<dir>` (`grm-9nxj.39`) | `GRM_NRFC_LINES` (instructions listed per function, default 16) |
| `InstructionListDump.java` | Any row: every instruction, one `ILD <addr> <instr> <flowtype>[ override=<o>] fn=<entry>` line each, to `<REALROM_WORK_DIR>/<id>.ild`. Diff two runs (e.g. a base worktree against your tree) with `fn=` stripped to get the exact addresses where an instruction count moved, which the golden's counts cannot show (`grm-hf5h.27`) | `GRM_ILD_OUT` (output path) |
| `DpCensusProbe.java` | 65816 rows: every direct-page writer (`TCD`/`PLD`) classified as constant / `PHD`-bracket / unknown by a local backward scan, with a constant-value histogram; dp-operand counts and their references bucketed by target page and type; an entry census (functions whose every way in carries one known DP, strict and ignoring data refs, with the dp operands that would unlock); and, per site, the containing function's entry refs with the DP at each source, then the next 24 instructions with the DP context value and every outgoing ref (`grm-9nxj.22`, `.26`); and a callee census (`grm-hf5h.23`): every function judged by the analyzer's own call summary (`W65816DirectPageAnalyzer.CallSummaries`) as preserves / restores / returns a constant / UNKNOWN (split by whether its body writes DP, and for non-writers whether a DP writer is reachable), call sites per class, constant-returning callees checked against the caller's stamped DP, failure reasons, and the writer hubs behind the reachable cases. The deterministic totals are in `W65816WidthDump`'s `REALROM dp` section. Run on `snes-analysis` with `REALROM_EXTRA_POSTSCRIPT=DpCensusProbe.java REALROM_WORK_DIR=<dir>`; output is in `<dir>/<id>.log` | `GRM_DP_SITES=00e0c8,…` (optional), `GRM_DP_SITE_WINDOW` (instructions per site, default 24) |
| `JumpTablePointerDpProbe.java` | 65816 rows: at every pointer dispatch (`JMP (ptr)` / `JML [ptr]`, or a direct call into a thunk that is one), re-derives the analyzer's 12-instruction backward walk and, for each direct-page store to a pointer byte, compares the low-byte rule (DP unknown) with the exact DP rule (DP stamped): verdict agree / `LOW_ONLY` / `EXACT_ONLY` / `DP_UNKNOWN`, plus whether the dispatch was resolved. One `JTPD` line per store, `JTPD summary` per row (`grm-9nxj.34`). Run on `snes-analysis` with `REALROM_EXTRA_POSTSCRIPT=JumpTablePointerDpProbe.java REALROM_WORK_DIR=<dir>` | none |
| `DbrCensusProbe.java` | 65816 rows: data-bank-register census (`grm-9nxj.32`). Every DBR writer classified (`PLB` by the source of its byte: `PHK`, `PEA`/`LDA #` constant, `PHB` bracket, other; `MVN`/`MVP`); abs/abs,X/abs,Y operands by the bank of their reference; a linear, not flow-sensitive, estimate of how many operands a local / entry-seeded / callee-summary tracker resolves; and, for the analyzer's actual output, how many abs operands sit under a stamped DBR, how many carry a reference and to which bank, where those targets land (instruction / defined data / undefined), samples, and each reference whose target is an instruction (`DBR refToInstruction`). `GRM_DBR_FUNCS` dumps named functions with the stamped DBR (`ctxDBR`) and the probe's own state per instruction, their callers, and the analyzer's call summary (`W65816DataBankAnalyzer.CallSummaries`: `preserves`, `$XX`, `$00\|entry`, or `UNKNOWN` with the reason) for the function and its callees, plus the analyzer's own walk state before every instruction (`DBR   walk`: symbolic DBR, byte stack), and the seed solver's ways in (`DBR   wayin`, grm-9nxj.59: per source, each walk root reaching it, its seed, and the DBR the way in carries). `GRM_DBR_FUNCS` takes any address (its containing function is dumped). `DBR loss` lines (`grm-9nxj.42`, `W65816DataBankAnalyzer.Diagnostics`): abs operands still without a known DBR by cause (`unseeded:*`, `call:<callee summary reason>`, `plb:*`, `merge/userOrRoot`), the root causes behind unseeded entries traced upstream through unseeded callers (`unseededRoot`, `rootFn` with the operands behind each), and the top callees and unseeded functions; operands behind a root are counted once per root, so `rootFn` totals overlap. The analyzer itself logs the operands by how DBR was known (seeded / summary / local) per run. Run on `snes-analysis` with `REALROM_EXTRA_POSTSCRIPT=DbrCensusProbe.java REALROM_WORK_DIR=<dir>` (no dot-leading path element); `DBR` lines in `<dir>/<id>.log`; `GRM_DBR_NOREFS=1` turns the analyzer's operand references off for an A/B | `GRM_DBR_FUNCS=00ade4,…` (optional) |
| `LongRefMissProbe.java` | 65816 rows: every absolute-long data operand (long, long,X) with no data reference -- the gap between `W65816WidthDump`'s `REALROM long operands=N withRef=M` -- one `LRM miss` line each with the target, the block at it and at its system-bank fold, the containing function, flow refs in, and the adjacent mnemonics, so each miss reads as a missing block, data decoded as code, or open bus (`grm-9nxj.36`: on snes-analysis all 31 were cartridge SRAM with no block, `grm-9nxj.83`, or SMW's inline word table after `JSL $0086DF` decoded as code, `grm-gipk.46`). Run on `snes-analysis` with `REALROM_EXTRA_POSTSCRIPT=LongRefMissProbe.java REALROM_WORK_DIR=<dir>`; `LRM` lines in `<dir>/<id>.log` | none |
| `DecimalCensusProbe.java` | 65816 rows: decimal-mode census for the `ctx_DF` decode split (`grm-hf5h.31`): SED, CLD, REP/SEP touching bit 3, PLP and RTI counts, then instructions decoded under `ctx_DF=1` and ADC/SBC split by `ctx_DF` -- how much code still decodes the runtime decimal arm, and whether the `ctx_DF=0` default is sound on the row. Run on `snes-analysis` with `REALROM_EXTRA_POSTSCRIPT=DecimalCensusProbe.java REALROM_WORK_DIR=<dir>` (no dot-leading path element, e.g. not under `.claude`); `DFC` lines in `<dir>/<id>.log` | none |
| `DispatchTargetProbe.java` | One dispatch site's COMPUTED_JUMP targets, each classified instruction-start / mid-instruction / data / no-function, plus the 16 instructions before the site with their data references (table type and length) -- is a switch's target set plausible code (`grm-hf5h.24`). Output lines start `DTP ` in `<REALROM_WORK_DIR>/<id>.log` | `GRM_SITES=03bf43,…` |
| `EolCommentProbe.java` | Every EOL comment matching a regex, with address, owning function and computed-ref count -- which sites an analyzer annotated in a row, without knowing them in advance (e.g. `split dispatch` lists SplitDispatchTableAnalyzer sites in both stub and inline form, which SwitchLabelCensus cannot). Run once per side and `comm` the sorted `EOL ` lines for an A/B (`grm-gipk.34`) | `GRM_EOL_MATCH=<regex>` |
| `DpLossProbe.java` | 65816 rows: where the direct page gets lost, read from the analyzer's DP stamps (the listing's "assume DP" lines). Every loss edge (a stamped instruction flowing to an unstamped one in its function) as CALL / WRITER / MERGE, and the callees behind the most CALL losses; chain mode follows a function's losses through callees, tail jumps and flow overrides, listing every way into an unseeded entry; lists every "DP conflict" entry (known ways in that disagree, grm-9nxj.28) with each way in and its DP; optionally dumps every stamp (`addr dp function`) for A/B diffs (grm-9nxj.27) | `GRM_DP_LOSS_FROM=<hex>,…`, `GRM_DP_LOSS_DEPTH` (default 8), `GRM_DP_STAMP_DUMP=<path prefix>` |
| (analyzer env var, not a probe) | `GRM_DP_SUMMARY_TRACE=all` or `e01a,b0d1,...` makes `W65816DirectPageAnalyzer` print `DPS ` lines on stdout during any analysis run: each call-summary (`exitDp`) verdict with the first failing instruction and why, where DP turned UNKNOWN (failed-summary call or disagreeing merge), recursion-in-progress hits with the chain, and `preserves` verdicts. Complements DpLossProbe: that reads the result, this explains the summary (grm-9nxj.30) | `GRM_DP_SUMMARY_TRACE` |
| (analyzer env var, not a probe) | `GRM_SLOT_TRACE=e67f,ebdb` (hex offsets of the save-slot LOADS) makes `SaveSlotForwarding` print `SLOT-TRACE ` lines on stdout: each proof's store/arms, where and why the backward walk abandoned (with the refs into a node it could not enumerate), each save-helper arm's verdict, and, for a crossed call whose census was dirty, the instruction that made it dirty. Use `REALROM_WORK_DIR` to keep the logs of a passing run. Answers "which arm into a shared tail declines" in one run (grm-mej.19). `GRM_SLOT_TRACE=all` traces every load, plus a `local-forward ... under an assumption` line wherever `LocalStoreForwarding` stepped over a call on a census that relied on a named slot assumption (grm-mej.37); summarize with `tools/recon/slottrace_summary.py <work>/*.log` (grm-mej.36) | `GRM_SLOT_TRACE` |
| (analyzer env var, not a probe) | `GRM_HAR_CALL_TRACE=1` makes `HelperArgumentRecovery` log to `build/ghidra-home/.../application.log` (kept on passing rows): `GRM_HAR_CALL site=<walk> ... reg= preserves=` wherever a helper-argument register walk gave up at a call with the argument still live, with `CalleeRegisterSummary`'s verdict, and `GRM_HLW_CALL ... claimedNow= claimedIfCallsClean=` for each last-writer fold over a body that makes calls. Note the log's line count before the run and read only the new lines. `preserves=true`, or a fold whose two masks differ, is the trigger of deferred beads grm-mej.16 / grm-mej.30 (measured 2026-12-20: neither occurs on `check all`) | `GRM_HAR_CALL_TRACE` |
| `MapperWriteCensus.java` | Every instruction a configured strategy recognizes as a mapper-register write (production hooks, base and overlay), with target, mechanism, owning function, reachability, incoming flow and a +/-4-unit neighbour-validity signal, plus a per-mechanism target-address histogram (grm-nh4g) | — |
| `PlausibilityCensus.java` | NES rows: every instruction (base and overlay) that does something NES hardware makes pointless or impossible, as evidence the bytes are not code: PPU/RAM mirror access, reads of write-only registers, writes to $2002, test-mode $4018-$401F, ROM writes no configured mechanism accepts, unmapped data targets, flow into I/O or unmapped space or into the middle of an instruction/data, undocumented opcodes. Each hit carries MapperWriteCensus's per-site annotation (fn, reach, incoming, nbr, origin) plus a per-signal genuineProxy/suspect summary (grm-2zlg). Stage 2 adds per-fall-through-RUN scoring of the clean signals (read_writeonly, ppu_mirror, write_readonly, ram_mirror): `HPC bitskip` (BIT-skip-idiom hits exempted, by flow target / instruction at the operand byte), `HPC run` (head, origin, len, hits, signals, reach/inFn of head, and for jump-table origins jt/slot/of/tableBounded), `HPC runsum` per origin class, `HPC jtsum` per table (flagged slots vs table size). Output is in `<REALROM_WORK_DIR>/<id>.log` | — |
| `W65816TableDump.java` | SNES rows: every word-array jump/dispatch table the 65816 analyzers laid, one `TBL <addr> n= refs= readers=` line each, for A/B-ing a table-sizing change across a collection by diffing two builds (`grm-gipk.16.11`/`.12`). Run through `snes-rom-sweep.sh --analysis --script W65816TableDump.java` | — |
| `DecompileDump.java` | Any row: the decompiled C, decompile time (ms) and body size of the function containing each listed address, for comparing how a change reads in the decompiler (`grm-gipk.24`). Run with `REALROM_EXTRA_POSTSCRIPT=DecompileDump.java REALROM_WORK_DIR=<dir>`; `REALROM_WORK_DIR` must not sit under `.claude/worktrees` (analyzeHeadless refuses a dot-leading path element). Output lines start `DUMP ` in `<dir>/<id>.log`. `GRM_DUMP_PCODE=1` adds the final high p-code, one op per `DUMP PCODE` line with varnode ids, for reading how a computed jump's address is built (`grm-gipk.25`) | `GRM_DUMP_SITES=SPACE::hex,…`, `GRM_DUMP_PCODE=1` |
| `DecompileAllDump.java` | Any row: every function the decompiler gives up on, and a total. With `GRM_DECOMPILE_ALL_DIR=<dir>` also the C of all functions as `<dir>/<program>.c`, for `diff` between two decompiler builds (`grm-w2sn`) |
| `SwitchLabelCensus.java` | Any row: every computed jump / jump-table override, decompiled; one `SLC` line per switch with case count, label kind (`index`/`offset`/`address`/`composite`/`none`/`unreached`/`return`/`engine`, `refs` for a jump with no decompiler table that an analyzer already resolved by references (`grm-gipk.37`), or `no-branchind` for RTS-trick returns), min/max label and a best-guess owning analyzer. Run as `REALROM_EXTRA_POSTSCRIPT` once per decompiler build and diff with `tools/banktest/py/slc-summary.py <dirA> <dirB>` (`grm-hf5h`) | `GRM_SLC_MAX`, `GRM_SLC_TIMEOUT` |
| `WhichDecompiler.java` | Any row, as `REALROM_EXTRA_PRESCRIPT`: prints the `decompile.exe` Ghidra actually launches (`WHICHDECOMP <path>`), to prove a junction-shadow install swapped the binary -- the `== decompiler: ==` banner only fingerprints the file the shadow holds (`grm-gipk.25`; recipe in the `decompiler-ab-via-junction-shadow-install` bd memory) | none |
| `RtsTrickProbe.java` | SNES rows: every push-and-return ("RTS trick") window, i.e. an RTS/RTL (65816, analysis rows) or RET (SPC700, in-memory materialized upload, analysed) preceded within 12 straight-line instructions by a push AND an indexed load or PEA/PEI/PER, with M/X/E on 65816 and `incomingMidWindow`; plus a raw 64K-image scan for RET preceded by two `PUSH A` (`RTSP spc rawhit`), to catch code analysis never reached (`grm-gipk.8`). Run on `snes-analysis` for the 65816 side and `snes-spc` for the SPC side (those rows are `-noanalysis`). Set `REALROM_WORK_DIR=<dir>`: the output is only in the per-row `<dir>/<id>.log`, and a passing run otherwise deletes its work dir. Switches: `GRM_RTSP_PART=spc\|65816\|both` (default both) skips a part; `GRM_RTSP_SPC_WALL_MS` (default 150000) is the SPC recovery wall clock; also prints `RTSP spc recovery stop=.. steps=..`. Whole-collection sweeps: `tools/banktest/snes-rom-sweep.sh` + `rtsp-summary.py` | `REALROM_WORK_DIR`, `GRM_RTSP_PART`, `GRM_RTSP_SPC_WALL_MS` |
| `BankReachProbe.java` | Why a bank-switch store never fired: never disassembled, in no function, or reachable but never annotated (`memory-latch`, `serial-shift`, `select-data`); the three-probe split and usage are in the section above this table | per-row strategy params |
| `HelperShapeProbe.java` | Whether the call into a bank-switch helper was resolvable (the call, not the write); see the section above this table | — |
| `BankConsumerProbe.java` | Whether anything consumes the switchable window once a bank is known; see the section above this table | — |
| `ReachProbe.java` | How disassembly got to each site: whether an instruction exists there, the containing function, and every reference into that function's entry and into the address, with each referrer's function. Answers "was this site only reached through a phantom seed?" (`grm-eyn`) | `GRM_REACH_SITES=<space>::<hex>,…` |
| `CodeUnitWatchProbe.java` | PRESCRIPT (`REALROM_EXTRA_PRESCRIPT`): WHICH ANALYZER changes the code unit at each watched address. Proxies every scheduled analyzer and snapshots the unit (type, extent, refs) before and after each `added()`/`removed()`; logs `CUWATCH <addr> by <analyzer>: <before> -> <after>` (`grm-vzp2`) | `GRM_WATCH=<addr>,…` |
| `FunctionWatchProbe.java` | PRESCRIPT: same mechanism as `CodeUnitWatchProbe`, for functions: which analyzer creates, removes or resizes the function at each address (`FNWATCH` lines, `grm-hf5h.5`) | `GRM_WATCH=<addr>,…`; optional `GRM_WATCH_FLOW=<entry>,…` (also report whether a flow walk reaches it), `GRM_WATCH_NEWFN=1` (also log every function entry created or removed) |
| `DeterminismProbe.java` | Flaky-golden diagnosis (`grm-g73`): emits EVERY overlay instruction (address, length) and EVERY reference into an overlay, sorted, between `DETERMINISM BEGIN/END` markers, so two runs diffed show the exact addresses where a bistable count parts. No ROM bytes or instruction text. Give it its own invocation (the extra postScript is not in the cache key) | — |
| `BaseSpaceCensus.java` | How much code Ghidra disassembled in BASE space (real PRG addresses) with the board analyzer off vs on, plus the `Wrong-bank artifact removed` removals; the fixture check is that enabling the analyzer never reduces base-space disassembly (`grm-8uaz`, `grm-nems`). `CENSUS` lines | — |
| `CallSiteListDump.java` | One `CALLSITE <addr> <instr> <flows> fn=<fn>` line per direct call instruction (the population `W65816WidthDump` counts as calls direct); diff two builds' logs to name the calls that appeared or vanished (`grm-hf5h.5`) | — |
| `ReanalysisFixpointProbe.java` | Whether auto-analysis reaches a FIXPOINT the way the GUI runs it: after the headless pass it flushes events, runs whatever they queued, and repeats (up to 6 rounds), printing per round the FUNCTION_ADDED/BODY_CHANGED/REMOVED, CODE_ADDED and FLOW_OVERRIDE_CHANGED events and the analyzers' task times. A healthy row prints `FIXPOINT after round 1`. analyzeHeadless runs analysis once, so no gate can see a GUI hang (w_ff3 "Stack FUN_c25ada", `grm-q83o`). Lines start `FIXPOINT`; run with `REALROM_WORK_DIR=<dir>` | `GRM_FIXPOINT_WATCH=<entry>,…` (bodies at each round's start and analysisEnded), `GRM_FIXPOINT_LIST=<from>-<to>,…` (instructions and refs to them), `GRM_FIXPOINT_STEP=<entry>` (each function analyzer on that entry alone, after the rounds) |
| `FunctionListDump.java` | One `FUNCLIST <entry> <name> <body>` line per function and one `OVERRIDE` line per switch override (in-body count, dests that are not instruction starts); diff two builds (`grm-hf5h.3`) | `GRM_LIST_SITES=<jmp label>,…` (optional filter), `GRM_LIST_BADDESTS=1` |
| `DispatchRepairProbe.java` | For every computed call carrying a `CALL_RETURN` override: what `W65816NoReturnFlagAnalyzer.repairDispatchCalls()` decides on (operand address, its refs, the referenced function and thunk target, the analyzer's bookmark, each flow target's no-return flag). Needs the analyzer enabled by a prescript; `DRP` lines (`grm-hf5h.33`) | — |
| `RtiTargetProbe.java` | 65816: every `RTI` with its E/M/X context, containing function, flow targets and the 12 instructions before it, to attribute a "computed RTI withTargets" move in `W65816WidthDump` to a site (`grm-9nxj.44`) | — |

The whole-program sweeps (`JumpTableProbe`, `InstructionCensus`, `SymbolNamespaceProbe ALL`)
are the ones MCP does worst. They produce one diffable listing per run, which is what an A/B of
two builds needs. Run them through `ab-test.sh` or twice by hand, and diff the outputs.

`SetAnalyzerOption.java` is a **pre**Script for `REALROM_EXTRA_PRESCRIPT`, not a probe. It
forces one enum or boolean analyzer option before analysis for a report-only A/B (the Constant
Evaluator option it was written for was retired in grm-w7no; booleans since grm-q83o, whose A/B
forced stock `Shared_Return_Calls` `Assume_Contiguous_Functions_Only` back on as the before
side). Read its header for the token syntax. A prescript changes the analysis, so `bless`
refuses to run with one set.

`ApplyHints.java` is the prescript for pre-analysis listing edits (`grm-2a2a.9`), replacing the
throwaway prescripts earlier beads wrote one at a time. Put the edits in a small file, one
directive per line, applied in order (`clear`, `context <range> <reg>=<value>`, `disassemble`,
`entry`, `function [name]`, `label`; a range is `<start>..<end>`), and run
`REALROM_EXTRA_PRESCRIPT="ApplyHints.java file:<path>"` (or set `GRM_HINTS`). Any line it cannot
apply and confirm fails the import with the file and line. Read its header for the full syntax.

`CodeUnitWatchProbe.java` is another prescript. It answers **which analyzer** created or
cleared the code units at an address, which no postScript can see: `GRM_WATCH=<space>::<hex>,…`
with `REALROM_EXTRA_PRESCRIPT=CodeUnitWatchProbe.java`. It wraps every analyzer and logs a
`CUWATCH <addr> by <analyzer>: <before> -> <after>` line, covering the code units from 4 bytes
before the address to 12 after, whenever one of its `added()`/`removed()` calls changed them
(`grm-vzp2`). Do not reach for a `DomainObjectListener` instead: headless analysis holds the
program lock throughout, so it receives no events until analysis ends.

## Dump format and the invariant-line convention

`RealRomDump.java` (NES) and `SnesRealRomDump.java` (SNES) share their header, symbol filter and
capped-sample code through `RealRomDumpSupport.java` (a plain class beside them in
`tools/banktest/`, compiled with them via `-scriptPath`; not a `-postScript`). Facts that are
true of every row are CHECKED rather than printed (grm-x4y1.6): the NES hardware-register
symbols (`2000-2007`, `4014-4017`), the fixed `PPU_REGS`/`APU_IO` blocks, `spaces.overlay ==
blocks.overlay`, and `refs.intoOverlay == retargeted + intraOverlay`. A check emits nothing when
it holds and `REALROM invariant FAIL <what> <detail>` (just before the END fence) when it does
not, so a regression still shows as a golden diff; `grep 'invariant FAIL'` a dump to audit it.
Those items still count toward `count blocks.total` / `count symbols`. `REALROM placement NONE`
is deliberately kept: it is the only line that shows a placement override being stamped.

## Bless discipline

Regenerate with `bless`, review the `expected/*.dump` diff, commit deliberately — same
rule as the other golden tiers. Because ROMs aren't in the repo, only someone holding the
pinned dump can re-bless a row.

`--except` earns its keep here: this tier's recurring shape is *one title deliberately
held back at a pre-regression golden while every other title needs re-blessing*.
`megaman` has been that title twice (grm-g73, then grm-hum), and blessing it would erase
the record those beads depend on.

## Line endings

`.gitattributes` pins `*.tsv` to LF. Without it, a `core.autocrlf=true` checkout leaves a
trailing `\r` on whichever field happens to be **last** on a row — which varies row to row,
since `loader_opts` is optional — and that `\r` rides into a path or an argument. It
surfaces as a mystifying "golden not found" for a file that plainly exists.
