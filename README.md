# ghidra-retro-machines

**Give Ghidra the whole machine, not just the file.**

A Ghidra extension that loads retro-computer and console programs into a complete model of
the machine they ran on. Instead of copying a bare binary into an empty address space, the
loaders set up the RAM/ROM regions, banked memory windows, IO chip register structs, system
ROM slots and symbol sets around it, and bundled analyzers then follow bank switching, BASIC
programs, strings and self-modifying idioms that stock Ghidra cannot see. The machine
knowledge lives in per-machine YAML descriptors, not in Java.

**Status: a working pipeline across three CPU families.** It targets Ghidra 12.2 and is
exercised against a synthetic golden suite, a JUnit suite and a hash-pinned real-ROM tier
(see [Testing](#testing)). Commodore, NES, SNES, SPC700 and Apple II loaders all work
end to end; what is not yet supported is listed under [Not yet supported](#not-yet-supported).

## Why

Existing retro loaders for Ghidra stop at "copy bytes to an address." Nobody models the
part that actually makes bare-metal reverse engineering painful: overlapping banked
memory, hardware register annotation, and system-ROM knowledge. The survey that led to
this project ([docs/SURVEY.md](docs/SURVEY.md)) found the same manual setup procedure
being re-executed by hand across the community; this extension automates it. The banked-memory
model underneath is also proposed upstream as
[Ghidra discussion #9349](https://github.com/NationalSecurityAgency/ghidra/discussions/9349)
([docs/rfc-banked-memory.md](docs/rfc-banked-memory.md)).

## What it loads

| Machine | Loader (import dialog name) | Input | Descriptors |
|---|---|---|---|
| Commodore 64 | `Commodore 64 PRG` | `.prg`, also from inside `.d64` disk images (a file system is registered, so members appear in Ghidra's file system browser); early EA boot disks are recovered too | [`c64.yaml`](machines/c64.yaml) |
| Commodore 64 snapshot | `VICE C64 Snapshot (.vsf)` | VICE 3.x `.vsf`: the C64 Program plus one Program per active disk drive (units 8-11), generic cartridge ROM. Optional drive DOS ROM image, so that calls into the DOS lead to code | [`c64.yaml`](machines/c64.yaml), `machines/cbm-drive-<model>.yaml` |
| Commodore 64 disk, booted | `Commodore 64 Disk Boot (.d64/.g64)` | `.d64`/`.g64`: the import boots the disk and stops after the stage you choose, so decrypted and relocated code is in place; code sent to the drive becomes a second Program. Needs your own KERNAL and BASIC ROM images; a drive DOS ROM image is optional | [`c64.yaml`](machines/c64.yaml), [`cbm-drive-1541.yaml`](machines/cbm-drive-1541.yaml) |
| Commodore 128 (native mode) | `Commodore 128 Native BASIC PRG` | `.prg` | [`c128.yaml`](machines/c128.yaml) |
| Commodore PET 4032 | `Commodore PET 4032 PRG` | `.prg` | [`pet4032.yaml`](machines/pet4032.yaml) |
| Apple IIe, enhanced IIe, IIc | `Apple II Program` | ProDOS-style BIN/SYS/BAS files named `NAME#TTAAAA`, AppleSingle, or any raw file with a load address you give; DOS 3.3 `.dsk`/`.do` 140K images and ProDOS volumes (140K in either sector order, `.po`/`.hdv`, `.2mg`) are browsable and their files load directly; a boot sector that is not the stock one shows as `#BOOT0#060800` | [`apple2e.yaml`](machines/apple2e.yaml), [`apple2e-enhanced.yaml`](machines/apple2e-enhanced.yaml), [`apple2c.yaml`](machines/apple2c.yaml) |
| Apple IIgs | `Apple IIgs OMF` | OMF load files of ProDOS types `$B3`-`$BE` named `NAME#TTAAAA` or AppleSingle, header versions 0-2 | [`apple2gs.yaml`](machines/apple2gs.yaml) |
| Atari 400/800, XL/XE, 130XE | `Atari 8-bit Program` | DOS binary load files (`.xex`, `.com`, `.exe`): every segment, INIT and RUN entry points; a segment that a later one overwrites is kept in its own overlay. Also standard 8K and 16K cartridges (`.car` or raw) and 128K bank-switched ones (`.car` type 14). Builds an 800XL unless the program banks 130XE memory; the `Machine` option overrides that | [`atari800.yaml`](machines/atari800.yaml), [`atarixl.yaml`](machines/atarixl.yaml), [`atarixl-cart128.yaml`](machines/atarixl-cart128.yaml), [`atari130xe.yaml`](machines/atari130xe.yaml) |
| TI-99/4A | `TI-99/4A Cartridge` | cartridge ROM: raw dumps of 4K or 8K pages, `C`/`D` file pairs, and `.rpk` packages. Every program in the header, and every routine the cartridge's GROM starts, becomes a function; further pages are overlays, and code that switches the page is followed into the other one. The GROM beside the ROM, or in the package, is loaded as a second program | [`ti994a.yaml`](machines/ti994a.yaml), [`ti994a-paged16k.yaml`](machines/ti994a-paged16k.yaml), [`ti994a-paged12k.yaml`](machines/ti994a-paged12k.yaml) |
| TI-99/4A | `TI-99/4A Program` | machine-code programs from disk: memory images (Editor/Assembler option 5), with the other files of a split program, and tagged object code (option 3), relocated and with its `REF` names resolved. Also TI BASIC and Extended BASIC programs, listed line by line, with the machine code that `CALL LINK` starts. In a TIFILES or v9t9 container, raw, or from inside a `.dsk` sector dump (a file system is registered, so the files appear in Ghidra's file system browser) | [`ti994a-ea.yaml`](machines/ti994a-ea.yaml) |
| TI-99/4A | `TI-99/4A GROM` | cartridge GROM in TI's GPL byte code: `.g` dumps and `.rpk` packages without ROM. Header entries become functions, `CASE` a switch, and each `XML` says which machine code it runs | [`ti994a-grom.yaml`](machines/ti994a-grom.yaml) |
| NES / Famicom | `NES ROM (iNES)` | `.nes` | one descriptor per board, below |
| SNES / Super Famicom | `SNES ROM (LoROM/HiROM)` | `.sfc`/`.smc` (copier headers detected), LoROM, HiROM, ExHiROM, cartridge SRAM, SA-1 | [`snes.yaml`](machines/snes.yaml), [`snes-sa1.yaml`](machines/snes-sa1.yaml) |
| SNES sound (SPC700) | `SPC700 Sound Snapshot (.spc)` | `.spc` sound-state snapshots (64K RAM, DSP registers, entry recovered from the stack chain); the SNES loader also recovers SPC700 driver uploads from the 65816 side into their own program | built from code |

The C64 loader also names the KERNAL, BASIC and zero-page symbols and detokenizes the
embedded BASIC. The same detokenizer handles the PET (BASIC 4) and C128 (BASIC 7 with its
two-byte prefix tokens) dialects.

**VICE snapshots** record what a file import cannot: the banking and cartridge lines the CPU ran
under, the registers and chip state. The loader writes them as machine-readable `EMUSTATE.*` Program
Info keys (documented on `AbstractC64StateLoader`, read back with `EmuState`) so an analyzer
can use them; the memory map itself does not change with the banking. Each drive is memory-mapped
from a descriptor chosen by VICE's drive type number, `machines/cbm-drive-<model>.yaml` (1540,
1541, 1542 = 1541-II, 1570, 1571, 1581 ship); a new Commodore drive is a new descriptor, not code.

The import also starts analysis at the interrupt handlers and at the calls in flight on the stack, because
the program is mostly caught in a small wait loop.

**Booting a disk.** Import a `.d64` as a single file with the disk boot loader, and it runs
`LOAD"*",8,1` and `RUN` on an emulated 6502 before building the Program. Each finished LOAD, each jump
into code the program wrote, and each piece of code given to the drive is a stage: a bookmark
(category `Boot stage`) and an `EMUSTATE.Boot.*` Program Info key. `Boot stages` (headless:
`-loader-bootStages <n>`) stops the run early; `0` goes on until something is not modelled, and
`EMUSTATE.Boot.Stop` says what that was. Timer and raster interrupts arrive at about the rate of an
NTSC machine; exact timing, NMIs and the drive's own CPU are not modelled, so a fast loader that talks
to its own drive code ends the run. For such a disk, boot it in VICE and import the snapshot;
`tools/recon/c64/vice_boot.py` does the VICE part unattended, for many disks at once. Checks for an original disk that move
the drive head are assumed to pass. Browsing the disk as a file system works as before.

**NES boards** (the board registry is keyed by iNES mapper number): NROM
([`nes-nrom.yaml`](machines/nes-nrom.yaml)), UxROM, CNROM, AxROM, GxROM, BNROM, Bandai
FCG/LZ93D50 (mappers 16/157/159), MMC1, MMC2, MMC3 and MMC5 (`machines/nes-<board>.yaml`).
`nes-modetest.yaml` and `nes-serialtest.yaml` are synthetic boards used only by tests. The
boards exercise four bank-switch mechanism strategies, `memory-latch`, `register-write`,
`serial-shift` (MMC1's 5-write protocol) and `select-data` (MMC3's bank-select/bank-data
pair), with mode-dependent window layouts where the hardware has them.

### Not yet supported

Apple II is the newest platform and the gaps are known (epic `grm-1.10`; the Apple II
memory-map design is in [docs/apple2-memory-map.md](docs/apple2-memory-map.md)):

- **Apple IIgs**: OMF `S16`/`EXE` load files import with the `Apple IIgs OMF` loader (one segment per bank in `$02`-`$0F`, relocations applied; checked on 136 load files from real disks, among them World Games, Winter Games and the Finder). For tool sets, desk accessories, drivers and file system translators the table they start with is typed, and each routine it names becomes a function. Each Toolbox and GS/OS stack call goes to a function of its own that takes its arguments off the stack and returns its result, and the arguments after an inline GS/OS call are typed as data. A routine that the program installs by storing its address over the operand of a system `JML` becomes a function.
- **Applesoft BASIC**: BAS files load, but there is no token table or detokenizer yet
  (CBM BASIC has both).
- **Apple soft-switch bank switching** (language card, 80-column/auxiliary memory): plain
  absolute accesses are followed, including through helper routines; indexed forms (`LDA $C080,X`),
  INTC8ROM, and PAGE2/HIRES display banking are not yet. Symbol sets for the Monitor (entry
  points on, zero page off), Applesoft (off), DOS 3.3 and ProDOS 8 (on) ship, generated from
  6502bench SourceGen's Apache-2.0 data (`tools/gensymbols/gen_apple2_symbols.py`).
- **Nibble disk images** (`.woz`, `.nib`) and ShrinkIt archives are deferred.

**Atari 8-bit** (epic `grm-1.11`; design in [docs/atari8-memory-map.md](docs/atari8-memory-map.md)):
`$D301` bank switching is tracked on the XL/XE and 130XE, so references resolve to the ROM or RAM
that is switched in; on a 400/800 nothing is banked. Interrupt handlers set through `SETVBV` or by
storing constants in the OS vectors at `$0200-$0229` or the CPU vectors at `$FFFA-$FFFF` become functions.
A display list whose address is stored as constants in `SDLSTL` or `DLISTL` is typed and commented, with references
to its screen memory; one that a program builds at run time is not.
A program that Atari BASIC SAVEd imports with the BASIC ROM on, each line listed as a comment, and the machine code
that `USR` calls marked as functions: at a constant address, in a string literal, or in a string variable that is set
once. It is placed where BASIC loads it under DOS 2 (`LOMEM` = `$1CFC`).
A 128K cartridge that copies its program to RAM is run on a small emulated 6502 to find that program, and the import
shows memory as it is when the program starts: the RAM filled, its bank at `$8000`, the other banks in overlays.
Calls to the OS through `CIOV`, `SIOV` and `DSKINV` get a comment with the command, device, file name, sector and
buffer that the program stored as constants before the call.
Text is typed when something shows it is text: ATASCII lines that end in `$9B`, device names such as `E:`, tables of
three or more words with an inverse last character, and screen memory that a display list shows in a text mode. The
charsets are `x-atascii`, `x-atari-screen` and `x-atari-screen-color` (ANTIC modes 6 and 7).
Disk images (`.atr`, `.xfd` in the standard sizes, and single-density `.atx`, the format that keeps copy
protection) with Atari DOS 2.0, DOS 2.5 or a MyDOS root
directory open as containers, and their binary load files import from there. Boot sectors show as the
member `BOOTSECTORS.boot`, with or without a file system; the program that
a boot loader reads after them is `BOOTSTAGE.xex`, found by running the loader. That works for loaders that
call the OS and for ones that drive the serial port themselves. The run also acts as up to four players, who press
triggers and push joysticks, to get past title and sign-in screens. A cassette image (`.cas`) with standard records
opens the same way: its files are `FILE01` and so on, and a boot tape has the two boot members too. Tapes with their
own fast loader are not read. What a program reads later is not
included. Some programs look at the
OS before they go on and load nothing without it (Archon, Archon II): import the image with the boot loader and give
it your own `OS ROM path` (headless: `-loader-osRom <file>`; 10K for a 400/800, 16K for an XL/XE). The boot then uses
that ROM, and a 10K one also picks the 400/800. To see an earlier stage of the boot, import the image as a single file with the boot loader:
`Boot stages` (headless: `-loader-bootStages <n>`) stops where stage `n` begins. Each stage is a bookmark (category
`Boot stage`) and an `EMUSTATE.Boot.*` Program Info key, as for C64 disks. Standard 8K and 16K cartridges start in the bank state that shows them. A 128K
cartridge of `.car` type 14 has each of its sixteen banks in memory, and stores to `$D500-$D5FF` are
tracked. Other bank-switched cartridges, MyDOS subdirectories and SpartaDOS files are not supported
yet. Symbol sets, generated from cc65's zlib-licensed `atari.inc`
(`tools/gensymbols/gen_atari8_symbols.py`), name the OS vectors, OS variables and floating point package
(on) and the OS and BASIC zero page (off); each machine gets the labels of its own OS.

Other platforms (Game Boy, PS1, VIC-20, ...) have no loader; see the [Roadmap](#roadmap).

## Language modules

Ghidra ships a plain 6502 and no 6510, 65C02 with correct decimal flags, SPC700, TMS9900, GPL or usable
65816, so the extension bundles its own processor languages ([`data/languages/`](data/languages/)):

| Language id | For | Why it exists |
|---|---|---|
| `6502:LE:16:nmos` | NMOS 6502 (PET, fallback for Apple IIe) | Corrected ADC/SBC flags, decimal mode on |
| `6502:LE:16:2a03` | NES/Famicom Ricoh 2A03 | As above, with no decimal mode |
| `6510:LE:16:default` | C64, C128 | Models the on-die I/O port at `$00`/`$01` as registers, so the C64 idiom `LDA $01 / AND #$F8 / ORA #$05 / STA $01` is ordinary register dataflow the bank analyzer can follow; the port carries no banking meaning in the language, which is board wiring and lives in the descriptor |
| `6502:LE:16:65c02` | Apple IIc, enhanced IIe | 65SC02 opcode set with corrected ADC/SBC and 65C02 decimal mode |
| `65816:LE:24:retro` | SNES main CPU | Vendored table with M/X width modelling |
| `SPC700:LE:16:retro` | SNES sound co-processor | Vendored decode table, p-code rewritten and checked against the SingleStepTests vectors |
| `TMS9900:BE:16:retro` | TI-99/4A | Ghidra has none. The workspace registers are modelled as a register file, so C has parameters and results; the context field `wsRam` switches to the exact model, where they are RAM at WP |
| `GPL:BE:16:retro` | TI-99/4A GROMs | TI's Graphics Programming Language, the byte code that the console ROM interprets. CPU memory and video RAM are address spaces of their own. |
| `KoeiVM:LE:16:default` | Koei's NES games | The byte code that Koei compiled its C programs to. The script `DecompileKoeiBytecode.java` makes a program of it from nine games, among them Romance of the Three Kingdoms II and Uncharted Waters, and from Win, Lose or Draw, which has the same byte code. |
| `6502:LE:16:undoc`, `6502:LE:16:2a03undoc`, `6510:LE:16:undoc` | any of the above | Opt-in undocumented-opcode variants (`SLO`, `LAX`, `SAX`, `DCP`, ...) |

The undocumented-opcode variants are deliberately not the default: once all 256 opcode bytes
decode, speculative disassembly runs through data tables instead of stopping at an invalid
byte, which costs more than it gains unless the code uses them (demos, packers, music
drivers). Pick the variant in the import dialog's language list, or pass
`-processor 6510:LE:16:undoc` headlessly. See
[docs/65816-language-survey.md](docs/65816-language-survey.md) for how the 65816 sourcing
was settled.

## Analyzers

All analyzers appear in Ghidra's Auto Analysis options. The ones a user will notice:

- **Bank-switch analysis** (the machine-independent bank engine, driven by the descriptor's
  mechanism strategies and used by the C64, NES and SNES analyzers): resolves cross-bank
  `JSR`/`JMP` references into per-bank overlay spaces, follows bank-switch helpers and
  far-call trampolines, reads state back from save/restore idioms, and warns on functions
  that need a particular bank. Design: [docs/vision-board-banking.md](docs/vision-board-banking.md).
- **Microsoft BASIC Detokenizer** (C64/PET/C128 today): turns the tokenized program into
  readable listing comments and follows `SYS` targets as entry points
  ([docs/basic-analyzer.md](docs/basic-analyzer.md)).
- **PETSCII Strings** and **Text Table Strings**: display-string detection through PETSCII
  and screen-code mapping ([docs/petscii.md](docs/petscii.md)) or a per-game `.tbl` tile table.
- **Copy loops, decrypt loops and run-from-elsewhere code**: recognizes a loop that copies or
  decrypts code and analyzes the code at the address it will run from
  ([docs/smc-survey.md](docs/smc-survey.md)).
- **Indirect-flow recovery**: jump tables with bounds, RTS-trick and RTL-trick dispatch,
  two-level pointer dispatch, inline jump tables, callee-filled jump pointers, indexed data
  ranges, and parameter/return inference (zero-page inputs too; an analysis option turns that off).
- **65816 analysis**: tracked M/X widths, data bank and direct page, long-address
  references, far-call continuations, and non-returning function proofs.
- **SNES**: mirror labels, interrupt trampolines, and SA-1 entry points, code and mailbox
  analysis.
- **SPC700 upload recovery**: extracts the SPC700 driver an SNES game uploads through the
  IPL handshake. Analysis only reports the blocks it found; run the script
  `ExtractSpcUpload.java` (Tools > Retro Machines > Extract SPC700 Upload) to save them as a
  separate program beside the ROM.
- **Hardware register shadows** (6502 family): labels the RAM cells that hold a copy of a register
  that cannot be read back, such as `PPUCTRL_shadow`, and the page of sprites (`OAM_shadow`).
- **Bytecode interpreters**: finds the script languages and music drivers inside a program,
  comments their streams and handlers, and gives the memory they keep for each voice a data
  type. The script `DocumentInterpreter.java` (Tools > Retro Machines > Document Interpreter)
  writes it all as a Markdown document, with a line to fill in for what is not known;
  `ExportMusicDriver.java` writes a music driver as JSON for other programs.
  In Koei's NES games the routines in bytecode are all found, and
  `DecompileKoeiBytecode.java` goes further: it makes a second program of
  their bytecode, which Ghidra decompiles to C.
- **C64 Forth Threads**: presents Adventure Construction Set's Forth threaded code
  ([docs/FORTH.md](docs/FORTH.md)).

## Machine descriptors

A descriptor is YAML that says what a machine is: memory regions and their RAM/ROM
occupants, the bank-switching mechanism and its initial state, IO register structs, ROM
slots and symbols. The schema is documented in [docs/SCHEMA.md](docs/SCHEMA.md); the
compiled form that loaders read is in [docs/MAP_FORMAT.md](docs/MAP_FORMAT.md). The shipping
descriptors are in [`machines/`](machines/), with shared fragments in
[`machines/fragments/`](machines/fragments/) and generated symbol and charset tables in
[`machines/generated/`](machines/generated/). The first descriptor,
[`c64.yaml`](machines/c64.yaml), is the best worked example: the 8 PLA bank states driven by
`$01`, read/write asymmetry (RAM-under-ROM write-through), and the VIC-II/SID/CIA register
structs, all with cited sources.

- **ROM slots are never shipped.** A slot declares where a system ROM (KERNAL, a BASIC ROM,
  an Apple monitor) belongs; you point the loader at your own dump. An empty slot still gets
  its entry-point functions and symbols, so `JSR $FFD2` resolves to `CHROUT` without KERNAL
  bytes present. A slot can feed several blocks at once (`targets:`), and can accept a dump
  that holds the image at an offset (`accepts:`).
- **Per-game descriptors** record what you learned about one title (bank register values,
  hints, names) in `machines/games/<id>.yaml`, keyed by the ROM's identity. Fourteen
  curated ones ship; your own go in `<Ghidra user settings>/retro-machines/games/*.yaml`
  and are compiled on load. The `ExportGameDescriptor` script writes your annotations back
  out as one. Design: [docs/per-game-descriptors-design.md](docs/per-game-descriptors-design.md).
- **Emulators as oracle.** Hardware facts are cross-checked against accuracy-focused
  emulators (VICE, Mesen2), not transcribed from folklore.
- The YAML also compiles to `.gdt` data-type archives, usable in stock Ghidra without the
  extension.
- [`machines/sketches/`](machines/sketches/) keeps the original UxROM/MMC3 schema-validation
  sketches as historical examples; the shipping NES descriptors supersede them.

## Building

Requires a [Ghidra](https://ghidra-sre.org/) installation matching `ghidraTargetVersion` in
`gradle.properties` (currently 12.2) and a JDK the install accepts (25+ since Ghidra 12.2).
Gradle itself comes from the committed wrapper: run `./gradlew` and it fetches the pinned
version (9.7.1, sha256-verified). Ghidra's own `support/buildExtension.gradle` uses an API
Gradle **10** removes, so stay on 9.x until upstream updates it. Gradle 9 is also what lets
the project build and test on JDK 25 (8.13 could not).

The recommended setup names the install *root* once, in your machine-local
`~/.gradle/gradle.properties` (never in the repo; this keeps developer drive letters out
of every committed file):

```properties
# ~/.gradle/gradle.properties — the directory that holds ghidra_<ver>_PUBLIC.
# Absolute, WITH a trailing separator: on Windows a bare drive letter is drive-relative
# ("D:" means the current directory on D:), which resolves to "D:ghidra_<ver>_PUBLIC".
# Use a forward slash. A .properties file treats "\" as an escape character, so a
# trailing backslash is read as a line-continuation and silently leaves you with "D:".
ghidraInstallRoot=<directory that holds ghidra_<ver>_PUBLIC>
# e.g. on Windows: ghidraInstallRoot=D:/
# e.g. on Linux/macOS: ghidraInstallRoot=/opt/
```

The build then composes that root with `ghidraTargetVersion` from `gradle.properties`, so
plain `./gradlew buildExtension` works and **retargeting to a new Ghidra is one line in
`gradle.properties`** — nothing outside the repo needs touching:

```
./gradlew buildExtension
```

The distributable zip lands in `dist/`. To use it, install that zip from Ghidra's
*File > Install Extensions* and restart Ghidra (or, on Windows from a checkout,
`tools/install-gui.ps1` builds and installs it for you).

### Overriding the install dir

Resolution order keeps the stock Ghidra skeleton's precedence unchanged, with
`ghidraInstallRoot` appended as a further fallback:

```
GHIDRA_INSTALL_DIR (env)  →  -PGHIDRA_INSTALL_DIR  →  ghidraInstallRoot
```

```
./gradlew -PGHIDRA_INSTALL_DIR=<path-to-ghidra> buildExtension
```

Note the upstream quirk this preserves: a `GHIDRA_INSTALL_DIR` *environment variable*
takes precedence over the `-P` property, so if both exist the env var silently wins.

Consequently `ghidraInstallRoot` is skipped entirely whenever `GHIDRA_INSTALL_DIR` is
defined. To fall through to it for a single invocation without touching your environment,
blank the variable on the command line:

```bash
GHIDRA_INSTALL_DIR= ./gradlew buildExtension
```

That assigns the empty string rather than unsetting the variable, and works because the
resolution check is a Groovy truthiness test — `""` is falsy, so it falls through.
(`env -u GHIDRA_INSTALL_DIR ./gradlew …` is the equivalent that genuinely unsets.)

This is the remedy for the one failure mode `ghidraInstallRoot` exists to avoid: an
environment variable is snapshotted when a shell — or a long-running agent session — starts,
so one that outlives a Ghidra retarget cannot be corrected in place, and the version guard
below will fail every build until the session restarts. `ghidraInstallRoot` is instead
re-read from disk on every invocation and composes with whatever `ghidraTargetVersion`
currently says. If you'd rather not think about it, leave `GHIDRA_INSTALL_DIR` unset
permanently.

Whatever the source, `build.gradle` compares the resolved install's own
`application.version` against `ghidraTargetVersion` and fails the build on any mismatch,
so a wrong install can never be used silently.

## Testing

[docs/testing.md](docs/testing.md) is the full strategy and the place to start as a
contributor. In short:

- **Synthetic golden suite** (the acceptance gate): tiny generated ROMs and PRGs are imported
  headless with the real loaders and the analysis dump is diffed against a blessed golden.
  `bash tools/banktest/build-and-test.sh check` runs it with the JUnit suite (about four
  minutes).
- **JUnit** (`./gradlew test`, `src/test/java`): pure logic and `ProgramBuilder` fixtures.
- **Real-ROM tier** (`bash tools/banktest/realrom-test.sh check`): hash-pinned commercial
  titles you supply yourself through `GRM_ROM_DIR` and friends; the repo ships no ROMs. Required
  locally before committing a change to analysis behaviour. A few opt-in tiers cover the SPC700
  and 6502 per-opcode vectors and `.spc` snapshots.

[`tools/README.md`](tools/README.md) indexes the probes, scanners and other tools.
Issue tracking uses [beads](https://github.com/gastownhall/beads) (`bd ready`); see
[AGENTS.md](AGENTS.md) for the workflow.

## Roadmap

Open epics, in no strict order:

- **Atari 8-bit family** (400/800/XL/XE): the next computer target, in progress. The
  binary load file (`.xex`) loader, `$D301` bank tracking and `.atr` disk images ship. Stock Atari BASIC is not a Microsoft
  BASIC, so it needs its own line walker; the shared BASIC layer planned for CBM and Applesoft
  (`grm-1.10.30`) keeps the walker separate from the reporting so Atari can reuse the latter.
- **TI-99/4A** (`grm-1.12`): in progress. The TMS9900 and GPL languages, loaders for cartridge ROM
  and GROM, program files, TI BASIC programs and disk images, and text detection (charset
  `x-ti-basic-screen` for BASIC's screen codes) ship; next are checks against independent tools.
- **Apple II completion** (`grm-1.10`): Applesoft detokenizing, the remaining soft-switch
  cases, then the IIgs.
- **Board-level banking** (`grm-5tl`, `grm-mej`): deferred bank requests (a bank number
  written to a cell and honoured later), bank-state read-back, and shadow propagation.
- **Reachability** (`grm-gipk`): disassembling banked code that static flow never reaches.
- **Self-modifying code** (`grm-1.7`): run-from-elsewhere, decrypt-on-the-fly, and
  cross-processor code upload.
- **Per-game descriptors** (`grm-hb6`): title-keyed hints, harvested annotation, export and
  reapply.
- **SPC700 as a primary platform** (`grm-c9d`): remaining driver-specific recovery.
- **Forth threaded code** (`grm-arbi`): presenting ACS's Forth layer in the listing and
  maybe the decompiler.
- **Ghidra 12.2 features** (`grm-vrkk`): adopt and evaluate.
- **More machines**: Game Boy, PS1 and others, as the descriptor schema proves out.

## Relationship to game-music-extraction

This project was incubated in (and serves the reverse-engineering mission of)
[game-music-extraction](https://github.com/CBongo/game-music-extraction), which extracts
and converts video game music toward playable sheet music. The machines targeted here
are the machines whose music drivers that project reverses.

That repository is vendored as the submodule `external/game-music-extraction`; fetch it with
`git submodule update --init external/game-music-extraction`. It supplies the ACS Forth word
tables (`c64/acs/forthhex.pl`), which `tools/forth/forthhex2desc.py` converts into the committed
curated ACS descriptor `machines/games/acs.yaml` (members by ACS1 file sha256; rerun the script after the submodule moves; the JUnit
`AcsForthYamlDriftTest` fails on a stale file and skips when the submodule is absent).

## License

[Apache 2.0](LICENSE). Third-party material bundled here is recorded in
[NOTICE](NOTICE) — currently the undocumented-opcode SLEIGH semantics in
`data/languages/6510_illegal.sinc`, vendored from
[anarkiwi/deity-informant](https://github.com/anarkiwi/deity-informant) (also Apache 2.0)
and kept byte-identical to upstream so re-syncs stay a clean diff; the SPC700 decode
table in `data/languages/spc700core.sinc`/`spc700ops.sinc`, vendored from
[qwertymodo/SPCdra](https://github.com/qwertymodo/SPCdra) (also Apache 2.0) as a fork
point rather than a sync target, since the p-code semantics built on top of it have
diverged from upstream; and the 65816 decode table and
addressing-mode layer in `data/languages/658xx*.sinc`, vendored from
[joshleaves/ghidra-snes](https://github.com/joshleaves/ghidra-snes) (MIT, carrying
[achan1989/ghidra-65816](https://github.com/achan1989/ghidra-65816)), likewise a fork point
rather than a sync target.

Note that project, and [grue74/ghidra-c64helpers](https://github.com/grue74/ghidra-c64helpers),
each also publish a language with the id `6510:LE:16:default`. Ghidra requires language ids
to be unique, so installing two of them at once will conflict; that is the only situation in
which it matters. Likewise, SPCdra itself publishes `spc700:LE:16:default`; this extension's
SPC700 language deliberately uses the id `SPC700:LE:16:retro` instead, so both can be
installed side by side without conflict. The same applies to the 65816: ghidra-snes
publishes `65816:LE:24:snes`, and this extension's language is `65816:LE:24:retro`.
