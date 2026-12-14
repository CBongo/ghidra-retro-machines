# How the Apple IIe, IIc and IIgs fit the descriptor schema

Bead: `grm-1.10.1`. Decides the memory model for the Apple II epic (`grm-1.10`) before the
descriptor (`grm-1.10.3`, `grm-1.10.13`), loader and soft-switch analyzer (`grm-1.10.8`) assume
one. It plays the part `docs/snes-memory-map-decision.md` played for the SNES. Written 2026-12-13.

Schema facts are tagged **[schema]** with a file reference into this repo. Hardware facts are
tagged **[hw]**; §13 gives the sources and the pages each was checked against.

---

## 0. Recommendation

- **IIe and IIc: windows and overlays, as on the C64.** Home occupants (the reset state) go in
  the base space and every other occupant becomes an overlay. The one global `banking.states`
  table does not scale to the IIe (§3). Windows instead get their own **select rows**, each
  keyed only on the switches that window depends on, and each row names a read occupant and a
  write occupant separately (§3, §4). The C64 table form keeps working unchanged.
- **Soft switches need a new mechanism.** The state comes from *which address is accessed*,
  read or write, never from a stored value. This is `grm-1.10.8`'s soft-switch strategy (§6).
- **Display memory is modelled in the descriptor from the start.** Per-window rows make
  80STORE/PAGE2/HIRES cheap to describe. The analyzer may track them later (§5).
- **IIgs: flat regions, as the SNES.** Banks $00/$01 carry the IIe windows, so 8-bit-style code
  in those banks still resolves. Shadowing into $E0/$E1 stays a comment (§9).
- **Machines:** `apple2e.yaml` (unenhanced, NMOS 6502: the default), `apple2e-enhanced.yaml` and
  `apple2c.yaml`, which include a shared fragment, plus `apple2gs.yaml` (§8, §10). The user picks
  the machine at import; evidence in the file may move the default to a newer one (§9).
- **Four schema changes, and one left as a comment** (§12), each with the bead that makes it.

## 1. Why the C64 approach applies here **[schema]**

The IIe and IIc have a 16-bit address space with far more memory behind it than fits at once:
128K of RAM, plus ROM, plus slot firmware, behind 64K of addresses. That is exactly what the
home-in-base plus overlay machinery is for (`docs/SCHEMA.md:123`;
`AbstractCbmPrgLoader.realizeBankedWindows`, `AbstractCbmPrgLoader.java:476-538`). The SNES
argument against overlays (`docs/snes-memory-map-decision.md` §1, a real 24-bit space) does not
apply until the IIgs.

## 2. The IIe/IIc switch state **[hw]**

| Field | Bits | Set by | Effect | Reset |
|---|---|---|---|---|
| `LCRAM` | 1 | $C080-$C08F, low two bits 0 or 3 | read $D000-$FFFF from language-card RAM, not ROM | 0 |
| `LCWRITE` | 1 | $C080-$C08F, low two bits 1 or 3 (two reads) | writes to $D000-$FFFF reach language-card RAM | 1 |
| `LCBANK1` | 1 | $C080-$C08F bit 3 | $D000-$DFFF uses bank 1 (1) or bank 2 (0) | 0 |
| `ALTZP` | 1 | write $C008/$C009 | $0000-$01FF and the language card come from aux | 0 |
| `RAMRD` | 1 | write $C002/$C003 | reads of $0200-$BFFF come from aux | 0 |
| `RAMWRT` | 1 | write $C004/$C005 | writes to $0200-$BFFF go to aux | 0 |
| `STORE80` | 1 | write $C000/$C001 | PAGE2 selects main/aux for $0400-$07FF (and $2000-$3FFF with HIRES) | 0 |
| `PAGE2` | 1 | any access $C054/$C055 | display page 2, or aux under 80STORE | 0 |
| `HIRES` | 1 | any access $C056/$C057 | graphics mode; extends 80STORE to $2000-$3FFF | 0 |
| `INTCXROM` | 1 | write $C006/$C007 | $C100-$CFFF from the internal ROM, not the slots | 0 |
| `SLOTC3ROM` | 1 | write $C00A/$C00B | $C300-$C3FF from slot 3, not the internal 80-column firmware | 0 |
| `INTC8ROM` | 1 | access $C3xx while SLOTC3ROM is 0; cleared by $CFFF | $C800-$CFFF from the internal ROM | 0 |

(`STORE80` because a YAML field name cannot start with a digit.) Twelve independent bits:
4096 combinations.

The IIc has the same switches except `INTCXROM`, `SLOTC3ROM` and `INTC8ROM`: it has no slots,
so $C100-$CFFF is always internal ROM.

## 3. Schema change S1: per-window select rows

**The problem [schema].** `banking.states` is one global truth table. Every row must assign every
enumerated window (`MapCompiler.buildBanking`, `MapCompiler.java:1298-1336`), so independent
switches multiply: the IIe would need up to 4096 rows. The computed form (`maps:`) may reference
only one state field per window (`docs/SCHEMA.md:380-388`). C128 met the same wall and declared
one static configuration only (`machines/c128.yaml:1-7, 111-124`).

**The change.** An enumerated window may carry `select:`, an ordered list of rows. Each row has a
`when:` (a partial map of state fields; omitted fields match anything) and names the occupant
that serves reads and, optionally, writes. The first matching row wins. A window with `select:`
is left out of `banking.states`, so the global table can be empty or absent. Each window states
only the switches it depends on, so the IIe needs about 30 rows in all, not 4096.

```yaml
- name: LC_D000
  start: 0xD000
  end: 0xDFFF
  occupants:
    - { name: ROM_D000,  kind: rom }
    - { name: LC2_MAIN,  kind: ram }
    - { name: LC1_MAIN,  kind: ram }
    - { name: LC2_AUX,   kind: ram }
    - { name: LC1_AUX,   kind: ram }
  select:
    - { when: { LCRAM: 0, LCWRITE: 0 }, read: ROM_D000, write: none }
    - { when: { LCRAM: 0, LCBANK1: 0, ALTZP: 0 }, read: ROM_D000, write: LC2_MAIN }
    - { when: { LCRAM: 0, LCBANK1: 1, ALTZP: 0 }, read: ROM_D000, write: LC1_MAIN }
    - { when: { LCRAM: 0, LCBANK1: 0, ALTZP: 1 }, read: ROM_D000, write: LC2_AUX }
    - { when: { LCRAM: 0, LCBANK1: 1, ALTZP: 1 }, read: ROM_D000, write: LC1_AUX }
    - { when: { LCRAM: 1, LCWRITE: 0, LCBANK1: 0, ALTZP: 0 }, read: LC2_MAIN, write: none }
    # ... and the rest of the 2 x 2 x 2 RAM cases
```

**Rules for `MapCompiler`:**
- Every field named in `when:` exists.
- `read` names an occupant of this window. `write` names an occupant of this window or `none`;
  omitted, it is the occupant's own `on_write` (so the C64 meaning is the default).
- The rows are exhaustive over the fields they mention: every combination matches some row.
  Unlike the global table, which has no such check (`MapCompiler.java:1298-1336`), this can be
  checked cheaply, because each window names at most four fields.

**What consumes it:**
- The loader's home occupant is the read occupant of the first row matching `initial_state`
  (today: `AbstractCbmPrgLoader.java:503-522`).
- `BoardDescriptorModel`'s state-to-occupant lookup evaluates the rows instead of finding a
  global row (`BoardDescriptorModel.java:539-545`).
- A global row can be rewritten as one select row per window, so the C64 and NES descriptors
  stay valid and the two code paths can share one evaluator.

Bead: `grm-1.10.23` (schema, `MapCompiler`, loader, `BoardDescriptorModel`).

## 4. Reads and writes split (S1's `write:`, no separate change)

RAMRD and RAMWRT pick main or aux independently. The language card can read ROM while writing
RAM, or read RAM with writes disabled. Today `on_write` is a property of the occupant, not the
state (`docs/SCHEMA.md:584-586`), so it cannot say "read main, write aux this time".

S1's per-row `write:` covers both cases. Realizing it in Ghidra needs nothing new: a store already
gets a reference to its `on_write` target occupant, because Ghidra resolves one address space per
reference (`docs/SCHEMA.md:603-610`). The analyzer takes the write target from the row matching
the tracked state instead of from the occupant. `write: none` (language card write-protected)
means a store gets no RAM reference, the same as `on_write: none`.

A full read/write split inside Ghidra (one instruction reading from one block and writing to
another) still waits on the resolution hook in `docs/rfc-banked-memory.md:142-143`. The
annotation is enough for references and cross-bank analysis.

## 5. Display memory: 80STORE, PAGE2 and HIRES

The bead's question 3 asked whether to model these or to leave display memory main-only. With
S1 the cost of modelling them in the descriptor is a few rows:

```yaml
- name: TEXT1          # $0400-$07FF
  select:
    - { when: { STORE80: 1, PAGE2: 0 }, read: TEXT1_MAIN, write: TEXT1_MAIN }
    - { when: { STORE80: 1, PAGE2: 1 }, read: TEXT1_AUX,  write: TEXT1_AUX }
    - { when: { RAMRD: 0, RAMWRT: 0 },  read: TEXT1_MAIN, write: TEXT1_MAIN }
    - { when: { RAMRD: 0, RAMWRT: 1 },  read: TEXT1_MAIN, write: TEXT1_AUX }
    - { when: { RAMRD: 1, RAMWRT: 0 },  read: TEXT1_AUX,  write: TEXT1_MAIN }
    - { when: { RAMRD: 1, RAMWRT: 1 },  read: TEXT1_AUX,  write: TEXT1_AUX }
```

`HIRES1` ($2000-$3FFF) is the same with `{ STORE80: 1, HIRES: 1 }` in its first two rows.

**Decision: describe them now; let the analyzer track PAGE2 and HIRES later.** $C054-$C057 are
touched constantly by page-flipping code that has nothing to do with memory banking. Until the
analyzer tracks STORE80, treating those accesses as bank switches would be noise. `grm-1.10.8`
can start with the write-only switches and the language card, as its description already
allows.

## 6. Schema change S2: access-triggered switches

Every implemented strategy takes its state from a stored *value*: `register-write`,
`memory-latch`, `select-data` and `serial-shift` **[schema]** (`docs/SCHEMA.md:259-321`). There is
no read-triggered or address-selects-state mechanism. Apple soft switches ignore the value: the
address is the state, and for $C080-$C08F, $C054-$C057 and $C3xx/$CFFF a read counts as well as a
write **[hw]**.

The change is a `soft-switch` strategy whose params are a list of
`{ address, access: read|write|any, sets: { field: value, ... } }`. The language card is
`$C080 + n` for n = 0..15, setting `LCBANK1` from bit 3 and `LCRAM`/`LCWRITE` from bits 0-1. The
two-read write enable is tracked as one access; the strategy's javadoc says so. This is the
existing `grm-1.10.8`; its description already corrects `docs/vision-board-banking.md` and
`RegisterWriteBankSwitchStrategy`'s javadoc, which list Apple soft switches under register-write.

## 7. Base and overlay blocks

Home is the RESET state: language card reading ROM with bank-2 RAM write-enabled, every other
switch off **[hw]**. A program loaded by DOS 3.3 or ProDOS starts later than that, but from the
program's own entry the analyzer tracks forward. The home state only decides which block is not
an overlay.

| Window | Range | Home (base space) | Overlays |
|---|---|---|---|
| `ZP` | $0000-$01FF | `ZP_MAIN` | `ZP_AUX` |
| `RAM_0200` | $0200-$03FF | `RAM_0200_MAIN` | `RAM_0200_AUX` |
| `TEXT1` | $0400-$07FF | `TEXT1_MAIN` | `TEXT1_AUX` |
| `RAM_0800` | $0800-$1FFF | `RAM_0800_MAIN` | `RAM_0800_AUX` |
| `HIRES1` | $2000-$3FFF | `HIRES1_MAIN` | `HIRES1_AUX` |
| `RAM_4000` | $4000-$BFFF | `RAM_4000_MAIN` | `RAM_4000_AUX` |
| (region) | $C000-$C0FF | I/O, soft switches | — |
| `CX` (IIe) | $C100-$C2FF, $C400-$C7FF | `SLOTS_CX` (no image) | `INT_CX` |
| `C3` (IIe) | $C300-$C3FF | `INT_C3` | `SLOT_C3` |
| `C8` (IIe) | $C800-$CFFF | `SLOT_C8` (no image) | `INT_C8` |
| `LC_D000` | $D000-$DFFF | `ROM_D000` | `LC1_MAIN`, `LC2_MAIN`, `LC1_AUX`, `LC2_AUX` |
| `LC_E000` | $E000-$FFFF | `ROM_E000` | `LC_E_MAIN`, `LC_E_AUX` |

`CX` is two ranges with the same rows; a window is one range, so it becomes `CX_LO` and `CX_HI`.
The IIc has no `CX`, `C3` or `C8` window: its $C100-$CFFF is a fixed ROM region.

Splitting main RAM at $0200, $0400, $0800, $2000 and $4000 follows the display pages, which
80STORE treats differently (§5). Program images of 48K load across these windows, so the loader
must split one file over several home blocks. The C64 loader already does that over its
windows.

## 8. Machines, fragments and languages

`include:` deep-merges, and lists append with no removal or override **[schema]**
(`YamlSupport.mergeMaps`, `YamlSupport.java:146-172`). So the IIc cannot include the IIe and drop
its slot windows. Shared content goes in a fragment that holds only what every model has:

| File | Includes | Adds | Language |
|---|---|---|---|
| `fragments/apple2-common.yaml` | — | regions, I/O $C000-$C0FF, RAM and language-card windows, their rows, symbols | — |
| `apple2e.yaml` (unenhanced, default) | common | `CX`/`C3`/`C8` windows, `INTCXROM`/`SLOTC3ROM`/`INTC8ROM`, 16K ROM slot | 6502 NMOS |
| `apple2e-enhanced.yaml` | common | same as unenhanced, different ROM | 65C02 |
| `apple2c.yaml` | common | fixed $C100-$CFFF ROM, 16K or 32K ROM slot | 65C02 |

The two IIe files would duplicate the slot windows. A second fragment, `apple2e-slots.yaml`,
avoids that. The IIc's 32K ROM is two 16K banks, and any access to $C028 toggles between them
**[hw: IIc TRM, appendix F, p. 364]**. A toggle has no fixed target state, so S2's `sets:` cannot
express it, and programs do not use it (the same page warns cassette code away from $C028). The
IIc models bank 0 as home and bank 1 as an overlay of the $C100-$FFFF ROM, with no mechanism.

## 9. Picking the machine: schema change S3

| Machine | CPU |
|---|---|
| unenhanced IIe | NMOS 6502 |
| enhanced IIe, IIc | 65C02; the IIc manual documents NCR's part, which has no Rockwell bit instructions |
| IIgs | 65816 |

A program file does not say which machine it was written for, and most disk images run on any of
them.

**Ruling (owner, 2026-12-13):**
- **Default to the unenhanced IIe** (NMOS 6502). Most programs target it.
- **Move the default up only on evidence** that the intended machine is newer.
- **A 3.5-inch (800K) disk defaults to the IIc, or to the IIgs when 65816 code is detected.**
  (The IIc Plus and the IIc with UniDisk 3.5 ROM read 3.5-inch disks; a 5.25-inch IIe does not.)
- **The user picks the machine at import**, from every Apple machine, whatever the default.

**What counts as evidence** (each to be confirmed by the loader bead that uses it):
- 800K image: IIc, or IIgs with any of: a ProDOS S16 ($B3) file, an OMF load file, 65816
  instructions (REP/SEP/XCE, long addressing) in the boot code.
- 65C02-only instructions in the boot or entry code (BRA, PHX/PLX, STZ, (zp) mode): enhanced IIe.
- A ProDOS SYS file that checks the machine ID bytes ($FBB3/$FBC0) is not evidence: well-behaved
  programs check for every machine.

**The schema and loader change.** Today a descriptor names one language, and the loader adds only
its `:undoc` sibling as a second load spec (`DescriptorResources.java:95-145`) **[schema]**. A
Ghidra load spec is a (loader, language) pair, so it cannot tell the enhanced IIe from the IIc:
both are 65C02. The picker is therefore a loader option, **Machine**, listing the Apple
descriptors. Its default comes from the evidence above. The offered load specs are the languages
of those machines, with the default machine's language preferred, and `validateOptions` rejects
a machine whose CPU differs from the chosen language. Bead: `grm-1.10.24`.

**As shipped (`grm-1.10.24`)**, `AppleMachineEvidence` + `AppleProgramLoader`:
- Option **Machine**: `iie`, `iie-enhanced`, `iic`, `iigs` (the last since `grm-1.10.13`); empty or
  `auto` takes the evidence default. The
  tooltip says what auto picked and why. A language chosen in the dialog that is the other CPU
  overrides auto, so auto never conflicts; an *explicit* machine whose CPU differs from the
  language is rejected by `validateOptions` and by `load()` (shared `placementError`).
- Default order: 65816 evidence -> IIgs; else 800K container -> IIc; else at least 2 distinct
  reached 65C02-only instructions -> enhanced IIe; else unenhanced IIe. The preferred load spec is the default machine's language.
- **65C02 scan**: a flow scan from the entry (BIN: load address; SYS: $2000; BAS and raw files
  have no entry and are not scanned), following fall-through, both branch ways, BRA, direct JMP
  and JSR, at most 4096 instructions. Paths stop at RTS/RTI/BRK, indirect JMP, the image's edge or
  an undefined opcode (NMOS illegals count as undefined, never as evidence). `JSR $BF00` skips its
  3 inline bytes. Two hits, not one, because data after a JSR that does not return (inline text:
  `Z` with the high bit is $DA, PHX) decodes as plausible code; the fallback is the IIe anyway.
- **800K rule**: the provider's FSRL parent chain is walked (up to 4 containers: the file's
  filesystem's container file, then its container's); a container whose length is exactly 819200
  gives the IIc. The length is read through `FileSystemService.getByteProvider`, which serves a
  mounted container from the file cache. Any failure counts as unknown and skips the rule. A raw
  file opened directly (no container) cannot trigger it, and nothing detects an 800K image whose
  own file is the program (it is not a program).
- The decision is recorded in Program Info `Retro Machines.Apple Machine Evidence`.
- **IIgs (`grm-1.10.13`)**: `apple2gs` is a fourth machine, offered as a third load spec (language
  `65816:LE:24:retro`, the SNES language). Evidence (`AppleMachineEvidence.has65816Evidence`), the
  strongest rule and ahead of the 800K one, is either a ProDOS file type of $B3 (S16) or $B5
  (EXE), read from the name suffix or AppleSingle without claiming the file, or a 65816 opcode
  that the entry flow scan stops at: `XCE` ($FB) right after a reached `CLC`/`SEC`, or `REP`/`SEP`
  ($C2/$E2) with operand $10, $20 or $30. Neither opcode exists on the 6502 or 65C02, so 8-bit
  code never reaches them; the narrow operand test and the CLC/SEC prefix keep stray data from
  flipping the machine. Long addressing (JSL/JML) is not used as evidence: those opcodes are far
  commoner in data, and a program that uses them sets its width first. The 800K rule now returns
  the IIc only when this evidence is absent. **Deferred to `grm-1.10.14`**: `AppleProgramFile`
  still does not claim S16/EXE files, so an 800K image with an S16 member is not yet imported
  end to end (the OMF loader must place its segments); the evidence rule and the preferred
  IIgs load spec for such a file are unit-tested directly.

## 10. IIgs: flat regions, as the SNES

The IIgs has a 24-bit space, so every bank already has a distinct address. Per
`docs/snes-memory-map-decision.md` §0 and `docs/SCHEMA.md` "When windows do not apply", it needs
regions, not windows, for banks $02 up **[schema]**:

| Banks | Contents **[hw]** |
|---|---|
| $00, $01 | fast RAM, with the IIe layout: I/O at $C000-$CFFF and a language card at $D000-$FFFF; setting Shadow register ($C035) bit 6 turns both off and leaves plain RAM |
| $02-$7F | expansion RAM, as much as is installed |
| $E0, $E1 | slow (Mega II) RAM; I/O and language card always present |
| $FE-$FF (ROM 01, 128K); $FC-$FF (ROM 03, 256K) | ROM; $F0-$FD are reserved for expansion ROM (verified, §13) |

**As shipped (`machines/apple2gs.yaml`, `grm-1.10.13`)**, language `65816:LE:24:retro`:

| Banks | Block(s) | Source |
|---|---|---|
| $00 $0000-$BFFF, $C000-$C0FF, $D000-$FFFF | the IIe fragment's windows: home blocks in the base space, aux/language-card occupants as overlays | `fragments/apple2-common.yaml` |
| $00 $C100-$CFFF | `CX_ROM_00`, kind rom: the internal firmware (slot/internal choice via SLTROMSEL $C02D not modelled) | slice of bank $FF at $C100 |
| $01 | `RAM_01_LOW` $0000-$BFFF, `IO_01` $C000-$C0FF, `SLOT_01` $C100-$CFFF (io), `LC_01` $D000-$FFFF (ram) | flat; the same bytes as the fragment's aux overlays, held as a second block |
| $02-$0F | `RAM_FAST_02_0F`: 896K, completing the 1 MiB of a ROM 03 motherboard | MAME `m_motherboard_ram` = 1 MiB for ROM 03 (§13); a ROM 01 board has 256K on board (banks $00/$01/$E0/$E1 only), so there these are expansion RAM |
| $10-$7F | not declared (expansion RAM, as much as is installed) | Hardware Reference |
| $E0, $E1 | `RAM_En_LOW` $0000-$BFFF, `IO_En` $C000-$C0FF, `SLOT_En` $C100-$CFFF (io), `LC_En` $D000-$FFFF (ram) | flat |
| $F0-$FB | not declared (reserved for expansion ROM; ROM 01 reads the floating bus) | Hardware Reference, MAME |
| $FC-$FD | `ROM_FC_FD` rom, 128K: first half of a ROM 03, uninitialized under ROM 01 | slot `rom_03` offset $00000 |
| $FE-$FF | `ROM_FE_FF` rom, 128K: all of a ROM 01, top half of a ROM 03 | slot `rom_01` offset $00000, slot `rom_03` offset $20000 |

Two ROM slots, `rom_01` (128K) and `rom_03` (256K), each with `targets:` (§11): the bank $00
language-card ROM views `ROM_D000` and `ROM_E000` are the top 12K and 8K of bank $FF (offsets
$1D000/$1E000 in the 128K file, $3D000/$3E000 in the 256K one), and `CX_ROM_00` is bank $FF at
$C100 (`$1C100`/`$3C100`). Supply whichever the machine has, not both. Not modelled: the ROM
view and $C100-$CFFF in banks $01/$E0/$E1 (only bank $00 is fed), Shadow bit 6, the `$C035`
shadowing copy (stays a comment, S5), RAM size differences between ROM 01 and ROM 03 boards.
The `soft-switch` mechanism is the fragment's, whose addresses are bank-$00 addresses; a
65816 analysis tracking switches in native mode across banks is `grm-1.10.15`'s audit.

Banks $00/$01 keep the IIe's windows (§2-§7, the same fragment), because 8-bit-style code in those
banks switches them with the same soft switches. The language-card ROM in banks $00/$01 and
$E0/$E1 is the top 12K of bank $FF (verified, §13).

**Shadowing** copies writes to the display pages in banks $00/$01 into $E0/$E1. It is the inverse
of an overlay, and the schema has no mirror or shadow construct **[schema]**
(`docs/SCHEMA.md:1263-1264`; the SNES mirrors are loader code, `SnesRomLoader.java:75-78`). It
stays a comment in `apple2gs.yaml`, as `grm-1.10.13` already says.

8-bit software on a IIgs runs in IIe emulation; it loads with the IIe descriptor.

## 11. Schema change S4: one ROM file, several occupants

A `rom_images` slot fills exactly one target, and its size must match **[schema]**
(`docs/SCHEMA.md:155-176`). The IIe's ROM is one 16K file covering $C000-$FFFF. It feeds
`INT_CX_LO`, `INT_C3`, `INT_CX_HI`, `INT_C8`, `ROM_D000` and `ROM_E000`, at different offsets;
the bytes at $C000-$C0FF are never visible. The IIgs needs the same for its bank $00 language-card
ROM view, which is a slice of bank $FF.

The change: a slot may list `targets: [{ occupant, offset }]` in place of one `occupant`, with the
sizes checked per target. Bead: `grm-1.10.25`, needed by
`grm-1.10.3` and `grm-1.10.13`. The owner's IIe dumps are 20480 and 32768 bytes, not 16384;
`grm-1.10.3` must find out what the extra bytes are before choosing the slot's size.

## 12. Schema changes and their beads

| # | Change | Section | Bead |
|---|---|---|---|
| S1 | per-window `select:` rows with `read`/`write` occupants | §3, §4 | `grm-1.10.23` |
| S2 | `soft-switch` strategy: address-triggered, read or write | §6 | `grm-1.10.8` |
| S3 | Machine picker at import, default from evidence | §9 | `grm-1.10.24` |
| S4 | ROM slot feeding several occupants at offsets | §11 | `grm-1.10.25` |
| S5 | IIgs shadowing | §10 | none: a comment until a title needs it |

Order: S1 and S4 block `grm-1.10.3` (the IIe descriptor uses both). S2 blocks only the analyzer
half of `grm-1.10.8`. S3 waits on `grm-1.10.2`. Milestone 1 (programs off a disk) can start on
`grm-1.10.3` with the windows and select rows, before any analyzer tracks the switches.

## 13. Sources and how the hardware facts were checked

Checked 2026-12-13 against the OCR text of public copies:

- **Apple IIe Technical Reference Manual** (archive.org item `a2etrm`). Chapter 4, "Bank-Switched
  Memory" (pp. 79-84): the $C080-$C08F switches, the write enable "by two consecutive reads", and
  "When you turn power on or reset the Apple IIe, it initializes the bank switches for reading
  the ROM and writing the RAM, using the second bank of RAM". Chapter 4, "Auxiliary Memory and
  Firmware" (from p. 84): the $C000-$C00B switches and $C011-$C01F status reads. Chapter 6
  (p. 142): SLOTC3ROM, and the $CFFF expansion-ROM release.
- **Apple IIc Technical Reference Manual**, the edition that covers the UniDisk 3.5 ROM
  (archive.org item `Apple_IIc_Technical_Reference_Manual`). Appendix F, p. 364: $C028 toggles
  between the two 16K ROM banks. The 65C02 chapter reproduces NCR's data sheet.
- **Apple IIgs Hardware Reference**, APDA draft of 1986 (the ROM 01 era). Figure 3-5 and its bit
  list: the Shadow register at $C035, bit 6 = 1 inhibits I/O and the language card (bit 5 is
  "reserved" in this draft; later ROMs use it for text page 2). Figure 3-3: the State register at
  $C068. Figure 1-7 and "ROM": ROM in banks $FE-$FF, $F0-$FD reserved for expansion ROM.

Checked 2026-12-14 (`grm-1.10.13`) against **MAME's `src/mame/apple/apple2gs.cpp`** (master, read
through its raw source; MAME is an emulator, so these are the facts its authors drove from
Apple's hardware, not Apple's own text):
- ROM 03 is installed whole at $FC0000-$FFFFFF (`install_rom(0xfc0000, 0xffffff, m_rom)`), and
  both ROM versions map $FE0000-$FFFFFF to the same ROM region at offset $20000; banks $F0-$FB
  read the floating bus under ROM 01. This confirms ROM 03 = 256K at $FC-$FF, ROM 01 = 128K at
  $FE-$FF.
- The language-card ROM view in banks $00/$01 reads the ROM region at $3D000 (and $39000 for the
  alternate bank-switched half), and the $E0/$E1 view computes `m_rom[(offset + 0x3D000) & mask]`:
  offset $D000 of the view is ROM offset $3D000, which is $FF:D000 in a 256K ROM (and the file
  offset $1D000 in a 128K one). So the language-card ROM is the top 12K of bank $FF.
- The internal $C100-$C7FF firmware reads from ROM offset $3C100 (and $C300, $C800 likewise at
  $3C300/$3C800): the slice of bank $FF at $C100. This is what `CX_ROM_00` holds.
- Motherboard RAM: 256K (banks $00/$01/$E0/$E1 only) for ROM 01, 1 MiB (banks $00-$0F plus
  $E0/$E1) for ROM 03 (`m_motherboard_ram` = $20000 or $100000 for the fast banks).
- Registers named in the symbol set and fields: Shadow $C035 bit 6 = I/O and language-card
  inhibit for banks $00/$01 (agrees with the Hardware Reference); STATE $C068 bits: 7 ALTZP,
  6 PAGE2, 5 RAMRD, 4 RAMWRT, 3 language-card read enable (inverted), 2 bank-2 select, 1 ROMBANK,
  0 INTCXROM (not modelled: the descriptor tracks those switches through the fragment's soft
  switches, not by reading $C068).

Still NOT checked: ROM 01's file layout in MAME (the 128K ROM 01 is loaded into a 256K region;
we use the owner's 128K dump layout, last byte = $FF:FFFF, which is how the Hardware Reference
and the reset vector place it); whether a ROM 01 board really leaves $FC-$FD unmapped on every
revision; whether the IIgs reset state selects the internal ROM for $C100-$CFFF (the slot ROM
selection register $C02D is not tracked); whether every IIc shipped with a CPU lacking the
Rockwell bit instructions (`grm-1.10.2`).
