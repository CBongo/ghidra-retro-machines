# How the Atari 400/800, XL/XE and 130XE fit the descriptor schema

Bead: `grm-1.11.1`. Decides the memory model for the Atari 8-bit epic (`grm-1.11`) before the
descriptors (`grm-1.11.2`), loaders (`grm-1.11.3`, `grm-1.11.11`) and bank analyzer
(`grm-1.11.6`) assume one. Counterpart of [apple2-memory-map.md](apple2-memory-map.md). Written
2026-12-22.

Hardware facts are tagged **[hw]** and sourced in section 11. Facts about this repo are tagged
**[schema]**. Anything not checked against a source says so.

## 0. Recommendation

- **Windows and overlays, as on the C64, with per-window `select:` rows** (`grm-1.10.23`), not a
  global `banking.states` table. **No schema change is needed.**
- **The bank state is the PORTB byte itself**, bit for bit, plus two cartridge-present bits that
  no mechanism writes (section 3). The existing `register-write` strategy tracks it.
- **Writes under ROM are lost, not written through** (section 4). This is the main difference
  from the C64: every ROM row says `write: none`.
- **Three machines:** `atari800` (400/800), `atarixl` (64K XL/XE) and `atari130xe`, over shared
  fragments (section 7). A bank-switched cartridge has a fourth description, `atarixl-cart128`. The default is `atarixl`, the 800XL (owner ruling 2026-12-22); the user
  picks at import, and evidence in the file may move the default to `atari130xe`.
- **Language:** `6502:LE:16:nmos`, with `6502:LE:16:undoc` offered as the second choice. No new
  language (section 8).
- **Two code changes**, both in existing beads (section 10): `INC`/`DEC` of the port, and a
  loader-supplied initial state.

The descriptors ship in `machines/` (`grm-1.11.2`). `Atari8DescriptorLoadTest` loads all three into
Ghidra programs and checks the window rows at PORTB = `$FF`, `$FE`, `$FD`, `$7F`, `$7E`, `$E3`, `$EF`
and `$01`.

## 1. PORTB on the XL/XE **[hw]**

PORTB is `$D301`, port B of the PIA. On the 400/800 the same port is joystick ports 3 and 4 and
does no banking.

| Bit | State field | 1 | 0 |
|---|---|---|---|
| 0 | `OSROM` | OS ROM at $C000-$CFFF and $D800-$FFFF | RAM there |
| 1 | `BASICOFF` | RAM at $A000-$BFFF | BASIC ROM there (not on the 1200XL, which has none) |
| 2-3 | `XBANK` | extended bank number, 0-3 (130XE) | |
| 4 | `CPUMAIN` | CPU sees main RAM at $4000-$7FFF | CPU sees extended bank `XBANK` (130XE) |
| 5 | `ANTICMAIN` | ANTIC sees main RAM there | ANTIC sees extended bank `XBANK` (130XE) |
| 6 | `PB6` | unused, except on the XEGS | XEGS: Missile Command ROM at $A000-$BFFF |
| 7 | `TESTOFF` | RAM at $5000-$57FF | self-test ROM there, but only while `OSROM` is 1 |

- $D000-$D7FF is always hardware. It cannot be banked out.
- The field names say what a 1 means, because three of the bits are active low.
- **Reset state is `$FF`:** reset makes every port bit an input, and pull-ups hold bits 0, 1 and 7
  high, so the OS is on and BASIC and the self-test are off.

## 2. Windows and blocks

Home blocks live in the base space; every other occupant is an overlay.

| Range | `atari800` | `atarixl` | `atari130xe` |
|---|---|---|---|
| $0000-$3FFF | RAM | RAM | RAM |
| $4000-$4FFF | RAM | RAM | window `W4000`, $4000-$7FFF: home `RAM_4000`; overlays `XRAM_0` to `XRAM_3` |
| $5000-$57FF | RAM | window `W5000`: home `RAM_5000`; overlay `SELFTEST` | (part of `W4000`) |
| $5800-$7FFF | RAM | RAM | (part of `W4000`) |
| $8000-$9FFF | window `W8000`: home `RAM_8000`; overlay `CART_8000` | same | same |
| $A000-$BFFF | window `WA000`: home `RAM_A000`; overlay `CART_A000` | home `RAM_A000`; overlays `BASIC`, `CART_A000` | as `atarixl` |
| $C000-$CFFF | region `EXP_C000` (nothing fitted; reads float) | window `WC000`: home `OS_C000`; overlay `RAM_C000` | as `atarixl` |
| $D000-$D7FF | I/O regions (section 6) | same | same |
| $D800-$FFFF | region `OS`, 10K ROM | window `WD800`: home `OS_D800`; overlay `RAM_D800` | as `atarixl` |

RAM is modelled at the model's maximum (48K on the 400/800). Smaller machines are not modelled.

**Why the 130XE has no self-test block.** The self-test ROM covers 2K in the middle of the 16K
extended window. Showing both would cut each extended bank into three overlays, and code in one
bank would then cross overlay spaces at $5000 and $5800, which the decompiler cannot follow (bd
memory `decompiler-no-cross-space-branch`). Programs use extended RAM far more than the self-test,
so the window stays whole. Consequence: with `TESTOFF` = 0 and `OSROM` = 1 the 130XE descriptor
still shows RAM at $5000-$57FF, which is wrong. Use `atarixl` to study the self-test; the split
costs nothing there because all the main-RAM pieces are in the base space.

**Why `RAM_A000` is home, not `BASIC`.** `$FF` is the reset state, and a binary file with a
segment at $A000-$BFFF only works with BASIC off, because writes to ROM are dropped. This is the
opposite of the C64. The OS turns BASIC on during a normal boot unless told not to (general
knowledge, not checked), so a BASIC program's import should start from `BASICOFF` = 0
(`grm-1.11.9`).

## 3. State and select rows

```yaml
banking:
  state:                      # bits 0-7 are PORTB, verbatim
    - { name: OSROM,     bits: 1 }
    - { name: BASICOFF,  bits: 1 }
    - { name: XBANK,     bits: 2 }
    - { name: CPUMAIN,   bits: 1 }
    - { name: ANTICMAIN, bits: 1 }
    - { name: PB6,       bits: 1 }
    - { name: TESTOFF,   bits: 1 }
    - { name: CART8,     bits: 1 }   # set by the loader, never by code
    - { name: CARTA,     bits: 1 }
  mechanisms:
    - strategy: register-write
      params: { address: 0xD301, mask: 0xFF }
      sets: [OSROM, BASICOFF, XBANK, CPUMAIN, ANTICMAIN, PB6, TESTOFF]
  initial_state: { OSROM: 1, BASICOFF: 1, XBANK: 3, CPUMAIN: 1, ANTICMAIN: 1, PB6: 1,
                   TESTOFF: 1, CART8: 0, CARTA: 0 }
```

**All eight bits are declared, even unused ones.** `register-write` takes the masked byte as its
state without shifting it, and a mechanism's fields must be one contiguous run **[schema]**
(`RegisterWriteBankSwitchStrategy.fieldFromStoredByte`, `BankStrategyRegistry.mechanismPositioning`).
Leaving out `ANTICMAIN` or `PB6` would misplace `TESTOFF`. An unused field costs nothing: a select
window only needs the bits its own rows name.

**Why not `banking.states`.** The table needs a row per combination of every state bit; `select:`
needs these:

| Window | Rows, first match wins |
|---|---|
| `W8000` | `CART8: 1` -> `CART_8000`, write none; `CART8: 0` -> `RAM_8000` |
| `W8000` (`atarixl-cart128`) | `CART8: 0` -> `RAM_8000`; then one row per `CARTBANK` value -> `CART_BANK_n`, write none |
| `WA000` | `CARTA: 1` -> `CART_A000`, write none; `BASICOFF: 0` -> `BASIC`, write none; `BASICOFF: 1` -> `RAM_A000` |
| `WC000`, `WD800` | `OSROM: 1` -> OS ROM, write none; `OSROM: 0` -> RAM |
| `W5000` (`atarixl`) | `OSROM: 1, TESTOFF: 0` -> `SELFTEST`, write none; otherwise `RAM_5000` |
| `W4000` (`atari130xe`) | `CPUMAIN: 1` -> `RAM_4000`; then one row per `XBANK` value -> `XRAM_n` |

`atari800` declares only `CART8` and `CARTA`, and no `mechanisms:`. The schema allows that when
every window has `select:` rows.

## 4. Writes under ROM are dropped **[hw]**

A store to an address currently mapped to OS, BASIC, self-test or cartridge ROM is ignored; the RAM
underneath does not change. So every ROM row says `write: none`, and the analyzer adds no reference
to the hidden RAM. Copying the C64's `on_write: RAM_x` here would invent references. Code that
fills RAM under the OS must turn the ROM off first, so its stores resolve to `RAM_C000`/`RAM_D800`
through the tracked state.

This also matters to the loader: a binary-file segment at $C000 or $D800 only reaches RAM if an
earlier INIT routine turned the OS off. Place it in the RAM overlay regardless (`grm-1.11.3`).

## 5. Answers on PORTB access

**ANTIC's separate enable (bit 5).** Model the CPU side only. `ANTICMAIN` is tracked as part of
the byte, but no row names it. The bank number is shared: when both see extended memory they see
the same bank. A display-list pointer into $4000-$7FFF is resolved with `ANTICMAIN`, not `CPUMAIN`;
that is for `grm-1.11.12` to use.

**The data-direction bit (PBCTL, `$D303`, bit 2).** With bit 2 = 0, `$D301` is the direction
register, not the port. Assume the port: the usual PBCTL values, `$34` and `$3C`, both keep bit 2
set, and the XL/XE OS configures port B as all outputs. Setup code that clears bit 2, writes a
direction mask and restores it will be read as one bank write. With the usual mask `$FF` that gives
the reset state, so the error is small. If a real title shows a wrong bank from this, add an
optional "only while this other register has this bit" param to `register-write`; do not build it
before then.

**Mirrors of `$D301`.** The strategy matches one address. A store to `$D305` or `$D3FD` hits the
same register but is not tracked. Same rule: extend when a title needs it.

**`INC $D301` / `DEC $D301`.** The port reads back, so from a known state these flip the OS ROM in
one instruction. `register-write` steps the tracked byte bit by bit (`PartialByte.step`,
`grm-1.11.6`), so a partly known byte keeps every bit the arithmetic determines. `ASL`, `LSR`, `ROL`
and `ROR` of the port are still a write of an unknown value. How common the idiom is has not been
measured; there is no corpus yet.

**`LDA $D301 / AND / ORA / STA $D301`** already works, as it does for the C64's `$01`.

## 6. Hardware pages **[hw]**

One I/O region per page, with the register struct at the canonical address:

| Region | Range | Registers | Repeats every |
|---|---|---|---|
| `GTIA` | $D000-$D0FF | $D000-$D01F | 32 bytes |
| `PBI_D1` | $D100-$D1FF | parallel-bus devices; otherwise nothing | |
| `POKEY` | $D200-$D2FF | $D200-$D20F | 16 bytes |
| `PIA` | $D300-$D3FF | $D300-$D303 | 4 bytes |
| `ANTIC` | $D400-$D4FF | $D400-$D40F | 16 bytes |
| `CCTL` | $D500-$D5FF | cartridge control; otherwise nothing | |
| `PBI_D6` | $D600-$D7FF | parallel-bus devices; otherwise nothing | |

- **Mirrors stay a comment on the region.** `repeat_to` is for subregions, and the shared program
  loader does not type a region's subregions **[schema]**
  (`AbstractDescriptorProgramLoader.createRegionBlock`). `mirror_banks` repeats across 64K banks,
  so it does not fit either. The block covers the whole page, so mirror accesses still land in the
  right volatile block, just without a register name.
- **Every I/O region needs `prg_placeable: true`**, and so does `EXP_C000`. `MapCompiler` rejects a
  gap between RAM ranges, and $D000-$D7FF sits between `WC000` and `WD800` (confirmed by compiling
  without it).

## 7. Machines and files

| File | Adds | Covers |
|---|---|---|
| `fragments/atari8-common.yaml` | RAM $0000-$06FF, I/O regions and types | all |
| `fragments/atari8-cart8000.yaml` | `W8000` with one cartridge ROM | all but `atarixl-cart128` |
| `fragments/atarixl-64k.yaml` | RAM, `W5000`, 16K OS | `atarixl`, `atarixl-cart128` |
| `fragments/atarixl-portb.yaml` | the state, mechanism and initial state of section 3; `WA000`, `WC000`, `WD800` | XL and XE |
| `atari800.yaml` | RAM $0700-$7FFF, `WA000` without BASIC, `EXP_C000`, 10K OS | 400, 800 |
| `atarixl.yaml` | nothing beyond the fragments | 600XL, 800XL, 65XE; also 1200XL and XEGS with the limits below |
| `atari130xe.yaml` | RAM $0700-$3FFF, `W4000`, 16K OS | 130XE |
| `atarixl-cart128.yaml` | `W8000` with sixteen 8K banks, `CARTBANK`, the $D500-$D5FF mechanism | the 800XL with a `.car` type 14 cartridge |

Low RAM, `W8000` and `WA000` are not in the common fragment because `include:` appends list entries and cannot change or
remove one **[schema]**.

- **1200XL:** no BASIC ROM, so `BASICOFF` = 0 shows an empty `BASIC` block that the machine lacks.
- **XEGS:** the built-in game ROM (bit 6) is not modelled.
- **RAM expansions beyond the 130XE** are out of scope for the epic; they reuse other PORTB bits.

**ROM slots** (no bytes shipped):

| Slot | Size | Feeds |
|---|---|---|
| `os` (`atari800`) | 10K | `OS` |
| `os` (`atarixl`) | 16K | `OS_C000` at offset 0, `SELFTEST` at $1000, `OS_D800` at $1800 |
| `os` (`atari130xe`) | 16K | `OS_C000` at offset 0, `OS_D800` at $1800 |
| `basic` | 8K | `BASIC`; on `atari800`, `CART_A000`, since BASIC is a cartridge there |

The self-test's 2K sits in the OS image at the offset hidden behind the $D000-$D7FF hardware page.

**Cartridges are occupants of the same windows** as RAM and BASIC. Cartridge ROM beats BASIC, which
beats RAM **[hw]**, and the row order says so. Presence is a fact about the import, not something
code switches, so the cartridge loader sets `CART8`/`CARTA` in the initial state and nothing else
writes them.

**Bank-switched cartridges** (`grm-1.11.22`). `.car` type 14, "XEGS 128 KB", has sixteen 8K banks. The
last is always at $A000-$BFFF; a store to any address in $D500-$D5FF puts the bank named by its low
four bits at $8000-$9FFF, and bank 0 is there at power-up **[atari800 `src/cartridge.c`]**. That is
the existing `memory-latch` strategy. The loader picks `atarixl-cart128` from the type. Flight
Simulator II uses its banks like a disk: it copies 1K blocks of them to RAM and jumps to $E602.

**Cartridges that run from RAM** (`grm-1.11.25`). Such a cartridge can use its banks like a disk. Flight
Simulator II copies 1K blocks to RAM, some of it under the OS ROM, and jumps there. `AtariBootRun` runs the
cartridge to find that program. The import then takes the bank state at the jump as `initial_state`, not the
state at power-up: OS ROM off, bank 14 at $8000. The base memory image always shows `initial_state`, and the
bank analyzer leaves references into the base image alone, so the two must agree. Changing only the state
property hides the calls that need another bank. The OS entry names are left out, because RAM is there.

**Choosing the default machine.** Owner ruling 2026-12-22: **default to the 800XL**, `atarixl`. This
differs from the Apple II, which defaults to its oldest machine. Reuse the `Machine` loader option
from `grm-1.10.24`:

1. `atari130xe` if reached code stores a constant $E0-$EF to `$D301`. That is the 130XE's pattern:
   extended window on, OS on, high bits left at 1.
2. else `atarixl`.

`atari800` is never chosen automatically; the user picks it. Two limits on the evidence for rule 1.
Reached code that clears PBCTL bit 2 is probably setting up joystick ports, so its `$D301` stores do
not count. And bit 4 clear is not enough: Atomix Plus! writes `$01` just to turn the OS back on. All three machines share one language, so the choice never
conflicts with the load spec.

## 8. CPU language **[hw]**

The 400/800 use an NMOS 6502. Later machines use the 6502C ("SALLY"), the same NMOS core with a HALT
input for ANTIC's DMA. It is not a 65C02, and the 65C02 was never used in the line. Decimal mode
works, so the 2A03 variants are wrong here. `6502:LE:16:nmos` fits, and
`DescriptorResources.addLoadSpecs` already offers `6502:LE:16:undoc` beside it.

## 9. Not modelled

ANTIC's view of memory, the direction register, `$D301` mirrors, the self-test on the 130XE, the
XEGS game ROM, RAM sizes below the maximum, floating-bus reads, expansion RAM, and parallel-bus
device ROM at $D800-$DFFF.

## 10. What each bead does with this

| Bead | Work from this document |
|---|---|
| `grm-1.11.2` | The five files of section 7. No schema change. Done. |
| `grm-1.11.3` | The `Machine` option and evidence; segments under the OS go to the RAM overlay. The shared `planSlices` refuses such a segment, because the reset state has no write target there, so the loader names the RAM itself. Done (`AtariProgramLoader`). |
| `grm-1.11.6` | Analyzer per machine (none for `atari800`); **code change A1:** `INC`/`DEC` of a `register-write` port. Done (`AtariBankingAnalyzer`). |
| `grm-1.11.7` | Symbol sets from cc65's `atari.inc`: shared ones in `atari8-common.yaml`, one OS's own in `atari800.yaml` and `atarixl-portb.yaml`. The set of DOS cells is limited to what the OS defines (DOSVEC, DOSINI, MEMLO). Done. |
| `grm-1.11.9` | Start a BASIC program from `BASICOFF` = 0, using A2. Done (`AtariProgramLoader.loadMap`, `AtariBasicProgram`, `AtariBasicAnalyzer`); on the 400/800 it sets `CARTA` instead. The file has no load address: it is placed for `LOMEM` = $1CFC, `MEMLO` under DOS 2.0S (general knowledge, not checked), or $0700 when it would not fit. Not yet tried on a real SAVE file. |
| `grm-1.11.12` | `AtariDisplayListAnalyzer`; on the 130XE it places screen memory with `ANTICMAIN` and `XBANK` when port B is known where the list is set. Done. |
| `grm-1.11.10` | `AtariCharsets`, `AtariText`, `AtariStringAnalyzer`; screen text comes from `AtariDisplayListAnalyzer`. Playfield width is taken as normal, because `DMACTL` is not read. Done. |
| `grm-1.11.8` | `AtariIoCallAnalyzer`: reads the straight line of code before a CIO, SIO or DSKINV call; a field that a loop around the call changes is given as where it starts. Done. |
| `grm-1.11.11` | **Code change A2:** let a loader override `banking.initial_state`. Done (`AtariProgramLoader.loadMap`). |
| `grm-1.11.22` | `atarixl-cart128` and `.car` type 14. Done. |
| `grm-1.11.25` | `initial_state` from the emulated start of a cartridge that copies its program to RAM. Done. |
| `grm-1.11.12` | Resolve display addresses in $4000-$7FFF with `ANTICMAIN` |

**A2 in detail.** `AbstractDescriptorProgramLoader.realizeBankedWindows` reads the initial state only
from the descriptor, to pick home blocks. The analyzer prefers the program property
`Retro Machines.Initial State`. The two must agree, so `AtariProgramLoader` overrides `loadMap` to put
its value in the descriptor it hands to the shared code, and publishes that same value. A1 is shared banking code and owes
the real-ROM runs that `realrom-test.sh check changed` selects.

## 11. Sources

Checked 2026-12-22.

- **Altirra Hardware Reference Manual**, Avery Lee, 2026-01-02 edition (virtualdub.org). Basic
  architecture, 2.1 (6502C, ROM sizes); floating bus, 2.3; PIA addressing, direction bit, usual
  PBCTL values and reset, 2.5; PORTB bits 0, 1, 6 and 7, "Writes to ROM" and $A000 priority, 2.6;
  extended memory, ANTIC access, self-test conflict and the 130XE's $Ex pattern (table 1), 2.7;
  CPU, chapter 3; register mirrors, 4.1 (ANTIC), 5.1 (POKEY) and 6.1 (GTIA); Atomix Plus!, end of
  chapter 4; cartridge windows, in the cartridge chapter.
- **MAME** `src/mame/atari/atari400.cpp` (master): the PORTB handlers for the XL, XEGS and 130XE,
  the memory maps, and the ROM layout (self-test at $5000-$57FF read from OS image address $D000).
- **atari800** `src/memory.c` and `src/pia.c` (master): `MEMORY_HandlePORTB`, which agrees on every
  bit, marks the ROM ranges read-only, and copies the self-test from OS image offset $1000.
  `src/cartridge.c`: the cartridge types and their bank switching.

One web summary placed the self-test ROM at $D000-$D7FF. That is its position in the ROM image; all
three sources above map it at $5000-$57FF.

Emulators are not Atari's own documentation, so the descriptors' register names and addresses were
checked against Atari's own manuals (`grm-1.11.2`):

- **Atari 400/800 Hardware Manual**, November 1980, section V: GTIA, ANTIC, POKEY and PIA addresses,
  read and write names, and how often each set repeats.
- **Atari 400/800 Technical Reference Notes**, Operating System User's Manual CO16555: IOCB and DCB
  layouts (section 5), RAM vectors (figures 6-2 and 6-4).
- ***Mapping the Atari***, Ian Chadwick: RUNAD and INITAD; in the revised edition, PORTB on the XL/XE
  (appendix 12) and the 130XE banks (appendix 16), which agree with section 1.
