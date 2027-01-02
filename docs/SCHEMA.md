# System Descriptor Schema — Design Notes (schema 2)

*Schema 1 was the deliverable of bead `gib.1.2` (2026-07-03), incubated in
game-music-extraction and migrated here at repo-birth. Schema 2 (bead `grm-os4`,
2026-07-08) is the machine-independence generalization designed in
[vision-board-banking.md](vision-board-banking.md) §5: the bank state became a named
field tuple, the single mechanism became a list of strategy instances, and physical
backing spaces / computed windows / mode-dependent layouts were added for the NES
mapper tier. Companion worked examples: [`machines/c64.yaml`](../machines/c64.yaml)
(enumerated truth-table style) and the UxROM/MMC3 validation sketches in
[`machines/sketches/`](../machines/sketches/) (computed style; compiled by the
`validateSketches` Gradle task, never shipped). Schema remains **evolving** — the
`schema:` version field gates breaking changes; `MapCompiler` accepts only the current
version.*

## Purpose

One YAML descriptor per system drives the loader with **zero hard-coded system knowledge
in Java**. The descriptor answers: what exists at every address, which addresses are
banked and by what mechanism, what the hardware registers are called and shaped like, and
where the symbol/type data came from.

## Design principles

1. **Data, not code — except mechanisms.** Regions, bank states, symbols, types, ROM
   slots are pure data. Bank-switch *mechanisms* are code-shaped: the descriptor selects
   a named strategy (implemented in the extension) and parameterizes it. This mirrors
   emulator architecture (mapper classes keyed by iNES number) — deliberate, per the
   emulators-as-oracle principle.
2. **Mechanism + initial state.** Per the `gib.1.2` design decision: the mechanism
   defines the state space and transitions; the initial state picks the start point.
   Container formats may override initial state (`.crt` EXROM/GAME bytes, iNES headers).
3. **Provenance on all imported knowledge.** Every symbol/type source records where it
   came from and its license. Prevents the c64_ghidra trap (great data, no license).
4. **Copyright-safe ROM slots.** System ROMs are declared as *slots* (size, location,
   known checksums) that users fill with their own dumps; symbols and entry points apply
   even when the slot is empty (uninitialized block + labels).
5. **The descriptor describes hardware truth; the loader decides representation.**
   E.g. mirrors are declared as facts (`repeat_to`); whether the loader models them as
   repeated structs, aliased blocks, or comments is loader policy, not descriptor data.

## Top-level shape

```yaml
schema: 2            # descriptor-schema version (MapCompiler rejects others)
system: {...}        # identity + CPU/language binding; optional text: {encoding: petscii|apple2, string_search: {min_length}} turns on the matching string analyzer (grm-1.4, grm-1.10.12)
physical: [...]      # OPTIONAL: physical backing spaces (ROM laid out once; NES PRG)
memory:              # the address map
  regions: [...]     #   always-visible ranges
  windows: [...]     #   banked ranges: enumerated occupants OR computed maps:
  layouts: [...]     #   OPTIONAL: mode-dependent window sets (MMC1/MMC3 PRG modes)
banking: {...}       # OPTIONAL: state tuple + mechanisms + initial state
rom_images: {...}    # copyright-safe slots for system ROMs
symbols: [...]       # label/entry-point sources with provenance
types: [...]         # register-struct sources with provenance
formats: {...}       # file formats the loader accepts for this system
validation: {...}    # emulator-oracle cross-check metadata
```

## Build-time descriptor composition

A machine descriptor may share partial YAML fragments with other descriptors by adding
`include:` at the top level. It accepts either one relative path or a list:

```yaml
include:
  - fragments/cpu-common.yaml
  - fragments/nes-common.yaml
schema: 2
memory:
  windows: [...]     # board-specific additions
```

Includes are a build-time source convenience only. `MapCompiler` and `GdtBuilder`
recursively expand them before validating schema 2. `include:` itself is rejected outside
curated files (see `docs/per-game-descriptors-design.md` §5.5) — a shared/overlay
descriptor must be one self-contained file. As of bead `grm-hb6.3`, SnakeYAML and
`MapCompiler` do ship in the extension (see build.gradle's YAML-pipeline comment), but that
is only to let a runtime caller compile a user-supplied descriptor through the same
validator the build uses; the curated set named above is still fully compiled at build
time, `include:` included. Include paths are relative to the file containing the
directive, must remain relative (absolute paths are rejected), and cycles or missing
files fail the build with the include chain/path. Included fragments are partial and do
not need to be valid descriptors by themselves; the root descriptor owns `schema: 2`.

Composition is deterministic: includes merge left-to-right and the including file merges
last. Mappings merge recursively, lists append in that same order, and a later scalar or
value of a different type replaces the earlier value. Lists are never implicitly
de-duplicated or merged by a guessed key. The `include` key itself is removed from the
composed document.

Only include paths use the directory of the fragment that names them. Existing semantic
paths such as symbol/type `source:` values retain their established meaning: they are
resolved relative to the root machine descriptor. In other words, fragment content is
otherwise interpreted as if it had been pasted into that root.

`banking:` is optional (a bankless board like NES NROM omits it), but windows with
enumerated `occupants:` require it — the states table is what picks an occupant.

`system.runtime_code` (bead `grm-9nxj.82`) says whether the machine's software places code at
run time: `expected` or `suspect` (the default when absent). The disassembler refuses a flow into
memory the image does not fill (an uninitialized block, or a byte-mapped view of one) with an
Error bookmark. Under `expected`, `RuntimeCodeFlowAnalyzer` replaces it with a `Runtime Code`
Analysis note naming the target, at every such flow except one to a system entry the descriptor
names (`kind: entry`), which gets neither; under `suspect` the Error stays, as evidence against the
disassembly. The test is "are the bytes in the image", not RAM versus ROM: a C64 program loaded
into RAM is in the image and decodes normally. SNES, SA-1, C64, C128 and PET declare `expected`
(interrupt trampolines and routines copied to RAM, code loaded from disk); NES boards leave it
out, since all NES code comes from the cartridge (cf. `grm-2zlg`). This is a separate axis from the
well-behaved/tricky analysis posture (`grm-8v6y`): SNES games are well behaved and still copy code
into RAM.

`system.board` carries container-registry keys: `ines_mappers` lists the iNES mapper
numbers a NES board descriptor serves, letting the loader resolve header → board from
data (`machines/nes-nrom.yaml` is the worked example; the registry is a scan of bundled
descriptors, so new boards need no Java).

## Section semantics → Ghidra mapping

| Descriptor construct | Ghidra realization |
|---|---|
| `memory.regions[]` | one `MemoryBlock` each (initialized for loaded file content, uninitialized otherwise) |
| `memory.regions[].copied_from[]` | a declared boot copy: `DescriptorCopyHintAnalyzer` carves the destination sub-range out of its region block and initializes it with the source bytes — but only when those bytes are readable (see below) |
| `memory.windows[].occupants[]` | one **overlay** `MemoryBlock` per occupant in the window's range; the state-selected default occupant may be the non-overlay "home" block |
| `physical[]` | a physical backing space the banked content lives in **once** (interim realization: overlay blocks per resolved window slice; first-class realization is the RFC's resolution hook — vision doc §6 L4) |
| `memory.windows[].maps` | window contents computed from bank state: a slice of a physical space at the expression's offset |
| `memory.layouts[]` | window *sets* selected by mode fields (MMC1/MMC3 PRG modes); same window schema inside |
| `banking.state[]` | ordered fields of the abstract bank state; when an optional language context register is configured, `RegisterValue`'s value+mask storage gives per-bit partial knowledge |
| `banking.states[]` | enumerated truth table: packed context-register values → occupant per window; analyzer sets the register flow-wise on mechanism writes |
| `banking.mechanisms[]` | configuration for the bank analyzer's **strategy** classes (the L2 code library — register-write, memory-latch, select-data, serial-shift, io-port, mode-register) |
| `rom_images` | uninitialized block + applied symbols by default; initialized from user-supplied file via loader option or File → Add To Program |
| `symbols[]` | labels; `kind: entry` additionally creates a function + external entry point (works on empty ROM slots); `kind: variable` also puts a byte of undefined data under the label where memory has contents, or Ghidra tries the label as code |
| `types[]` | `DataTypeManager` structs/enums; applied at declared addresses; `repeat_to` applies at each mirror |
| `formats` | `Loader` opinion + header parsing + placement rule |

### When windows do not apply

Windows and occupants exist for one reason: a 16-bit address space cannot hold every bank at
once, so the second occupant of a range has to become an overlay. **A machine whose address
space is wide enough to hold everything at once does not need them**, and should not be given
them out of symmetry with the C64/NES descriptors.

The SNES is the worked example (bead `grm-9nxj.6`, `docs/snes-memory-map-decision.md`): the 65816
addresses 16 MB, the largest cartridge is 8 MB, and LoROM/HiROM is a static map read from the
cartridge header — so it declares `memory.regions[]`, IO typing, symbols, vectors and formats, and
no `windows[]`, `occupants[]` or `banking.states[]` at all. What it needs instead is *mirroring*
(one physical byte at several addresses, the inverse of what overlays solve), which is Ghidra's
`createByteMappedBlock`, not an overlay.

The banking sections still apply to that machine's MMC-style enhancement cartridges (the SNES's
SA-1 maps four 1 MB ROM blocks through registers at `$2220-$2223`, an ordinary
`banking.mechanisms[]` plus a computed window). The distinction is runtime switching, not address
width: **enumerate or compute windows when the contents of a range change at runtime; use plain
regions when the map is fixed at load time, however many banks it has.**

### Fixed ROM regions and ROM slots

An always-visible, bankless ROM is an ordinary `memory.regions[]` entry. Its
`rom_images` slot targets that region by name; the region may carry an optional `image`
reverse link:

```yaml
memory:
  regions:
    - { name: KERNAL, start: 0xF000, end: 0xFFFF, kind: rom, image: kernal }
  windows: []
rom_images:
  kernal: { size: 0x1000, occupant: KERNAL }
```

The existing `occupant` key is a target block name: it can name either a fixed region or
the original banked-window occupant. When it names a region, that target must be
`kind: rom`, its size must match the slot, and the region must point back with the same
`image` name when that optional reverse link is present. An absent user ROM
therefore still has a well-defined uninitialized block for symbols and types, while a
supplied dump initializes that same fixed block. Window occupants continue to declare
their own `image` exactly as before.

**One file feeding several targets (`targets:`, bead `grm-1.10.25`).** A slot may give
`targets:` instead of `occupant:` (exactly one of the two is required). Each entry names a
fixed `kind: rom` region or an enumerated window occupant, and the byte `offset` in the user's
file where that block's contents start. The Apple IIe's one 16 KiB `$C000-$FFFF` ROM fills six
blocks this way:

```yaml
rom_images:
  iie:
    size: 0x4000
    targets:
      - { occupant: INT_CX_LO, offset: 0x0100 }
      - { occupant: INT_C3,    offset: 0x0300 }
      - { occupant: INT_CX_HI, offset: 0x0400 }
      - { occupant: INT_C8,    offset: 0x0800 }
      - { occupant: ROM_D000,  offset: 0x1000 }
      - { occupant: ROM_E000,  offset: 0x2000 }
```

The loader requires the file to be exactly `size` bytes, then writes
`file[offset .. offset + blockSize)` into each target. A block's size is the region's
`end - start + 1`, or the size of the window that holds the occupant. Rules, all checked at
compile time:

- `offset >= 0` and `offset + blockSize <= size`. Offsets need not be sorted or cover the file,
  and **targets may overlap**: two blocks can share bytes (an IIgs bank `$00` language-card ROM
  is a slice of bank `$FF`).
- A target must not repeat within a slot, and must be a known region or window occupant (the
  single `occupant:` form still silently accepts an unknown name; `targets:` does not).
- A region target must be `kind: rom`. Its `image:` back-link is optional, and when present
  must name this slot; a region's back-link is satisfied by being listed in that slot's
  `targets:`. The `size == region size` rule belongs to the single form only.
- A window occupant's `image:` is likewise optional for a target (the slot names it
  explicitly) and must name this slot when present.

Compiled form: `{"size": N, "targets": [{"occupant": "...", "offset": N}, ...]}`; the single form
compiles exactly as before.

**Dumps that hold the image at an offset (`accepts:`, bead `grm-1.10.3`).** A slot may add
`accepts: [{ size: N, offset: M }]`: "a file of N bytes holds this slot's image at offset M". The
slot's own `size` stays accepted at offset 0. Real dumps often carry the image after other bytes
(the Apple IIe owner dumps are 20480 and 32768 bytes, with the 16 KiB image as the last 16 KiB):

```yaml
rom_images:
  rom:
    size: 0x4000
    accepts: [{ size: 0x5000, offset: 0x1000 }, { size: 0x8000, offset: 0x4000 }]
    targets: [ ... ]
```

Checked at compile time: `M >= 0`, `M + size <= N`, no repeated `N`, `N != size`, non-empty list.
The loader adds `M` to every target's offset when the file length matches an accepted `N`; any
other length is refused with a message naming the accepted sizes. Valid on both the single
`occupant:` and the `targets:` form. Compiled form: `accepts` is emitted only when present, as
`[{"size": N, "offset": M}, ...]`, so existing maps are unchanged.

## Bank state: a named field tuple

`banking.state` declares the abstract bank-state tuple as an ordered list of named
fields. When a language context register is configured, these are its logical sub-fields:

```yaml
banking:
  state:                      # first field = bit 0 (LSBs), next field above it
    - { name: LORAM,  bits: 1 }
    - { name: HIRAM,  bits: 1 }
    - { name: CHAREN, bits: 1 }
```

`banking.context_register` is optional. It names a compatible context register in the
selected Ghidra language when one exists, allowing the analyzer to stamp fully known
states into program context. Descriptors whose language has no such register (including
the stock 6502 language used by NES boards) omit it; bank-state analysis still uses the
descriptor's `state`, `mechanisms`, and `initial_state`. If the property is present but
the selected language does not expose that name, the analyzer logs a warning (this is
treated as a likely typo, distinct from omitting the property entirely) and context
stamping is skipped.

C64 needs three 1-bit fields; NES MMC3 needs `{prg_mode: 1, R6: 6, R7: 6}`. Everywhere
a whole state value is expressed (`initial_state`, `states` rows), the descriptor uses
per-field values (`{ LORAM: 1, HIRAM: 1, CHAREN: 1 }`) and `MapCompiler` computes the
packed integer for the runtime (field order defines the bit packing). `initial_state`
also accepts an already-packed integer.

## Bank wrapping: `banking.bank_wrap`

Optional, per board, and off unless declared (bead `grm-p25h`). It states the hardware fact
that this board's bank registers are wider than any one cartridge decodes, so the missing PRG
address lines truncate the high bits. Real games depend on it — Romance of the Three
Kingdoms 2's MMC5 init writes `$E0`/`$E1`/`$FE` (96/97/126) to `$5114`/`$5115`/`$5116` on a
32-bank cartridge, meaning banks 0/1/30. Without the declaration those recovered values name
banks the image has no slice for, nothing retargets, and the title resolves no overlays at all.

It takes **either of two forms**, and which one you write is a claim about where the truth
comes from:

```yaml
banking:
  bank_wrap: image            # DERIVE the mask from the banks this image realizes
```

```yaml
banking:
  bank_wrap: 0x1f             # or STATE it: an explicit, unconditional mask
```

- **`image` derives, so it is guarded.** The mask is taken from the window's realized bank
  set, and applied only when that set is exactly `{0 … n-1}` with `n` a power of two — i.e.
  only when it is provably the image of a `& (n-1)` truncation. A non-power-of-two PRG size is
  legal under NES 2.0 and what the hardware does there is board-specific; a set with holes is
  not a truncation image at all. In both cases the raw value survives unchanged. Use this form
  when truncation-by-ROM-size is a property of the *mapper*, which is why MMC5 uses it — and
  MMC1 (tmnt, grm-yxu8) and MMC3 (tmnt3, grm-ujj5: R7 = 58 on a 32-bank cart, bank 26) too.
- **An integer is a stated fact, so it is NOT guarded.** It says how many address lines the
  cartridge wires, which is not something the image size predicts, and it applies
  unconditionally — including on exactly the realized sets the derived form declines. A guard
  would defeat the only reason the form exists. `MapCompiler` validates it at build time
  instead: `mask + 1` must be a power of two (a mask is a contiguous run of low bits — `0x1f`
  yes, `0x12` no), and the mask must fit some declared `banking.state` field.

Two further properties hold for both forms, because each is a thing this could plausibly have
done and deliberately does not:

- **It is an ANALYSIS-time canonicalization, not extra placement.** No overlay is created for
  an out-of-range bank value; MMC5's 32 real banks stay 32 spaces rather than becoming 128
  spaces of aliases. The analyzer maps the recovered value onto the existing slice.
- **The derived form reads the window's REALIZED bank set, never an image size.** The analyzer
  has no image size (see "Initial state" for the phase split that fact already forced once),
  and it does not need one: the bank values the loader actually gave a slice are readable off
  the program's own address spaces, and they are per *window*, which matters on a board like
  MMC5 where one register feeds windows at three granularities.

The diagnostic and the annotation are both preserved: a bank still not realized *after*
canonicalization still raises the impossible-bank warning, and a wrapped value is rendered
with both numbers (`bank_5116=126 (wraps to 30)`), never as the wrapped value alone — a
silent rewrite would turn a loud value-recovery bug into a quiet plausible answer.

## Mechanisms: a list of strategy instances

`banking.mechanisms` is a list — a board can have several (MMC3: a select-data pair
*and* a mode bit in the same physical register). Each entry names a **strategy** (the
per-mechanism-*class* code in the extension), gives it strategy-specific `params`
(passed through to the .map opaquely, numbers normalized), and declares which state
fields it feeds via `sets` (validated against `banking.state`):

```yaml
banking:
  mechanisms:
    - strategy: register-write            # C64: STA $01 (and friends)
      params: { address: 0x0001, mask: 0x07 }
      sets: [LORAM, HIRAM, CHAREN]
```

The strategy vocabulary (vision doc §5.2) is deliberately small: `register-write`, `soft-switch`, `address-latch`,
`memory-latch`, `select-data`, `serial-shift`, `io-port`, `mode-register`.
`register-write`, `soft-switch` (bead `grm-1.10.8`), `address-latch` (bead `grm-1.12.10`), `memory-latch`, `select-data` (bead `grm-6a7.1`), and `serial-shift`
(bead `grm-hsv.1`) are implemented today — MMC1 and MMC3 both fold their mode bit into
an existing mechanism's recovered byte rather than needing a standalone
`mode-register` instance (see "Mechanisms" detail in `docs/MAP_FORMAT.md`); `io-port`
and `mode-register` remain schema-validated names with no analyzer support yet. This
mirrors emulator architecture (mapper classes keyed by iNES number) — deliberate, per
the emulators-as-oracle principle.

- **`register-write`** — the state changes on a store to one fixed port (C64 `$01`).
  Params: `address`, `mask` (which stored bits are state bits), and optional `register`
  (the port's name when the CPU models it on-die). The mechanism reads back what was
  stored, so value recovery may fall back to the tracked in-state, and `INC`/`DEC` of the port
  step that state. The `register` param
  bridges the two ways a port can be modeled: on stock 6502 `$01` is memory-mapped, so
  `STA $01` references address `$0001`; the bundled **6510** language models the on-die
  port as the `PORT` register, so `STA $01` decodes to `PORT = A` with no memory
  reference — the strategy recognizes the write either way (address or register), and the
  register clause is simply ignored when the loaded language lacks it (the 6502 fallback).
  This is the L1 "mechanism register" of the vision doc: modeling the port as a register
  makes the bank-switch idiom ordinary register dataflow. Note the language is
  system-neutral — it names the port anonymously and encodes no banking meaning; the
  descriptor supplies that.
- **`soft-switch`** — the state comes from *which address was accessed*; the value read or
  written is ignored (Apple IIe/IIc: `LDA $C083`, `STA $C005`). Params: `entries`, a list of
  `{ address, access: read|write|any, sets: { FIELD: 0|1 } }`, where each `FIELD` is among the
  mechanism's own `sets`. A configure error is raised for an unknown field, a bad `access`, a
  value that does not fit its field, or a duplicate address and access pair. Recognized: plain
  absolute `LDA/LDX/LDY/BIT/CMP/CPX/CPY/ADC/SBC/AND/ORA/EOR` (reads), `STA/STX/STY/STZ`
  (writes) and `INC/DEC/ASL/LSR/ROL/ROR/TSB/TRB` (a read and a write). **Indexed forms are never
  switches** (v1; slot code uses `X=$60`), and `JSR`/`JMP` are not accesses. Reading a write-only
  switch (`LDA $C000` is the keyboard) is not a switch: declare it `access: write`. A single
  access counts as enabling language-card writes (hardware wants two reads). The outcome deposits
  exactly the fields the entry sets, always resolved, and echoes the in-state on the rest; there
  is no value to recover, so no helper argument and no read-back. The shipped Apple descriptors
  split the fields over two mechanisms (language card and the `$C000-$C009` switches in
  `apple2-common.yaml`, `INTCXROM`/`SLOTC3ROM` in `apple2e-slots.yaml`) because each `sets` list
  must be a contiguous bit run. Not tracked yet: `PAGE2`/`HIRES`, `INTC8ROM`, the IIc `$C028`
  toggle.
- **`address-latch`**: a store anywhere in a range sets the bank from a field of the *address*;
  the value is ignored (TI-99/4A cartridges: a write to `>6002` gives page 1). Params: `start`/`end`
  (the range), `shift` and `mask`: the bank is `(address >> shift) & mask`. `soft-switch` is for
  unrelated single addresses, `memory-latch` for a bank in the value. The store is recognized by
  p-code, so this works for every CPU, but only when the address is fixed in the instruction.
- **`memory-latch`** — a store *anywhere* in a range latches the bank; the write hits a
  mapper register, not the ROM at that address (NES discrete mappers; GB MBC and SMS
  are the same shape). Params: `start`/`end` (the latch range), `mask` and `shift`
  (field extraction from the written byte — GxROM's PRG bits 4-5 are
  `{ shift: 4, mask: 0x3 }`), `bus_conflict` (boards without bus isolation AND the
  driven value with the ROM byte at the written address; when the store target is
  constant and bank-invariant the analyzer applies that AND, turning the ROM byte's 0
  bits into *known* zeros). Optional `addr_mask`/`addr_match` add an **address-decode
  predicate** for register-file boards that mirror several independent registers across
  one range and select which register a write hits from low address bits: a write
  latches only when `(offset & addr_mask) == addr_match`, so one mechanism can own just
  the PRG register and ignore its CHR/IRQ siblings in the same range (Bandai FCG/LZ93D50,
  mappers 16/157/159: `{ addr_mask: 0x000F, addr_match: 0x0008 }` — register `$8`, bead
  `grm-9ty`). Absent, any in-range write latches (the discrete-mapper default). The latch
  is write-only — reads of the range read ROM —
  so value recovery resolves plain absolute loads of bank-invariant ROM bytes to
  constants instead of consulting the in-state. Constraint: the field(s) a memory-latch
  mechanism's `sets` must form a **contiguous bit run** within `banking.state` — not
  necessarily starting at bit 0. `BankStrategyRegistry.mechanismPositioning` computes
  each mechanism's `(effectMask, lsb)` from its `sets` list and skips, with a log line,
  any mechanism whose fields are split or interleaved with another mechanism's. Multiple
  memory-latch mechanisms may coexist, each setting its own field(s): NES MMC5
  (`nes-mmc5.yaml`) is modeled as five independent memory-latch mechanisms, one per
  register ($5100/$5114/$5115/$5116/$5117), each `sets`-ing its own field.

## Banked windows: enumerated or computed

A **window** is an address range whose contents depend on bank state. It carries
exactly one of:

- **`occupants:` (enumerated)** — multiple candidate occupants (RAM under ROM, ROM,
  IO...), with a `banking.states` truth table assigning one occupant per window per
  state. Viable when the state space is small: C64 has 8 PLA combinations → 8 rows.
  Rows are keyed by state-field values plus window names; `MapCompiler` computes each
  row's packed `value` and validates that every state field and every enumerated
  window is assigned:

  ```yaml
  states:
    - { LORAM: 1, HIRAM: 1, CHAREN: 1, LOROM: BASIC, CHARIO: IO, HIROM: KERNAL }
  ```

  This is pure data and trivially cross-checkable against the c64-wiki table and VICE.

  **Per-window `select:` rows** (bead `grm-1.10.23`, design in
  [apple2-memory-map.md](apple2-memory-map.md) sections 3-4). One global table must
  assign every enumerated window in every row, so independent switches multiply (the Apple
  IIe has 12 switch bits, 4096 rows). An enumerated window may instead carry its own ordered
  `select:` rows, each keyed only on the state fields that window depends on:

  ```yaml
  - name: LC_D000
    start: 0xD000
    end: 0xDFFF
    occupants:
      - { name: ROM_D000, kind: rom }
      - { name: LC2_MAIN, kind: ram }
      - { name: LC1_MAIN, kind: ram }
    select:
      - { when: { LCRAM: 0, LCWRITE: 0 }, read: ROM_D000, write: none }
      - { when: { LCRAM: 0, LCBANK1: 0 }, read: ROM_D000, write: LC2_MAIN }
      - { when: { LCRAM: 0, LCBANK1: 1 }, read: ROM_D000, write: LC1_MAIN }
      - { when: { LCWRITE: 0, LCBANK1: 0 }, read: LC2_MAIN, write: none }
      - { when: { LCWRITE: 0, LCBANK1: 1 }, read: LC1_MAIN, write: none }
      - { when: { LCBANK1: 0 }, read: LC2_MAIN }
      - { when: { LCBANK1: 1 }, read: LC1_MAIN }
  ```

  - The **first matching row wins**. `when:` is a partial map of `banking.state` fields
    (omitted fields match anything; `when: {}` or no `when` is a catch-all).
  - `read:` names an occupant of this window. `write:` names one, or `none` (writes vanish,
    the same as `on_write: none`); omitted, the write target is the read occupant's own
    `on_write`, else the read occupant itself.
  - A window with `select:` is **not** assigned in `banking.states` (a row naming it is an
    error) and is not required by it. A board whose enumerated windows all have `select:`
    needs no `states:` table; mixed boards are legal. `initial_state` is still required: a
    select window's home occupant is the read occupant of the row matching it.
  - `MapCompiler` checks every `when:` key is a state field and each value fits it, `read`/
    `write` name occupants, and the rows are **exhaustive** over the fields they mention
    (at most 16 bits; the first uncovered combination is reported as `FIELD=value` pairs).
    `select:` is rejected on `maps:` windows and in `memory.layouts[]`.
  - Compiled form: each row becomes `{ "mask": m, "match": v, "read": ..., "write": ... }`
    (`write` omitted when absent) with the fields packed in `banking.state` bit order, so a
    row matches when `(state & mask) == match`. `when:` itself is not emitted.
  - A select window's occupant counts as known when only the bits its rows mention are
    known; a table window still needs every state bit.
  - `banking.mechanisms` may be omitted (compiled as an empty list) only when every enumerated
    window has `select:` rows. That declares the state fields, windows and `initial_state`
    without anything that moves the state: the Apple IIe/IIc descriptors (`grm-1.10.3`) did this
    until the soft-switch strategy of `grm-1.10.8`, which they now declare. Otherwise `mechanisms:` stays required.

- **`maps:` (computed)** — the window shows a slice of a `physical:` space at an
  offset computed from state fields. NES mappers have state spaces far too large to
  enumerate (a 6-bit bank register is 64 "states" per window); an expression replaces
  the table:

  ```yaml
  physical:
    - { name: PRG, image: prg_rom }       # the ROM file, laid out once
  windows:
    - name: PRG_LO                        # switchable
      start: 0x8000
      end: 0xBFFF
      maps: PRG[bank * 0x4000]
      on_write: mechanism                 # stores into this range are mapper writes
    - name: PRG_HI                        # fixed
      start: 0xC000
      end: 0xFFFF
      maps: PRG[last]                     # last bank in the image
  ```

Windows accept `size:` as an alternative to `end:`. Computed windows may carry a
window-level `on_write:` (there is no occupant to hang it on); `on_write: mechanism`
marks stores into the range as bank-switch events, doubling as the analyzer's
watch-list. YAML note: inside a flow mapping (`{ ... }`) the `maps:` value must be
quoted (`maps: "PRG[R6 * 0x2000]"`) — `[` is a YAML flow indicator.

**How computed windows are realized** (loader + `BoardBankAnalyzer`): a fixed window
(constant expression) is one base-space block. A switchable window (expression uses a
state field) follows the same home-in-base principle as enumerated windows: the
`initial_state` bank's slice is the base-space block named after the window, and every
other in-range field value `v` becomes an overlay block `<window>_B<v>`. The bank
engine then (a) retargets references whose tracked effective state selects a non-home
bank into that bank's overlay, kicking disassembly/function creation at cross-bank
flow targets, and *retires* the stock base-space reference the overlay one replaced —
unless some live state at that site (a path-fork arm, or one side of a read-modify-write)
resolves it to the home occupant, in which case it is correct for that path and stays
as a secondary (`grm-bfb`); (b) clamps the state of instructions physically inside `<window>_B<v>`
to `field = v` (execution implies mapping); (c) leaves *writes* into
`on_write: mechanism` windows alone — those are latch pokes, already modeled by the
strategy. Bank values whose slice falls outside the image simply get no block. A
switchable window must reference exactly one state field for overlay naming to work;
multi-field windows are rejected with a log message. This restriction still stands —
a *window* never references more than one state field. Boards whose window
*arrangement* depends on a second field (MMC3's `$8000` mode bit swapping which range
is switchable, MMC1's `prg_mode`) express that with `memory.layouts[]` instead (below),
whose runtime (loader + analyzer) landed in M3 (`grm-5tl.18`) — a different schema
construct, not a lifting of this per-window constraint.

Real code switches banks through helpers (`LDA #bank / JSR SelectBank` — often an
indexed bus-conflict table store inside). The engine detects every function containing
a recognized mechanism write and treats calls to it as switch sites: the helper's own
constant result when it has one, else the immediate register argument recovered at the
call site, else explicitly unknown (WARNING bookmark naming the helper). Sites whose
bank argument is loaded from a memory variable (stage-driven dispatch, e.g.
Castlevania) are genuinely static-unresolvable and keep the ambiguity marker.

### The expression mini-language

Deliberately tiny, validated by `MapCompiler` at build time, evaluated by the bank
engine at analysis time: integers (decimal or `0x` hex), declared state-field names,
the keywords `last` / `second_last` (byte offsets of the last / second-to-last
window-sized bank, relative to the image's end), operators `+ - * >>`, parentheses. The
window-relative CPU offset is added implicitly by the contiguous block mapping, so it
is not an expression term. (One further term, `value`, exists in exactly one place: the
`request.decode` of a game descriptor's `banking.live_bank_sets`, bead `grm-5tl.20.5`, where it is
the request cell's contents and nothing else -- see that section; it is not legal in `maps:` or
`initial_state`, and adds no operator.) `>>` (bead `grm-hsv.2`) is a logical right-shift, binding at
the SAME precedence as `*` (left-associative) — needed for MMC1's 32K PRG mode, which
ignores `prg_bank`'s LSB: `(prg_bank >> 1) * 0x8000`. **If a board needs more, that is a
signal to add a strategy or a schema feature, not to grow a Turing tarpit** (vision doc
§5.3). Guard this in review — in particular, keep this keyword/operator set in lockstep
with the runtime evaluator (`DescriptorExpressions.ExprParser`); a keyword or operator the
compiler accepts but the runtime cannot resolve compiles clean yet silently fails to
place its window.

## Mode-dependent layouts

Some mappers switch entire window *arrangements*, not just occupants (MMC1 control,
MMC3 `$8000` bit 6). `memory.layouts[]` holds window sets selected by state fields;
`memory.windows` keeps the windows present in every mode:

```yaml
memory:
  layouts:
    - when: { prg_mode: 0 }
      windows:
        - { name: W8000, start: 0x8000, size: 0x2000, maps: "PRG[R6 * 0x2000]" }
        # ...
    - when: { prg_mode: 1 }               # $8000 and $C000 swap roles
      windows:
        - { name: W8000, start: 0x8000, size: 0x2000, maps: "PRG[second_last]" }
        # ...
```

`when:` keys must be declared state fields. `machines/sketches/nes-mmc3.yaml` is the
original schema-expressiveness sketch (still kept as a validation example, but
superseded as a hardware model — see its header comment); the shipping worked example
with the runtime fully wired up is `machines/nes-mmc3.yaml` (bead `grm-6a7.1`) and
`machines/nes-mmc1.yaml` (bead `grm-hsv.2`, whose four `prg_mode` layouts also exercise
the `>>` operator above).

**A KNOWN layout mode creates only that mode's windows, unqualified** (bead `grm-ic5`). When the
loader knows the image's layout mode, it skips every other mode's window instances and names the
survivors as if they were mode-invariant (`W8000_B5`, not `W8000_M1_B5`). It publishes the mode
in the program property `Retro Machines.Layout Mode` so the analyzer plans the same windows. The
mode is known from, strongest first:

1. a per-game `banking: layout_mode_varies: true` — then NO mode is known and every mode's
   windows are kept (for a title that switches modes at runtime);
2. a per-game `banking: initial_state:` hint naming the layout field;
3. the MMC3 image scan (`NesRomLoader.scanImageMode`: at least 4 literal select writes, unanimous);
4. `banking.assume_initial_layout_mode: true` on the board — the power-on value is ASSUMED known.
   MMC1 opts in. This is the only assumption in the list. The NES loader option "Assume Power-On
   Layout Mode" (`-loader-assumeLayoutMode false`) turns it off. After analysis, the bank analyzer
   bookmarks a WARNING if its reset-side mode lock disagrees with the published mode.

## Initial state

Initial state comes from `banking.initial_state` (per-field map or packed integer),
overridable per-format (e.g. a future `.crt` format entry derives EXROM/GAME from
header bytes 0x18/0x19).

An `initial_state` field value is normally a **literal integer** (decimal or `0x` hex).
It may instead be an **image-relative expression** (bead `grm-y0ml`) — a quoted string
over the same `+ - * >>`/parenthesis grammar as `maps:`, with exactly one identifier
available:

```yaml
banking:
  initial_state:
    prg_mode: 3
    bank_5117: "(image_size >> 13) - 1"   # the last 8 KiB bank of THIS cartridge
```

`image_size` is the image's size **in bytes**. That is the whole vocabulary: a state-field
name or `last` in `initial_state` is a compile error, not a silent pass.

**Why `image_size` and not `last`.** The units differ. `last` is a *byte offset*
(`imageSize - windowSize`), which is right inside a window's `maps:` expression and four
orders of magnitude wrong for a bank-number field — on a 128 KiB image `last` is 122880,
and MMC5's `bank_5117` is 7 bits wide. There is also no single "the window size" to divide
by: `bank_5117` feeds four windows at three granularities across MMC5's four PRG modes, so
inferring one from the referencing window is ambiguous by construction for the very board
that needed this. `image_size` is a raw byte count and the descriptor does its own
granularity shift, in the open.

**Where it resolves: loader → PROGRAM_INFO → analyzer.** The image size is a *load-time*
fact, so `MapCompiler` keeps the expression symbolic. In the `.map`, `initial_state` stays
exactly what it always was — a packed integer, with each expression field contributing 0 —
and a sibling `initial_state_expr` object carries `fieldName → expression`
(docs/MAP_FORMAT.md). A descriptor whose `initial_state` is literals-only emits no such
key and compiles byte-identically to before. At import the loader evaluates each
expression against the real image, range-checks the result against the field's declared
width (refusing that one field with a logged message if it does not fit, per
[Loader validation](../CLAUDE.md)), places windows using the resolved seed, and publishes
the resolved packed state in the `Retro Machines.Initial State` program property.
`BoardModel.parse` — which has no image size of its own — prefers that property and falls
back to the `.map` literal when it is absent, so a program imported by an older build
still analyzes, at the "expression field = 0" approximation that used to be all this
schema could say.

Compile time still validates what it can without an image: the expression must parse, must
name only `image_size`, must name a declared state field, and must fit the field's width
for at least one image size between 16 KiB and 16 MiB (which catches writing a byte offset
where a bank number belongs).

NES MMC5 is the board this exists for, and the only shipped user: it has no register-less
PRG window in any of its four modes, so nothing can pin the top bank via `maps: PRG[last]`
the way `nes-mmc1.yaml` does, and `$5117`'s documented `0xFF` reset value means "the top
bank" only *after* a small cartridge's missing address lines truncate it. `bank_5117:
"(image_size >> 13) - 1"` reproduces that on every cart size (1 MiB → 127 = `0x7F`, the
literal documented value). It replaces the earlier deliberate deviation that seeded 0
because the schema could not express this.

## Block permissions: kind defaults + sparse overrides

Every place a `kind` appears (`memory.regions[]`, window `occupants[]`, IO `subregions[]`)
derives its Ghidra `MemoryBlock` permissions from that `kind` alone, unless overridden:

| `kind` | readable | writable | executable | volatile |
|---|---|---|---|---|
| `ram` | yes | yes | yes | no |
| `rom` | yes | no | yes | no |
| `io`  | yes | yes | no | **yes** |

RAM is r+w+x because C64 code routinely runs from RAM. ROM is r+x, not writable — write-
through to the RAM beneath (`on_write`, below) is a separate concern from block
permissions. IO is r+w, not executable, and marked **volatile**: chip registers have side
effects on access (VIC/SID/CIA, the P6510 port), so Ghidra should not assume reads are
idempotent or cacheable.

Optional boolean fields `readable:`, `writable:`, `executable:` override one attribute of
the kind default without changing the kind. They are **sparse overrides for hardware
quirks**, not required fields — omit them entirely when the kind default already holds.
Example: CHARGEN is `kind: rom` (font glyph data, r+x by default) but the bytes are never
executed as code, so it declares `executable: false`:

```yaml
- { name: CHARGEN, kind: rom, image: chargen, on_write: RAM_D000, executable: false }
```

**Design rule — override vs. new kind:** a single-attribute deviation from an existing
kind's defaults (like CHARGEN above) is an override. If a hardware region needs *multiple*
coordinated behavior changes (e.g. a different combination of r/w/x *and* a different
`on_write` policy *and* different volatility), that's a sign it's really a distinct
behavioral cluster and deserves its own `kind`, not a pile of overrides on an existing one.
Overrides are for one-off exceptions; new kinds are for repeated behavior patterns.

`MapCompiler` passes these three fields through to the compiled `.map` verbatim, only when
present in the YAML (no defaults are ever written into the JSON — the loader is the single
place that knows the kind→default table and applies overrides on top of it).

## Where a PRG's bytes land

There is **no descriptor field naming "the region PRGs load into"**, and that is deliberate.
A CBM PRG carries a 16-bit load address that may target any ordinary RAM region, RAM beneath
a banked ROM/I/O window, or wrap through `$FFFF` into low memory — so a single fixed carve
target cannot express it. `AbstractCbmPrgLoader` (shared by `C64PrgLoader`, `PetPrgLoader`,
`C128PrgLoader` and, for 1541 drive code, `Cbm1541PrgLoader`; it also accepts a PC64 `.P00` container, detected by its `C64File` magic, and enters a program named `EA_BOOT_<XXXX>` at `$XXXX`) instead derives a complete placement plan from *every* candidate region
— those with `kind: ram`, those flagged `prg_placeable: true`, and `kind: ram` window
occupants — splitting the file at map boundaries. `formats.prg.placement: load_address`
selects this policy, and `MapCompiler` validates that the resulting union is gap-free.

A schema-level `load_target: true` boolean did once name one such fixed region, and this
section used to document it. It was retired in grm-hap: the PRG rework left it with no
reader in `src/main/java` at all, while `MapCompiler` went on validating and forwarding it,
which advertised a placement policy nothing honoured. Descriptors, compiler and docs no
longer mention it; the compiled `.map` files are regenerable build products, so nothing
needs migrating.

Because direct RAM and RAM-under-ROM/I/O occupy different Ghidra address spaces, an
instruction or fallthrough that itself straddles one of those boundaries cannot be represented
as one contiguous instruction. The bytes and their original file offsets are still preserved on
both sides; analysis at that rare cross-space boundary may require manual treatment.

## Read/write asymmetry (`on_write`)

Bank mapping differentiates **read and write targets**. On the C64, when BASIC/KERNAL
ROM is mapped, only *reads* hit ROM — the 6510's write line always reaches the RAM
underneath. In the `$D000` window the split varies with bank state: IO mapped → reads
*and* writes hit the chips; CHARGEN mapped → reads hit ROM, writes fall through to RAM.

This is modeled as a property of the **occupant** (a window's `select:` rows can override
it per state, see "Banked windows" above and `grm-1.10.23`), not of the global state — "writes under this
occupant go to X" is hardware truth independent of which state selected it, so the
per-state variance falls out automatically. Where it does not (the Apple IIe reads
main RAM while writing aux, or reads ROM while writing the language card, depending on
independent switches), a select row's `write:` names the write target for that state and
takes precedence over the read occupant's `on_write`:

```yaml
occupants:
  - { name: RAM_D000, kind: ram }                                  # on_write: self
  - { name: CHARGEN,  kind: rom, image: chargen, on_write: RAM_D000 }
  - { name: IO,       kind: io }                                   # on_write: self
```

`on_write` takes one of:
- *(omitted)* — writes hit this occupant (default for `ram`/`io`)
- **occupant name** — write-through (C64 RAM-under-ROM)
- **`mechanism`** — writes are bank-mechanism events, not memory writes (NES: stores
  into PRG-ROM ranges *are* mapper register writes; this doubles as the analyzer's
  watch-list for mechanism activity)
- **`none`** — open bus, writes vanish (C64 Ultimax-mode ROMH, later)

**Ghidra realization**: ROM overlay blocks get R+X (not W); the RAM-under block stays
writable. But Ghidra resolves a reference to *one* address space — it cannot send a
`LDA $A000` and a `STA $A000` in the same bank state to different blocks. Loader-policy
mitigation: an analyzer annotates stores into ROM-mapped ranges with a reference to the
`on_write` target. **This is additional `gib.2` evidence**: the proposed context-aware
address resolution hook must be *access-type-aware* — `(context, address, access) →
block` — because even perfect per-context overlay selection cannot represent
write-under-ROM.

## Mirror banks and non-materialized I/O (bead `grm-9nxj.87`)

Two optional keys on a `memory.regions[]` entry state I/O facts that an analyzer needs but that
a loader need not turn into blocks. They follow the same principle as `repeat_to`: a mirror is a
declared fact, and whether the loader models it is a separate choice.

```yaml
- name: PPU_APU_IO
  start: 0x002100
  end: 0x0021FF
  kind: io
  mirror_banks: "00-3F,80-BF"       # the offsets $2100-$21FF repeat in banks $00-$3F and $80-$BF
- name: IO_GAP_4400
  start: 0x004400
  end: 0x005FFF
  kind: io
  materialize: false                # no block: expansion / open bus / cartridge-chip space
  mirror_banks: "00-3F,80-BF"
```

**`mirror_banks:`** is a quoted string of comma-separated hex banks or inclusive ranges
(`"00-3F,80-BF"`, `"7E"`; one or two hex digits, `00`-`FF`, ranges ascending, never empty). It says
the region's 16-bit offsets repeat in each listed bank. It creates no block and the loader's
choice of what to map is unchanged. The region's **home bank** (`start >> 16`) is always implied,
so a region at `$E0C000` needs no list to mean bank `$E0`, and listing the home bank is harmless.
The region must lie in one bank (it repeats offsets). MapCompiler rejects an unparsable list, a
non-hex or out-of-range bank, a backwards range, a multi-bank region, and a mirror copy that would
land on a materialized non-`io` region.

**`materialize: false`** keeps the region in the compiled descriptor (analyzers see it) but makes
the loaders create no block for it (`DescriptorMemory.createRegionBlock` returns early; the SNES
loader skips it). Only `kind: io` may be non-materialized: ram and rom regions are the targets of
PRG placement, `rom_images` and RAM coverage, which all assume a block, and an unbacked ram/rom
would silently break them. A non-materialized region may carry none of `image`, `type`,
`subregions`, `copied_from` or `prg_placeable`, and may not overlap any other region.

**`retromachines.descriptor.IoMap`** reads these facts at analysis time (`IoMap.of(program)`,
cached per program; `IoMap.fromMap(json)` for a bare compiled descriptor):

| Method | Meaning |
|---|---|
| `mayTouchIo(lo24, hi24)` | the 24-bit range may touch I/O in a known bank (mirrors included; bank-crossing ranges checked across the boundary) |
| `mayTouchIoAnyBank(off16lo, off16hi)` | the offset range hits I/O in ANY bank, for an access whose data bank is unknown |
| `home(addr24)` | the declared home address of a mirrored I/O address (where the loader's block and the types live), else the address itself |

The map is built from every `kind: io` region plus, conservatively, the whole range of any
banked window with an `io` occupant. A program with no descriptor, or a descriptor without I/O
facts, falls back to the memory blocks the loader marked volatile, read live. Machine-specific
I/O knowledge therefore lives in the descriptor: the SNES declares `$2000-$5FFF` of banks
`$00-$3F`/`$80-$BF` this way (registers plus `materialize: false` gaps), the Apple IIgs's per-bank
I/O regions (`IO_E0`, `SLOT_01`, ...) are already exact and declare no mirrors.

### A multiplier: `multiplier:` (bead `grm-m36q.19`)

```yaml
- name: MMC5_MISC_REGS
  start: 0x5200
  end: 0x520A
  kind: io
  multiplier: 0x5205
```

The region has an unsigned 8x8 multiplier: the two factors are written to this address and the
next, and the product is read back from the same two, low byte first. The code that runs a
program's own routines (`BytecodeFarCalls`, `HandlerRuns`, by way of `IoMap.multiplier()`) then
gives the product and not the byte that was written. MapCompiler rejects it on a region that is not
`kind: io` or does not hold both registers. A multiplier whose factors and product have different
addresses, like the SNES's, is not covered. One per machine.

## Boot copies (`copied_from`)

Some code is not where it runs. The C64 KERNAL copies the CHRGET byte-fetch routine out of
ROM into zero page during its own init, so a loaded PRG contains no copy loop to recognize,
yet every BASIC-interpreter trace runs through `$0073` — which statically reads as
uninitialized RAM. That is a *machine* fact, so the descriptor states it once, on the
**destination** region (a RAM region may host several independent copies, hence a list):

```yaml
- name: ZEROPAGE
  start: 0x0002
  end: 0x00FF
  kind: ram
  copied_from:
    - name: CHRGET
      start: 0x0073          # destination sub-range, inside this region
      end: 0x008A            # 0x18 = 24 bytes
      source: KERNAL         # region OR window-occupant name, resolved like on_write
      source_addr: 0xE3A2    # absolute source address
      disassemble: true      # optional, default false
      create_function: true  # optional, default false
      # entry: 0x0075        # optional mid-range entry, for a headered payload
      self_modified: [0x007A, 0x007B]  # optional: bytes the routine rewrites in itself
      comment: "CHRGET fetch routine, copied to zero page at KERNAL init"
```

`source` shares `on_write`'s name space — a declared `memory.regions[]` name or a window
occupant name — which is why `KERNAL` works here even though it is an occupant of the
`HIROM` window rather than a region.

**ROM-gated.** Per descriptor principle 5 ("descriptor declares facts, loader decides
representation") the directive is a claim about the hardware, not an instruction to produce a
block. `DescriptorCopyHintAnalyzer` materializes it only when the source bytes are actually
readable; with no user-supplied KERNAL image the directive is **ignored outright** — no block,
no overlay fallback, a log note only (`docs/smc-inplace-vs-overlay.md` §6). Because that makes
"supply the ROM, then re-run" the recovery path, this is analyzer work rather than loader
work, and the analyzer supports one-shot re-running.

**A destination that was loaded with the program gets no block** (`grm-5c93.7`). A snapshot or a
booted disk already holds what the copy left there. When those bytes equal the source, not counting
the `self_modified` addresses, the hint's disassembly, function and comment apply to them in place.
When they differ anywhere else, the program reused the memory, and the hint is ignored with a log
note.

**`MapCompiler` fails the build** on an unknown `source`, on `end < start`, on a range that
escapes its owning region, or on an `entry` or `self_modified` address outside the range. `memory.regions[]` compiles
through a key whitelist, so an unvalidated typo would simply vanish from the `.map`; and at
runtime a bad hint is indistinguishable from the legitimate "no ROM supplied" skip.

## Symbols: sets and provenance

Symbol sources are named sets the user can toggle at import (music-driver RE usually
wants KERNAL entry points but *not* BASIC zero-page variables — games reuse that RAM).
Each source carries `provenance` (upstream project, license, generation date). Bulk sets
are generated files (from mist64/c64ref via an adapted generator — clean license); small
critical sets (KERNAL jump table) may be inline in the descriptor.

`kind: entry` symbols (e.g. `CHROUT` at `$FFD2`) become functions with entry points even
when the KERNAL ROM slot is empty — calls from game code then resolve to named stubs
instead of dangling into the void.

### Re-applying on re-analysis: `DescriptorAnnotationAnalyzer` (bead `grm-hb6.14`)

Symbol sets and struct types are applied by the loader at import, so on their own an
already-imported program would never see a label that a newer extension version ships.
`DescriptorAnnotationAnalyzer` ("Descriptor Annotations", a byte analyzer at
`BLOCK_ANALYSIS`, one-shot capable) re-applies them from the descriptor the program recorded
(`Retro Machine Map`), so Analysis &rarr; Reanalyze, or Analysis &rarr; One Shot, picks
up newly shipped labels. It has two options, *Apply symbol sets* and *Apply struct types*.

- **Never clobbers.** Labels go through the annotation guard: a `USER_DEFINED` symbol at the
  address wins and an identical name is a no-op; comments are append-only. Struct types are
  skipped wherever any defined data already exists. A second run changes nothing. Two honest
  limits: a label a user *deleted* comes back, and a descriptor that *renames* a label adds the
  new name beside the old one.
- **Which sets: the `Retro Machines.Symbol Sets` program property.** The per-set toggles are
  loader import options, which are not program state, so each loader records what it decided
  (applied or not, for every set) in this program-info property as a JSON object
  `{"<set name>": true|false}`. The analyzer honours it, so a set the user declined at import
  stays declined. A set with **no recorded choice** -- a program imported before the property
  existed, or a set only a newer descriptor declares -- falls back to the descriptor's own
  `default:`, which is what an unattended import applies.
- **Not handled here:** per-game `banking.initial_state` hints (resolved at import; see the
  per-game section below) and the `kind: entry` function marking the loaders do.

Regression coverage is the headless `descannotationtest` fixture (`descriptors` chunk): it
deletes a descriptor label, replaces another with a `USER_DEFINED` one, and re-runs the
analyzer one-shot with the recorded choice both declining and then absent
(`tools/banktest/verify/AssertDescriptorReanalysis.java`).

## Types: struct, union, flags, and enum kinds

`types[]` entries become `DataTypeManager` data types, built at Gradle time by
`GdtBuilder` (`tools/gdtbuilder`) into the machine's `.gdt` archive — see "Resolved
decisions" below. Every entry has `name:` and `kind:`; `kind:` selects one of:

- **`struct`** — a register/memory-layout structure. Fields either inline
  (`fields: [{offset, name, size|type, comment}]`) or pulled from an external
  `source: <file>.yaml` (a file with a top-level `fields:` list, optionally `size:`) —
  see `MOS6526_CIA` in `machines/c64.yaml` / `machines/generated/c64ref-cia.yaml`. A
  field's `type:` may reference another `types[]` entry by name (cross-references are
  topologically ordered, so declaration order doesn't matter).
- **`union`** — one register under several views, every member at offset 0
  (`members: [{name, size|type|fields, comment}]`). A member is a primitive of `size:` 1 or 2, a
  `type:` naming another `types[]` entry, or an inline nested struct (`fields:` as for a struct,
  built as `<Union>_<member>`). All members must be the same length or the build fails. The SNES
  descriptor types each 16-bit register pair as `{ w: word, b: { <REG>L, <REG>H } }`
  (`SNES_A1T`, `SNES_VMADD`, ...; `machines/fragments/snes-common.yaml`): the 65816 no-wrap
  analyzer treats a union with a 2-byte member starting at the access as a typed word register,
  and the decompiler's union resolution picks the word or the byte member per access.
- **`flags`** — a bitmask enum. `bits: [{bit, name, comment}]`; each member's value is
  derived as `1 << bit`, so members are inherently non-overlapping single-bit flags. See
  `R6510_PORT_BITS`.
- **`enum`** — a sequential-value enum for closed value sets that are *not* bit flags
  (opcode tables, tokenizer byte tables, mode-select constants). `values: [{value, name,
  comment}]`; **`value:` is required on every entry** — unlike `flags`, there is no
  implicit 0..N-1 assignment, because these tables commonly start at a nonzero base
  (e.g. BASIC tokens start at `$80`). A type-level `size:` (bytes; default 1) sets the
  enum's underlying storage size. Duplicate member names or duplicate values within one
  enum fail the build with a clear message (Ghidra's `EnumDataType` would otherwise
  silently overwrite or alias them rather than erroring).

  Like `struct`, an `enum` may pull its values from an external file instead of an
  inline `values:` list, to let multiple archives/dialects share one transcription:
  `source: <file>.yaml` + `lists: [name, ...]`. The source file has a top-level
  `lists:` map of named value-entry lists; the type's `lists:` names one or more of
  them to concatenate, in order. This is how `BASIC_V2_TOKEN` in `machines/c64.yaml`
  pulls its 76 members from `machines/generated/basic-tokens.yaml`'s `basic2-base`
  list — a later dialect (PET BASIC 4, C128 BASIC 7) adds a sibling extension list to
  that same shared file plus one new `types:` entry (`lists: [basic2-base,
  basicN-ext]`) in its own machine YAML, without re-transcribing or forking the base
  list. See the header comment in `machines/generated/basic-tokens.yaml` for the full
  dialect-fork model (BASIC 2/3.5/4/7 share `$80-$CB`; each dialect assigns different
  keywords to the same `$CC+` byte values above that; C128 BASIC 7 additionally has
  two-byte prefix tokens, implemented as separate per-prefix enums: `machines/c128.yaml`'s
  `formats.prg.basic.prefix_enums` maps prefix bytes `0xCE`/`0xFE` to the `BASIC_V7_TOKEN_CE`/
  `BASIC_V7_TOKEN_FE` enums, consumed by `BasicDescriptorTokenLookup` in
  `src/main/java/retromachines/`).

  Member names should be the literal keyword/mnemonic where Ghidra's enum member
  naming accepts it — verified empirically (`GdtBuilder`, ghidra 12.1.2): `EnumDataType`
  stores member names as plain strings with no symbol-style character restriction, so
  punctuation such as `#`, `(`, `$`, and single-character operator tokens (`+`, `=`,
  `<`, ...) work directly as member names. One caveat found empirically: plain YAML
  scalars that are YAML 1.1 boolean literals (`ON`, `OFF`, `YES`, `NO`, `TRUE`,
  `FALSE`, `Y`, `N`, ...) must be quoted (`"ON"`) or the YAML parser hands `GdtBuilder`
  a `Boolean` instead of a `String`. `comment:` should always repeat the exact
  keyword/mnemonic regardless of what the member name ended up being, so a listing or
  decompiler hover is unambiguous.

## Inline-argument calls: `inline_calls:` (bead `grm-1.10.9`)

Some systems call through a fixed address and pass arguments in the bytes after the call: the
ProDOS MLI is `JSR $BF00 / .byte command / .word parameter-list`, and the MLI returns to `JSR+6`.
A plain disassembly decodes those bytes as code. `PopReturnHelperAnalyzer` handles the same shape
when the callee is in the program and can be read; here the callee is not loaded, so the machine
descriptor declares it. A top-level list (machine tier):

```yaml
inline_calls:
  - addr: 0xBF00
    name: MLI                  # used in comments: "MLI OPEN"
    args:                      # laid out in order, right after the call instruction
      - name: command
        type: byte
        enum: ProdosMliCommand # optional: an inline-valued kind: enum entry of types:
      - name: params
        type: pointer          # address in the program's byte order: typed as a pointer, makes a data reference
        target_types:          # optional (grm-1.10.31): struct laid over the pointed-to block, by command
          OPEN: ProdosOpenParams
          READ: ProdosReadParams
```

- `type:` is `byte`, `word`, `pointer` (2 bytes) or `pointer32` (a 24-bit address in 4 bytes, for the
  Apple IIgs GS/OS call `JSL $E100A8`). The vocabulary is one table (`MapCompiler.INLINE_ARG_TYPES`,
  mirrored by `InlineCallArgsAnalyzer`).
- `enum:` (byte or word args only) names a `types:` entry of `kind: enum` with inline `values:`;
  `MapCompiler` resolves it into the compiled entry's `names` (value to member), so the analyzer
  needs no type archive. The enum may instead be built from `source: <file>.yaml` + `lists: [...]`
  like any `kind: enum` (grm-1.10.39): `MapCompiler` reads the source file (path relative to the
  descriptor's directory) and concatenates the named lists, so a SmartPort-style shared command table
  needs no inline copy. A missing source file, a source with no `lists:` map, a `source:` without
  `lists:`, or an unknown list name is a compile error.
- `target_types:` (pointer args only) maps a member name of the call's first enum argument to a
  `kind: struct` entry of `types:`. `MapCompiler` rejects it on a non-pointer, with no earlier enum
  argument, with a key that is not a member of that enum, or naming a type that is not a struct;
  the compiled arg carries `target_types: {value: structName}` (keyed by the member's value). The
  ProDOS 8 fragment declares one struct per MLI command (`ProdosOpenParams` ... `ProdosGetTimeParams`,
  each starting `param_count`; 3-byte fields such as the mark and EOF are `size: 3`, which
  `GdtBuilder` builds as `byte[3]`).
- SmartPort (grm-1.10.39) is the same form: a `JSR` to the slot firmware's SmartPort entry
  (`$Cn00` + the offset in `$CnFF` + 3), `.byte command`, `.word parameter-list`, returning to
  `JSR+6`. The entry offset is per card and slot ROMs are rarely loaded, so only `machines/apple2c.yaml`
  declares it, at `$C50D` (the IIc's built-in SmartPort, slot 5; owner ruling 2026-12-18). Other
  machines wait for a rule that reads `$CnFF` from a loaded slot ROM. The command enum `SmartportCommand` comes from
  `machines/generated/apple2-smartport.yaml` via `source:`/`lists:`; the five parameter-list structs
  (`SmartportStatusParams` ... `SmartportCharParams`) bind through `target_types`.
- The call instruction is any `JSR` (65816: also `JSL`) whose target is `addr` (not a `JMP`).
- Compile errors: a missing, out-of-range or duplicate `addr`; empty or missing `args`; an unknown
  `type`; an `enum:` that names no `types:` entry, a non-enum entry, or a pointer argument.
- The compiled map carries `inline_calls: [{addr, name, size, args:[{name, type, size, enum?, names?}]}]`,
  omitted when empty.

`InlineCallArgsAnalyzer` (at `PopReturnHelperAnalyzer`'s priority) applies it: the call's fall-through
becomes `JSR+3+size` through the same `PopReturnHelperAnalyzer.Resume` fix-up (clear the false decode,
type the bytes, disassemble the resume address), the arguments are typed field by field, the `JSR` gets
an EOL comment (`MLI OPEN`, or `MLI $E7` for a value the enum lacks), a `pointer` gets a data reference,
and an undefined target in initialized memory is typed and commented (`MLI OPEN parameter block`):
with the command's `target_types` struct (read from the descriptor's `.gdt`) when every byte of it
is free initialized memory, otherwise, and for commands without an entry, just the first byte
(`param_count`). With no descriptor or
no `inline_calls` it does nothing. The Apple IIe/IIc fragment declares the MLI entry on the assumption
that ProDOS is the running OS.

## Calls numbered in a register: `register_calls:` (bead `grm-1.10.48`)

Some systems take the call number in a register or on the stack, loaded just before the call: an
Apple IIgs Toolbox call is `LDX #number / JSL $E10000`. A top-level list (machine tier):

```yaml
register_calls:
  - { addr: 0xE10000, name: Toolbox, argument: x, enum: ToolboxCall }      # LDX #number / JSL
  - { addr: 0xE100B0, name: GSOS, argument: stack, enum: GsosCall }   # PEA number / JSL
```

- `argument:` is `x` or `stack`. `enum:` names a 2-byte `types:` entry of `kind: enum`, resolved as
  for `inline_calls:`. The compiled map carries `register_calls: [{addr, name, argument, enum, names}]`.
- `W65816SystemCallAnalyzer` puts an EOL comment on the call: `Toolbox NewHandle`, or `Toolbox $3610`
  for a number the enum lacks. It reads only the instruction right before the call, as the
  assemblers' macros write it. Where that instruction precedes a `JMP` to a shared `JSL`, the
  comment goes on the `JMP`.
- `pops:` (bead `grm-1.10.16`) is the number of argument bytes the call takes off the stack. Give it on
  the entry when every call takes the same (`pops: 6`), or on the enum's values
  (`{ value: 0x0902, name: NewHandle, pops: 12 }`). It also says that the call keeps D and DBR. An
  `inline_calls:` entry may have it too (`pops: 0`). The compiled `pops` maps a number to its bytes.
- `stack_args:` (bead `grm-1.10.49`) replaces `pops:` where the arguments are known. It maps each argument's
  name to its size in bytes (1 to 8), or to `pointer` or `handle` (4 bytes), in the order the caller
  pushes them: `stack_args: { Size: 4, MemID: 2, Attr: 2, loc: pointer }`. `pops` is then their sum. They
  become the function's parameters, so the decompiled call shows them.
- An argument may have a type in place of a size (bead `grm-1.10.52`): `Rect *`, with up to three stars
  (4 bytes), or `EventMask/2` for a value of that many bytes. `result_type:` beside `results:` does the
  same for the result (`CtlRec **`, `MouseRec`). The name is a `types:` entry or one of `undefined`,
  `byte`, `char`, `word`, `dword`, `PascalString255`. The compiled argument has `type`, and the call
  `result_types`. A type whose length is not the declared size is ignored, and the size stands.
- For such types a `struct` or `union` field's `type:` may also be a pointer (`CtlRec **`), given a
  `pointer_size:` on the entry, or an array (`byte[16]`). Structs may point at each other. `kind:
  typedef` names a built-in type: `ToolProc *` is a routine, but not a pointer to a function
  definition, which makes Ghidra create a function wherever one is passed.
- `results:` on an enum value with `pops:` is the size of the result, 2, 4, 6, 8 or 10 bytes. The caller
  makes room for it before it pushes the arguments, so it is on top of the stack after the call. It
  becomes the function's return value there, with the calling convention `__system_call_rN`, which
  makes constant propagation forget what the caller pushed as room.
- A call whose `pops:` is known goes to a function of its own, `TOOLBOX::NewHandle`, in an artificial
  overlay block named after the entry, at the call's number. A call override reference replaces the
  one to the shared address, so the function's references are its callers. The function's stack purge is
  the arguments and the `JSL`'s 3 bytes. Constant propagation, the decompiler, `W65816ReturnProof` and the
  D and DBR analyzers read it from there (`W65816DeclaredCall`).
- `no_return:` on the entry (bead `grm-1.10.54`) lists the calls that do not come back, by their names in
  the enum: `no_return: [SysFailMgr]`. The function is marked no-return, the flow ends at the call, and
  what was decoded after it is cleared unless something else reaches it.
- The data at each call takes the declared types too (bead `grm-1.10.53`): `W65816CallDataAnalyzer` types
  what a constant address points to and names it after the argument, and makes a function at a
  `ToolProc *`; `W65816CallVariablesAnalyzer` does variables passed by value or given a result. Only
  undefined bytes are typed. A record whose first field is `pCount` ends after that many fields, and a
  record of a number and an array (`GSString255`) after that many elements. An `inline_calls:` entry
  finds its block's type in the `register_calls:` entry of the same `name:`, by the call's number.
- For a tool set file (`TOOLnnn`) the OMF loader names the set's functions from the same enum.

## Per-game descriptors: a third, title-scoped tier

`machines/games/<id>.yaml` (compiled to `data/games/<id>.gmap` -- see
[`MAP_FORMAT.md`](MAP_FORMAT.md)'s "Per-game descriptors" section for the compiled
artifact) is a **separate descriptor kind**, one level below the machine descriptors this
document otherwise describes: it records what a reverse engineer discovered about one
specific PRG image, not a fact true of every program the board runs. Full design and
rationale: [`per-game-descriptors-design.md`](per-game-descriptors-design.md). First
increment, bead `grm-hb6.12`: curated only, one hint kind.

```yaml
schema: 2
game:
  id: smb3                       # short, stable identifier
  title: "Super Mario Bros 3 (PRG 1) (U)"
  board: nes_mmc3                # cross-check only -- see below, NOT a board selector
  identity:
    prg_sha256: "<64 hex>"       # SHA-256 over the PRG slice (header/trainer excluded)
    file_sha256: "<64 hex>"      # SHA-256 over the whole file (the manifest.tsv key)
  provenance: "who found this and how, and when"

banking:
  initial_state: { prg_mode: 1 } # field-NAME map, never a packed integer
```

- **`game.identity`** is how a descriptor is matched to a program: `prg_sha256` primary,
  `file_sha256` as a whole-file alias tried only when no PRG match was found. Computed by
  the loader at import (`NesRomLoader.gameIdentity`) the same way for every image, so a
  descriptor's hashes can be copied straight from `tools/banktest/realrom/manifest.tsv`
  (which already pins the whole-file hash) or read back from a program's
  `Game Identity` property after an import with no descriptor.
- **`game.board`** is a cross-check, never a selector: the board is still chosen the
  normal way (iNES mapper number, or a user override). A descriptor whose `game.board`
  disagrees with the board actually resolved is logged and ignored whole -- its addresses
  and hints were reasoned about on a different memory layout.
- **`banking.initial_state`** (this tier's first hint kind) names board `banking.state`
  fields by NAME and value, e.g. `{ prg_mode: 1 }` -- **not** a packed integer the way a
  machine descriptor's `banking.initial_state` is. The game tier must not know the
  board's bit layout; packing happens at load time, against the matched board
  descriptor's own parsed field tuple. It overrides the board's power-on default for that
  one title, applied after any `banking.initial_state_expr` resolution
  (bead `grm-y0ml`) the board descriptor performs. An unknown field name or an
  out-of-range value is logged and that one field is left at its previously resolved
  value -- never thrown, never guessed.
  A bank may be given as the game writes it: one beyond the end of the image is wrapped the
  way the board's `banking.bank_wrap` says, and the log names the bank it became. On a board
  that states no wrap, such a bank is refused like any other bad value (bead `grm-wygk`).

**This hint kind is consumed by the LOADER, at import, not by an analyzer** -- a
deliberate, narrow exception to this tier's general preference (see
`per-game-descriptors-design.md` section 6.1): which windows become base blocks and which
become overlays is decided once, while the program is being created, and no later
analysis pass can revisit that choice. **Consequence a user must know: changing this
hint requires a RE-IMPORT of the ROM, not a re-analysis.** A curated file's `banking.
initial_state` is therefore worth getting right the first time; it does not carry
one-shot re-run support the way an analyzer-consumed hint would. It does keep
provenance -- the resolved descriptor's path is recorded on the program
(`Game Descriptor`), and every field the hint actually changes is logged.

### `banking.bank_identifying_offsets` (bead `grm-mej.7`)

```yaml
banking:
  bank_identifying_offsets:
    - address: 0xBFFF     # CPU address of a bank-identifying ROM byte
      shift: 1            # the encoding: bank = (byte << shift) + low
      low: 1
      provenance: "why the premise below holds for this game"   # required
      # optional, the BIASED form (bead grm-mej.9): byte = bank + bias on banks == low mod
      # 2^modulus_bits. shift must be 0; modulus_bits defaults to shift.
      bias: 32
      modulus_bits: 1
```

The second hint kind, in `grm-hb6.11`'s `bank_identifying_offset` vocabulary. It states a
**membership premise**: at every read of that byte, the bank live in its window is one the
encoding holds for. It is needed only for a NON-identity encoding (`shift` > 0, `grm-km4f`:
River City Ransom's `$BFFF` holds `(bank-1)/2` on odd banks). Such an encoding is proven from
the ROM bytes only on its congruent, verified banks, so "the byte read identifies the live
bank" is true only if the live bank is one of those. Without this hint, a read-back of that
byte is called RESTORED only where the tracked state at the read pins the window's field into
the verified set (`BankMirrors.restoreMembership`). "Not contradicted" is not enough.

**The biased form (`grm-mej.9`).** tmnt3's `$A000` holds `$20+N` on every even 8K bank N of a
32-bank MMC3 (odd banks: junk), i.e. `byte = bank + 32` on banks `== 0 (mod 2)`. The derivation
admits that shape (after every classic form failed, so no existing offset changes) only when
the window's realized banks are exactly `0..B-1` with `B` a power of two and the byte equals
`bank + B` on every bank of the congruence class: then `bias = B`, `modulus_bits = 1`, `low`
the residue. The byte is NOT the bank number but names the same PHYSICAL bank when written back
to a register whose hardware ignores the bit `B` stands for (the MMC3 masks the PRG bank number
to the bank count; the tracked field is 6 bits wide, so a restored `N+32` differs from the
tracked `N` only in that ignored bit). A biased byte therefore resolves to no tracked value,
supports no re-encoded commit and is never a read-back RESTORED source
(`restoreMembership` answers UNPROVEN); its only consumer is
`SaveRestoreTrampolines.restoresEntryBank`, which accepts it as "the entry bank" only with this
hint present and only when every mechanism write on the walk writes the field the byte's window
belongs to. The hint must state `bias`/`modulus_bits` exactly as derived, like `shift`/`low`.

It licenses ONLY that premise -- it creates no mirror, encoding or field, and it never
overrides the derivation. At analysis time (`BoardBankAnalyzer`, so a re-analysis picks it up;
the loader only publishes it as the `Retro Machines.Bank Identifying Hints` property) each
entry must match a `ROM_IDENTIFYING` offset the ROM bytes proved, with exactly the derived
`shift`/`low` and a recorded window field. A non-matching entry is refused with a logged
reason and has no effect (`grm-hb6.4`'s SEED, DO NOT INJECT). The rest of the proof still has
to hold at each site: the read-back must reach the helper's commit, and the helper must apply
that same encoding. A note relying on the hint says so: "HINTED, not derived: stated by the
game descriptor <path>". Where the state at the read proves membership, the note says PROVEN
instead and the hint is not used. Shape validation (16-bit `address`, `shift` 0-2,
`low` in `[0, 2^shift)`, `provenance` present, no other keys) is `GameCompiler`'s.
`ExportGameDescriptor.java` carries it verbatim, provenance included, from the recorded
property (`grm-hb6.19`); it never exports a derived offset.

### `banking.switch_sites` (bead `grm-hb6.4`)

```yaml
banking:
  switch_sites:
    - addr: 0xC34A          # 16-bit CPU address of the store                       (required)
      block: PRG_LO_B1      # memory block, as for symbols: -- omitted = base space  (optional)
      entry: true           # also create a function here                           (optional)
      comment: "UxROM latch; reached only via JMP ($0300)"                          # (optional)
      bank: 3               # the bank this site selects; WINS over dataflow (bead grm-hb6.20)  (optional)
      provenance: "who established it, and how"                                     # required
```

A SITE hint: "there is a bank-switch store here", for the store no flow reaches (it sits in
bytes that were never disassembled, so the analysis cannot see it). It is a **dataflow seed, not
an injected result** (design section 6.2): `BoardBankAnalyzer` reads the `Retro Machines.Switch
Sites` property the loader publishes (so a re-analysis, or a descriptor that arrives after
import, picks it up), disassembles the address if no instruction is there, creates a function
there when `entry: true`, and `BankDataflowEngine` adds it to the same fallback seed set as an
unreached function entry. The site's own strategy `computeSwitch` then decides, so a hint at an
address that is not a switch store annotates nothing, and the bank value is always derived,
never stated. A seeded site carries an `INFO` bookmark (category `Game descriptor switch site`)
naming the descriptor and the provenance, so it can be told from a discovered one. An
unresolvable `block`/address, an address interior to an existing instruction, or one that fails
to disassemble is logged with its reason and skipped. Re-running is a no-op.

**`bank:` is a VALUE hint (bead `grm-hb6.20`, design section 6.3 as amended by the owner's
2026-10-18 rulings) and the one key that states a result rather than a place.** A valid hint is
applied at its site **in preference to anything dataflow recovered** (a per-game hint wins over
autodetection and is relied upon). It is valid at a direct latch store a strategy recognizes, or at
a call to a recognized bank-switch helper whose deposit is a *single* bank field (the call's
argument-derived deposit is replaced; this is the shape of a `JSR helper` whose bank argument is
unrecoverable). When dataflow recovered a *different* bank, the hint still wins and a `WARNING`
bookmark (category `Game descriptor bank hint`) at the site names both values and the descriptor.
An invalid hint is not applied: a `WARNING` names the descriptor and the failed check, and the
site falls back to dataflow. The checks are cheap self-consistency only -- the bank fits the field's
width and is one the window can hold for this ROM; the deposit is one field (a store or helper call
depositing several fields is ambiguous). On a multi-field mechanism the deposit is what *that* store
commits (bead `grm-hb6.22`): an MMC3 `$8001` write after a known select of 6 or 7 deposits R6 or R7
alone, and an MMC1 fifth shift write deposits `prg_bank` alone, so either takes a hint. A data write
with an unknown select, shift writes 1-4, and a shifter reset do not take one. When the board
declares banked windows, the field must be one a window maps by, so a select or mode field never
takes a hint. The address is a latch store or a recognized helper call
("no latch store or bank-switch helper call" otherwise). The site's `bank ->` comment ends
"(game descriptor hint)". Placement overrides are a separate mechanism and are unchanged.
`GameCompiler` checks only that `bank:` is a non-negative integer. Shape validation (non-empty list,
16-bit `addr`, `(block, addr)` unique, boolean `entry`, `provenance` present, no other keys) is
`GameCompiler`'s; `ExportGameDescriptor.java` carries the stated hints (including `bank:`)
verbatim. Sites the analysis recovered itself are never exported.

### `banking.save_cells` (bead `grm-mej.9`)

```yaml
banking:
  save_cells:
    - address: 0xF0     # CPU address of a RAM cell
      provenance: "why a stored entry bank survives the helper's inner call"   # required
```

States that a store of the entry bank into the cell, by a bank-switch helper, is still there
after that helper's inner call (the owner's fact: nothing in the callee, nor a re-entry, writes
it). Consumed at analysis time (the loader publishes the `Retro Machines.Save Cells` property;
`BoardBankAnalyzer` reads it, so a re-analysis picks it up) by the restoring-trampoline walk
only: `LDA <live-bank mirror> / STA cell ... LDA cell / STA <commit>` is then followed as a
restore. It never supplies a bank value and never overrides the walk's own requirements; with
the key absent nothing changes. A game that states it also lets the walk follow a forward
conditional branch whose taken path is a no-op `PLA / RTS` exit. Shape validation (non-empty
list, 16-bit unique `address`, `provenance` present, no other keys) is `GameCompiler`'s;
`ExportGameDescriptor.java` carries it verbatim. First user: `machines/games/tmnt3.yaml`.

`banking.save_cells` also gains one consumer in `grm-mej.10`: the pairing-aware walk below
(`SaveRestoreTrampolines.restoredFieldMask` with `paired_fields`) follows the same cells, and
tmnt3's `FUN_9169` (the `grm-mej.17` case: `R7 := $F0`, `R6 := $F0 + 1`) is its first user.

### `banking.bank_stacks` and `banking.paired_fields` (bead `grm-mej.10`)

```yaml
banking:
  bank_stacks:
    - pointer: 0xF2     # CPU address of the stack-pointer cell
      slots: 0xF3       # base of the slot array it indexes (LDA slots,Y / STA slots,Y)
      provenance: "why this is a bank stack and why inner calls are stack-balanced"   # required
  paired_fields:
    - high: r6          # board state field names (docs/SCHEMA.md, banking.state)
      low: r7
      offset: 1         # high == low + offset, always
      provenance: "why the game holds this invariant"                                 # required
```

Two hand-stated facts about a game that keeps its bank in RAM, both consumed at analysis time
(the loader publishes the `Retro Machines.Bank Stacks` / `Retro Machines.Paired Fields`
program properties; `BoardBankAnalyzer` reads them, so a re-analysis picks them up).

**`bank_stacks`.** States that `slots[pointer]` is a bank stack: a PUSH helper stores the live
bank's identity byte (a `bank_identifying_offsets` cell -- tmnt3's `$A000`) at `slots[ptr]` and
increments `ptr`; a POP helper decrements `ptr` and re-commits `slots[ptr]` to a bank register.
`BankStackBrackets` finds the helpers by SHAPE over those two cells (never by address), including
an entry stub that sets A and branches into the push (`LDA #$20 / BNE push`). It then proves,
per push call site, that the push DOMINATES the pop: every path from the push to the pop stays
in code reachable only through the push, with no other push or pop, no direct write to the
pointer or the slots, and no other flow into the region. A pop so paired restores the fields it
commits the slot byte to; at that call site the engine deposits the tracked state AT THE PUSH
for those fields (never a made-up value), and the call keeps its ordinary effect on its select
and mode writes. **Premise stated, not proved: the code BETWEEN the push and the pop (inner
calls) is stack-balanced** -- the same balance a call-crossing `PHA`/`PLA` pair relies on, but
here nothing in the 6502 stack proves it, so the descriptor's provenance must. A push belonging
to a verified bracket whose own bank argument cannot be recovered (`LDA $59 / JSR push`) is not
reported as a failed argument recovery: the bank it installs lasts only until the pop.

**`paired_fields`.** States that field `high` always equals field `low`'s bank plus `offset`
(tmnt3: a 16K PRG pair, `r6 == r7 + 1`). It lets a restore that writes the slot byte PLUS
`offset` into `high` count as restoring `high`: the saved identity byte is `low`'s bank, so the
write puts `high` back to `low`'s bank + `offset`, which by the pairing is `high`'s old value.
Without the entry the `+1` commit restores nothing and the helper restores only `low`. It is
consumed by both `BankStackBrackets` (a pop that writes `A` then `A+1`) and the pairing-aware
restoring-trampoline walk (`LDX $F0 / STX R7 ... INX / STX R6`). Names are validated against
the matched board's fields at analysis time; an unknown name licenses nothing.

Shape validation (non-empty lists, 16-bit unique `pointer`, `slots`, `offset` in 1-255,
distinct `high`/`low`, `provenance` present, no other keys) is `GameCompiler`'s;
`ExportGameDescriptor.java` carries both verbatim. With the keys absent nothing changes. First
user: `machines/games/tmnt3.yaml`.

### `banking.shadow_commits` (bead `grm-hb6.26`)

```yaml
banking:
  shadow_commits:
    - helper: 0xFFBE    # 16-bit CPU address: entry of a bank-switch helper
      cell: 0xF2        # 16-bit CPU address of the RAM cell holding the field's value
      field: prg_bank   # board banking.state field name
      provenance: "why the cell is the field's shadow and who writes it"           # required
```

A hand-stated fact about a game whose bank-switch helper takes NO register argument but re-derives
the bank from a RAM shadow (Dragon Power / Shenlong, GxROM: `FFBE LDA $F2 / ASL / ASL / ORA $F9 /
TAY / LDA $FFCC,Y / STA $FFCC,Y`, reached through `FFE8 STA $F2 / JSR $FFBE`; smb3, MMC3:
`FFD1 LDA #$46 / STA $0721 / STA $8000 / LDA $071F / STA $8001`). Statement: **a call
to `helper` commits `field` := the byte in `cell`** (identity encoding: the cell's byte is the
field's value, masked to the field's width), **and the cell is coherent with the live field**
(every write to it is committed by the helper before the bank matters). Consumed at analysis time
(the loader publishes the `Retro Machines.Shadow Commits` program property; `BoardBankAnalyzer`
reads it, so a re-analysis picks it up) by `ShadowCommits`, folded into
`BankDataflowEngine.applyHelperCall` beside the bank-stack fold.

**Validation** is cheap self-consistency, once per analysis run, and a hint that fails is NOT
applied: it raises a WARNING bookmark in category `Game descriptor shadow commit` (at the helper's
address) naming the descriptor and the failed check, and the call sites fall back to dataflow.
The checks: the helper address is the entry of a function discovery modelled as a bank-switch
helper; `field` is a board state field lying within that helper's effect mask; and the coherence
PREMISE -- every direct (plain absolute / zero-page, non-indexed, non-indirect) store to `cell`
in the image is followed, in its own basic block with no intervening flow change, by a call or an
unconditional tail jump (`JMP abs`) to a helper that commits the same `field` from the same `cell`.
That is ANY entry of the descriptor with that (cell, field) pair, not only the entry being
validated, or a THIN WRAPPER of one: an address whose own fall-through run (stepping over calls to
other hinted helpers) calls, jumps to, or falls into such a helper (smb3's `FFBF JSR $FFD1`, falling
into `FFC2`, is not a modelled helper, yet every store followed by it is committed). A store that
is followed by nothing, or by an unrelated call, fails the premise and the warning names it. An
indexed or indirect store to the cell is invisible to that check, so the premise is also a stated
fact the provenance must carry.

**Two premises, two modes.** The cell premise above says every write to the CELL is committed.
It does not say the FIELD is only ever written through the cell. A second check, FIELD coherence,
does: every recognized mechanism write that deposits any bit of `field` must lie inside the body
of one of the committing helpers for that (cell, field). When both hold the hint runs in
**coherent** mode (the call-with-no-store rule (b) below). When the cell premise holds but some
mechanism write of the field lies outside the helpers, the hint still applies in **restore**
mode: the store-in-block rule (a) is unchanged (the stored value is what gets committed, sound
without field coherence), but a call with NO store is not a no-op -- the field was changed
directly since the last commit, so the call restores it from the cell to a value the analyzer
cannot know. The field becomes unknown, `CallEffect.restoreCell` is set, and the call reports as
the honest RESTORED_BANK note, naming the cell(s) (a helper restoring two fields names both in one
note). The analyzer log carries one line per validated hint stating its mode and, for restore
mode, the first outside write.

**Several entries may name one helper** (one per field it commits: smb3's `FC6F` commits `r6` from
`$071F` and `r7` from `$0720`); a `(helper, field)` pair is unique. Each entry is validated and
applied independently, and at a call only the entries naming the called helper are considered.

**At a call to a validated helper:** (a) with a direct store to `cell` earlier in the call's own
basic block, the field takes the value the caller scan recovers for the cell at the call (the
hint wins over what dataflow recovered; if dataflow had recovered a DIFFERENT known value a
WARNING names both, as for `bank:` hints), the bank comment carries ` (game descriptor hint)`,
and a cell value the scan cannot recover leaves the call's own effect and warning untouched;
(b) with no such store, in coherent mode, the coherence premise makes the call re-commit the live
value, a verified no-op on the field (in restore mode: see above) -- no fold, no annotation, no warning, exactly like a restoring trampoline;
(c) with a store to the cell earlier in the block whose value does NOT resolve, if the stored
register provably holds the enclosing function's INBOUND register value on every path
(`HelperDiscovery.inboundRegisterOrigin`, which declines on anything it cannot prove: a call, a
local definition, a join that disagrees), the call is reclassified as a second-tier relay: an
honest NOTE instead of a WARNING, reading "Bank value is the inbound argument of FUN_x: the shadow
cell $00F2 is stored from register A, which this function never defines; each caller supplies it
(a far-call / relay), so it is resolved at the callers, not here." (Dragon Power's `ffea`, the
`STA $F2` / `JSR $FFBE` far-call trampoline.) A store of a locally defined register is not a relay
and keeps its warning. A hint that merely agrees with a value dataflow already resolved changes
nothing and earns no suffix. A `bank:` value hint at the same call site still wins over all of
these.

Shape validation (non-empty list, 16-bit `helper` and `cell`, `(helper, field)` unique, `field` a non-blank
string, `provenance` present, no other keys) is `GameCompiler`'s; `ExportGameDescriptor.java`
carries the key verbatim. With the key absent nothing changes. First users:
`machines/games/dragonpower.yaml` (one entry; the relay case) and `machines/games/smb3.yaml` (four
entries over three helpers; the several-hints, any-committing-helper, tail-jump and thin-wrapper cases).

### `banking.shadow_bits` (bead `grm-hsv.14`)

```yaml
banking:
  shadow_bits:
    - cell: 0x25        # 16-bit CPU address of a RAM cell
      mask: 0xFE        # nonzero byte: the bits whose value is fixed
      value: 0x0E       # their value (no bit outside mask)
      provenance: "who writes the cell and why those bits never change"           # required
```

A hand-stated fact about a RAM cell: **wherever the cell is read (after the game's own
initialization), its `mask` bits hold `value`**. It is a fact about the CELL, independent of any
helper or bank state, and the shape `shadow_commits` cannot express: a shadow re-committed by
READ-MODIFY-WRITE that preserves bits the program never changes. Metroid's MMC1 Control shadow
`$25` is `#$0E` at reset and is re-committed only by `c4bd LDA $25 / AND #$FE / ORA $00 /
STA $25`, so bits 1-7 (prg_mode 3, mirroring bit 1) never change; its PRG shadow `$28` keeps bits
3-4 at 0 because the helper ORs in a bank number below 8. Consumed at analysis time (the loader
publishes the `Retro Machines.Shadow Bits` program property) by `retromachines.dataflow.ShadowBits`.

**The same facts are also INFERRED with no hint.** `ShadowBits` takes a census of every write to
a cell (plain absolute / zero-page stores, write references, and absolute-indexed stores whose
constant index places them on the cell) and evaluates each direct store with `StoredValueScanner`,
classifying it per bit as CONSTANT, PRESERVED (an `LDA cell ... AND #m ... ORA x ... STA cell`
read-modify-write passing the cell's own bit through) or UNKNOWN. A bit is fixed when every store
is constant or preserving on it, the constants agree, and at least one store is constant on it.
Which instruction writes the cell is decided by the save-slot proof's own writer test
(`StoredValueScanner.classifySlotWrite`). A memory read-modify-write of the cell
(`INC`/`DEC`/`ASL`/`LSR`/`ROL`/`ROR`), an indexed store that test places on it, a memory write it
cannot place at all, or a store-shaped byte sequence naming the cell OUTSIDE every disassembled
instruction (code the census cannot see: ff1's `fb00 STX $99` in the undisassembled fixed-bank
routine at `fafc` reuses a cell every disassembled writer sets to `#$0B`) declines the cell
outright; a store with unknown bits costs those bits. Two refinements of the byte-sequence rule
(grm-hb6.33): a position whose file bytes another block maps with an instruction starting on them
is not unseen (cv2's fixed bank, also mapped in the `$8000` window), and on a documented-only NMOS
language (`2a03`, `nmos`, `6510`, stock) the bytes must be code-plausible -- a straight-line decode
reaching a branch, `RTS`, `RTI` or `JMP` before any `BRK` or undocumented opcode, and either a
documented instruction ending just before them or a `JSR`/`JMP` byte pattern naming them -- so
text and tables that merely look like stores are taken as data. The accepted gap is a real store
just past non-code bytes that is entered only through an address table. Only writable, non-I/O RAM outside the
stack page a push could alias, and only on 8-bit 6502-family programs (a 65816 word store to
`$24` writes `$25` with no reference to it). Owner-accepted premises: an indirect store, and an
indexed store with an unknown index whose base is not the cell (a RAM-clear loop), do not reach
the cell (the save-slot proof's two named assumptions), and the power-on content before the
first constant store is outside the claim.

**Consumption.** `StoredValueScanner` consults the fixed bits as the very LAST resort for a load
nothing else resolves (below the strategy, forwarding, the constant evaluator and save-slot
proofs), unions them into a mirror answer when the strategy's mirror hook answers, and uses them
for a non-immediate `AND`/`ORA` operand. Since the same bead a PARTLY known `AND`/`ORA` operand
composes into the mask algebra (its unknown bits are reported unknown) instead of ending the walk,
which is what lets Metroid's `ORA $00` (seven known bits) reach the load of `$25` at all.

**Validation (refuse + warn, like `shadow_commits`):** the hint is checked against the census and
NOT applied when a direct (or placed indexed) store provably writes a masked bit with the other
value, or an `INC`/`DEC` of the cell meets a mask including bit 0 (they always flip it). The
refusal raises a WARNING bookmark at the offending instruction in category
`Game descriptor shadow bits`, naming the descriptor and the check; it participates in the same
retraction sweep as the other hint categories. A store whose masked bits cannot be resolved,
any other read-modify-write, and every unplaceable store are "stated, not checked": counted in
the hint's one analyzer log line, carried by the provenance. An applied hint's bits are unioned
with the inferred ones.

Shape validation (non-empty list, 16-bit `cell` unique across entries, `mask` in 1..0xFF, `value`
a byte with no bit outside `mask`, `provenance` present, no other keys) is `GameCompiler`'s;
`ExportGameDescriptor.java` carries the key verbatim. With the key absent, inference still
applies. First user: `machines/games/metroid.yaml` (`$25` mask `0xFE` value `0x0E`; `$28` mask
`0x18` value `0x00`, which inference cannot reach because the helper ORs in the caller's Y).

### `banking.live_bank_sets` (bead `grm-5tl.20.5`)

```yaml
banking:
  live_bank_sets:
    - field: prg_bank               # board banking.state field name (the game tier never packs)
      valueset: [0, 1, 2, 3, 4, 5]  # FIELD values the live field can hold; not cell contents
      request:                      # optional: the evidence cell; enables writer validation
        cell: 0x24                  # 16-bit CPU address
        decode: "value - 1"         # cell contents -> field value (expression mini-language)
        idle: [0]                   # cell values meaning "no request pending"; never decoded
      applied: 0x23                 # optional 16-bit address of the applied-value record (identity decode)
      provenance: "what the writers do and who established it"                     # required
```

A hand-stated fact about a game that DECIDES its bank in one place and APPLIES it in another
(Metroid: the area-change code stores a request in `$24`, and the helper at `c4de` later
decrements it, records it in `$23` and commits it to the mapper). At a banked reference the live
bank is then a SET no dataflow narrows. Statement: **wherever a banked reference reads `field`,
its value is one of `valueset`**. `valueset` names FIELD values (the field need not be a bank
number, and the name keeps it apart from the `value` term); `request.cell` is the evidence cell,
`decode` maps its contents to a field value, `idle` lists contents that mean "no request" (not
decoded), and `applied` records the field value itself. A scope (address ranges, or "after helper
X") is deliberately not part of v1: the set applies wherever banked references read the field,
and a `scope:` is additive later, for a title with a transient switch around a banked call.

**`decode` and the one new term.** `decode` is an expression in the mini-language above with ONE
extra term, `value` = the request cell's contents (width-neutral: a 65816 cell may be a word).
No operator is added (`+ - * >>` and parentheses, same precedence); `&` joins only when a real
title needs a masked shape. Non-injective decodes are fine (`(value * 2) + 1`). `value` is legal
ONLY here -- never in a machine descriptor's `maps:` or `initial_state` expression -- and no state
field, `last`, `second_last` or `image_size` may appear in a decode. Build-time:
`MapCompiler.validateValueExpression`; runtime: `DescriptorExpressions.evalValueExpr`
(`DescriptorExpressionsTest` pins both to one battery). A dual-use cell (Tecmo `$1d`: a bank only
while `$1a` is positive) needs a guard, not a richer expression: out of v1.

**The hint WINS (consistent with `per-game-descriptors-design.md` 6.3, and deliberately UNLIKE
`shadow_commits`' refuse-on-failure):** a contradiction more likely means the dataflow went wrong
than the descriptor. Priority:

| situation | outcome |
|---|---|
| a direct writer of `request.cell` provably stores a value neither in `idle` nor decoding into `valueset`, or a writer of `applied` stores a value outside `valueset` | hint STILL APPLIES; WARNING bookmark AT THE WRITER, category `Game descriptor live bank set`, naming the stored value, the decoded value and the descriptor ("investigate the dataflow or the hint") |
| a writer the analysis cannot resolve (`LDA $CA30,Y / STA $24`), a read-modify-write, an indexed store reaching the cell | not a warning: counted and listed in the hint's one analyzer log line as "stated, not checked"; the provenance carries it |
| a banked reference where dataflow KNOWS a field value outside the set | hint wins (candidates = `valueset`) + WARNING naming both |
| the tracked state's known bits partly agree | intersect: candidates = `valueset` members agreeing with the known bits, no warning; an empty intersection is the contradiction row above |
| shape-level impossibility: `field` is not a `banking.state` field of the matched board; a `valueset` member the field cannot hold (wider than the field, or a bank no window the field maps realizes for this image); `decode` does not evaluate | the ONLY refusal: WARNING bookmark, hint NOT applied |

**Writer check.** Once per analysis run `LiveBankSets` finds every DIRECT (absolute or zero-page,
non-indexed, non-indirect) store to `request.cell` or `applied` anywhere in the program -- the fixed
bank AND every overlay -- and recovers the stored value as `StoredValueScanner` does for
`shadow_commits`. Indirect stores (`STA (zp),Y`) cannot be located and are invisible. The log carries
one line per hint: field, valueset, writers checked / stated-not-checked / contradicting, and
applied or refused. Warnings are in the hint's own bookmark category and participate in the same
retraction sweep as the other hint categories (a finding an earlier round raised and this round does
not is removed).

**Candidate values, and emission (the intended behaviour; it lands with this key).** The set is a
side channel, not a value-set lattice in `BankState`. At a reference into a window the field maps,
the analyzer asks `LiveBankSets.Plan.candidates(field, knownMask, bits)` (known bits in the
field's own coordinates): the members of `valueset` agreeing with the known bits, in descriptor
order, or null when no applied hint names the field. EMISSION then follows the Stage A (`grm-5tl.20.1`)
classes: a target whose code is byte-identical in every candidate bank gets one reference into a
representative overlay plus a note naming the banks; differing targets get a reference into EACH
candidate's overlay; a candidate where the target is not plausible code is pruned and recorded in
the note. Mechanically (`LiveBankExpansion`): the states live at a reference site are replaced, for
reference placement only, by one fully-known state per candidate, so `retargetReferences` places one
overlay reference per bank (primacy to the lowest surviving bank; the base reference is kept iff the
home bank is a candidate). It applies only to an instruction that is NOT itself resident in a window
the field selects, and only to a reference that reaches such a window (a write to a mechanism window
is a latch poke and reaches nothing). A flow reference whose target does not decode as plausible
code in a candidate bank (`InlineJumpTableDispatch.decodesAsCode`, bytes only) is pruned, unless the
BoardBankAnalyzer option "Prune implausible live-bank candidates" (default on) is off; data
references are never pruned. One site comment (`live bank set (game descriptor ...)`, through the
bank-comment provenance record, so it is retracted when it stops applying) names the set, the banks
referenced and the banks pruned; it defers to a bank or gap comment already at the site.

Shape validation (non-empty list; `field` a non-blank string, unique across entries; `valueset` a
non-empty list of distinct non-negative integers; `request.cell` and `applied` 16-bit; `decode` a
string that parses with `value` as its only free term; `idle` a list of integers; `provenance`
present; no other keys at either level) is `GameCompiler`'s; `ExportGameDescriptor.java` carries
the key verbatim. With the key absent nothing changes. First user: `machines/games/metroid.yaml`
(`metroid_u`; request `$24` decoding `value - 1`, applied `$23`, valueset 0-5; bank 6 is transient
only and deliberately not in the set).

### `cell_values` (bead `grm-9nxj.41.6`)

A top-level, processor-independent claim that a RAM byte only ever holds values from a set,
program-wide. Keyed per CELL (owner ruling 2026-12-06), so any analyzer that loads the cell can
use it; the per-SITE form ("at PC = A, location B is in S") is a separate, deferred idea
(`grm-hb6.32`).

```yaml
cell_values:
  - cell: 0x00009f          # where a direct load's memory reference lands (default space)
    values: [0, 1, 2, 3, 0x81, 0x83]
    provenance: "hand census of every writer of $9f ..."
```

Validation (`GameCompiler`): a non-empty list; `cell` an integer `0..0xFFFFFF`, unique across
entries; `values` a non-empty list of integers `0..255` (byte cells only), emitted sorted and
de-duplicated; `provenance` a non-blank string; no other keys. Both `NesRomLoader` and
`SnesRomLoader` publish it as the `Retro Machines.Cell Values` program-info property
(`DescriptorHints.publishCellValues` / `parseCellValues`; provenance rides along for the exporter only).

It is a claim, not a checked fact: nothing cross-checks it against the cell's writers (per-game
hints win over autodetection). Today's consumer is `IndexLoopRange`'s nonzero-init proof (the
lo-only re-anchor of `IndexedDataRangeAnalyzer`): a byte load from a hinted cell starts the
forward value-set evaluation at the hinted set instead of every value. First user:
`machines/games/w_fzero.yaml` (F-Zero, `$9f` in `{0,1,2,3,$81,$83}`: the second loop at
`00853b` runs with `X = $9f & $7f` in `{1,3}`, so its table reference moves to `$855e`, i.e.
`table-1`). `ExportGameDescriptor.java` carries the key verbatim, provenance included (`grm-hb6.34`).

### `pointer_tables` (bead `grm-hb6.29`)

A top-level, processor-independent claim that a run of words, in the program's byte order, holds CODE
entry points (a dispatch table the analysis cannot resolve itself). First user:
`machines/games/kicarus.yaml` (bank-4 bit-handler tables reached via `JMP ($00eb)`).

```yaml
pointer_tables:
  - start: 0xA1B0          # first word, an offset in the block's space (or the base space)
    block: W8000_B4        # optional; omitted = base space
    count: 48              # words in the run, >= 1
    stride: 2              # optional, default = width, must be >= width (5 = word in a record)
    width: 2               # must be 2 for now
    kind: code             # must be code for now
    provenance: "owner hand RE ..."
```

Validation (`GameCompiler`): non-empty list; `start` `0..0xFFFFFF`; `block` the same grammar check
as `symbols`; `count` `1..65535`; `stride` `width..255`; `width` and `kind` other than `2`/`code`
are rejected with a message naming `grm-hb6.28` (the intended future shape is one hint with
`kind: code|data` and `width: 2|3`); `provenance` non-blank; no other keys; unique `(block, start)`.
Published by both ROM loaders as the `Retro Machines.Pointer Tables` program-info property
(`DescriptorHints.publishPointerTables`; provenance rides along for the exporter only).

Consumer: `PointerTableAnalyzer` (priority just after `DISASSEMBLY`, re-applies on re-analysis; words or word arrays another analyzer already laid over an element are accepted).
Per element it lays a `word`, adds a DATA reference to the target (resolved in the entry's block
when the target is in that block's range, else the base space), disassembles the target and
creates a function there unless one exists. The hint wins over existing instructions on the table
bytes (cleared, logged). An unresolvable block or unmapped target is logged once and skipped.
A stated target also ends any other jump table that would run over it (`JumpTableBoundAnalyzer`, `grm-n646`),
under a banked window too, because the hint names the target's space.
The stated `count` is also the length of the switch that reads the table: Ghidra often reads such a table to
its limit of 128 entries, and the rest is garbage (`grm-oua7`).
`ExportGameDescriptor.java` carries the key verbatim, provenance included (`grm-hb6.34`).

### `interpreters` (bead `grm-m36q.1`)

A top-level, processor-independent hint that names the opcodes of an embedded bytecode interpreter: a
script language, a virtual machine, a music driver. The analysis finds the interpreter, its opcodes and
most lengths itself (`BytecodeInterpreterAnalyzer`), so this key holds only what it cannot know, names,
and the lengths it cannot prove. First user: `machines/games/megaman2.yaml`, the music driver.

```yaml
interpreters:
  - table: 0x87C3          # first byte of the dispatch table (the low bytes, if it is split)
    block: W8000_B12       # optional; omitted = base space
    name: music            # optional
    opcodes:               # optional; list only what you want to state
      - opcode: 4          # 0..255; the slot number when the comment says "slots"
        name: repeat       # optional
        length: 4          # optional, 1..255, the opcode byte included; wins over the analysis
        operands:          # optional; a word is named at its first byte
          - { offset: 1, name: count }
          - { offset: 2, name: target }
      - { opcode: 0x20, last: 0x2F, name: tie }   # last: the same for a range
    other: note            # optional; a byte that does not go through the table
    streams:               # optional; where streams start
      - table: 0x8A50      # words that each lead to a stream, or with fields: to a record
        count: 24
        name: song
        fields:            # stream addresses in the record, by offset; 0 stands for none
          - { offset: 1, name: sq1 }
          - { offset: 3, name: sq2 }
      - start: 0xB000      # one stream
        name: title
    voice:                 # optional; the state of one voice, or of one object that runs a script
      start: 0x0500        # optional; the first voice's block
      size: 0x1F           # optional, 1..256; the size of a block
      count: 4             # optional, 1..256; how many voices
      fields:              # optional; offset in the block, or for arrays the first voice's address
        - { offset: 0x05, name: repeat_count }
        - { offset: 0x07, name: pitch_table, size: 2 }   # size: 1 or 2 bytes
    provenance: "owner hand RE ..."
```

The interpreter is identified by its table and not by the jump, because one jump can serve several
tables (Mega Man 2 dispatches music and sound effects through the same routine). An opcode is identified
by number, not by handler, because handlers are shared.

Validation (`InterpreterHintCompiler`): non-empty lists; the ranges above; an operand offset inside the
stated length; no other keys; unique `(block, table)`, opcode and offset; an opcode must state something;
`provenance` non-blank; `home` names, each once. Published by both ROM loaders as the `Retro Machines.Interpreters` program-info
property; `ExportGameDescriptor.java` carries it verbatim.

**Streams** (bead `grm-m36q.3`). Each command of a stream becomes one structure under `/Bytecode/<name>/`,
named after its opcode, with an end-of-line comment that gives the operands and references on the
addresses among them. A stream that follows the call of the interpreter (`JSR $E4D1` in Romance of the
Three Kingdoms II) is found without being stated; `streams:` is for the others. `block:` on an item
defaults to that of the interpreter's table. Labels are `<interpreter>_<name>_<index>_<field>`. A stream
is followed up to a command whose length is not proven, or to bytes that are already code or data; a
comment at that place says why. State the length of an opcode to get past it. A switch, whose table of
addresses is part of the command, needs no statement (bead `grm-m36q.9`): the handler is run with one value
after the other to see which address each takes. That works when the value is one or two adjacent bytes of
memory and the handler checks it against a limit.

**State** (bead `grm-m36q.5`). The memory that a music driver keeps for each voice becomes a data type under
`/Bytecode state`. No statement is needed for that; `voice:` gives names, and what the analysis does not find.
There are two layouts. When a pointer leads to the voice's block, there is one structure, `<interpreter>_voice`,
with an array of it over the blocks and its type on the pointer, so the decompiler shows
`music_voice_ptr->tempo`. When a register holds the voice, each field is an array, and so are the types. A field
that an opcode sets to one operand gets that operand's name, if no other field would; `field_0e` means that
nothing is known but its place, and its comment says which opcodes and routines use it. Memory that already has
a data type, and a structure you have edited, stay as they are.

**What an interpreter is for** (bead `grm-m36q.24`). The comment at the dispatch says it with the reason, when the
hardware tells it: "for sound: writes `$4000`, `$4001`", "for picture: writes `PPUADDR`", or "for general script:
has a stack and calls native code". The registers are those that the handlers write, the code after the fetch,
and what these call, two calls deep. So far this covers the NES and the SPC700, where every interpreter is a
sound driver. Without evidence nothing is said. A name you state is shown beside it. Where you state no name, the
labels of streams and the types of the state begin with `sound_`, `picture_` or `script_`, or with `bytecode_` when
the purpose is not known.

**Registers of a virtual machine** (bead `grm-m36q.25`). When many different operations work on one cell with the
same other cell, the texts call them `acc` and `rhs`. A frame pointer makes `local_2` of the word 2 bytes below it
and `param1` of the first parameter above it. The cells get the labels `<name>_acc`, `_rhs`, `_frame` and `_stack`; a
label of yours is used instead. In the document, opcodes in a row that differ in one number are one line, and a
stream that other streams call is a routine with its parameters, callers and calls (bead `grm-m36q.26`).

**Documentation** (bead `grm-m36q.2`). `DocumentInterpreter.java` writes all of this as Markdown: how the stream
is read, a table of the opcodes with their use counts, the state, the streams (a row for each song when a
stated table has fields), the native routines, and by themselves the opcodes that the table cannot explain in
full. Names stated here appear in it, so run it again after adding some. When the analysis does not
report an interpreter, give the script an address in the routine that jumps to the handlers.

**For other programs** (bead `grm-m36q.33`). `ExportMusicDriver.java <file.json>` writes the same facts as JSON, for
programs that extract music: what each opcode does as formulas, the fades and slides, which bytes are notes, the
SPC700's timers with their periods, the state, and every command of the streams. The format is `music-driver/v1`, in
[music-driver-v1.schema.json](music-driver-v1.schema.json); `tools/recon/check-driver-profile.py` checks a file
against it. It says what the code does and not what that means to a musician, and lists what is not worked out under
`gaps`. A snapshot of the sound processor (`.spc`) also tells what the timers were set to.

**Native routines** (bead `grm-m36q.6`). A routine that a stream calls becomes a function, and a stream that
starts there is followed in turn. That needs the routine's bank: it is certain in the stream's own bank, in
the interpreter's, and in a window that never changes. State the last kind with `banking.fixed_after_init`
and `initial_state`, using the bank number as the cartridge decodes it (Romance of the Three Kingdoms II
writes 126 for bank 30 of 32: state 30). In any other bank the address is shown in the comment only.
When other code borrows a window and puts the bank back before the interpreter goes on, such as a sound driver in
an interrupt, the window is not fixed, but it is for the bytecode: name its field in `home: [bank_5116]` of the
interpreter's item (bead `grm-m36q.29`). First user: `machines/games/lempereur.yaml`.

**Calls into other banks** (bead `grm-m36q.11`). A native routine may switch a bank and jump into it, with
the bank taken from what earlier commands pushed. No statement is needed: the interpreter is run on those
commands and the call, several times with different values in the memory nobody has set, and the target
counts when the runs agree. Each way to the call is run by itself, so two branches that push different
banks give two targets. The comment then says "switches a bank and calls `W8000_B17::8000`", and the
routine there becomes a function. A bank that comes from a variable is left alone, and so is every call on
a board whose registers do not take a whole bank number in one write (MMC1, MMC3).

**The bank of the other window** (bead `grm-m36q.12`). While a stream runs, its own bank is mapped. What is in the
other windows is up to its callers, so the banks are carried along the streams, from the far calls and the
native calls that switch a bank to the routines they lead to. A call into another window is resolved when all
callers bring the same bank: "native call, in the bank its callers have there". It says "its known callers" when
others exist whose banks are not known; the routine must then also be one that calls the interpreter. A stream
that runs or jumps into another window is followed there on the same terms, but only with every caller known.
Assumed: a native call comes back with the banks as they were, unless running it shows a switch.
In Koei's NES games (bead `grm-m36q.30`) the calls of one bank nearly always reach one and the same bank in
the other window, or its strings are all in one. Where the callers do not decide, that bank is taken:
"native call, in the bank other calls from here show".

**What an opcode does** (bead `grm-m36q.4`). No statement is needed: each handler is run a few hundred times
on made-up memory, and the simplest formula that is right in every run is written above the handler and, with
the operands filled in, beside each command. Then every value of the bytes the handler reads (up to 8 operands and 8 cells) is tried, so a
special value is not missed. Repeats and calls are found by playing small scripts and counting the passes.

| Text | Meaning |
|---|---|
| `$10`, `0x10` | what the cell at 10 holds; the number 10. A label of yours at the cell is used instead |
| `arg1`, `arg1_2`, `signed arg1` | the operand byte at offset 1; the word at 1 and 2; the byte with its sign |
| `low($0c)` | the low byte of a cell that holds a word |
| `byte[$ec + 5]`, `word[...]` | memory at that address |
| `bits 5-7 of $00 = bits 0-2 of arg1` | those bits change, and the others stay; also `set bit 7 of $00`, `clear ...`, `flip ...` |
| `$10 = 0 if arg1 == 0` | when the condition does not hold, nothing changes |
| `the new value of $10` | what the same opcode puts in `$10` |
| `X` | the voice or object the interpreter works on, when it keeps several by the X register |
| `here` | the address of the command |
| `<s`, `/s`, `>>s` | the signed operation |
| `repeat from arg2_3, arg1 + 1 times (for ever when arg1 is 0), cannot be nested` | counted by playing it, the zero and the nesting too |

An opcode without a name in the descriptor gets one from what it does and its number, such as `add_8f` or
`repeat_04`; `op_xx` means that no single word fits or that something is missing. "Not worked out:" above a
handler says what is missing, and then nothing is claimed beside the commands but repeats, calls and switches.
"Runs too long to tell when `$0d` is 0a-80" means that these values were not seen to come to an end.

A stated length that differs from a proven one is applied and logged as a warning. In the comments,
"4 bytes" is proven or stated, "probably 2 bytes" means every path that was followed agrees but some
were not followed, "reads 3 bytes" means the opcode never goes on to the byte after it (a goto), and
"stays" means the pointer does not move.

### Annotation layer and export (bead `grm-hb6.5`)

A game descriptor may carry `symbols:` -- the machine-descriptor set shape (`set`, `default`,
`inline:` entries of `addr`/`name`/`kind`/`comment`) with two game-tier differences: each set
**requires `provenance:`**, and `block:` (set default, entry override) names the memory block
of the imported program whose address space the entry lives in (`PRG_LO_B1`, `W8000_M3_B1`;
omitted = the base space). `kind` is `label` or `entry`; `source:` is rejected (reserved for
the harvester, `grm-hb6.6`). An unresolvable block ignores that entry and logs. A `block:` name
(here and in `banking.switch_sites`) is grammar-checked at compile time (`grm-hb6.18`): it must
not be blank or contain whitespace/control characters, and each `_`-segment after the first must not look
like a botched overlay suffix -- `B`/`M` plus a digit and then a non-digit (`W8000_B3x`,
`W8000_M0B5`) or a number with a leading zero (`W8000_B05`), none of which the loader produces.
Whether the block exists is still only checked at apply time. The sets are
applied by `DescriptorAnnotationAnalyzer` (so also on re-analysis) as `IMPORTED` symbols plus
an EOL comment, never overwriting a `USER_DEFINED` label.

`ghidra_scripts/ExportGameDescriptor.java` writes exactly this shape from the open program:
identity (from the `Game Identity` property), `banking.initial_state` copied
from the descriptor in force, and one `user-annotations` set holding the program's
`USER_DEFINED` global-namespace labels and the EOL comments at those addresses (text the
extension's own analyzers/loaders wrote is removed by exact recorded provenance --
`Retro Machines.Bank Comment` and `Retro Machines.Analyzer Comment <TYPE>` user properties --
not by text prefix; a program analyzed before that existed falls back to a prefix list and
the script says so). The file is
valid unedited as an overlay and as a `machines/games/*.yaml` PR. Every other user comment goes
into one `comments:` set (below). Not carried, and reported by the script: comments in an
overlay address with no containing block, namespaced labels.
Hinted bank-switch sites (`banking.switch_sites`) are carried verbatim from the recorded
property; sites the analysis recovered itself are not exported.

#### `comments:` (bead `grm-hb6.18`, owner ruling 2026-10-18)

A top-level list, sibling of `symbols:`, in the same set shape, for the comments a symbol entry
cannot carry -- non-EOL comments, and comments at unlabelled addresses. (A labelled address may
still put an EOL comment on its `symbols:` entry as the shorthand.)

```yaml
comments:
  - set: smb3-comments        # unique among comments sets (may equal a symbols set name)
    default: on               # on|off (or true|false): the set's initial state
    provenance: "..."         # required
    block: PRG_LO_B1          # optional set-level default (same grammar as symbols)
    inline:                   # required, non-empty
      - { addr: 0xC010, pre: "...", eol: "..." }
      - { addr: 0x8020, block: W8000_M0_B5, plate: "...", post: "...", repeatable: "..." }
```

An entry has `addr`, optional `block`, and one or more of `eol`/`pre`/`plate`/`post`/
`repeatable` (text, non-blank). An entry with none, an unknown key, or a duplicate (block, addr)
within a set is a compile error. Applied by `DescriptorAnnotationAnalyzer` through the same
append-only guard as symbol comments (text as its own idempotence marker: never clobbers a user
comment, a second apply writes nothing); an unresolvable block/address logs once and ignores
the entry. The per-set toggle is the `symbols:` mechanism (recorded loader choice, else
`default:`), keyed `comments:<set>` in the `Retro Machines.Symbol Sets` property so a comments
set and a symbols set of the same name do not collide. Descriptor-applied comments are not
recorded as analyzer-written, so they re-export (a correct round trip); machine-descriptor
(loader) symbol comments ARE recorded, and are never exported.

The exporter writes one set, `<id>-comments` (`default: on`, the symbols set's provenance),
entries sorted by (block, addr), only when there is something to carry (no empty key).

```bash
-postScript ExportGameDescriptor.java out:/path/game.yaml [id:x] [title:A_Title] [note:text] [overwrite:true]
```

### Overlay: your own game descriptors (bead `grm-hb6.2`)

The same YAML, dropped into `<Ghidra user settings>/retro-machines/games/*.yaml`, is read at
import with no rebuild (the directory is created on first import; Ghidra migrates it from the
previous version's settings dir on an upgrade). Rules:

- **Overlay wins over curated** for the same identity key, and the shadowing is **logged on
  every import** (both paths, both `game.id`s) -- a stale overlay file silently shadowing a
  corrected curated one would be indistinguishable from "the fix did not ship".
- **Scanned fresh on every import**, never cached: a file dropped in mid-session is seen by
  the next import. Hint changes still need a re-import (see above).
- **Same validator as the build** (`GameCompiler`); a malformed file is logged by path and
  skipped, costing only itself. An overlay file that is itself ambiguous (two overlay files
  claiming one `prg_sha256`) refuses both rather than falling through to a curated file.
- **`include:` is rejected** in overlay files, with a per-file error: composition is a
  build-time convenience for `machines/games/`, and an overlay file must be self-contained to
  be shareable.

## Scaling preview (what will force schema revisions)

- **NES**: the PRG side landed in schema 2 (computed windows, physical spaces,
  layouts, mechanisms list — validated by the UxROM/MMC3 sketches). Still open: the
  CHR/PPU address space is a *second* bus — additional `physical` spaces with their own
  windows (vision doc §5.4), deliberately deferred until code-RE milestones land. The
  board/mapper registry (many parameterizations sharing strategies) is grm-9ux.
- **SNES**: mirroring at scale (LoROM mirrors across dozens of banks) — `repeat_to` may
  need a stride/pattern form. 65816 already has banked addressing in the language.
- **PS1**: no banking, but KSEG mirrors and a BIOS slot; mostly exercises `rom_images` +
  `symbols`.

## Resolved decisions (2026-07-03 review)

1. **Structs: YAML canonical, `.gdt` generated at build time — from the start.** A build
   task (Gradle, Ghidra jars on classpath, `FileDataTypeManager.createFileArchive()`)
   emits the archive from YAML; the loader *only ever consumes `.gdt`* via the standard
   archive API — no YAML parsing in the runtime extension. Rules: the `.gdt` is a build
   artifact (never committed, never hand-edited; CI always regenerates — a release with a
   stale archive is a silent bug). Bonus deliverable: the archive is usable in stock
   Ghidra without the extension — the first published C64 hardware-struct `.gdt`.
   KickAssembler built-ins remain the offset cross-check.
2. **Symbols: YAML canonical + VICE `.sym` importer.** YAML carries what `.sym` can't
   (provenance/license, `kind: entry|vector`, comments — needed for empty-ROM-slot entry
   stubs). The importer accepts community label files and users' own assembler output
   (cc65 `-Ln`, KickAssembler `--vicesymbols`).
3. **Descriptor ↔ language context is optional.** When `banking.context_register` names
   a register exposed by the selected language, the analyzer stamps fully-known states
   into it. Descriptors may omit the property, which silently disables only that
   context-stamping channel; descriptor-driven bank analysis still runs. If the property
   is present but names a register the language doesn't expose, that's treated as a
   likely typo and the analyzer logs a warning instead of skipping silently.

## Validation (emulator oracle)

- Bank state table cross-checked against VICE: monitor `bank` command names and the
  `$01` semantics in VICE source (`c64mem.c` / `c64pla.c`).
- IO struct offsets cross-checked against KickAssembler built-ins and mist64/c64ref
  `src/c64io/`.
- Future automated check: run a test PRG in VICE, dump memory/bank state at breakpoints,
  compare against what the static model predicts (`gib.1.3` acceptance material).
