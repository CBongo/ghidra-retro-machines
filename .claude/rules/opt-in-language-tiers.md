---
paths:
  - "data/languages/**"
  - "src/test/java/**"
---

# Opt-in language tiers: SPC700, W65816, 6502 and 65C02 vectors, SPC700 .dis corpus

<!-- Moved verbatim from CLAUDE.md (grm-yaat). Loaded only when a file matching the paths above is read. -->

**The exhaustive SPC700 vector tier (`spc700-vectors` chunk) has the same standing as the
real-ROM tier**: opt-in, needs user-supplied data (`GRM_SPC700_VECTORS`, a full clone of
`https://github.com/SingleStepTests/spc700`), refuses loudly (fails, not skips) when unset, and
is excluded from `all` because this repo cannot ship the clone — but it is routine local
verification, not a ceremonial final check, whenever that env var is configured. It runs the full
upstream suite (1000 cases/opcode, 256,000 total, ~15s measured) against
`spc700-vector-baseline-exhaustive.txt`, a separate baseline from the `unit` chunk's 32-case/opcode
sample (`spc700-vector-baseline.txt`) — the sample is fast enough for every run but narrow enough
to miss edge cases (e.g. a page-boundary condition occurring in only 11 of 1000 upstream cases for
one opcode) that the full suite catches. Reach for `bash tools/banktest/build-and-test.sh check
spc700-vectors` after any change touching `data/languages/spc700*.sinc`, not only before closing
out work on it. See `docs/testing.md`'s p-code semantic vector harness section for the two test
classes' baseline-regeneration switches.

**The W65816 vector tier (`w65816-vectors` chunk) is the same shape, for the SNES CPU language**
(`w65816.slaspec` + `658xx*.sinc`): needs `GRM_W65816_VECTORS`, a full clone of
`https://github.com/SingleStepTests/65816` (~3 GB), refuses loudly when unset, is excluded from
`all`, and is a hard gate. It runs 10,000 cases per opcode in both native and emulation mode
(5,120,000 total, 4m47s measured) against `w65816-vector-baseline-exhaustive.txt`; the `unit` chunk
samples only 8 cases per opcode and mode. **Run it after any change to `data/languages/w65816*` or
`658xx*.sinc`**, alongside the real-ROM sets `check changed` selects. The baseline has no FAIL rows,
so a new FAIL row or a changed ratio is a regression to explain. Cases left out of a row's ratio are
counted in the open in tokens such as `(N bank-wrap)`; `docs/testing.md` explains each one.

**The NMOS 6502 vector tier (`6502-vectors` chunk) is the same shape, for the bundled
`6502:LE:16:undoc` language** (`6502core.sinc` + `6510_illegal.sinc`, i.e. the core every
C64/C128 language here shares): needs `GRM_6502_VECTORS`, a clone of
`https://github.com/SingleStepTests/65x02` (~5.8 GB; only its `6502/v1/` directory is read),
refuses loudly when unset, excluded from `all`, 2,560,000 cases in ~1m10s measured. **Run it after
any change to `data/languages/6502core.sinc`, `6510_illegal.sinc` or `6510port.sinc`** — it is
what validated decimal mode (grm-hzv8) and what found the inherited SBC-carry and zero-page
pointer-wrap bugs on its first run. Since bead `grm-m9nu` its baseline has no FAIL rows. The
behaviour deliberately left unmodelled is excluded per case and counted in the open as
`(N unmodelled)`: the `S` page-1 wrap, a `JSR` that overwrites its own operand, and `SH*`/`TAS`
page crossings. A new FAIL row, a changed ratio, or a changed unmodelled count is a regression
to explain. Since grm-yvmw the NES boards load as `6502:LE:16:2a03`
(same `6502core.sinc`, `NO_DECIMAL` defined) and VIC-20/PET as `6502:LE:16:nmos`, so this tier's
findings about the shared core reach them; the vectors themselves still run only the `undoc` language.

**The 65C02 vector tier (`65c02-vectors` chunk, bead `grm-1.10.2`) is the same shape, for the
bundled `6502:LE:16:65c02` language** (`6502core.sinc` with `CMOS` defined + `65c02.sinc`; the
Apple IIc / enhanced IIe part). It reads the `synertek65c02/v1/` set of the SAME `GRM_6502_VECTORS`
clone (the Synertek set is the 65C02 with no Rockwell RMB/SMB/BBR/BBS and no WDC WAI/STP, i.e. the
NCR/GTE opcode set), refuses loudly when unset, is excluded from `all`, and has its own baseline
`mos65c02-vector-baseline-exhaustive.txt`. **Run it after any change to `6502core.sinc` or
`65c02.sinc`, together with `6502-vectors`** (the CMOS switches live inside the shared core). The
78 opcodes deliberately left with no constructor are `N/A` rows, each with a reason, and the
harness proves each is undecoded; the same stack-wrap and `JSR` exemptions as the NMOS tier are
counted as `(N unmodelled)`. A new FAIL row or changed ratio is a regression to explain.

**The TMS9900 vector tier (`tms9900-vectors` chunk, bead `grm-1.12.3`)** needs a set made on this machine with MAME by
`tools/vectors/ti9900-vectors.py` (about 15 s; default place `build/tms9900-vectors`, else `GRM_TMS9900_VECTORS`). It refuses
loudly without one and is not in `all`. **Run it after any change to `data/languages/tms9900*`.** No row may be FAIL.

**The SPC700 disassembly-text corpus differential (`spc700-dis-corpus` chunk) is a REPORTING
tier, not a gate**, and the tier with the weakest claim on you. It needs
`GRM_SPC700_DIS_CORPUS` (the project owner's game-music-extraction `snes/` directory) and
Assume-*skips* when unset rather than refusing loudly, because unlike the other two it asserts
almost nothing. It compares our disassembly text against ten hand-annotated listings of real
shipped drivers and writes per-row TSVs to `build/spc700-dis-corpus/` for triage.

**Those listings are NOT an oracle — a disagreement is a question, not a verdict, and which side
is wrong is open every time.** Never "fix" the language to match a `.dis` file, and never add
golden-file assertions over them. Reach for it after a change to `data/languages/spc700*.sinc`
that could move decode text (mnemonic, operand form, length), which the vector tiers do not
cover at all. 31,404 instructions, 254/256 opcodes, 55 residual rows, none of them ours (bead
`grm-uy9s`) — and the residue is concentrated entirely in the two earliest listings, which an
earlier version of that disassembler got wrong. See docs/testing.md for the breakdown.
