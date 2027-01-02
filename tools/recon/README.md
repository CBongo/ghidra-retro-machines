# tools/recon -- ROM recon scripts (kept, not throwaway)

Hand-reverse-engineering aids for pinned NES ROMs and the wider ROM corpus. They are
**recon**: byte-level and linear-decode heuristics that produce leads for a human or a pyghidra-mcp
walk, never classifications to bless. Every script's docstring lists its false-negative limits
(no NMI-vs-main-loop placement, no indirect jumps, helper entries guessed by walking back to
RTS/JMP, byte-pattern writer counts include data coincidences).

All of them share one 6502 decode table: `tools/banktest/py/dis6502.py`, via `rom6502.py` here.
Run with `python -I tools/recon/<script>.py` from the repo root. ROM paths come from arguments, or
`--find <row-id>` (a pinned manifest row, resolved from `$GRM_ROM_DIR` by `tools/banktest/py/romlib.py`, like `dis6502.py --find`).
For a plain disassembly use `tools/banktest/py/dis6502.py`.

| Tool | Bead | What it does |
|---|---|---|
| `interpscan.py` | grm-ljnv | Finds embedded bytecode interpreters: follows each byte read through a pointer until it selects a jump, then runs the handlers to classify them (goto, native call, save/load of the stream pointer, resume after an inline stream). About 9 in 10 hits are real; tables in a bank switched in from fixed code show no handlers. |
| `koei_vm.py` | grm-m36q.27 | Finds Koei's bytecode interpreter in NES images and compares every opcode handler with the one in Romance of the Three Kingdoms II, which `data/languages/koeivm.slaspec` was written from |
| `check-driver-profile.py` | grm-m36q.33 | Checks the JSON of `ExportMusicDriver.java` against `docs/music-driver-v1.schema.json`, without any package; exits 1 when a file does not fit. |
| `interp-vs-yaml.py` | grm-m36q.7 | Compares what `BytecodeInterpreterAnalyzer` says about each opcode (`INTERP-DOES` lines) with known names from a YAML list, such as `akao/ff3.yaml`; exits 1 when one contradicts its name. |
| `reqscan.py` | grm-5tl.20.2 | Corpus scan (`.nes` dirs or `--rom-dir`): finds mapper-register store helpers in the fixed bank, their call-site argument kinds and the writers of the RAM cells they read. Writes a JSON (an output, do not commit). |
| `reqrank.py` | grm-5tl.20.2 | Rankings over that JSON: `adj`, `callargs`, `readclear`, `asrc` modes ("which titles request a bank in RAM and fulfil it later"). |
| `cellxref.py` | grm-5tl.20.1, .20.2 | `--grep CELL` readers+writers with context, `--writers CELL` writers only, `--summary CELL` writers grouped by the source of the stored value with the next call after each (the class A vs D test in `docs/bank-source-idioms.md`), `--calls ADDR` JSR sites, across every bank of one ROM. |
| `bankwarn_defuse.py` | grm-2a2a.10 | def-use classifier for "Bank state becomes unknown here" warnings from a golden dump: one `addr class detail` row each (imm / table / cell / transfer / pull / computed / unknown), a `cell` row censusing that cell's direct writers by value source. `--find ROW [--dump F] [--addr list] [--summary]`. NES only; recon, same limits as cellxref. |
| `bankdiff.py` | grm-5tl.20.1 | For fixed-bank calls into the switchable window: is the callee identical / different / not code in each bank (direct-flow closure); per-bank dispatch targets with `--detail`; `--reach` checks raw call patterns the linear sweep missed. Fixed-last-16K layouts. |
| `inlinejtscan.py` | grm-gipk.26 | Byte-shape scan for JSR-inline-jump-table dispatchers (double indirect load, low byte parked in a ZP cell / on the stack / in X), the three variants `InlineJumpTableDispatch` accepts. `<rom.nes>` or `--row <row-id>`. |
| `twolevelscan.py` | grm-gipk.23 | Byte-shape scan for the two-level zero-page pointer dispatch ending in `JMP (zp)` (cv3 bank 20). `--all-rows`, `--find <row-id>` or ROM paths. |
| `aslcarryscan.py` | grm-hf5h.19 | Byte-shape scan for `ASL A / TAX\|TAY / BCC\|BCS` where the carry picks one of two `LDA abs,X\|Y` tables (ff1 bank 14 `9059`). Prints both bases, their delta (`$100` = one 9-bit table) and whether each side reaches a dispatch. `--all-rows` or `--find <row-id>`. |
| `romscan.py` | grm-2a2a.8 | General byte-pattern scanner: hex bytes, `??`, `[a9\|b0-b7]`, `{name}` captures (reused name = same byte), `*N` gaps; over pinned rows (`--row`, `--set`), `--corpus` (every image in the dirs) or `--file`. Prints row, PRG offset, bank, CPU address, captures; `--dis N`, `--count`. NES first; SNES is raw offsets. Replaces per-bead scratch scanners. |
| `stubrunscan.py` | grm-m06g | Survey of runs of same-shape JMP/JSR stubs (JMP tables, JSR+RTS, wrapped calls; fixed stride, operand-masked) and, with `--farcall`, variable-length far-call stub regions (`LDA #bank; JSR sel` then a call into the switched window). Byte-level "unreached" estimate per run. `nes\|snes\|c64`, `--pinned`, `--file`. |
| `popretscan.py` | grm-ed6h | Survey of 6502 pop-return helpers (`PLA/PLA/RTS`, a routine that returns to its caller's caller, so a JSR to it does not fall through); hits classed `pure`/`cond`/`uses`. |
| `offset_label_classify.py` | grm-hf5h.11 | Classifies switch sites that still print byte-offset labels by where the index comes from (stride, back-chain evidence). Inputs: a `SwitchLabelCensus` log dir and `IndexBackChainProbe` output. |
| `param_return_census.py` | grm-etbh | Aggregates `ParamReturnCensusProbe` `.prc` files into a per-platform table of callee, caller and confirmed parameter/return evidence (`--md` for Markdown). |
| `snes/w65816_stack_wrap_census.py` | grm-9nxj.44 | Counts 65816 SingleStepTests vector cases whose native-mode stack access wraps at the 16-bit S boundary (default `$GRM_W65816_VECTORS/v1`). |
| `snes/spc_error_clusters.py` | grm-c9d.13 | Parses an SPC realrom dump's LIST/ERRORBM lines (`GRM_SPC_ERRORS=1`) into an Error-cluster table grouped by source kind. |
| `snes/SpcAnalysisProbe.java` | grm-c9d.13 | Ghidra postScript: pointer-data runs, memory blocks, run-start and computed-jump references for an SPC700 program. Copy into `tools/banktest` and drop the row's `build/realrom-cache` entry before running; see its header. |
| `snes/SpcSeedBisect.java` | grm-c9d.13 | Ghidra postScript: re-analyzes the recovered SPC700 upload once per enabled analyzer with that one off (plus a baseline) and prints which seed addresses (`GRM_SEEDS`) still decode and the Error/instruction counts, to tell which analyzer seeds a decoded run. Same setup as `SpcAnalysisProbe.java`; output to `GRM_PROBE_OUT`. |
| `rom6502.py` | both | Shared helpers (decode, chain-back, formatting; re-exports `parse_ines`/`cpu_of`/`find_rom` from `tools/banktest/py/romlib.py`); not a CLI. |

Worked example (Metroid, mapper 1):

```bash
python -I tools/recon/cellxref.py --find metroid_u --grep 24          # writers of the request cell $24
python -I tools/recon/bankdiff.py --find metroid_u --noreturn c27c,8024 --sumbanks 1-5
python -I tools/recon/reqscan.py scan.json --rom-dir --only Metroid   # then: reqrank.py asrc scan.json
```
