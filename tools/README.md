# tools/ index

**Look here before writing a script.** One line per tool; the detail lives in the tool's own
header or in the README named at the end of each group. Run Python as `python -I tools/<path>`
and shell scripts from git bash, both from the repo root. ROM locations come from the
environment (`GRM_ROM_DIR`, `GRM_SNES_ROM_DIR`, `GRM_C64_ROM_DIR`, `GRM_SPC_SNAP_DIR`), never
hardcoded.

## I want to know... -> use

| Question | Tool |
|---|---|
| What is at address X: owning function, comment, refs in and out, what flow disassembled it | `banktest/bankprobe/SiteStateProbe.java` (`GRM_SITES`); on a kept project, pyghidra-mcp (`ghidra-mcp/`) |
| Which instructions exist only because a descriptor symbol set is on (names taken for code; candidates for `kind: variable`) | `banktest/symbol-set-code.sh --loader NAME --sets A,B FILE...` (grm-7y4n) |
| Every symbol and namespace at a site | `banktest/probe/SymbolNamespaceProbe.java` |
| How did disassembly reach a site (was it only a phantom seed?) | `banktest/probe/ReachProbe.java` |
| Why did a bank switch not resolve: store never seen, call unresolved, or nobody consumes it | `banktest/bankprobe/BankReachProbe.java`, `HelperShapeProbe.java`, `BankConsumerProbe.java` |
| Does an NES ROM hold a bytecode interpreter (game script, virtual machine, music driver), and which opcodes call 6502 code | `recon/interpscan.py [-v] [<rom\|dir>... \| --row <row-id>...]`; no path scans all of `GRM_ROM_DIR` in under a minute (grm-ljnv) |
| Which NES images have the virtual machine of Koei's games, and do their opcode handlers match Romance of the Three Kingdoms II | `recon/koei_vm.py` (grm-m36q.27) |
| Does a music driver exported by `ExportMusicDriver.java` fit its JSON Schema | `recon/check-driver-profile.py FILE.json...` (grm-m36q.33) |
| Do the meanings the analysis gives an interpreter's opcodes agree with a list of their known names (a `game-music-extraction` YAML) | `recon/interp-vs-yaml.py LOG YAML --table <addr>` on a log made with `GRM_INTERP_TRACE=all` (grm-m36q.7) |
| Do the analyzer's Mega Man 2 music commands, and the pitch and duration of each note, still agree with the owner's decoder | `recon/mm2_stream_check.py <INTERP-CMD lines>` (grm-m36q.3, grm-m36q.13) |
| Does an NES ROM route far calls through an inline-argument thunk (`JSR thunk / .byte bank / .word target`), and how many stubs call it | `recon/inline_arg_thunk_scan.py <rom.nes> \| --find <row-id>` |
| Which banks does Blaster Master keep in `$D3` while it runs (a Mesen 2 script; also a pattern for logging writes to any cell) | `recon/blmaster_d3.lua` (grm-lrdv) |
| Which references land in a different bank than the locally proven one | `banktest/bankprobe/BankContextProbe.java` |
| Which computed jumps have no recovered table, and what are the targets | `banktest/probe/JumpTableProbe.java`, `DispatchTargetProbe.java` |
| Switch-label kinds and counts across a run; diff two decompiler builds | `banktest/census/SwitchLabelCensus.java`, then `banktest/py/slc-summary.py` |
| Did a decompiler change alter switch functions' printed C, and only by reordering? | `SwitchLabelCensus.java` with `GRM_SLC_CHASH=1 GRM_SLC_CDIR=<dir>` per build, then `banktest/py/slc-cdiff.py <dirA> <dirB> --normalize` |
| Which offset-label switch sites get their index from where | `recon/offset_label_classify.py` (with `banktest/bankprobe/IndexBackChainProbe.java`) |
| Parameter and return census (A/X/Y/carry/ZP in and out) | `banktest/census/ParamReturnCensusProbe.java`, then `recon/param_return_census.py` |
| Why an inferred signature came out as it did; 65816 return width against what callers read | `banktest/dump/ParamReturnEvidenceDump.java` |
| Which functions got an inferred signature, per row | `banktest/setup/ParamReturnCommitCount.java` |
| How an inferred signature changes one function's decompiled C (before/after) | `banktest/setup/ParamReturnDecompileDiff.java` |
| Diff a diagnostic probe's output between two runs (any `*Probe.java`/census, order-insensitive, per tag) | `banktest/py/probediff.py diff A B --script <Probe>` (dirs or files); across two builds in one go: `banktest/ab-test.sh --probe <Probe>.java` |
| Review a real-ROM golden diff: counts vs cap slide vs real change, one verdict | `banktest/py/dumpdiff.py <golden\|row-id> <new.dump>` (`--commit REV <row>` for a past bless) |
| Where did a gate's time go: per-program import/analysis/script, top analyzers | `banktest/py/headless-phase-times.py --since 'YYYY-MM-DD HH:MM:SS' --analyzers N` |
| Which of OUR methods is a slow row's CPU going to (JFR profile of one import) | `banktest/py/jfr-hot-frames.py <rec>.jfr --callers K` (recipe in its docstring) |
| Compare two builds, commits or toolchains on real ROMs | `banktest/ab-test.sh`; per-address diffs via `InstructionListDump`, `FunctionListDump`, `CallSiteListDump` |
| Which commit made a real-ROM row drift from its golden | `banktest/realrom-bisect.sh GOOD BAD <row> [SET]` (`git bisect run` in a throwaway worktree; `--probe REF` first, since the decompiler is not versioned with the repo) |
| Which analyzer created, changed or removed a code unit or function | `banktest/probe/CodeUnitWatchProbe.java`, `FunctionWatchProbe.java` (prescripts) |
| Does auto-analysis settle, or loop forever in the GUI (an analyzer re-queuing itself) | `banktest/probe/ReanalysisFixpointProbe.java` (postscript; replays the GUI's event-driven re-analysis) |
| Set a boolean or enum analyzer option for a report-only A/B (e.g. stock behaviour as the before side) | `banktest/setup/SetAnalyzerOption.java` (prescript) |
| What if this were code / a function / an entry, or this context bit were set, before analysis (an A/B without a throwaway prescript) | `banktest/setup/ApplyHints.java file:<hints>` (prescript; directives clear, context, disassemble, entry, function, label) |
| Where is a pinned row's ROM image; decode its bytes | `banktest/py/dis6502.py --find <row-id>`, or `dis6502.py <rom> <map> <start> <end>` |
| What file system and sector order is an Apple II disk image | `recon/apple2/apple2_images.py <dir>` |
| What is in a TI-99/4A image or a directory of them: cartridge header and program names, disk names, sizes, hashes (zip members too) | `recon/ti99/cartscan.py <dir\|file>... [--match RE] [--summary]` |
| Which files do TI-99/4A disks hold, which are programs, and get those out in TIFILES containers (grm-1.12.8) | `recon/ti99/diskfiles.py [--summary] [--extract DIR] <dir\|image>...` |
| Which constant file control blocks (PABs) do TI-99/4A programs hold, and which routines do DSRLNK, GPLLNK and XMLLNK run (grm-1.12.14) | `recon/ti99/pabs.py [--list] <dir\|image>...` |
| Which TI-99/4A GROMs copy machine code to RAM and start it with `XML >F0`-`>FF`, and from where (grm-1.12.29) | `recon/ti99/gromcode.py [--list] <dir\|image.g>...` |
| Where do paged TI-99/4A cartridges switch ROM pages, and is the code after the switch the same in both (grm-1.12.10) | `recon/ti99/pageswitch.py [-v] <dir> [title ...]` |
| Which instructions does a GROM hold, by a decoder that shares nothing with the SLEIGH module (grm-1.12.6) | `recon/ti99/gpl_walk.py [--list] <image.g> [BASE]` |
| Does our GPL language decode like the xdt99 tools; also writes the cases of `GplDecodeCasesTest` (grm-1.12.28) | `recon/ti99/gpl_cases.py --xdt99 DIR \| --write FILE` |
| What does a TMS9900 routine in a raw ROM image do, without an import | `recon/ti99/dis9900.py <image> BASE START END...` |
| How does C look when TMS9900 registers are RAM at WP, or a register file (prototype language, grm-1.12.1) | `recon/ti99/regmodel/run.sh WORKDIR [MODES]` |
| List a DOS 3.3 disk's catalog, or pull one file out (zip members too; names may hold control chars) | `recon/apple2/dos33_extract.py <img[.zip::member]> [NAME out.bin]` |
| Did a change move the code found in real Apple IIgs load files? (all on the owner's disks, one `.ild` each, about 8 min; diff two output folders) (grm-1.10.16) | `recon/apple2/omf-sweep.sh OUTDIR [--post SCRIPT]` |
| Are the Toolbox argument sizes in `apple2gs-calls.yaml` right? (stack balance of the real routines in a sweep's output) (grm-1.10.16) | `recon/apple2/toolbox_arg_check.py ILD_DIR [-v]` |
| Which Apple IIgs OMF load files (or other ProDOS file types) do ProDOS disk images hold, and get them out as `NAME#TTAAAA` (grm-1.10.14) | `recon/apple2/prodos_files.py [--types B3,B5] [--extract DIR]` |
| Which DOS 3.3 disks have a modified boot stage (RWTS), and which bytes did they patch (grm-1.10.45) | `recon/apple2/dos33_stage_diff.py [DIR ...]` |
| Does an Apple II binary run somewhere other than its header says (score load bases by JSR/JMP targets after an RTS); corpus-wide check of the loader's note | `recon/apple2/load_base_fit.py <bin> <base> \| --dsk <img> \| --corpus <dir...>` |
| Which JSR print routines take an inline zero-terminated PETSCII string, across a C64/PET corpus | `recon/inline_string_scan.py [--min-sites N] <dirs>` |
| Undo the per-sector word XOR on an EA Apple II disk (ACS); recover the key from C64 known plaintext | `recon/apple2/ea_apple_sector_xor.py decrypt\|keys` |
| Where does an EA Apple II disk's boot load each track (BOOT0 and the $A806 stage run in a 6502 interpreter with disk hooks), and where is the game entered | `recon/apple2/ea_boot_trace.py <img[.zip::member]> [--steps N] [--dump DIR]` |
| What does EA's C64 PirateSlayer boot (EA + LOADER, KERNAL load wrapping through zero page) do: where it takes over, drive-code M-W/M-E uploads, CIA-timer-keyed decryption, first custom serial stop (real KERNAL in the 6502 core, serial bus hooked) | `recon/c64/pirateslayer_trace.py <img.d64> [--dump DIR] [--dis A:L] [--timer-phase N] [--serve-sectors --loader-fix]` (grm-i5zg; `--serve-sectors` runs on past the first serial bit-bang using `recon/c64/ea_drive.py`, a model of the uploaded drive program) |
| Disassemble the uploaded 1541 drive code (`drive_*.bin` from `--dump`, joined at their addresses), a 64K RAM dump, or a PRG at its own load address | `recon/c64/dis_bin.py drive\|ram\|prg <dir\|ram.bin\|file.prg> START LEN` (grm-i5zg; `prg` grm-xmd8) |
| Decode the early EA loader's (EA2.PRG at $C000) threaded bytecode: key setup, entry adjustment; the XOR constants and op order are read from the loader, so any build decodes (Seven Cities of Gold permutes ops) | `recon/c64/ea_vm.py <loader.prg> START END` (grm-xmd8) |
| Survey how C64 programs on .d64 images talk to the drive: per command type (M-W, M-E, M-R, B-E, B-R, B-P, U1, U3-U8, &) the files and disks holding it forward and stored reversed; `--list TYPE:fwd\|rev` shows the hits | `recon/c64/drive_cmds.py [DIR ...] [--list TYPE[:fwd\|rev]]` (grm-5c93) |
| Recover an early EA disk's boot image from any EA2 loader build: print the build's parameters (VM constants, key step, self-patches, keys, stream start), checksum verdict and entry; optionally write the image. Reference model for `EaBootImage` | `recon/c64/ea_boot.py <img.d64> [out.prg]` (grm-xmd8) |
| Decode a 1541 .g64 (raw GCR): per-track sectors and checksum errors, dump one sector, convert to .d64 | `recon/c64/g64.py info\|sector\|d64\|raw <img.g64> ...` (grm-i5zg) |
| Read EA PirateSlayer/PirateBusters fast-loader chains statically from a .d64/.g64 (T/S links, load address XOR $EA), compare a stage with a RAM dump, list a stage's `JSR $0200` loader calls and the chains they ask for | `recon/c64/ea_chains.py chain\|stage\|calls <img> T/S ...` (grm-i5zg) |
| Where does the import's own boot run (`C64BootRun`) stop on each of many C64 disks: stages, drive deliveries, stop reason, registers, optional 64K RAM dumps for `dis_bin.py ram`; run it before and after changing the run and compare | `recon/c64/boot_survey.sh MAX_STEPS DUMPDIR\|- <img\|dir>...` (about 10 s for 350 disks; grm-5c93.11) |
| List a C64 .d64 directory with load addresses, pull a file, dump a sector, or find used sectors no file reaches (raw-sector loaders) | `recon/c64/d64.py dir\|file\|sector\|used <img.d64> ...` |
| Get past a C64 disk the import's boot run cannot finish (custom drive code, timer-keyed decryption): boot many disks in stock VICE, stop when the drive goes quiet, and write one importable `.vsf` each; tries NTSC, then PAL if that crashes | `recon/c64/vice_boot.py <img\|dir>... --out DIR [--keys 20] [--trace]` (needs `GRM_VICE`; grm-5c93.12) |
| Take VICE 3.10 (x64sc) snapshots unattended at chosen C64 PCs (autostart a .d64, warp, monitor `break`+`dump`; optional key poke for a crack intro), no change to the user's VICE config | `recon/c64/vice_snap.py [img.d64] --out DIR --at 0600=name [--at load:D012#20=name] [--keyat PC=KEY] [--vice-arg -cartcrt --vice-arg X.crt]` (needs `GRM_VICE` = x64sc.exe; headless via `-console`; image optional, watchpoints for non-BASIC carts; grm-hqa, grm-pecl) |
| Parse a VICE .vsf snapshot: module table, CPU regs + $00/$01 port, the 64K C64 RAM, any unit's drive RAM + type (1541..1581), cartridge type/EXROM/GAME/ROM, CIA/VIC registers | `recon/c64/vsf.py modules\|cpu\|ram\|drive\|drives\|cart\|chips <snap.vsf> [OUT.bin] [unit]` (grm-hqa, grm-pecl) |
| Drive a running vice-mcp emulator live (memory read/write, checkpoints, run-until, key input, snapshots) for a C64 question a scripted snapshot can't answer; OPT-IN research only, never a tier dependency | `recon/c64/vice_mcp.py start\|list\|schema TOOL\|call TOOL [JSON]\|snap NAME OUT.vsf` (needs `GRM_VICE_MCP` = its x64sc.exe; C64 CPU only, no drive CPU; grm-e9uf) |
| Does the MIDI file of the Atari M.U.L.E. title theme match the game's own music driver | `recon/atari8/mule_music_check.py <disk.atr> <theme.mid>` |
| Decode the Apple ACS song bytecode (speaker or Mockingboard) in playback order | `recon/apple2/acs_apple_song.py <img@base> [song ...]` |
| Where does each C64 ACS song land in an Apple memory grab, and how do the streams differ | `recon/apple2/acs_song_compare.py <m-dec.bin> <img@base>` |
| Map one Forth build's definitions (and a descriptor's names) onto another build of the same program | `recon/apple2/forth_xmap.py --src --dst --handlers` |
| Where does this byte pattern occur (wildcards, captures) across the ROM corpus | `recon/romscan.py` |
| Bytes, disassembly or a jump table at a golden/bead block name (`PRG_LO_B5:a734`, `W8000_M3_B31::8000`), no hand file-offset math | `banktest/py/dis6502.py <row-id> <block>:<addr> [-n N \| --bytes N \| --words N \| --jumptable N [--split HI] [--plus1]]`; `<row-id> --blocks` lists the row's windows (NES; mapping in `banktest/py/blockmap.py`, needs PyYAML) |
| Where are runs of same-shape stubs (JMP tables, far-call trampolines) and which members have no caller | `recon/stubrunscan.py nes --pinned [--farcall]` |
| Who reads or writes a RAM cell, who calls a routine | `recon/cellxref.py` |
| Where does each unresolved "Bank state becomes unknown here" warning's bank value come from (addr - class - detail table, def-use one level into the source cell) | `recon/bankwarn_defuse.py --find <row> [--dump F] [--summary]` (NES; reads the golden's `sample.warn` lines; grm-2a2a.10) |
| Which NES routines expand one RAM index byte through parallel ROM tables into bank-register shadows (smb3 `LDY $070a` / 94bb shape), table fixed vs switchable, constant stores to the index | `recon/bankset_index_scan.py [--all\|--file F]` (grm-mej.5) |
| Is a fixed-bank call target the same code in every switchable bank | `recon/bankdiff.py` |
| Where is each Error bookmark, and which instruction's flow caused it | `banktest/probe/ErrorBookmarkProbe.java` |
| Do decompiled Apple IIgs system calls show the arguments and results their functions declare? | `banktest/probe/SystemCallArgProbe.java` (also as `omf-sweep.sh OUTDIR --post`) |
| Which SPC700 code writes the P flag, and is it in a called routine | `GRM_SPC_PWRITERS=1` on `realrom-test.sh check snes-spc-analysis spc-snap` (`PWRITER` lines from `RealRomDumpSupport.spcPWriters`; the rows then differ from their goldens by those lines only; grm-c9d.11) |
| Run any program probe on the SPC700 code a SNES row uploads (it exists only inside the dump script) | `GRM_SPC_POSTSCRIPT=Probe.java[;Other.java]` on `realrom-test.sh check snes-spc-analysis`; `spc-snap` rows take the usual `REALROM_EXTRA_POSTSCRIPT` (grm-etbh.4) |
| Why is a function flagged no-return | `banktest/probe/NoReturnProbe.java`, `NoReturnEvidenceProbe.java`, `NoReturnFlagCensus.java` |
| Does the decompiler complete a function; what does it print | `banktest/probe/DecompileSiteProbe.java`, `DecompileDump.java` |
| Which functions change, or stop decompiling, between two builds | `banktest/dump/DecompileAllDump.java` with `GRM_DECOMPILE_ALL_DIR=<dir>` per build, then `diff -r` (also as `omf-sweep.sh OUTDIR --post`) |
| Which `decompile.exe` did Ghidra actually launch | `banktest/setup/WhichDecompiler.java` |
| Can routine A reach B through direct flow (static, on a kept project) | `ghidra-mcp/closure6502.py` |
| Why save-slot proofs abandon, counted by guard across a tier | `GRM_SLOT_TRACE=all` on a kept-logs `realrom-test.sh` run, then `recon/slottrace_summary.py <logs>` |
| Is a bistable golden flipping, and where | `banktest/probe/DeterminismProbe.java` |
| 65816 direct-page, data-bank, decimal-mode or width questions | `banktest/census/DpCensusProbe.java`, `DpLossProbe.java`, `DbrCensusProbe.java`, `DecimalCensusProbe.java`, `W65816WidthDump.java` |
| Which references and data items did a change add or lose, on any platform | `banktest/dump/ReferenceListDump.java`: every reference from an instruction and every defined data item, to `<id>.refl`; diff two builds. `omf-sweep.sh --post dump/ReferenceListDump.java` runs it on all IIgs files (grm-1.10.52) |
| How many 65816 data and flow references land in each memory block, and what did a reference-placement change (canonicalization, grm-9nxj.64) move | `banktest/census/SnesRefBlockCensus.java`: `SRBC data/flow <block> <n>` lines plus totals, Error bookmarks, instruction and function counts; diff two runs. Run on a `snes-analysis` row with `REALROM_EXTRA_POSTSCRIPT=SnesRefBlockCensus.java REALROM_WORK_DIR=<dir>`; the work dir must have no dot-leading path segment (not under `.claude/`), or headless refuses the project path |
| Why does a 65816 absolute-long operand have no data reference (missing block, misdecode, open bus) | `banktest/probe/LongRefMissProbe.java` |
| Where does the 65816 jump-table index-cap walk stop, and would a new IndexOp kind tighten any cap | `banktest/bankprobe/IndexCapProbe.java`, then `recon/snes/indexcap_probe_summary.py <logs>` |
| Why does analysis reach so little code on this title: where does decoded flow stop (cut calls, unresolved computed jumps, flows into undecodable blocks) | `banktest/probe/FlowEndProbe.java` (`snes-rom-sweep.sh --script FlowEndProbe.java --analysis --list <one-rom list>`) |
| What would finding some missing code entries buy: seed them, re-analyze, compare instruction counts, then show where flow stops next | `banktest/probe/SeedEntriesProbe.java` (`GRM_SEED_ENTRIES`, optional `GRM_SEED_CONTEXT`; same sweep; grm-9nxj.73) |
| What did analysis make of the 65816 RTS/RTL dispatches of a title: targets, tracked data bank, and which data banks its code has | `banktest/probe/DispatchSiteProbe.java` (`snes-rom-sweep.sh --analysis --script probe/DispatchSiteProbe.java --list <roms>`; `GRM_SITES` adds addresses; grm-gipk.15) |
| Which instructions are in no function, and which code leads to them (any platform) | `banktest/probe/OrphanCodeProbe.java` (as a postScript; grm-1.12.38); `banktest/py/ildiff.py orphans <logs>` groups them by kind of jump |
| Did a change move code from one function to another, and are the new functions real ones | `InstructionListDump.java` on both builds, then `banktest/py/ildiff.py diff A B [--moved] [--new]` (grm-2a2a) |
| What bank does the analyzer have at this instruction, or why did an analyzer give up here | a trace switch, no probe needed: `GRM_BANK_STATE_TRACE=<hex>,...` and the others in `docs/testing.md` "Trace switches" |
| What the SA-1 analyzers did on a cartridge: entries seeded, functions by SA-1 tag, references into I-RAM and low work RAM | `banktest/census/Sa1CensusProbe.java` (through `snes-rom-sweep.sh --analysis`; grm-9nxj.80) |
| Who calls an unresolved pointer jump (`JML [dp]` thunk) and how each caller builds the pointer | `banktest/bankprobe/PointerThunkCallerProbe.java` (same sweep; `GRM_SITES`, `GRM_BACK`, `GRM_BODY=1`) |
| Which SNES ROMs dispatch through 3-byte (lo, hi, bank) long-pointer tables | `recon/snes/long_dispatch_scan.py --list <roms>` (list from `banktest/py/snes-sweep-list.py`) |
| Run one postScript across the whole SNES collection | `banktest/snes-rom-sweep.sh` (list from `snes-sweep-list.py`) |
| Which leftover git worktrees (subagent `.claude/worktrees/agent-*`) are safe to delete; delete them | `worktree-sweep.sh [--dry-run]`; `worktree-sweep.sh mark <path>` when you integrate one (AGENTS.md "Session Completion" step 5) |
| Draft an upstream issue or PR from a bead | `upstream-draft.py <bead>` |

## Gates and runners (tools/banktest/)

Real-ROM tier detail: `banktest/realrom/README.md`; testing strategy: `docs/testing.md`.

- `build-and-test.sh` - the acceptance gate: build, stage, run every headless fixture chunk plus
  JUnit (`check|bless [chunk...]`, `--list-chunks`).
- `run-banktest.sh` - synthetic-fixture runner (goldens in `expected/`); builds by default,
  `--no-build` to skip.
- `realrom-test.sh` - hash-pinned real-ROM tier (`check|bless|coverage|ids [SET...]`); rows,
  sets and platforms are the `realrom/*.tsv` tables.
- `dumpdiff.py` - classifies a real-ROM dump diff for bless review (count movement, sample-window
  cap slide, real content change, one verdict); grm-2a2a.12.
- `headless-phase-times.py` - per-program phase times (import/analysis/postScript/save) and
  Ghidra's per-analyzer times, from the isolated install's timestamped application.log; works
  for any runner after the fact; grm-949h.
- `jfr-hot-frames.py` - charges each JFR CPU sample to the first project frame on its stack
  (Ghidra's leaf frames say nothing about which analyzer drove them); grm-949h.1.
- `ab-test.sh` - real-ROM A/B of two commits or toolchains, one worktree per side, dump-vs-dump
  diff; `--probe <Probe.java>` also diffs a probe's output (same probe copy on every side).
- `realrom-bisect.sh` - `git bisect run` over one real-ROM row's pass/fail against its golden (grm-c9d.12)
- `ildiff.py` - compares which function owns each instruction in two `InstructionListDump` runs, and
  groups `OrphanCodeProbe` output; grm-2a2a.
- `realrom-scope.sh` - changed paths to real-ROM sets; normally reached as `realrom-test.sh scope`.
- `fixtures/mk*.py` make the synthetic fixtures, `verify/*.java` hold their pass criteria, and
  `setup/*.java`, `dump/*.java` are the scripts the runners put before and after analysis: each is
  named by its row in `run-banktest.sh` or a manifest, and described in its own header.
- `probediff.py` - extracts a probe's lines from headless logs and diffs two runs per key,
  order-insensitive, per tag; grm-2a2a.7.
- `snes-rom-sweep.sh` - run ONE postScript over the SNES collection (survey aid, no golden);
  list from `snes-sweep-list.py`.
- `measure-overlay-scale.sh` - MMC3 overlay-scale measurement for `OverlayScaleMeasure.java`
  (does NOT build).
- `clean.sh` - bound or reset banktest scratch under `build/` (never touches
  `build/ghidra-home`).
- `lib/common.sh` - shared shell helpers for every runner (source it; do not copy from it).
  `lib/bless-record.awk` formats bless records; `lib/kill-headless.ps1` is the timeout
  watchdog's killer.
- `mk*test.py` and `bankgen.py` - synthetic fixture generators for the `run-banktest.sh`
  chunks; `bankgen.py` holds the shared helpers (iNES header writer etc.).
- `Verify*.java`, `Assert*.java`, `Seed*.java`, `Set*.java` - fixture criteria and pre/post
  scripts used by `run-banktest.sh`.
- `*RealRomDump.java`, `RealRomDumpSupport.java`, `ExtractContainerMember.java`,
  `SweepStamp.java` - per-platform dump scripts the real-ROM tier runs.

## Probes (read-only postScripts in tools/banktest/)

Run with `REALROM_EXTRA_POSTSCRIPT=<Name>.java bash tools/banktest/realrom-test.sh check <set>
--only <id>`. Inputs and what each answers are the "Narrow probes" table in
`banktest/realrom/README.md`. Shared helpers: `ProbeSupport.java`.

- Site and flow: `SiteStateProbe`, `ReachProbe`, `DispatchTargetProbe`, `JumpTableProbe`,
  `FlowOverrideProbe`, `RefsIntoRangeProbe`, `RetargetedRefProbe`, `IndexBackChainProbe`,
  `SymbolNamespaceProbe`.
- Watchers (prescript): `CodeUnitWatchProbe` (which analyzer changed a code unit),
  `FunctionWatchProbe` (which analyzer created, removed or resized a function).
- GUI re-analysis fixpoint: `ReanalysisFixpointProbe` (postscript).
- Bank analysis: `BankContextProbe`, `BankConsumerProbe`, `BankReachProbe`, `HelperShapeProbe`,
  `MapperWriteCensus`, `CopyEvidenceProbe`, `WindowCallCoverageProbe`, `BaseSpaceCensus`,
  `PlausibilityCensus`.
- Bookmarks: `ErrorBookmarkProbe` (every Error bookmark, with the flow source it names and the chain of instructions that led there).
- Apple IIgs system calls: `SystemCallArgProbe` (declared against decompiled arguments and results, `grm-1.10.49`).
- No-return: `NoReturnProbe`, `NoReturnEvidenceProbe`, `NoReturnFlagCensus`,
  `DispatchRepairProbe`.
- 65816: `NoWrapMeasure` (16-bit accesses under each `GRM_NOWRAP` setting), `DpCensusProbe`, `DpLossProbe`, `DbrCensusProbe`, `DecimalCensusProbe`, `LongRefMissProbe`,
  `W65816ConflictProbe`, `W65816TableDump`, `W65816WidthDump`, `RtiTargetProbe`,
  `FlowEndProbe` (any CPU; where decoded flow stops), `SeedEntriesProbe` (any CPU; instruction
  count before/after seeding given entries), `PointerThunkCallerProbe`.
- Decompiler: `DecompileSiteProbe` (also writes debug XML), `DecompileDump`,
  `SwitchLabelCensus`, `WhichDecompiler`.
- Listings and diffing: `InstructionListDump`, `FunctionListDump`, `CallSiteListDump`,
  `InstructionCensus`, `ProgramInfoDump`, `DeterminismProbe`, `RtsTrickProbe`,
  `ParamReturnCensusProbe`.
- Summarizers for probe output: `banktest/py/slc-summary.py` (SwitchLabelCensus),
  `banktest/py/slc-cdiff.py` (SwitchLabelCensus C dumps, two builds),
  `banktest/py/rtsp-summary.py` (RtsTrickProbe sweep), `recon/param_return_census.py`
  (ParamReturnCensusProbe).

## Recon (tools/recon/; byte-level surveys, leads not verdicts)

Detail and worked examples: `recon/README.md`.

- `rom6502.py` - shared 6502 decode (uses dis6502's table); re-exports `parse_ines`/`cpu_of` from
  `banktest/py/romlib.py`; not a CLI.
- `reqscan.py`, `reqrank.py` - corpus scan and ranking for request/fulfil bank switching.
- `cellxref.py` - who reads or writes a RAM cell, who calls a routine, across all PRG banks.
- `bankwarn_defuse.py` - classify each unresolved bank-store warning (imm/table/cell/transfer/pull/computed/unknown) from the ROM bytes, with a census of the source cell's writers.
- `bankdiff.py` - is a fixed-bank call target the same code in every switchable bank?
- `inlinejtscan.py`, `twolevelscan.py`, `popretscan.py` - byte-shape scans: inline jump tables,
  two-level ZP pointer dispatch, pop-return helpers.
- `popretcond.py` - for popretscan's 'cond' pop-return helpers, does the caller's straight-line
  run fix which path (pop or return) the helper takes at each JSR (`grm-1lk7`; measured near zero).
- `bankset_index_scan.py` - RAM index byte expanded through parallel ROM tables into bank shadows
  (smb3 `$070a`), table fixed vs switchable, constant stores to the index (`grm-mej.5`).
- `aslcarryscan.py` - byte-shape scan for `ASL A / TAX|TAY / BCC|BCS` choosing between two tables
  (the carry picks the table; `$100` apart = one 9-bit table), with a dispatch flag (`grm-hf5h.19`).
- `farcall_shadow_scan.py` - byte-shape scan for a far-call entry `STA shadow / JSR helper /
  JMP (P)` whose straight-line helper reads the shadow and writes the mapper (`grm-gipk.40`).
- `jt_claim_diff.py` - which analyzer ended up with each switch that Jump Table Bound bounded in a
  baseline run (`grm-949h.11`).
- `nosites_classify.py` - joins unlabelled switch sites with `IndexBackChainProbe` chains and
  sorts them by shape (`grm-gipk.29`).
- `c64/BootRunSurvey.java` - runs the C64 boot of every disk image given, with the KERNAL and BASIC
  ROMs, and reports where each one stops.
- `slottrace_summary.py` - per-row table of why each save-slot proof abandoned (unknown-bank call /
  nested, other census guard, walk), from `GRM_SLOT_TRACE=all` logs (`grm-mej.36`).
- `offset_label_classify.py` - classify offset-label switch sites by where the index comes from.
- `param_return_census.py` - per-platform table from `ParamReturnCensusProbe` output.
- `indexed_data_range_census.py` - census of `IndexedDataRangeProbe` output: which evidence
  (guard / loop / family) proves an indexed data read's range (`grm-9nxj.41.1`).
- `w65816_stack_wrap_census.py` - 65816 vector cases that wrap the 16-bit S in native mode.
- `long_dispatch_scan.py` - byte-shape scan of SNES images for `JML [P]` whose bank byte is
  loaded from an indexed ROM table (3-byte long-entry jump tables) and `RTL`s built from table
  pushes; whole 776-ROM corpus in ~75 s (`grm-9nxj.23`).
- `nodata_cut_safety.py` - from a `GRM_JT_FLOWDIAG=1` real-ROM run's log: would cutting each
  decompiler jump table at its first no-data target lose a case Jump Table Bound keeps
  (`grm-949h.11`).

## Decoders and vector harnesses

- `banktest/py/dis6502.py` - THE 6502 disassembler and opcode table; `--find <row-id>` resolves a
  pinned ROM; `<row-id> <block>:<addr>` reads by the loader's block name (grm-2a2a.5, rules in
  `banktest/py/blockmap.py`, one resolver per platform in `RESOLVERS`, NES only so far). Import it,
  do not write another.
- `banktest/py/romlib.py` - THE manifest reader and ROM locator (`rom_dirs`, `manifest_rows`,
  `find_path`/`find_many`/`find_sha`, `parse_ines`, `cpu_of`); import it, do not re-split
  `GRM_ROM_DIR` or re-parse `manifest*.tsv`. Not a CLI.
- `vectors/sample-vectors.py --cpu {mos6502,w65816,spc700}` - vendor a sample of the SingleStepTests
  suites (consumed by JUnit). `vectors/ti9900-vectors.py` - make TMS9900 vectors by running random
  instructions on an installed MAME (`ti9900-record.lua` is its half inside MAME; grm-1.12.3).
  `spc700/extract-upload-blocks.py` - SPC700 upload stream from a
  SNES ROM.
- No 65816 or SPC700 disassembler lives in tools/: use the Ghidra listing (probes) or
  pyghidra-mcp.
- `upstream/W65C02ZpVectorProbe.java` - runs SingleStepTests/65x02 vector files through a
  Ghidra CHECKOUT's own 6502/65C02 language (for stock-vs-patched numbers on an upstream
  language PR); copied into the checkout untracked, never committed there (`grm-0xl1`).

## Static queries on a kept real-ROM project (tools/ghidra-mcp/)

Detail: `ghidra-mcp/README.md`.

- `serve.sh` - start or stop a pyghidra-mcp server for one row; `query.py` - call one MCP tool;
  `closure6502.py` - direct-flow reachability closure.

## Decompiler build and experiments (tools/decompiler/)

- `build.sh` - MinGW `decompile.exe` build (git bash). `apply75ey.py` - base patch set.
  `apply-hf5h11.py`, `apply-hf5h11-c13.py`, `apply-hf5h20.py`, `apply-hf5h21.py` - stacked
  candidate patches. `build-candidate.sh` - builds a candidate from an ordered list of apply
  scripts; its header says which scripts make each candidate: `apply-w2rm.py`, `apply-hf5h36.py`,
  `apply-hf5h34.py`, `apply-hf5h35.py`, `apply-hf5h39.py`, `apply-hf5h19.py`, `apply-hf5h40.py`.
  `apply-hf5h31.py`, `apply-9nxj44.py` and `apply-949h11.py` - experimental, not
  installed. `apply-w2sn.py` - values returned on the stack (candidate 26, `grm-w2sn`).
- `datatests/` - our decompiler datatests, in the upstream format: run `decomp_test_dbg -path <dir>
  datatests` (WSL; copy the files and strip CR first).
- `debugxml-replay.py`, `debugxml-dispatch.py`, `trialnorm-census-replay.py`,
  `sinc-adcsbc-binary-only.py`, `heritage_trace.py` - decomp_dbg replay and diagnostics.
- `wsl-datatests.sh` (WSL only) - decompiler datatests; `memwatch.ps1` - memory watchdog for
  experimental builds; `banktest/mkshadow.ps1` - junction-shadow install for decompiler A/B.

## GUI install and machine setup (PowerShell; agents never run install-gui.ps1)

- `install-gui.ps1` - install the extension into the user's GUI Ghidra.
- `upgrade-bd.ps1` - pinned bd CLI upgrade.

## Misc

- `gdtbuilder/` - GDT/PETSCII/screencode compiler sources built by gradle.
- `gensymbols/gen_c64ref_symbols.py` - c64ref to symbol YAML.
- `gensymbols/gen_apple2_symbols.py` - 6502bench SourceGen Apple II `.sym65` (Monitor, Applesoft, DOS 3.3, ProDOS 8, Disk II slot 6) to `machines/generated/apple2-*.yaml` (grm-1.10.10); IIgs system calls to `apple2gs-calls.yaml`, with argument names, types and records from mrkite/regs (`gensymbols/regs_types.py`, `--regs`; grm-1.10.52).
- `gensymbols/gen_atari8_symbols.py` - cc65 `atari.inc` to `machines/generated/atari-*.yaml`, `atari800-*` and `atarixl-*` (grm-1.11.7).
- `gensymbols/gen_cbm_drive_symbols.py` - Commodore's drive DOS sources (1541, 1571, 1581) to `machines/generated/cbm-drive-dos*.yaml`: names only, addresses proven by assembling it against your ROM dump (grm-8ahd, grm-zs8p).
- `forth/forthhex2desc.py` - ACS Forth tables to `machines/games/acs.yaml`.
- `upstream-draft.py <bead>` - paste-ready upstream draft from a bead.
- `java-style.py [--base REF | --all] [PATH...]` - advisory Ghidra coding-standard check on changed Java lines (grm-5tof); `--self-test` runs its fixtures.
- `hooks/block-wait-loops.py` - PreToolUse hook (Bash/PowerShell) blocking unbounded sleep-polling wait loops (grm-qell); `--self-test` runs its fixtures.
