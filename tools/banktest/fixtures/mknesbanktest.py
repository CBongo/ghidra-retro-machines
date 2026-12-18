#!/usr/bin/env python3
"""Hand-assembles the NES banking-analyzer regression ROMs (bead grm-5tl.17,
extended by grm-5tl.13.3 and grm-aqf).

Usage: mknesbanktest.py <output-dir>

Writes nesbanktest.nes, nesbanktest2.nes, and nesmodetest.nes (each: 16-byte iNES
header + 4 x 16 KiB PRG banks, no CHR) into <output-dir>. No dependencies beyond
Python 3.

The first two target the shipped UxROM board descriptor (machines/nes-uxrom.yaml,
iNES mapper 2): a switchable 16 KiB window at $8000-$BFFF (computed window PRG_LO,
home bank = 0, memory-latch mechanism with bus_conflict) and a fixed 16 KiB window at
$C000-$FFFF (PRG_HI = PRG[last]) holding RESET/NMI/IRQ code and the vector table.
This exercises NesRomLoader's computed-window "home-in-base" overlay placement
(PRG_LO_B1/_B2/_B3 FileBytes-backed overlay blocks) and
NesBankingAnalyzer/BoardBankAnalyzer reference retargeting through
MemoryLatchBankSwitchStrategy's bus-conflict path. The third targets the SYNTHETIC
mode-dependent-layout test board (machines/nes-modetest.yaml, iNES mapper 100) --
see its section below.

nesbanktest.nes bank layout (16 KiB each, PRG image is 4 banks = 64 KiB):
  bank 0 (home, mapped at $8000-$BFFF by default): marker byte 0x00 at $8000, filler.
  bank 1: marker byte 0x01 at $8000, filler (never selected; just distinguishable).
  bank 2: marker byte 0x02 at $8000; RTS routine at $8005 -- the JSR target once bank 2
          is selected (non-home -- exercises PRG_LO_B2 overlay retargeting).
  bank 3 (also the fixed PRG_HI window, PRG[last]): RESET/NMI/IRQ code, the
          bus-conflict-matching byte at $FFF0, and the vector table at $FFFA-$FFFF.

Because bank 3's file offset (3 * 0x4000 = 0xC000) equals PRG_HI's CPU base
($C000), a CPU address in the fixed bank equals its offset within the bank -- code
below is written directly at its CPU address for readability.

RESET ($C000):
  C000  A9 02        LDA #$02        ; select bank 2 (non-home; PRG_LO home is bank 0)
  C002  8D F0 FF     STA $FFF0       ; mapper-latch write (memory-latch, bus_conflict);
                      target is a fixed (bank-invariant) ROM byte this script sets to
                      0x02 so the bus-conflict AND is a no-op on the intended value
  C005  20 05 80     JSR $8005       ; call into bank 2's RTS routine -- the JSR operand
                      resolves through PRG_LO in state bank=2, non-home -> retargeted to
                      the PRG_LO_B2 overlay space
  C008  4C 08 C0     JMP $C008       ; infinite loop (nothing left to do)
  C00B  40           RTI             ; NMI/IRQ handler

nesbanktest2.nes: a 3-deep overlay-bank JSR chain (bead grm-5tl.13.3) whose deepest
reference is only resolvable once the banking analyzer has converged over >= 3 full
rounds. RESET selects bank 2 and calls its routine at PRG_LO_B2::8005; that routine
calls back into the fixed bank at $C010 ("trampoline1"), which selects bank 1 and
calls PRG_LO_B1::8010; that routine calls back into the fixed bank at $C020
("trampoline2"), which selects bank 3 and calls PRG_LO_B3::8030 (the deepest target).

Why this needs >= 3 rounds: trampoline1 ($C010) is not reachable from RESET's initial
flow at all -- it only becomes visible once round 1 retargets JSR $8005 into
PRG_LO_B2 and DisassembleCommand flow-follows through bank 2's JSR $C010, which
disassembles trampoline1's instructions for the first time. The analyzer's dataflow
(mergeAndEnqueue skips addresses that aren't disassembled yet) can therefore only
*analyze* trampoline1 in round 2, which is what resolves its JSR $8010 into
PRG_LO_B1 and in turn newly disassembles trampoline2 ($C020) via bank 1's JSR $C020.
Round 3 is required to analyze trampoline2 and resolve its JSR $8030 into
PRG_LO_B3::8030 -- the deepest REF. That REF's existence is therefore direct proof
that at least 3 full analyzer rounds ran; this fixture guards the fingerprint-skip
logic (bead grm-5tl.13.3) against ever short-circuiting a round that still had
pending work.

RESET ($C000):
  C000  A9 02        LDA #$02        ; select bank 2
  C002  8D E2 FF     STA $FFE2       ; latch bank 2 (bus-conflict byte at $FFE2 = 0x02)
  C005  20 05 80     JSR $8005       ; round 1: retargets to PRG_LO_B2::8005
  C008  4C 08 C0     JMP $C008       ; infinite loop
  C00B  40           RTI             ; NMI/IRQ handler
  C010  A9 01        LDA #$01        ; trampoline1 -- only reachable via bank 2's routine
  C012  8D E1 FF     STA $FFE1       ; latch bank 1
  C015  20 10 80     JSR $8010       ; round 2: retargets to PRG_LO_B1::8010
  C018  A9 02        LDA #$02
  C01A  8D E2 FF     STA $FFE2       ; restore caller's bank 2
  C01D  60           RTS
  C020  A9 03        LDA #$03        ; trampoline2 -- only reachable via bank 1's routine
  C022  8D E3 FF     STA $FFE3       ; latch bank 3
  C025  20 30 80     JSR $8030       ; round 3: retargets to PRG_LO_B3::8030 (deepest)
  C028  A9 01        LDA #$01
  C02A  8D E1 FF     STA $FFE1       ; restore caller's bank 1
  C02D  60           RTS
  C030  60           RTS             ; bank-3 routine; PRG_LO_B3 window offset $8030
                      maps to the same file byte as PRG_HI $C030 (dual-mapped, never
                      referenced as PRG_HI $C030)
  FFE0-FFE3           bank-number table (00 01 02 03), bus-conflict-safe latch targets

nesmodetest.nes (bead grm-aqf): mode-dependent-layout fixture for the SYNTHETIC
machines/nes-modetest.yaml board (iNES mapper 100, NESdev-reserved for test use). The
board has two memory.layouts[] keyed off a 1-bit prg_mode field (latched by stores to
$6000-$6FFF, mask 0x01) and a 2-bit bank field (latched by stores to $5000-$5FFF,
mask 0x03) -- two independent memory-latch mechanisms setting disjoint state fields:
  prg_mode 0 (home): W8000 = PRG[bank * 0x4000] (switchable), WC000 = PRG[last] (fixed)
  prg_mode 1:        W8000 = PRG[last] (fixed),  WC000 = PRG[bank * 0x4000] (switchable)
The loader realizes the home layout's home instances in base space (W8000 = bank 0,
WC000 = PRG[last]) and everything else as mode-qualified overlays: W8000_M0_B1/_B2/_B3
(home layout, non-home banks), W8000_M1 (mode-1 fixed instance), and
WC000_M1_B0/_B1/_B2/_B3 (mode-1 switchable instances). BoardBankAnalyzer (bead grm-qvi)
retargets references into the _M* overlays the same way it does the plain _B* ones,
via a two-level mode -> window -> bank lookup; nesmodetest is wired into
run-banktest.sh / VerifyBankTest's checkNesModetest() goldens.

PRG is 4 x 16 KiB; WC000's home mapping is PRG[last] = file 0xC000-0xFFFF, so a CPU
address $C000+x in the home mode equals PRG file offset 0xC000+x (code below is
written at its CPU address, as in the fixtures above). Note W8000_M1 maps the SAME
last bank, so CPU $8000+x in mode 1 also equals PRG file offset 0xC000+x.

RESET ($C000, executes with the reset seed prg_mode=0/bank=0):
  C000  A9 01        LDA #$01
  C002  8D 00 50     STA $5000       ; bank latch -> 1 (mode still 0, known from seed)
  C005  20 00 80     JSR $8000       ; mode0/bank1 -> analyzer target W8000_M0_B1::8000
  C008  A9 01        LDA #$01
  C00A  8D 00 60     STA $6000       ; mode latch -> 1 (bank=1 must SURVIVE: separate
                      mechanisms position disjoint state fields)
  C00D  4C 40 80     JMP $8040       ; mode1 -> W8000 fixed(last) -> W8000_M1::8040
  C010  40           RTI             ; NMI/IRQ handler

Mode-1 phase at PRG 0xC040 (= W8000_M1::8040). It executes in the $8000 window
deliberately: with prg_mode=1 in effect, WC000 is the switchable window, so code
lingering at $C0xx -- even an idle-loop JMP -- would be retargeted into a WC000_M1_B*
overlay; hopping to the fixed $8000 window sidesteps that.
  8040  A9 02        LDA #$02
  8042  8D 00 50     STA $5000       ; bank -> 2 INSIDE a mode-qualified overlay
                      (prg_mode=1 must be preserved by the bank mechanism)
  8045  20 30 C0     JSR $C030       ; mode1/bank2 -> analyzer target WC000_M1_B2::C030
  8048  4C 48 80     JMP $8048       ; self idle (overlay-internal ref, not retargeted)

Routine targets:
  PRG 0x4000 (bank 1 offset 0 = W8000_M0_B1::8000): 60 RTS (replaces the bank marker)
  PRG 0x8030 (bank 2 offset 0x30 = WC000_M1_B2::C030): 60 RTS
Vectors: NMI/IRQ -> $C010 (RTI), RESET -> $C000.

nesmmc3test.nes (bead grm-6a7.1): exercises machines/nes-mmc3.yaml (iNES mapper 4) and
SelectDataBankSwitchStrategy end to end. PRG is 8 x 8 KiB banks (64 KiB): bank 7 = PRG[last]
(fixed WE000, home), bank 6 = PRG[second_last] (WC000's home in prg_mode 0, unused
directly by this fixture), bank 1 = r7's initial value (WA000's home bank -- deliberately
non-zero, see nes-mmc3.yaml's initial_state comment), bank 0 = r6's initial value (W8000's
home bank in prg_mode 0). RESET runs entirely inside the fixed WE000 window ($E000-$FFFF,
home -- file offset equals CPU address here, as in the fixtures above) so none of the
straight-line control flow itself ever crosses a window whose mapping the code is about to
change (the trap nesmodetest's module doc calls out avoiding).

RESET ($E000, executes with the reset seed select=0/prg_mode=0/r6=0/r7=1):
  E000  A9 06        LDA #$06        ; select R6 (bits 0-2 = 6, bit 6 = 0 -> mode stays 0)
  E002  8D 00 80     STA $8000       ; select write (even) -- select=6, prg_mode=0 known
  E005  A9 02        LDA #$02        ; bank value 2
  E007  8D 01 80     STA $8001       ; data write (odd) -- select=6 known -> r6=2
  E00A  20 00 80     JSR $8000       ; F1: mode0/r6=2 -> W8000_M0_B2::8000
  E00D  A9 00        LDA #$00        ; select R0 (a CHR register, untracked)
  E00F  8D 00 80     STA $8000       ; select=0, prg_mode=0 (unchanged) known
  E012  A9 AA        LDA #$AA        ; arbitrary CHR data byte
  E014  8D 01 80     STA $8001       ; select=0 (CHR, untracked) -> r6/r7 UNTOUCHED
                      (SelectDataBankSwitchStrategy's no-poison contract, grm-6a7.1)
  E017  20 00 80     JSR $8000       ; F2: r6=2 SURVIVED the CHR write -> still W8000_M0_B2
  E01A  A9 07        LDA #$07        ; select R7
  E01C  8D 00 80     STA $8000       ; select=7, prg_mode=0 known
  E01F  A9 03        LDA #$03        ; bank value 3
  E021  8D 01 80     STA $8001       ; select=7 known -> r7=3
  E024  20 00 A0     JSR $A000       ; F3: r7=3, WA000 invariant-hoisted (no _M qualifier;
                      home bank is r7's initial value 1, so bank 3 is non-home) ->
                      WA000_B3::A000
  E027  A9 46        LDA #$46        ; $46 = 0100_0110: bit 6 set (mode->1), bits 0-2 = 6
  E029  8D 00 80     STA $8000       ; select=6, prg_mode=1 known -- mode flip co-emitted
                      from the SAME byte as the select index (no separate mode mechanism)
  E02C  20 00 C0     JSR $C000       ; F4: post-mode-flip -- WC000 is now switchable on r6
                      (r6=2, still known -- survived every write above) -> WC000_M1_B2::C000
                      (dual-mapped with W8000_M0_B2::8000 -- both are bank 2's PRG content)
  E02F  4C 2F E0     JMP $E02F       ; idle loop, in the fixed home WE000 window (safe)
  E032  40           RTI             ; NMI/IRQ handler

Routine targets (all RTS):
  PRG 0x4000 (bank 2 offset 0 = W8000_M0_B2::8000 AND WC000_M1_B2::C000, dual-mapped)
  PRG 0x6000 (bank 3 offset 0 = WA000_B3::A000)
Vectors: RESET -> $E000, NMI/IRQ -> $E032.

nesmmc3test2.nes (bead grm-6a7.2, extended by grm-snu): function-level bank-state
requires-on-entry/call-site-violation fixture, same board (machines/nes-mmc3.yaml).
Deliberately does NOT touch nesmmc3test.nes (kept byte-for-byte to avoid golden churn on
an unrelated bead). Exercises a bare DATA-write-only helper H -- STA $8001 with no
accompanying select write of its own, the shape a real MMC3 driver commonly uses when
several data writes share one earlier select (current findHelpers/HelperModel behavior
for this shape: H is classified a helper with constState=null, argReg='A' (from H's own
STA $8001), effectMask/lsb the select-data mechanism's full field width, switchSite = H's
STA $8001). Call-site recovery routes through
SelectDataBankSwitchStrategy#depositHelperArgument's OWN override (bead grm-snu): the
recovered data byte is routed to whichever target register the CALLER's own tracked
select value picks at the call site -- select=6/7 (R6/R7) deposit only that one target
field, an untracked select (CHR 0-5) is a verified no-op (no comment, no warning), and an
unknown select honestly poisons every configured target field (R6+R7) without touching
select/prg_mode, which a data write can never reach. Four callers JSR the SAME H:

RESET ($E000, seed select=0/prg_mode=0/r6=0/r7=1):
  E000  20 00 E1     JSR $E100       ; CallerA
  E003  20 20 E1     JSR $E120       ; CallerB
  E006  20 60 E1     JSR $E160       ; CallerC
  E009  20 80 E1     JSR $E180       ; CallerD
  E00C  4C 0C E0     JMP $E00C       ; idle loop
  E00F  40           RTI             ; NMI/IRQ handler

CallerA ($E100) -- establishes select=6 (R6) itself before calling H:
  E100  A9 06        LDA #$06        ; select R6
  E102  8D 00 80     STA $8000       ; select=6, prg_mode=0 known
  E105  A9 02        LDA #$02        ; data byte = 2
  E107  20 40 E1     JSR $E140       ; call H -- select known here -> requiresOnEntry(H)
                      satisfied -> NO WARNING at E107; routed deposit: r6=2, select=6 and
                      prg_mode=0 UNTOUCHED (fully known, no '?') -- bead grm-snu
  E10A  60           RTS

CallerB ($E120) -- select genuinely unknown at its call to H:
  E120  AD 00 E2     LDA $E200       ; opaque absolute load -- select-data's
                      hooks.resolveLoad always returns null (write-only registers), so
                      this leaves A wholly unknown
  E123  8D 00 80     STA $8000       ; select (and co-emitted prg_mode) -> UNKNOWN
  E126  A9 03        LDA #$03        ; data byte = 3 (itself known -- irrelevant; H's
                      dispatch needs SELECT known, not the data byte)
  E128  20 40 E1     JSR $E140       ; call H -- select unknown here -> requiresOnEntry(H)
                      VIOLATED -> WARNING bookmark at E128; routed deposit honestly
                      poisons r6+r7 ONLY (the call could have hit either), leaving
                      select/prg_mode as they already were (still unknown here, but never
                      claimed by this call) -- bead grm-snu
  E12B  60           RTS

CallerC ($E160) -- establishes select=0 (an untracked CHR register) before calling H:
  E160  A9 00        LDA #$00        ; select R0 (CHR, untracked)
  E162  8D 00 80     STA $8000       ; select=0, prg_mode=0 known
  E165  A9 04        LDA #$04        ; data byte = 4 (irrelevant -- CHR target is
                      untracked, so this call is a verified no-op)
  E167  20 40 E1     JSR $E140       ; call H -- select known (CHR) -> requiresOnEntry(H)
                      satisfied (select IS known) -> NO WARNING at E167; ownedMask=0 ->
                      also NO bank-> comment at E167 (verified no-op, not merely unknown)
                      -- bead grm-snu
  E16A  60           RTS

CallerD ($E180) -- establishes select=7 (R7) before calling H:
  E180  A9 07        LDA #$07        ; select R7
  E182  8D 00 80     STA $8000       ; select=7, prg_mode=0 known
  E185  A9 04        LDA #$04        ; data byte = 4
  E187  20 40 E1     JSR $E140       ; call H -- select known here -> requiresOnEntry(H)
                      satisfied -> NO WARNING at E187; routed deposit: r7=4, select=7 and
                      prg_mode=0 UNTOUCHED (fully known, no '?') -- bead grm-snu
  E18A  60           RTS

H ($E140) -- the bare data-write helper:
  E140  8D 01 80     STA $8001       ; data write; A = whatever the caller loaded
  E143  60           RTS

Because the engine's Phase-1 dataflow merges state at every function entry across ALL
its callers (context-insensitive), H's OWN internal in-state at its STA $8001 is the
agree-bit merge of every caller's state reaching it -- select/prg_mode come out unknown
there regardless of caller (CallerB's poison dominates the merge). That is exactly what
makes H's own requiresOnEntry come out non-empty (select+prg_mode: the switch's own
effect ends up not knowing bits its in-state didn't know either -- see
BoardBankAnalyzer#annotateBankRequirementViolations's javadoc). The per-call-site
violation check, though, is NOT context-insensitive: it re-examines each CALLER's own
locally-tracked in-state at its own JSR address (each caller's JSR instruction is a
different address with independently-tracked flow), which is where the per-caller
distinction -- and, per bead grm-snu, the per-caller ROUTING -- actually comes from.

CallerE/CallerF/H2 and CallerG/H3 (bead grm-67g): the INBOUND ARGUMENT CELL shape,
where the caller passes H2's data byte through a RAM shadow ($0720) instead of a
register, and the helper's own register-select write ($0721/$8000) sits between the
caller's store and the helper's read of it. This is smb3's FUN_ffc2 transcribed byte
for byte (see BoardBankAnalyzer#inboundArgumentCell's worked example) -- the shape
grm-67g's fix (bead 8cc0517) added the machinery for, but that machinery had no
synthetic regression coverage of its own: the real-ROM tier smb3 exercises it through
is not part of build-and-test.sh (grm-mu7's first guard silently destroyed three real
ROMs while all 45 synthetic goldens stayed green -- see this module doc's own account
above; a real-ROM-only regression check is exactly the kind of gap that leaves open).
Three scenarios. CallerE/F/G each establish select+prg_mode THEMSELVES (LDA #$47 /
STA $8000, the same fixture idiom CallerA/C/D use above) before their JSR: select-data's
routed deposit needs a KNOWN select at the call site to know which register the $8001
data write targets, and select is write-only register state that does not survive as
"inherited" from an unrelated earlier caller the way a RAM cell does -- relying on that
would silently poison the deposit (select UNKNOWN -> no "bank ->" comment at all) rather
than testing the inbound-argument-cell shape these scenarios exist for.

  H2 ($E210): LDA #$47 / STA $0721 / STA $8000 / LDA $0720 / STA $8001 / RTS -- the
              bare two-write helper. STA $0721 is a decoy cell one byte off the real
              one; the helper's OWN select write is constant ($47 -> select=7,
              prg_mode=1), and the DATA byte comes from whatever the caller left at
              $0720, which the helper itself never writes.
  CallerE ($E220): LDA #$47 / STA $8000 / LDA #$05 / STA $0720 / LDA #$03 / JSR H2 --
              the positive case: after establishing select itself, it stores $05 (5)
              to $0720 immediately before the call, so inboundArgumentCell's caller-side
              forward scan (StoredValueScanner#callerCellValue) attributes $05 cleanly.
              Right before the JSR it loads A with $03 -- a DECOY distinct from the
              cell's value, so a recovered r7=3 would prove the strategy is (wrongly)
              register-sourcing the bank from A while r7=5 proves it is genuinely
              cell-sourced. Expect select=7, prg_mode=1, r7=5 (never r7=3), fully
              known, no warning at the JSR $E210 (E22C).

              EVERY BANK NUMBER IN THIS TRIO MUST BE IN RANGE (0-7), and that is a
              correctness requirement rather than tidiness. This fixture ships 8 PRG
              banks, and BoardBankAnalyzer refuses to annotate a recovered bank with no
              corresponding image slice -- it emits a "value-RECOVERY bug" warning and
              leaves the site bare (bead grm-hum, docs/vision-board-banking.md section 10
              item 10). smb3's real numbers are 27 and 26; transcribing them here made
              the positive case fail with a fully CORRECT recovery, and worse, made the
              negative controls pass without testing anything, since an out-of-range
              wrong answer is suppressed on its way out whatever produced it.
  CallerF ($E240): LDA #$47 / STA $8000 / LDA #$05 / STA $0720 / JSR Harmless / JSR H2 --
              an intervening call between the store and the JSR to H2. Harmless is a bare
              RTS, so its callee closure provably never writes $0720 and the caller-side
              scan crosses it (grm-hsv.9; before that any call ended the scan, and this was
              the control expecting a WARNING at E24D). Expect r7=5 at the JSR $E210
              (E24D), like CallerE. The dirty-callee control lives in the JUnit layer.
  H3 ($E260) / CallerG ($E280): LDA #$47 / STA $0720 / STA $8000 / LDA $0720 /
              STA $8001 / RTS -- the self-written-cell shape: H3 writes the SAME cell
              it later reads back, so the byte at $0720 when H3's LDA runs is H3's own
              $47, not whatever CallerG (LDA #$47 / STA $8000 / LDA #$05 / STA $0720 /
              JSR H3) put there. inboundArgumentCell's `written` set exists precisely to
              catch this ($0720 is both read and written inside the helper) and decline
              the cell. Expect select=7, prg_mode=1, r7=7, fully known, no warning at the
              JSR $E260 (E28A) -- and specifically NOT r7=5. H3 really does put $47 into
              $8001, so r7 = $47 & $3F = 7 is the TRUTH here and valueSuppliedInsideHelper
              recovers it correctly by forwarding H3's own store to its own load.
              CallerG's $05 is a DEAD store; attributing it would ship r7=5, a confident
              wrong bank taken from a caller whose byte the helper threw away -- and 5 is
              a REAL bank in this image, so that wrong answer would be annotated rather
              than caught by the range guard. CallerE vs. CallerG is the A/B pair --
              identical caller bytes, 5 where the cell is inbound and 7 where it is not.
              Note this is a DIFFERENT defect from the one that shipped: smb3's r7=7 was
              wrong because it was read at the $8000 SELECT site rather than the $8001
              bank site, which suppliesHelperValueAtFirstSite fixed in increment 1.
              Reading a helper's own value is not the error; reading it from the wrong
              site was.

Vectors: RESET -> $E000, NMI/IRQ -> $E018 (the RESET flow's idle loop and RTI moved
from $E00C/$E00F to $E015/$E018 to make room for the three new dispatch calls). H3
moved from $E250 to $E260 and CallerG from $E260 to $E280 because CallerF now runs
through $E250 (it needs three extra bytes for its own select-establishing LDA/STA).
"""

import hashlib
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bankgen  # noqa: E402

PRG_BANK_SIZE = 0x4000
PRG_BANKS = 4
PRG_SIZE = PRG_BANK_SIZE * PRG_BANKS
MAPPER = 2          # UxROM (nesbanktest / nesbanktest2)
MAPPER_MODETEST = 100  # synthetic nes-modetest board (NESdev-reserved test mapper)
MAPPER_MMC3 = 4        # MMC3 (nesmmc3test)
MAPPER_SERIALTEST = 222  # synthetic nes-serialtest board; see machines/nes-serialtest.yaml's
                          # module doc for why 222 (not 100/101/102/248) was chosen
MAPPER_MMC1 = 1        # real MMC1 board (nesmmc1test); see machines/nes-mmc1.yaml
MAPPER_NROM = 0        # NROM, the shipped machines/nes-nrom.yaml board (nesnromsubtest)
NROMSUB_SIZE = 0x2000  # 8 KiB -- HALF one 16 KiB iNES unit; see make_prg_nromsub()
NROMSUB_A = 0x5A       # LDA operand at image offset 0, visible at four CPU addresses
NROMSUB_MARKER = 0xC3  # a second, distinct marker at image offset 0x1000
MAPPER_BANDAI = 16     # Bandai FCG/LZ93D50 board (nesbandaitest); see machines/nes-bandai-fcg.yaml
MAPPER_MMC2 = 9        # MMC2 board (nesmmc2test); see machines/nes-mmc2.yaml
MAPPER_MMC5 = 5        # MMC5 board (nesmmc5test); see machines/nes-mmc5.yaml

# nesmmc5test.nes: 8 x 8 KiB PRG banks (64 KiB) -- same shape as MMC2/MMC3's, distinct
# constants for the same readability reason those two already give.
MMC5_BANK_SIZE = 0x2000
MMC5_BANKS = 8
MMC5_PRG_SIZE = MMC5_BANK_SIZE * MMC5_BANKS
# The bank machines/nes-mmc5.yaml's image-relative initial_state seed for bank_5117 --
# "(image_size >> 13) - 1" -- resolves to for THIS image (bead grm-y0ml). Written as that
# formula rather than a literal 7 so the fixture follows the descriptor if the PRG size
# above ever changes.
MMC5_TOP_BANK = (MMC5_PRG_SIZE >> 13) - 1

MMC3_BANK_SIZE = 0x2000
MMC3_BANKS = 8
MMC3_PRG_SIZE = MMC3_BANK_SIZE * MMC3_BANKS

# nesmmc2test.nes: 8 x 8 KiB PRG banks (64 KiB) -- same shape as MMC3's (8 KiB banks),
# distinct constants for readability since the two boards' bank counts/sizes could
# diverge independently of each other.
MMC2_BANK_SIZE = 0x2000
MMC2_BANKS = 8
MMC2_PRG_SIZE = MMC2_BANK_SIZE * MMC2_BANKS

# nesserialtest.nes: 8 x 16 KiB PRG banks (128 KiB, Metroid-class shape per bead grm-hsv.1).
SERIAL_BANKS = 8
SERIAL_PRG_SIZE = PRG_BANK_SIZE * SERIAL_BANKS

# nesmmc1test.nes: 8 x 16 KiB PRG banks (128 KiB, Metroid-shaped per bead grm-hsv.2).
MMC1_BANKS = 8
MMC1_PRG_SIZE = PRG_BANK_SIZE * MMC1_BANKS


def _bank3_putter(prg):
    # Bank 3 == the fixed PRG_HI window; file offset == CPU address (see module doc).
    bank3_base = 3 * PRG_BANK_SIZE
    assert bank3_base == 0xC000

    def put(cpu_addr, data):
        off = bank3_base + (cpu_addr - 0xC000)
        prg[off:off + len(data)] = bytes(data)

    return put


def _bank3_asm(prg):
    """A `_Asm` over the fixed PRG_HI window (CPU $C000 == file offset $C000)."""
    return _Asm(prg, 0xC000, 0xC000)


def _put_vectors(put, nmi, reset, irq):
    """Write the 6502 vector table at $FFFA (NMI), $FFFC (RESET), $FFFE (IRQ) through `put`."""
    for addr, target in ((0xFFFA, nmi), (0xFFFC, reset), (0xFFFE, irq)):
        put(addr, [target & 0xFF, target >> 8])


def _bank_markers(prg, banks, bank_size, offset=0):
    """Mark each bank by writing its own number at `offset` into the bank."""
    for bank in range(banks):
        prg[bank * bank_size + offset] = bank


def _assert_vectors(prg, name, handler, reset, opcode=0x40, opcode_name="RTI"):
    """Self-check a fixture's 6502 vector table: RESET at `reset`, NMI and IRQ both at
    `handler`, and -- the part that matters -- the expected opcode sitting at `handler`.

    `opcode` defaults to RTI (0x40) because every fixture but one has a do-nothing handler.
    nesnmitest's handler does real work before its RTI, so it passes the opcode its first
    instruction actually starts with; the check keeps its whole value either way, since what
    it detects is a vector and its handler parting company, not the handler's contents.

    THE LAST CLAUSE IS THE WHOLE POINT (bead grm-o59). The per-fixture checks this replaces
    asserted only that the vector bytes equalled a hardcoded address, which is tautological:
    the constant in the assertion was hand-copied from the same source as the constant in the
    put(), so the two agreed by construction and agreed just as happily when both were wrong.
    nesuxhelpertest's NMI/IRQ vectors spent months pointing at $C01B -- the RTI's address back
    when RESET was shorter -- while the RTI itself drifted to $C024 and then $C02A as routines
    were appended. $C01B had become the third byte of `JSR $8020`, and the self-check passed
    the entire time.

    Checking that the target decodes as RTI is not tautological, because nothing else in the
    file writes that byte: it fails the moment a vector and its handler part company. It is a
    weak decode check on purpose -- one byte, not a full disassembly -- which is all that is
    needed to catch the drift, and it is what the old check should have been asserting.

    Vectors live in the last six bytes of the image and the handler in the fixed PRG_HI window
    (the last 16 KiB, mapped at $C000), so this works for the 64 KiB UxROM fixtures and the
    128 KiB MMC1/MMC3-shaped ones alike without being told the image size.
    """
    end = len(prg)
    read16 = lambda off: prg[end - 16 + off] | (prg[end - 16 + off + 1] << 8)
    assert read16(12) == reset, f"{name}: RESET vector {read16(12):04X} != {reset:04X}"
    assert read16(10) == handler, f"{name}: NMI vector {read16(10):04X} != {handler:04X}"
    assert read16(14) == handler, f"{name}: IRQ vector {read16(14):04X} != {handler:04X}"

    off = end - 0x4000 + (handler - 0xC000)
    assert 0 <= off < end, f"{name}: handler {handler:04X} is outside the fixed PRG_HI window"
    assert prg[off] == opcode, (
        f"{name}: NMI/IRQ vector points at {handler:04X}, which holds {prg[off]:02X}, not "
        f"{opcode_name} ({opcode:02X}) -- the handler has almost certainly moved and the "
        f"vector did not follow it")


def make_prg():
    prg = bytearray([0x00] * PRG_SIZE)

    # Bank markers at the first byte of each bank (offset $8000 once mapped in).
    _bank_markers(prg, PRG_BANKS, PRG_BANK_SIZE)

    # Bank 2's JSR target routine at CPU $8005 -> file offset 2*0x4000 + 5.
    bank2_rts_off = 2 * PRG_BANK_SIZE + 0x0005
    prg[bank2_rts_off] = 0x60  # RTS

    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)

    asm.org(0xC000)
    asm.lda_imm(0x02)
    asm.sta_abs(0xFFF0)
    asm.jsr(0x8005)
    asm.jmp(asm.label())  # self loop
    asm.rti()

    # Bus-conflict target byte: must equal the value latched (0x02) so
    # MemoryLatchBankSwitchStrategy's bus-conflict AND is a faithful no-op.
    put(0xFFF0, [0x02])

    # Vector table.
    _put_vectors(put, nmi=0xC00B, reset=0xC000, irq=0xC00B)

    return bytes(prg)


def make_prg_bandai():
    """MemoryLatchBankSwitchStrategy address-decode fixture for the Bandai FCG/LZ93D50
    board (bead grm-9ty, machines/nes-bandai-fcg.yaml, iNES mapper 16). Same 4-bank /
    64 KiB shape as nesbanktest.nes (bank 3 == the fixed PRG_HI window, file offset ==
    CPU address), but the mechanism is a register-file latch: writes anywhere in
    $8000-$FFFF hit one of 14 registers selected by the address's low nibble, and only
    nibble $8 is the PRG bank. Unlike UxROM there is NO bus conflict (FCG has a dedicated
    latch), so the recovered bank is just the driven immediate.

    The fixture's whole point is to prove the addr_mask/addr_match decode: RESET selects
    PRG bank 2 via STA $8008 (register $8), then deliberately writes a CHR register
    (STA $8000, decoy value 1) and an IRQ register (STA $800A, decoy value 3) -- both in
    the latch range, both with values that, if the decode were absent (a plain whole-range
    memory-latch), would clobber prg_bank to 1 then 3. The following JSR $8005 must still
    retarget into bank 2's overlay (PRG_LO_B2::8005); if either decoy had latched, it would
    resolve elsewhere. So the single `COMMENT ... prg_bank=2` and the one REF into _B2 are
    together direct proof the sibling registers are non-latches.

    RESET ($C000, in the fixed PRG_HI/bank-3 window):
      C000  A9 02      LDA #$02        ; PRG bank 2
      C002  8D 08 80   STA $8008       ; register $8 -> prg_bank=2 (the real select)
      C005  A9 01      LDA #$01        ; decoy value 1
      C007  8D 00 80   STA $8000       ; register $0 (CHR) -- must NOT move prg_bank
      C00A  A9 03      LDA #$03        ; decoy value 3
      C00C  8D 0A 80   STA $800A       ; register $A (IRQ enable) -- must NOT move prg_bank
      C00F  20 05 80   JSR $8005       ; -> PRG_LO_B2::8005 (proves prg_bank survived as 2)
      C012  4C 12 C0   JMP $C012       ; self loop
      C015  40         RTI             ; NMI/IRQ handler
    """
    prg = bytearray([0x00] * PRG_SIZE)

    # Bank markers at the first byte of each bank (offset $8000 once mapped in).
    _bank_markers(prg, PRG_BANKS, PRG_BANK_SIZE)

    # Bank 2's JSR target routine at CPU $8005 -> file offset 2*0x4000 + 5.
    prg[2 * PRG_BANK_SIZE + 0x0005] = 0x60  # RTS

    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)

    asm.org(0xC000)
    asm.lda_imm(0x02)
    asm.sta_abs(0x8008)  # register $8: PRG bank
    asm.lda_imm(0x01)
    asm.sta_abs(0x8000)  # register $0: CHR -- decoy
    asm.lda_imm(0x03)
    asm.sta_abs(0x800A)  # register $A: IRQ -- decoy
    asm.jsr(0x8005)
    asm.jmp(asm.label())  # self loop
    asm.rti()

    # Vector table.
    _put_vectors(put, nmi=0xC015, reset=0xC000, irq=0xC015)

    return bytes(prg)


def make_prg2():
    """The 3-deep overlay-bank JSR chain fixture (bead grm-5tl.13.3); see module doc."""
    prg = bytearray([0x00] * PRG_SIZE)

    prg[0 * PRG_BANK_SIZE] = 0x00  # bank 0 marker
    prg[1 * PRG_BANK_SIZE] = 0x01  # bank 1 marker
    prg[2 * PRG_BANK_SIZE] = 0x02  # bank 2 marker

    # Bank 1's routine at CPU $8010 -> file offset 1*0x4000 + 0x10.
    b1 = 1 * PRG_BANK_SIZE
    r1 = _Asm(prg, 0x8010, b1 + 0x0010)
    r1.jsr(0xC020)
    r1.rts()

    # Bank 2's routine at CPU $8005 -> file offset 2*0x4000 + 5.
    b2 = 2 * PRG_BANK_SIZE
    r2 = _Asm(prg, 0x8005, b2 + 0x0005)
    r2.jsr(0xC010)
    r2.rts()

    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)

    asm.org(0xC000)
    asm.lda_imm(0x02)
    asm.sta_abs(0xFFE2)  # latch bank 2
    asm.jsr(0x8005)  # round 1 -> PRG_LO_B2::8005
    asm.jmp(asm.label())  # self loop
    asm.rti()

    asm.org(0xC010)
    asm.lda_imm(0x01)  # trampoline1
    asm.sta_abs(0xFFE1)  # latch bank 1
    asm.jsr(0x8010)  # round 2 -> PRG_LO_B1::8010
    asm.lda_imm(0x02)
    asm.sta_abs(0xFFE2)  # restore bank 2
    asm.rts()

    asm.org(0xC020)
    asm.lda_imm(0x03)  # trampoline2
    asm.sta_abs(0xFFE3)  # latch bank 3
    asm.jsr(0x8030)  # round 3 -> PRG_LO_B3::8030
    asm.lda_imm(0x01)
    asm.sta_abs(0xFFE1)  # restore bank 1
    asm.rts()

    asm.org(0xC030)
    asm.rts()  # bank-3 routine; dual-mapped with PRG_HI

    # UxROM bank-number table: bus-conflict-safe latch targets (byte at address N == N-FFE0).
    put(0xFFE0, [0x00, 0x01, 0x02, 0x03])

    # Vector table.
    _put_vectors(put, nmi=0xC00B, reset=0xC000, irq=0xC00B)

    return bytes(prg)


def make_prg_uxhelper():
    """Bank-switch helper ARGUMENT recovery fixture (bead grm-hum). Same 4-bank / 64 KiB
    UxROM shape as nesbanktest.nes (bank 3 == the fixed PRG_HI window, file offset == CPU
    address), carrying the two real-cartridge idioms that grm-3x1 made visible but could
    not recover a value from. Both are transcribed from ROMs whose SHA-256s are pinned in
    tools/banktest/realrom/manifest.tsv; the addresses here are the fixture's, the SHAPES
    are the cartridges'.

    IDIOM 1 -- "argument in Y", from Contra (U) $C13F. The canonical bus-conflict-safe
    UxROM switch: index a table of bank numbers with the argument register, then store the
    byte you just read back to the address you read it from, so the CPU-driven value and
    the ROM byte agree and the board's missing bus isolation cannot corrupt the latch.

      SelectBank ($C140):
        C140  B9 D0 FF   LDA $FFD0,Y      ; bank argument arrives in Y, NOT in A
        C143  99 D0 FF   STA $FFD0,Y      ; mechanism write
        C146  60         RTS

    Before grm-hum the engine recorded this helper's argument register as A -- taken from
    the STA -- and then scanned each call site for an LDA #imm that has nothing to do with
    the bank. Recovering it requires evaluating the helper's own switch site under the call
    site's register environment (the argument is in Y) AND resolving an indexed load whose
    index is a known constant (the table read).

    IDIOM 2 -- "two switches, the last one wins", from Mega Man (U) FUN_d846. A helper
    whose FIRST switch is a plain immediate and whose SECOND is a refless indexed store
    fed by a ROM table read. Before grm-3x1 only the first was visible, so the engine
    confidently reported the wrong bank for every call site; grm-3x1 made the second
    visible, which correctly demoted the whole helper to "unrecoverable" -- and grm-hum
    resolves it to the bank that actually survives the RTS.

      TwoSwitch ($C120):
        C120  A9 03      LDA #$03
        C122  8D D3 FF   STA $FFD3        ; switch #1 -> bank 3
        C125  A9 00      LDA #$00
        C127  0A         ASL A            ; A = 0 (constant across the shift)
        C128  AA         TAX              ; X = 0
        C129  BD 1E D8   LDA $D81E,X      ; index table -> 0x01
        C12C  A8         TAY              ; Y = 1
        C12D  99 D0 FF   STA $FFD0,Y      ; switch #2 -> bank 1  (refless, indexed)
        C130  60         RTS              ; the board is left in bank 1, NOT bank 3

    RESET ($C000) exercises both, and deliberately keeps one honest gap so a future change
    that "fixes" the remaining warnings by guessing fails loudly:

      C000  A0 02      LDY #$02
      C002  20 40 C1   JSR $C140     ; recoverable  -> bank 2
      C005  20 05 80   JSR $8005     ; -> PRG_LO_B2::8005 (the recovery is load-bearing)
      C008  A4 10      LDY $10       ; zero-page RAM -- genuinely not statically knowable
      C00A  20 40 C1   JSR $C140     ; MUST NOT resolve
      C00D  20 20 C1   JSR $C120     ; -> bank 1, regardless of the poison left by $C00A
      C010  20 10 80   JSR $8010     ; -> PRG_LO_B1::8010 (proves switch #2 beat switch #1)
      C013  20 70 C1   JSR $C170     ; makes SetBank2 a real function
      C016  20 60 C1   JSR $C160     ; tail-call helper -> bank 2, NOT its own last switch 3
      C019  20 20 80   JSR $8020     ; -> PRG_LO_B2::8020 (the composition is load-bearing)
      C01C  A9 09      LDA #$09
      C01E  8D D9 FF   STA $FFD9     ; bank 9 on a 4-bank image -- impossible, must warn
      C021  20 80 C1   JSR $C180     ; tail-call cycle -- must WARN, not annotate
      C024  20 90 C1   JSR $C190     ; the cycle's other half -- must also WARN
      C027  4C 27 C0   JMP $C027     ; self loop
      C02A  40         RTI           ; NMI/IRQ handler

    IDIOM 3 -- "the tail call DECLINES": a CYCLE in the tail-call graph (bead grm-432).
    Tail-call composition follows a helper's exit jump to recover the bank live at its
    RETURN; a cycle has no fixpoint to recover, so exitEffect's cycle guard refuses to
    assert anything and every call site warns instead of annotating. Losing an annotation
    beats shipping a wrong bank, and that decline is the whole point of the pass.

      PingA ($C180):                        PingB ($C190):
        C180  A9 01      LDA #$01             C190  A9 02      LDA #$02
        C182  8D D1 FF   STA $FFD1  -> bank 1 C192  8D D2 FF   STA $FFD2  -> bank 2
        C185  4C 90 C1   JMP $C190  ------->  C195  4C 80 C1   JMP $C180  --> back to PingA

    THE CYCLE IS MUTUAL, NOT A SELF-JUMP, AND THAT IS FORCED BY GHIDRA. The shipped
    real-ROM analogue is Mega Man (U) FUN_f105, which tail-jumps to ITSELF at $F10F -- but
    a self-jump is UNREACHABLE from this tier. Ghidra's SharedReturnAnalysisCmd is what
    retypes a tail JMP as CALL_TERMINATOR, and it explicitly skips a jump whose containing
    function's entry IS the jump target ("just an internal jump reference to the top of the
    function"). So a literal self-tail-call stays an ordinary intra-function backward jump:
    it is not terminal, exitInstructions never sees it, and composeTailCalls leaves the
    helper alone. Measured, not assumed -- a $C180/$C185 self-jump build of this fixture
    annotated "bank -> 1 (bank=1) via FUN_c180" at the call site, with no warning at all.
    Two mutually tail-calling functions are the smallest shape Ghidra will actually present
    as a cycle, and they exercise the identical guard. The self-jump branch is pinned at
    Tier 2 by TailCallCompositionProgramTest instead, where the CALL_RETURN override can be
    set directly.

    Note $FFD9 holds 0x09 so the bus-conflict AND is a faithful no-op there: the
    impossible-bank guard must fire on a value the hardware really would have latched,
    not on one the AND had already reduced to something legal.
    """
    prg = bytearray([0x00] * PRG_SIZE)

    # Bank markers at the first byte of each bank (offset $8000 once mapped in). This is
    # also, incidentally, the "bank-identifying byte" idiom Contra uses at $8000 -- see
    # bead A in grm-hum's plan; nothing in this fixture reads it yet.
    _bank_markers(prg, PRG_BANKS, PRG_BANK_SIZE)

    # Bank 1's routine at CPU $8010, bank 2's at CPU $8005 and $8020 -- the retarget targets.
    prg[1 * PRG_BANK_SIZE + 0x0010] = 0x60  # RTS
    prg[2 * PRG_BANK_SIZE + 0x0005] = 0x60  # RTS
    prg[2 * PRG_BANK_SIZE + 0x0020] = 0x60  # RTS (tail-call test's target)

    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)

    # --- RESET ---
    asm.org(0xC000)
    asm.ldy_imm(0x02)
    asm.jsr(0xC140)  # recoverable -> bank 2
    asm.jsr(0x8005)  # -> PRG_LO_B2::8005
    asm.ldy_zp(0x10)  # RAM -- unrecoverable on purpose
    asm.jsr(0xC140)  # must NOT resolve
    asm.jsr(0xC120)  # -> bank 1
    asm.jsr(0x8010)  # -> PRG_LO_B1::8010
    asm.jsr(0xC170)  # makes SetBank2 a real function
    asm.jsr(0xC160)  # tail-call helper -> bank 2, NOT 3
    asm.jsr(0x8020)  # -> PRG_LO_B2::8020
    asm.lda_imm(0x09)
    asm.sta_abs(0xFFD9)  # impossible bank 9 of 4
    asm.jsr(0xC180)  # tail-call CYCLE -- must WARN
    asm.jsr(0xC190)  # makes PingB a real function
    asm.jmp(asm.label())  # self loop
    asm.rti()

    # --- TailSwitch ($C160) / SetBank2 ($C170): the MEGA MAN FUN_d846 -> FUN_c3b3 shape ---
    # TailSwitch's own highest-address switch says bank 3, but it does not RETURN -- it tail
    # jumps to SetBank2, which latches bank 2 and returns to TailSwitch's caller. So the bank
    # live after JSR $C160 is 2. Summarizing a helper by the last switch in its OWN body gets
    # this wrong, which is exactly what Mega Man's FUN_d846/FUN_d131/FUN_c55d do to $C3B3.
    # SetBank2 is JSR'd directly from RESET as well, so Ghidra makes it a separate function
    # and the JMP is a genuine inter-function tail call rather than an intra-function jump
    # that would fold the two bodies together and hide the whole problem.
    asm.org(0xC160)
    asm.lda_imm(0x03)
    asm.sta_abs(0xFFD3)  # switch -> bank 3
    asm.jmp(0xC170)  # TAIL CALL -- control leaves here
    asm.org(0xC170)
    asm.lda_imm(0x02)
    asm.sta_abs(0xFFD2)  # switch -> bank 2
    asm.rts()

    # --- PingA ($C180) / PingB ($C190): the tail-call CYCLE, the DECLINE half of grm-hum's
    # composition pass (bead grm-432). Each helper commits a bank and then tail-jumps to the
    # other, so composing either one's exit effect walks back into itself and there is no
    # fixpoint to recover. exitEffect's cycle guard refuses instead, and both call sites must
    # get a WARNING bookmark and NO bank annotation -- while $C182 (the switch inside PingA's
    # body) keeps its own annotation, because the decline is about what is live at the RETURN,
    # not about failing to see the write. See the docstring for why this is a mutual cycle
    # rather than Mega Man's literal FUN_f105 self-jump: Ghidra will not type a self-jump as a
    # call, so that exact shape is unreachable from this tier and is pinned at Tier 2 instead.
    # Both are JSR'd from RESET so Ghidra makes each a real function and each JMP is a genuine
    # inter-function tail call rather than an intra-function jump.
    asm.org(0xC180)
    asm.lda_imm(0x01)
    asm.sta_abs(0xFFD1)  # switch -> bank 1
    asm.jmp(0xC190)  # TAIL CALL -> PingB
    asm.org(0xC190)
    asm.lda_imm(0x02)
    asm.sta_abs(0xFFD2)  # switch -> bank 2
    asm.jmp(0xC180)  # TAIL CALL -> PingA: THE CYCLE

    # --- TwoSwitch ($C120): Mega Man FUN_d846 idiom ---
    asm.org(0xC120)
    asm.lda_imm(0x03)
    asm.sta_abs(0xFFD3)  # switch #1 -> bank 3
    asm.lda_imm(0x00)
    asm.asl_a()
    asm.tax()  # X = 0
    asm.lda_absx(0xD81E)  # -> 0x01
    asm.tay()  # Y = 1
    asm.sta_absy(0xFFD0)  # switch #2 -> bank 1
    asm.rts()

    # --- SelectBank ($C140): Contra $C13F idiom ---
    asm.org(0xC140)
    asm.lda_absy(0xFFD0)
    asm.sta_absy(0xFFD0)
    asm.rts()

    # Index table read by TwoSwitch with a statically known X=0. Sited well away from the
    # bank table so a scan that confuses the two cannot accidentally pass.
    put(0xD81E, [0x01])

    # UxROM bank-number table: bus-conflict-safe latch targets, byte at $FFD0+N == N.
    put(0xFFD0, [0x00, 0x01, 0x02, 0x03])
    # Impossible-bank probe target: 0x09 so the bus-conflict AND does not launder it.
    put(0xFFD9, [0x09])

    # Vector table. $C02A is the RTI at the end of RESET above -- NOT a hand-copied constant,
    # because that is what went wrong here (bead grm-o59): these vectors said $C01B, the RTI's
    # address back when RESET was shorter, and every later addition to RESET pushed the RTI
    # further away without moving them. By the time it was caught, $C01B was the third byte of
    # `JSR $8020` at $C019 and the RTI had drifted twice, to $C024 and then to $C02A.
    #
    # It stayed benign only by luck: $80 is not a valid 6502 opcode, so nothing disassembled at
    # the vector target and the dump stayed clean. A vector pointing into the middle of an
    # instruction is precisely what this fixture family exists to NOT model by accident, and it
    # would have gone live the moment an opcode-table change made $80 decode.
    _put_vectors(put, nmi=0xC02A, reset=0xC000, irq=0xC02A)

    return bytes(prg)


def make_prg_skip():
    """6502 SKIP-IDIOM recovery fixture (bead grm-pfp) -- the only end-to-end regression
    path ghidra_scripts/FixSkipInstructions.java has. Same 4-bank / 64 KiB UxROM shape as
    nesbanktest.nes and make_prg_uxhelper() above (bank 3 == the fixed PRG_HI window, so
    file offset == CPU address and _bank3_putter can address bank 3 by CPU address).

    THE IDIOM. A "skip" (BIT-skip / skip2 / skipword) is a harmless instruction whose
    OPERAND BYTES are themselves a valid instruction. Entering at the carrier consumes them
    as data; entering one byte later executes them as code -- two entry points, one shared
    tail, no branch. The shape is transcribed from Wizards & Warriors (U) $BC05, whose
    SHA-256 is pinned in tools/banktest/realrom/manifest-gme.tsv:

      bc05:  LDA #$02
      bc07:  BIT $03A9        ; assembles as 2C A9 03
             JMP $FF69        ; the shared tail -- a far-call bank helper
      bc08:   LDA #$03        ; ... i.e. the A9 03 operand bytes of the BIT above

    $BC05 is disassembled first, so $BC08's bytes are already claimed as the BIT's operand
    and Ghidra can create neither an instruction nor a function there. In wizwarr that
    silently deletes a whole call site -- and with it the bank that site establishes. The
    script repairs the carrier with setLengthOverride + disassemble + a function at the
    recovered entry: the ADDRESSES below are the fixture's, the SHAPE is the cartridge's.

    THREE SITES, one per confidence tier the script classifies, because the tiering is the
    part that can regress in either direction -- into a miss or into a wrong answer.

    SITE A ($C150) -- REFERENCED, the dispositive tier, and the only site with bank
    criteria on it. RESET JSRs the hidden entry $C158 directly, so a flow reference already
    lands on the offcut, which is upstream FixOffcutInstructionScript's own criterion:

      C150  A9 02      LDA #$02
      C152  8D D2 FF   STA $FFD2    ; the VISIBLE entry's OWN switch -> bank 2
      C155  A9 02      LDA #$02     ; the latch argument for the visible stream
      C157  2C A9 01   BIT $01A9    ; carrier; operand bytes A9 01 == LDA #$01
      C15A  AA         TAX          ; ... the shared tail: Latch A's entry
      (hidden entry $C158: LDA #$01, falling through into the same TAX at $C15A)

    Both entries end in the same bus-conflict-safe UxROM latch, with the bank number
    arriving in A -- wizwarr's shared tail is likewise a bank helper, which is exactly why
    losing the hidden entry loses a bank:

      C15A  AA         TAX          ; Latch A (its own Ghidra function; see below)
      C15B  9D D0 FF   STA $FFD0,X  ; value == X == bank; table byte at $FFD0+N is N
      C15E  60         RTS

    So $C150 asserts bank 2 and $C158 asserts bank 1, and RESET follows each with a JSR
    into the corresponding bank's overlay. The two banks are deliberately DIFFERENT: a
    repair that let the visible stream fall through into the hidden LDA -- the silent
    disaster the script's fix() guards against, and VerifyBankTest's S3 -- would change the
    answer at a real call site rather than coinciding with the right one.

    WHY THE VISIBLE ENTRY GETS ITS OWN SWITCH AT $C152, rather than relying on the latch
    like the hidden entry does. MEASURED, not assumed: with both entries relying on the
    shared latch, exactly ONE of the two call sites resolves. Both $C150 and $C158 are then
    fallthrough wrappers (grm-2dr's shape) into the same helper, the engine admits one of
    them, and which one it admits moved between runs of otherwise identical images -- the
    offcut usually won, leaving JSR $C150 with no annotation at all. That is an analyzer
    limitation, not something this fixture can or should assert about: a skip carrier is
    inherently two paths through one instruction stream, and a path-insensitive summary has
    only one answer to give. Giving the visible entry a switch of its own takes it off the
    contested mechanism entirely, so both call sites resolve, both retargets are pinned,
    and the criteria stay about the REPAIR instead of about wrapper admission order.

    LATCH A IS REACHED BY A DIRECT JSR FROM RESET ($C014), which is what makes it its own
    Ghidra function -- the same trick make_prg_uxhelper() uses on SetBank2. Without it the
    latch is merely the tail of FUN_c150's body, the recovered $C158 entry is a
    two-instruction stub falling into the middle of another function, and no exit effect
    can be recovered for it. Latch B ($C175) is called from $C019 for the same reason.

    SITE B ($C170) -- STRONG, the tier that has to find its OWN evidence. Nothing anywhere
    in the image references $C173 (asserted in main()), so upstream's reference gate has
    nothing to fire on and only the pattern match can reach the entry. Its corroboration is
    that the instruction falling through INTO the carrier (LDA #$02) has the same mnemonic
    as the hidden one (LDA #$01) -- two entries choosing between alternative parameter
    loads before converging, which is what a hand-written skip almost always looks like:

      C170  A9 02      LDA #$02
      C172  2C A9 01   BIT $01A9    ; carrier; hides LDA #$01 at $C173
      C175  AA         TAX          ; shared tail: Latch B
      C176  9D D0 FF   STA $FFD0,X
      C179  60         RTS

    SITE C ($C180) -- WEAK, and the anti-overreach case. MUST NOT be touched by default.
    BIT $10A5 hides a perfectly valid LDA $10, structurally indistinguishable from a real
    skip, but nothing corroborates it: SEC is not LDA and no reference lands on $C182.
    Firing here would truncate a genuine memory read AND invent an instruction inside its
    operand -- two real instructions destroyed to manufacture one imaginary entry point.
    This is why the script tiers at all rather than acting on structure alone:

      C180  38         SEC
      C181  2C A5 10   BIT $10A5    ; operand bytes A5 10 == LDA $10 -- valid, uncorroborated
      C184  60         RTS

    The bank-number table at $FFD0 is the identity (byte at $FFD0+N == N) so the UxROM
    strategy's bus-conflict AND is a faithful no-op for a correctly recovered bank, and
    $FFD2 holds 0x02 for the same reason at the visible entry's own store.
    """
    prg = bytearray([0x00] * PRG_SIZE)

    # Bank markers at the first byte of each bank (offset $8000 once mapped in). Bank 3's
    # lands at file offset 0xC000, which IS CPU $C000, so RESET's first opcode overwrites
    # it -- same as make_prg_uxhelper(); the markers are a hex-dump convenience only.
    _bank_markers(prg, PRG_BANKS, PRG_BANK_SIZE)

    # The retarget targets: bank 1's routine at CPU $8010, bank 2's at CPU $8005.
    prg[1 * PRG_BANK_SIZE + 0x0010] = 0x60  # RTS
    prg[2 * PRG_BANK_SIZE + 0x0005] = 0x60  # RTS

    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)

    # --- RESET ---
    asm.org(0xC000)
    asm.jsr(0xC150)  # site A, VISIBLE entry -> bank 2
    asm.jsr(0x8005)  # -> PRG_LO_B2::8005
    asm.jsr(0xC158)  # site A, HIDDEN entry -> bank 1
    asm.jsr(0x8010)  # -> PRG_LO_B1::8010, the payoff
    asm.jsr(0xC170)  # site B's visible entry
    asm.jsr(0xC180)  # the WEAK decoy
    asm.lda_imm(0x00)
    asm.jsr(0xC15A)  # makes Latch A its own function
    asm.lda_imm(0x00)
    asm.jsr(0xC175)  # makes Latch B its own function
    asm.jmp(asm.label())  # self loop
    asm.rti()

    # --- Site A ($C150): REFERENCED. RESET JSRs $C158, so a flow reference already lands on
    # the offcut and upstream's own gate would fire -- if anything had put it there. The
    # switch at $C152 belongs to the VISIBLE stream alone and is what keeps that stream's
    # call site off the contested wrapper mechanism; see the docstring. ---
    asm.org(0xC150)
    asm.lda_imm(0x02)
    asm.sta_abs(0xFFD2)  # visible entry's OWN switch -> 2
    asm.lda_imm(0x02)  # latch argument, visible stream
    asm.bit_abs(0x01A9)  # carrier; hides LDA #$01 at $C158
    asm.tax()  # <- Latch A entry: the SHARED TAIL
    asm.sta_absx(0xFFD0)  # value == X == bank
    asm.rts()

    # --- Site B ($C170): STRONG. Nothing references $C173, so only the pattern match plus
    # the LDA/LDA fallthrough corroboration can reach it. No bank criteria ride on this
    # site -- its whole job is to prove the STRONG tier fires with no reference to lean
    # on, which is the half of the classifier that is net-new relative to upstream. ---
    asm.org(0xC170)
    asm.lda_imm(0x02)
    asm.bit_abs(0x01A9)  # carrier; hides LDA #$01 at $C173
    asm.tax()  # <- Latch B entry: the SHARED TAIL
    asm.sta_absx(0xFFD0)
    asm.rts()

    # --- Site C ($C180): WEAK decoy. The hidden LDA $10 is a real, ordinary operand of a
    # real, ordinary BIT; "repairing" it would destroy both instructions. Must be REPORTED
    # (the SKIPFIX summary line pins weak=1) and NOT applied. ---
    asm.org(0xC180)
    asm.sec()  # mnemonic != LDA: no corroboration
    asm.bit_abs(0x10A5)  # operand bytes A5 10 == LDA $10
    asm.rts()

    # UxROM bank-number table: identity, so the bus-conflict AND is a no-op (byte == index).
    put(0xFFD0, [0x00, 0x01, 0x02, 0x03])

    # Vector table.
    _put_vectors(put, nmi=0xC01F, reset=0xC000, irq=0xC01F)

    return bytes(prg)


def make_prg_mmc2():
    """MMC2 (bead grm-tas, machines/nes-mmc2.yaml, iNES mapper 9) end-to-end fixture.

    8 x 8 KiB PRG banks (64 KiB): W8000 ($8000-$9FFF) is the switchable window; WA000/
    WC000/WE000 ($A000-$FFFF) are ALWAYS the last three banks (5, 6, 7) -- fixed, no PRG
    mode. Bank 7's file base (7 * 0x2000 = 0xE000) equals WE000's CPU base, and banks 5/6
    immediately precede it, so file offset == CPU address across the WHOLE $A000-$FFFF
    range (not just the last bank, unlike the UxROM-family fixtures) -- put() below relies
    on this directly, no bank3-style CPU-address translation needed.

    RESET runs from $E000 (bank 7, home -- fixed regardless of prg_bank) and:
      1. Selects prg_bank=2 via a single write to $A005 (anywhere in $A000-$AFFF works;
         $A005 is deliberately non-canonical, proving the mechanism decodes the whole
         4 KiB register range, not one fixed address).
      2. Writes a decoy value to $B000 (the CHR0 register, immediately past $AFFF) that
         would corrupt prg_bank to 5 if the memory-latch mechanism's start/end decode
         were wrong (whole-range instead of $A000-$AFFF-only) -- mirrors nesbandaitest's
         decoy-write proof of address-decode correctness.
      3. JSRs to $8005, which must resolve into W8000_B2's overlay -- proof prg_bank
         survived the decoy at 2, not 5.

    RESET ($E000):
      E000  A9 02        LDA #$02        ; prg_bank = 2
      E002  8D 05 A0     STA $A005       ; PRG register write, non-canonical address
      E005  A9 05        LDA #$05        ; decoy value (would be prg_bank=5, WRONG, if the
                          mechanism wrongly claimed $B000 too)
      E007  8D 00 B0     STA $B000       ; CHR0 register write -- must NOT move prg_bank
      E00A  20 05 80     JSR $8005       ; -> W8000_B2::8005 (load-bearing: proves prg_bank
                          is still 2, and that the CHR write was correctly a no-op)
      E00D  4C 0D E0     JMP $E00D       ; self loop
      E010  40           RTI             ; NMI/IRQ handler

    Bank 2's routine at CPU $8005 (file offset 2 * 0x2000 + 5 = 0x4005): RTS.
    """
    prg = bytearray([0x00] * MMC2_PRG_SIZE)

    # Bank markers at the first byte of each bank (harmless trace, matches the other
    # fixtures' convention). Bank 7's marker is overwritten by RESET's own code below
    # (same collision every other fixture's home/fixed bank has -- see module doc).
    _bank_markers(prg, MMC2_BANKS, MMC2_BANK_SIZE)

    # Bank 2's JSR target at CPU $8005 -> file offset 2 * 0x2000 + 5.
    prg[2 * MMC2_BANK_SIZE + 0x0005] = 0x60  # RTS

    bank7_base = 7 * MMC2_BANK_SIZE
    assert bank7_base == 0xE000

    def put(cpu_addr, data):
        # File offset == CPU address across the whole $A000-$FFFF range (see module doc).
        prg[cpu_addr:cpu_addr + len(data)] = bytes(data)
    asm = _Asm(prg, 0xE000, 0xE000)

    asm.org(0xE000)
    asm.lda_imm(0x02)
    asm.sta_abs(0xA005)  # PRG register -> prg_bank=2
    asm.lda_imm(0x05)  # decoy
    asm.sta_abs(0xB000)  # CHR0 register -- must not latch
    asm.jsr(0x8005)  # -> W8000_B2::8005
    asm.jmp(asm.label())  # self loop
    asm.rti()  # NMI/IRQ handler

    # Vector table.
    _put_vectors(put, nmi=0xE010, reset=0xE000, irq=0xE010)

    return bytes(prg)


def make_prg_mmc5():
    """MMC5 (bead grm-fxm, machines/nes-mmc5.yaml, iNES mapper 5) end-to-end fixture.

    8 x 8 KiB PRG banks (64 KiB). Unlike every other NES board fixture in this module,
    MMC5 has NO register-less fixed PRG window in any mode -- $5117 (the register that
    covers the very top of the map in every mode) is a live register even in the home
    mode. What pins the top of the map at power-on is instead an IMAGE-RELATIVE
    initial_state seed (bead grm-y0ml): machines/nes-mmc5.yaml seeds bank_5117 with
    "(image_size >> 13) - 1", which the LOADER resolves against this fixture's own PRG
    size -- (0x10000 >> 13) - 1 = 7, the last 8 KiB bank. So RESET/NMI/IRQ and the vector
    table live in bank 7, and file offset == CPU address across the whole $E000-$FFFF
    window (bank 7 starts at file offset 0xE000).

    THAT RESOLUTION IS WHAT THIS FIXTURE ASSERTS. The criteria below are reachable only
    if the loader evaluated the expression AND the analyzer read the resolved seed back:
    under the pre-grm-y0ml literal-0 seed the vector table would be read out of bank 0
    and the post-mode-change retarget (M2) would land in the bank-0 instance of mode 0's
    window rather than the bank-7 one.

    RESET runs from mode 3 (four 8K banks, the descriptor's home mode, matching
    initial_state) at CPU $E000 (bank_5117=7, home). It:
      1. Switches bank_5114 (mode 3's $8000-$9FFF register) to bank 1 and JSRs into it
         -- an ordinary within-mode bank-switch-and-call, the same shape as every other
         board's simplest fixture (proves the memory-latch mechanism at a bare fixed
         address, one of five independent instances on this board).
      2. Switches prg_mode from 3 to 0 (four 8K windows -> one 32 KiB window) -- the
         PRG MODE CHANGE the bead asked to exercise if expressible. bank_5117 is
         untouched by this switch (still 7), so mode 0's single 32 KiB window
         ((bank_5117 >> 2) * 0x8000 = 0x8000) covers the image's TOP HALF at a DIFFERENT
         CPU base ($8000 instead of $E000, since mode 0 has no separate $E000 window at
         all) -- so continuing execution needs an explicit JMP to a CPU address that
         lands on freshly-placed code under the NEW mapping (nesmodetest.nes's "hop to
         the fixed window" trick, adapted: here nothing in mode 0 is fixed, so the JMP
         targets a small self-loop placed at a CPU offset chosen to be clear of RESET's
         own bytes).
      3. JMPs to $8100 (mode 0, bank_5117=7 -> file offset 0x8000 + 0x100): a self-loop
         that exists solely so the retargeted JMP has somewhere to land -- proof the
         engine built a mode-0 window arrangement and retargeted into it, the
         mode-dependent-layout counterpart to nesmodetest's F2. The overlay it must land
         in is W8000_M0_B7, named for the RESOLVED bank_5117 value: a build that ignored
         the image-relative seed would retarget to W8000_M0_B0 instead.

    RESET ($E000, file offset 0xE000 -- bank_5117 resolves to 7, so file offset == CPU
    address across $E000-$FFFF):
      E000  A9 01        LDA #$01
      E002  8D 14 51     STA $5114       ; bank_5114 = 1 (mode 3 unchanged)
      E005  20 00 80     JSR $8000       ; -> W8000 (mode 3, bank 1) retargeted overlay
      E008  A9 00        LDA #$00
      E00A  8D 00 51     STA $5100       ; prg_mode 3 -> 0 (MODE CHANGE)
      E00D  4C 00 81     JMP $8100       ; -> mode 0's 32K window, self-loop at file 0x100
      E020  40           RTI             ; NMI/IRQ handler

    Bank 1's routine at CPU $8000 (file offset 1 * 0x2000 = 0x2000): RTS.
    Mode-0 self-loop at CPU $8100 (file offset 0x8100, inside bank 4): JMP $8100 (self).
    """
    prg = bytearray([0x00] * MMC5_PRG_SIZE)

    # Bank markers at the first byte of each bank (harmless trace, matches the other
    # fixtures' convention). Bank 0's marker is overwritten by RESET's own code below,
    # same collision every other fixture's home bank has.
    _bank_markers(prg, MMC5_BANKS, MMC5_BANK_SIZE)

    # Bank 1's JSR target at CPU $8000 (mode 3, bank_5114=1) -> file offset 1 * 0x2000.
    prg[1 * MMC5_BANK_SIZE] = 0x60  # RTS

    def put(cpu_addr, data):
        # bank_5117's initial_state resolves to the image's last 8 KiB bank (7 here), so
        # the mode-3 $E000-$FFFF window maps file 0xE000-0xFFFF: file offset == CPU
        # address for everything this helper places. See the docstring.
        off = cpu_addr - 0xE000 + MMC5_TOP_BANK * MMC5_BANK_SIZE
        prg[off:off + len(data)] = bytes(data)
    asm = _Asm(prg, 0xE000, MMC5_TOP_BANK * MMC5_BANK_SIZE)

    asm.org(0xE000)
    asm.lda_imm(0x01)
    asm.sta_abs(0x5114)  # bank_5114 -> 1
    asm.jsr(0x8000)  # -> W8000 mode3/bank1 overlay
    asm.lda_imm(0x00)
    asm.sta_abs(0x5100)  # prg_mode 3 -> 0
    asm.jmp(0x8100)  # -> mode 0 window, self-loop
    asm.org(0xE020)
    asm.rti()  # NMI/IRQ handler

    # Mode 0's self-loop marker, placed directly at its file offset: mode 0's 32K window
    # maps file offset (bank_5117 >> 2) * 0x8000 + (CPU - 0x8000), and with the resolved
    # bank_5117 = 7 that is 0x8000 + (CPU - 0x8000) = CPU, so CPU $8100 -> file 0x8100.
    mode0_loop = ((MMC5_TOP_BANK >> 2) * 0x8000) + 0x0100
    loop = _Asm(prg, 0x8100, mode0_loop)
    loop.jmp(loop.label())  # self-loop at $8100

    # Vector table (mode-3 home window, bank_5117=7: file offset == CPU address).
    _put_vectors(put, nmi=0xE020, reset=0xE000, irq=0xE020)

    return bytes(prg)


def make_prg_mmc5wrap():
    """MMC5 BANK-NUMBER WRAPPING fixture (bead grm-p25h, machines/nes-mmc5.yaml).

    Same 8 x 8 KiB / 64 KiB shape and same home arrangement as make_prg_mmc5() (mode 3,
    bank_5117 resolving to the image's last 8 KiB bank = 7, so RESET at CPU $E000 lives at
    file offset 0xE000). What it adds is the idiom that make_prg_mmc5() does NOT exercise
    and that real cartridges use constantly.

    THE IDIOM. An MMC5 bank register is 7 bits wide -- enough for 4 MiB of PRG -- on every
    cartridge, whatever that cartridge's actual size. A smaller cart simply does not have
    the high PRG address lines, so the ASIC truncates the number. Games write high bank
    numbers and rely on that: Romance of the Three Kingdoms 2's init writes $E0/$E1/$FE
    (96/97/126) to $5114/$5115/$5116 on a 32-bank cart, meaning banks 0/1/30. Before
    grm-p25h those recovered values named banks the image has no slice for, so nothing
    retargeted and rtk2 resolved ZERO overlays -- a total failure, not a partial one.

    WHAT THIS FIXTURE PINS, on an 8-bank image where the mask is therefore & 7:
      1. An OUT-OF-RANGE write wraps: bank_5114 = $29 (41) selects 41 & 7 = 1, so the
         following JSR $8000 must retarget into W8000_M3_B1 -- the CANONICAL overlay, the
         one the hardware would really have selected. Pre-fix this asked for a
         nonexistent W8000_M3_B41 and retargeted nothing.
      2. The annotation shows BOTH numbers ("bank_5114=41 (wraps to 1)"), never the
         wrapped value alone: silently rewriting 41 as 1 would turn a genuine
         value-recovery bug into a quiet plausible answer, which is the diagnostic the
         impossible-bank warning exists to preserve.
      3. An IN-RANGE write is untouched: bank_5115 = 3 stays 3, annotates with no "wraps
         to" text at all, and retargets into WA000_M3_B3. That is the control that keeps
         canonicalization from reading as "rewrite every bank".

    All three sites stay in mode 3 (no PRG mode change -- nesmmc5test already covers that
    axis, and mixing the two would make a moved golden line ambiguous between them).

    RESET ($E000, file offset 0xE000 -- bank_5117 resolves to 7):
      E000  A9 29        LDA #$29        ; 41: OUT OF RANGE on an 8-bank image
      E002  8D 14 51     STA $5114       ; bank_5114 = 41 -> wraps to 1
      E005  20 00 80     JSR $8000       ; -> W8000_M3_B1 (canonical overlay)
      E008  A9 03        LDA #$03        ; 3: in range, the control
      E00A  8D 15 51     STA $5115       ; bank_5115 = 3 -> no wrap
      E00D  20 00 A0     JSR $A000       ; -> WA000_M3_B3
      E010  4C 10 E0     JMP $E010       ; self-loop
      E020  40           RTI             ; NMI/IRQ handler

    Bank 1's routine at CPU $8000 (file offset 1 * 0x2000 = 0x2000): RTS.
    Bank 3's routine at CPU $A000 (file offset 3 * 0x2000 = 0x6000): RTS.
    """
    prg = bytearray([0x00] * MMC5_PRG_SIZE)

    # Bank markers at the first byte of each bank (same harmless trace convention as every
    # other fixture); banks 1 and 3 are then overwritten with their RTS below.
    _bank_markers(prg, MMC5_BANKS, MMC5_BANK_SIZE)

    prg[1 * MMC5_BANK_SIZE] = 0x60  # RTS -- W8000 mode3/bank_5114=1 (the WRAPPED target)
    prg[3 * MMC5_BANK_SIZE] = 0x60  # RTS -- WA000 mode3/bank_5115=3 (the in-range control)

    def put(cpu_addr, data):
        # bank_5117's initial_state resolves to the image's last 8 KiB bank (7 here), so
        # the mode-3 $E000-$FFFF window maps file 0xE000-0xFFFF one-to-one.
        off = cpu_addr - 0xE000 + MMC5_TOP_BANK * MMC5_BANK_SIZE
        prg[off:off + len(data)] = bytes(data)
    asm = _Asm(prg, 0xE000, MMC5_TOP_BANK * MMC5_BANK_SIZE)

    asm.org(0xE000)
    asm.lda_imm(0x29)  # 41 -- out of range
    asm.sta_abs(0x5114)  # bank_5114 -> 41, wraps to 1
    asm.jsr(0x8000)  # -> W8000_M3_B1
    asm.lda_imm(0x03)  # 3 -- in range
    asm.sta_abs(0x5115)  # bank_5115 -> 3, no wrap
    asm.jsr(0xA000)  # -> WA000_M3_B3
    asm.jmp(asm.label())  # self-loop
    asm.org(0xE020)
    asm.rti()  # NMI/IRQ handler

    # Vector table (mode-3 home window, bank_5117=7: file offset == CPU address).
    _put_vectors(put, nmi=0xE020, reset=0xE000, irq=0xE020)

    return bytes(prg)


def make_prg_mirrortest():
    """Bank-MIRROR derive/observe/consume/annotate/retarget end-to-end fixture (bead
    grm-mej.2 increment 2, Tier 3). Same 4-bank / 64 KiB UxROM shape as the other UxROM
    fixtures (machines/nes-uxrom.yaml: memory-latch, shift=0, mask=0x0F, bus_conflict,
    range $8000-$FFFF). 4 realized PRG_LO banks clears BankMirrors.MIN_IDENTIFYING_BANKS
    (3) with one bank of headroom.

    IDENTIFYING OFFSET IS $8200, NOT $8000. Bank 3 is dual-mapped: it is both the fixed
    PRG_HI window ($C000-$FFFF, where RESET's own code lives) and, because PRG_LO's
    switchable window covers the whole image, the overlay PRG_LO_B3 ($8000-$BFFF content
    identical to bank 3's file bytes). RESET's own opcodes therefore stomp on whatever
    bank 3 holds at low PRG_LO offsets -- offset 0 (Contra's real convention, and every
    other fixture's marker byte) collides with $C000, RESET's very first opcode. $8200
    (file $C200 in bank 3) sits safely past this fixture's code, which never reaches
    $C114.

    Tier 2 (BankMirrorConsumptionProgramTest) already pins the per-kind resolve/decline
    rules in isolation. This fixture's job is the pipeline Tier 2 cannot exercise: a real
    derive pass finding these addresses from program content/code, BoardBankAnalyzer
    handing them to the strategy between its two dataflow passes, consumption changing a
    real switch site's recovered bank, that bank retargeting a real overlay reference, and
    (grm-mej.2 SS2d) the per-site effectDependsOnPriorState override keeping an unrelated
    unresolved latch site from fabricating a bank-requirement violation.

    RESET ($C000):
      C000  A9 02        LDA #$02
      C002  8D D2 FF     STA $FFD2       ; latch -> bank 2 ($FFD2 = 0x02, bus-conflict-safe)
      C005  AD 00 82     LDA $8200       ; ROM_IDENTIFYING mirror: bank 2's own identifying
                          byte (every realized bank's $8200 == that bank's number)
      C008  8D D2 FF     STA $FFD2       ; re-latch FROM THE MIRROR -- must resolve to
                          bank 2 (not poison), since it is a genuine re-latch of the live
                          bank read back through a ROM offset, not a fresh guess
      C00B  20 05 80     JSR $8005       ; load-bearing: retargets into PRG_LO_B2::8005
                          only because C008 resolved
      C00E  A9 01        LDA #$01
      C010  85 42        STA $42         ; WRITE_THROUGH shadow store #1 (bank 1)
      C012  8D D1 FF     STA $FFD1       ; latch -> bank 1 ($FFD1 = 0x01)
      C015  A9 03        LDA #$03
      C017  85 42        STA $42         ; WRITE_THROUGH shadow store #2 (bank 3) --
                          corroboration: 2 distinct store sites into $42
      C019  8D D3 FF     STA $FFD3       ; latch -> bank 3 ($FFD3 = 0x03)
      C01C  A5 42        LDA $42         ; WRITE_THROUGH mirror: $42 tracks the live bank
      C01E  8D D3 FF     STA $FFD3       ; re-latch FROM THE SHADOW -- must resolve to
                          bank 3 from tracked state
      C021  A9 01        LDA #$01        ; H1 ORDERING (Castlevania 2's shape): the
                          forwarded immediate (1) DISAGREES with tracked state (3)
      C023  85 42        STA $42         ; plain RAM store -- NOT a mechanism write ($42
                          is outside $8000-$FFFF)
      C025  A5 42        LDA $42         ; local store-to-load forwarding must win over
                          the mirror: this must read back the JUST-STORED 1, not the
                          stale tracked bank 3
      C027  8D D1 FF     STA $FFD1       ; latch -> bank 1 (the forwarded value), proving
                          forwarding outranks resolveMirrorLoad
      C02A  AD 00 82     LDA $8200       ; SAVE_SLOT derivation shape (TMNT's cec0): read
                          the current bank back...
      C02D  85 59        STA $59         ; ...and stash it in $59 immediately before...
      C02F  8D D1 FF     STA $FFD1       ; ...re-committing the SAME bank (1) -- this is
                          the walk BankMirrors.Discovery needs to type $59 SAVE_SLOT
                          (read-back-then-restore), never WRITE_THROUGH
      C032  A5 30        LDA $30         ; poisons tracked bank state to UNKNOWN before
      C034  8D DA FF     STA $FFDA       ; the call below ($FFDA = 0xFF, bus-conflict
                          AND is then a no-op, so this stays genuinely unresolvable) --
                          needed so the requirement-violation guard below is a real test,
                          not a vacuous one (a caller that already knows the bank can
                          never trip the callee's entry requirement regardless of the bug)
      C037  20 00 C1     JSR $C100       ; SS2D GUARD CHECKPOINT -- see FUN_C100 below
      C03A  4C 3A C0     JMP $C03A       ; self loop
      C03D  40           RTI             ; NMI/IRQ handler

    FUN_C100 -- the SS2d (grm-mej.2 "requiresOnEntry" guard) fixture. Two switch sites
    whose value recovery declines for reasons that have NOTHING to do with the bank being
    unknown on entry, followed by one plain, always-resolvable switch:

      C100  A5 59        LDA $59         ; SAVE_SLOT DECLINES: $59 holds the OLD bank by
                          intent (see the derivation above) -- resolving it from state
                          would ship a confidently WRONG bank, so it must not
      C102  8D DB FF     STA $FFDB       ; latch write; must stay UNRESOLVED (warning
                          bookmark, no "bank ->") -- $FFDB = 0xFF keeps the bus-conflict
                          AND a no-op so the unresolved-ness isn't accidentally laundered
      C105  A5 31        LDA $31         ; ANTI-OVERREACH (U3-shaped): a RAM cell with NO
                          shadow and no in-block store at all -- not derived as anything
      C107  8D DC FF     STA $FFDC       ; must ALSO stay UNRESOLVED ($FFDC = 0xFF, same
                          reason)
      C10A  A9 01        LDA #$01        ; the LAST (max-address) switch site in this
                          function -- plain immediate, unconditionally resolvable
      C10C  8D D1 FF     STA $FFD1       ; -- so depositHelperArgument's mini-inline
                          (which re-evaluates exactly this site) hands the JSR $C100 call
                          site a FULLY KNOWN effect regardless of caller registers. That
                          keeps this call OUT of the ordinary "helper argument could not
                          be recovered" warning path, which is what makes the guard below
                          a clean read: any WARNING that lands on JSR $C100 (C037) can
                          only have come from the bank-requirement-violation check.
      C10F  60           RTS

    THE GUARD ITSELF: before grm-mej.2's per-site effectDependsOnPriorState override
    landed alongside cacheable()->false, C102 and C107 -- unresolved for reasons that have
    nothing to do with missing entry state -- would each have been credited (under the
    old !cacheable() strategy-wide default) with "this site needed the bank known on
    entry, and didn't have it". That would set FUN_C100's requiresOnEntry nonzero, which
    (bank genuinely unknown at C037, by construction above) propagates straight to a fresh
    "Bank state requirement violated" WARNING bookmark AT C037 -- a confident-sounding but
    entirely spurious finding, invented out of two sites that were never asking for
    anything the caller could have supplied. The fix asks the question per SITE instead
    (did THIS site actually consult a bank mirror and come up empty?), and C102/C107
    never do (SAVE_SLOT and "not a mirror at all" both decline before ever setting that
    flag) -- so FUN_C100's requiresOnEntry stays 0 and C037 gets no such bookmark.
    """
    prg = bytearray([0x00] * PRG_SIZE)

    IDENT_OFFSET = 0x0200  # see module doc above for why not offset 0 on this board

    # ROM_IDENTIFYING marker: byte IDENT_OFFSET of every realized PRG_LO bank equals that
    # bank's own number (Contra's $8000 convention, relocated -- see module doc).
    _bank_markers(prg, PRG_BANKS, PRG_BANK_SIZE, IDENT_OFFSET)

    # Bank 2's routine at CPU $8005 -- the JSR target once bank 2 is (re-)selected.
    prg[2 * PRG_BANK_SIZE + 0x0005] = 0x60  # RTS

    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)

    # --- RESET ---
    asm.org(0xC000)
    asm.lda_imm(0x02)
    asm.sta_abs(0xFFD2)  # latch -> bank 2
    asm.lda_abs(0x8200)  # ROM_IDENTIFYING mirror
    asm.sta_abs(0xFFD2)  # re-latch from mirror -> bank 2
    asm.jsr(0x8005)  # -> PRG_LO_B2::8005, load-bearing
    asm.lda_imm(0x01)
    asm.sta_zp(0x42)  # write-through shadow store #1
    asm.sta_abs(0xFFD1)  # latch -> bank 1
    asm.lda_imm(0x03)
    asm.sta_zp(0x42)  # write-through shadow store #2
    asm.sta_abs(0xFFD3)  # latch -> bank 3
    asm.lda_zp(0x42)  # write-through mirror
    asm.sta_abs(0xFFD3)  # re-latch from shadow -> bank 3
    asm.lda_imm(0x01)  # H1: forwarded value disagrees
    asm.sta_zp(0x42)  # plain RAM store, not a switch
    asm.lda_zp(0x42)  # (must forward the 1, not mirror
                                             #  the stale tracked 3)
    asm.sta_abs(0xFFD1)  # latch -> bank 1, forwarded
    asm.lda_abs(0x8200)  # SAVE_SLOT derivation: read-back
    asm.sta_zp(0x59)  # stash the read-back bank
    asm.sta_abs(0xFFD1)  # (re-commit same bank -- types
                                             #  $59 SAVE_SLOT, never WRITE_THROUGH)
    asm.lda_zp(0x30)  # poison: unresolvable RAM load
    asm.sta_abs(0xFFDA)  # (mechanism write -> unknown;
                                             #  bank state is now genuinely unknown)
    asm.jsr(0xC100)  # SS2d guard checkpoint
    asm.jsr(0xC140)  # CallerP -- grm-mlp2 checkpoint
    asm.jmp(asm.label())  # self loop
    asm.org(0xC0F0)
    asm.rti()  # (NMI/IRQ handler -- moved from $C03D by
                                             #  grm-mlp2 to make room for CallerP's dispatch)

    # --- FUN_C100: the SS2d (requiresOnEntry) guard fixture ---
    asm.org(0xC100)
    asm.lda_zp(0x59)  # SAVE_SLOT -- must decline
    asm.sta_abs(0xFFDB)  # stays UNRESOLVED
    asm.lda_zp(0x31)  # no shadow at all -- must decline
    asm.sta_abs(0xFFDC)  # stays UNRESOLVED
    asm.lda_imm(0x01)  # last site: always resolvable
    asm.sta_abs(0xFFD1)  # -> bank 1, unconditionally
    asm.rts()

    # ------------------------------------------------------------------
    # grm-mlp2: the POSITIVE test for the bank-state requirement-violation diagnostic --
    # the mirror image of FUN_C100's M8 guard, and the only place in the whole suite where
    # that diagnostic can actually be observed.
    #
    # WHY IT LIVES ON THIS BOARD AND NOT ON MMC3, where it was first attempted. A site
    # contributes to requiresOnEntry only when its strategy answers true from
    # effectDependsOnPriorState (BoardBankAnalyzer's ownRequires gate). At the time exactly
    # one strategy ever did: MemoryLatchBankSwitchStrategy:633, which re-runs evaluateLatch
    # under a MirrorProbe and reports whether the evaluation actually reached and answered a
    # MIRROR load. SelectDataBankSwitchStrategy then returned false unconditionally
    # (grm-vgod), so on an MMC3 board ownRequires was empty everywhere, nothing propagated,
    # and NO call site could carry a violation however it was reshaped -- which is precisely
    # what nesmmc3test2's G11 asserts. (Since grm-sen5 select-data consumes mirrors too and
    # has the same per-site probe; nesmmc3mirrortest's MM12-MM14 are its counterpart of this
    # chain. nesmmc3test2 itself still has no mirrors, so G11 is unchanged.)
    #
    # AND WHY IT TAKES A THREE-LEVEL CHAIN. Only one warning can ever land on a call site:
    # the helper-argument loop bookmarks it and adds it to `alreadyWarned`
    # (BoardBankAnalyzer:392), and the violation scan skips every site in that set (:3703).
    # A caller that reaches a requiring leaf DIRECTLY therefore always gets the
    # helper-argument warning instead, and never the violation -- the exact trap that left
    # nesmmc3test2's G2 vacuous for so long. The fix is an intermediate hop: requirements
    # propagate transitively, narrowed by what the hop already knows --
    #
    #     BoardBankAnalyzer.java:3654
    #     rMask |= requiresOnEntry.getOrDefault(cs.callee(), 0) & ~callerIn.knownMask();
    #
    # -- so WorkerM inherits MirrorLeaf's requirement, and CallerP's own site is left free to
    # carry the violation. This is FUN_C100/M8's indirection run in the opposite direction:
    # there it keeps a site clean so a SPURIOUS violation would be visible, here so a GENUINE
    # one can be.
    #
    # MEASURED, and worth writing down because it is not what the MMC3 attempt predicted:
    # neither $C130 nor $C145 lands in the helper-argument path at all -- BOTH carry
    # violations ($C130 naming FUN_c120, $C145 naming FUN_c130). So the hop is not needed to
    # dodge `alreadyWarned` on this board. It is kept because it is the thing worth asserting:
    # a requirement that reached $C145 could ONLY have arrived by transitive propagation
    # through WorkerM, which is the :3654 rule under test. A direct CallerP -> MirrorLeaf call
    # would demonstrate strictly less.
    #
    # MirrorLeaf ($C120): reads $42 -- derived WRITE_THROUGH (see the two corroborating
    # stores at $C016/$C023 above) and therefore a LIVE bank mirror, the one kind
    # isLiveBankMirror answers for alongside ROM_IDENTIFYING. Called with the bank unknown,
    # the mirror load answers non-null-but-unknown (mirroredByte is documented to do exactly
    # that, so the probe can count sites that consulted a mirror AND CAME UP EMPTY -- the
    # ones that genuinely needed a bank they did not have), so consultedMirror is true and
    # the site declares a requirement it cannot satisfy.
    #
    # Contrast FUN_C100's two declining sites deliberately: $59 is SAVE_SLOT and $31 has no
    # shadow at all, and neither is a live mirror, so neither trips the probe -- which is why
    # M8 can demand NO violation there while this demands one here. The two are the A/B pair
    # for the whole per-site predicate.
    asm.org(0xC120)
    asm.lda_zp(0x42)  # WRITE_THROUGH mirror -- LIVE
    asm.sta_abs(0xFFDB)  # (latch; $FFDB holds $FF so the
                                             #  bus-conflict AND is a no-op and an unknown
                                             #  value stays honestly unknown)
    asm.rts()

    # WorkerM ($C130): the hop. Calls MirrorLeaf with the bank unknown -- so it inherits the
    # requirement AND the helper-argument warning sinks onto $C130 rather than CallerP's
    # site -- then closes with a plain, always-resolvable immediate latch. That trailing
    # write is FUN_C100's own recipe ($C10A/$C10C): it hands CallerP's call site a fully
    # known effect, keeping CallerP out of the helper-argument path in its own right.
    asm.org(0xC130)
    asm.jsr(0xC120)  # MirrorLeaf
    asm.lda_imm(0x01)  # LAST switch site: plain immediate
    asm.sta_abs(0xFFD1)  # -> bank 1, unconditionally
    asm.rts()

    # CallerP ($C140): poisons the bank with the same idiom RESET uses at $C032, then calls
    # WorkerM. requiresOnEntry(WorkerM) is non-empty and unmet here, so the violation WARNING
    # must land on the JSR at $C145.
    #
    # NOTE THE POISON CELL IS $33, NOT RESET's $30, and that is deliberate. Reusing $30 gave
    # it a second store feeding a mechanism write, which is enough for BankMirrors.Discovery
    # to type it INPUT and emit a bank_request_0030 symbol -- changing a derived-mirror fact
    # about the PRE-EXISTING fixture as a side effect of adding this one. Behaviour is
    # unaffected (INPUT declines just as an untyped cell does), but a fixture addition should
    # not silently re-type another routine's cells; a fresh address keeps the blast radius on
    # new addresses only.
    asm.org(0xC140)
    asm.lda_zp(0x33)  # poison: unresolvable RAM load
    asm.sta_abs(0xFFDA)  # bank -> genuinely unknown
    asm.jsr(0xC130)  # WorkerM -- requirement unmet
    asm.rts()

    # Latch targets: bus-conflict-safe bytes. $FFD1/$FFD2/$FFD3 hold the bank number they
    # latch (the canonical table idiom); $FFDA/$FFDB/$FFDC hold 0xFF so the bus-conflict
    # AND is a no-op and a genuinely-unresolved store stays genuinely unresolved.
    put(0xFFD1, [0x01])
    put(0xFFD2, [0x02])
    put(0xFFD3, [0x03])
    put(0xFFDA, [0xFF])
    put(0xFFDB, [0xFF])
    put(0xFFDC, [0xFF])

    # Vector table.
    _put_vectors(put, nmi=0xC0F0, reset=0xC000, irq=0xC0F0)  # NMI/IRQ moved from $C03D by grm-mlp2

    return bytes(prg)


def make_prg_nmi():
    """Interrupt-entry bank-state fixture (bead grm-913). Same 4-bank / 64 KiB UxROM shape
    as the other UxROM fixtures (machines/nes-uxrom.yaml: memory-latch, shift=0, mask=0x0F,
    bus_conflict, range $8000-$FFFF, initial_state 0).

    WHY THIS FIXTURE EXISTS. BoardBankAnalyzer seeds every function entry with
    banking.initial_state FULLY KNOWN. That is sound for RESET, which is where the machine
    genuinely starts, and unsound for NMI/IRQ: an interrupt fires asynchronously from
    arbitrary mainline context, so the bank live on entry to its handler is whatever the
    interrupted code had. Before grm-913, every NES interrupt handler was told "bank 0,
    certain" on entry, and any claim derived from that entry state inherited the false
    confidence.

    THE SHAPE IS TAKEN FROM TWO REAL CARTRIDGES, hand-traced by the project owner (see
    docs/human recon notes.txt under grm-ii6): Mega Man's $D56E (LDA $42; TAX; STA $C000,X)
    and Wizards & Warriors' $FFA4 (LDA $00; STA $8000). Both are a WRITE-THROUGH SHADOW read
    back and re-committed immediately before the handler returns -- the interrupt-exit bank
    RESTORE idiom -- and both received a confident, wrong bank number. The shadow read-back
    resolves from TRACKED IN-STATE (grm-mej.2), which is exactly the channel the entry seed
    poisons, so this is the idiom that turns the unsound seed into a user-visible false claim.
    It is reproduced here in its minimal form.

    THE CONTROL IS HALF THE FIXTURE. $C00E does the SAME read-back-and-re-latch on the RESET
    path, where the bank is genuinely known (flow-derived from $C00B, not seed-derived), and
    MUST keep resolving. Without it this fixture would pass just as happily if the fix had
    weakened every entry, or disabled shadow read-back altogether -- neither of which is the
    change being pinned.

    RESET ($C000):
      C000  A9 02        LDA #$02
      C002  85 42        STA $42       ; WRITE_THROUGH shadow store #1 (bank 2)
      C004  8D D2 FF     STA $FFD2     ; latch -> bank 2 ($FFD2 = 0x02, bus-conflict-safe)
      C007  A9 01        LDA #$01
      C009  85 42        STA $42       ; WRITE_THROUGH shadow store #2 (bank 1) --
                          corroboration: 2 distinct store sites into $42, which is what
                          BankMirrors.Discovery needs to type it WRITE_THROUGH
      C00B  8D D1 FF     STA $FFD1     ; latch -> bank 1 ($FFD1 = 0x01)
      C00E  A5 42        LDA $42       ; CONTROL: the identical read-back...
      C010  8D D1 FF     STA $FFD1     ; ...on the RESET path -> MUST still resolve bank 1
      C013  4C 13 C0     JMP $C013     ; self loop

    NMI/IRQ handler ($C020) -- megaman d56e / wizwarr ffa4:
      C020  A5 42        LDA $42       ; read the write-through shadow...
      C022  8D DF FF     STA $FFDF     ; ...and restore it before returning. MUST NOT claim
                          a bank: the value is whatever the interrupted mainline had.
                          $FFDF = 0xFF so the bus-conflict AND is a genuine no-op and an
                          unresolved store cannot be accidentally laundered into a value.
      C025  40           RTI

    Note the handler does NOT start with RTI, unlike every other fixture here, so
    _assert_vectors is told the opcode to expect.
    """
    prg = bytearray([0x00] * PRG_SIZE)

    # Bank markers at the first byte of each bank. Bank 3's marker is at file offset
    # 0xC000, which IS CPU $C000 -- RESET's first opcode overwrites it, as in make_prg().
    _bank_markers(prg, PRG_BANKS, PRG_BANK_SIZE)

    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)

    # --- RESET ---
    asm.org(0xC000)
    asm.lda_imm(0x02)
    asm.sta_zp(0x42)  # write-through shadow store #1
    asm.sta_abs(0xFFD2)  # latch -> bank 2
    asm.lda_imm(0x01)
    asm.sta_zp(0x42)  # write-through shadow store #2
    asm.sta_abs(0xFFD1)  # latch -> bank 1
    asm.lda_zp(0x42)  # CONTROL: read-back on RESET path
    asm.sta_abs(0xFFD1)  # must resolve bank 1
    asm.jmp(asm.label())  # self loop

    # --- NMI/IRQ handler: the interrupt-exit bank restore ---
    asm.org(0xC020)
    asm.lda_zp(0x42)  # write-through shadow
    asm.sta_abs(0xFFDF)  # must NOT resolve to a bank
    asm.rti()

    # Latch targets. $FFD1/$FFD2 hold the bank number they latch (the canonical table
    # idiom, bus-conflict-safe); $FFDF holds 0xFF so the bus-conflict AND is a no-op and
    # the handler's genuinely-unresolved store stays genuinely unresolved.
    put(0xFFD1, [0x01])
    put(0xFFD2, [0x02])
    put(0xFFDF, [0xFF])

    # Vector table. NMI/IRQ point at a handler DISTINCT from RESET -- and, unlike every
    # other fixture here, at one that is not a bare RTI.
    _put_vectors(put, nmi=0xC020, reset=0xC000, irq=0xC020)

    return bytes(prg)


def make_prg_fork():
    """Path-forking fixture (bead grm-wul): TWO CONSTANTS MERGING BEFORE THE SWITCH. Same
    4-bank / 64 KiB UxROM shape as the other UxROM fixtures (machines/nes-uxrom.yaml:
    memory-latch, shift=0, mask=0x0F, bus_conflict, range $8000-$FFFF, initial_state 0).

    THE SHAPE, from blmaster's FUN_c9a4 (grm-8iy.5 section 5) in its minimal form: a two-armed
    branch selects between two constants in X, both arms converge, and the mechanism write sits
    ON THE MERGED PATH. Single-valued dataflow must fold the merge to unknown, and did: the
    backward value scan refuses at the control-flow join heading the site's block. Path forking
    evaluates the site once per incoming arm, finds {1, 2}, and carries the state forward as
    two whole elements, so everything downstream of the switch is retargeted to BOTH banks.

    RESET ($C000):
      C000  A2 01        LDX #$01      ; arm A: X = 1
      C002  A5 10        LDA $10       ; RAM flag -- genuinely runtime, selects the arm
                                       ;   (AFTER the LDX: LDX sets Z too, so a flag
                                       ;   load before it would decide the BEQ, grm-kdgv)
      C004  F0 02        BEQ $C008     ; ...taken straight to the merge
      C006  A2 02        LDX #$02      ; arm B: X = 2, falls into the merge
      C008  8E DF FF     STX $FFDF     ; THE MERGE SITE: latch <- {1, 2}. Must annotate
                                       ;   "bank -> 1 (bank=1) | 2 (bank=2) [path fork: 2 arms]"
      C00B  20 10 80     JSR $8010     ; -> PRG_LO_B1::8010 (primary) AND PRG_LO_B2::8010
      C00E  AD 20 80     LDA $8020     ; -> PRG_LO_B1::8020 (primary) AND PRG_LO_B2::8020
      C011  4C 11 C0     JMP $C011     ; self loop

    NMI/IRQ handler ($C020): RTI.

    $FFDF holds $FF so the bus-conflict AND is a no-op for every arm value -- the same trick
    make_prg_nmi() uses at its handler -- since a latch target byte can equal only one of the
    two driven values. Banks 1 and 2 each carry an RTS at $8010 (the JSR's target must be code
    in both overlays for the retargeted call to disassemble there) and a marker at $8020.

    THE CONTROL IS IN THE SIBLING FIXTURE: make_prg_forkbudget() is the same shape with FIVE
    arms, one over the per-block fork cap, and must land the MULTI_VALUED_AT_MERGE warning
    rather than fork. Together they pin both halves of grm-wul's ruling -- resolve within
    budget, decline honestly outside it.
    """
    prg = bytearray([0x00] * PRG_SIZE)

    # Bank markers at the first byte of each bank. Bank 3's marker is at file offset
    # 0xC000, which IS CPU $C000 -- RESET's first opcode overwrites it, as in make_prg().
    _bank_markers(prg, PRG_BANKS, PRG_BANK_SIZE)

    # Banks 1 and 2: an RTS at $8010 (the forked JSR's target in BOTH overlays) and a
    # distinct marker at $8020 (the forked data read's target).
    for bank in (1, 2):
        prg[bank * PRG_BANK_SIZE + 0x0010] = 0x60          # RTS
        prg[bank * PRG_BANK_SIZE + 0x0020] = 0xA0 | bank   # marker byte

    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)

    # --- RESET ---
    asm.org(0xC000)
    asm.ldx_imm(0x01)  # arm A
    asm.lda_zp(0x10)  # runtime flag; sets Z last
    merge = asm.fwd()
    asm.beq(merge)
    asm.ldx_imm(0x02)  # arm B
    asm.bind(merge)
    asm.stx_abs(0xFFDF)  # THE MERGE SITE
    asm.jsr(0x8010)
    asm.lda_abs(0x8020)
    asm.jmp(asm.label())  # self loop

    # --- NMI/IRQ handler ---
    asm.org(0xC020)
    asm.rti()

    # Latch target: $FF so the bus-conflict AND passes every arm value through.
    put(0xFFDF, [0xFF])

    _put_vectors(put, nmi=0xC020, reset=0xC000, irq=0xC020)

    return bytes(prg)


def make_prg_forkhome():
    """The SURVIVAL sibling of make_prg_fork() (bead grm-bfb): same two-armed merge shape, but
    arm A selects the HOME bank (X=0, UxROM's initial_state) instead of a non-home constant.
    Arm B still selects bank 2.

    grm-bfb retires a stale base-space reference at a retargeted site only when EVERY live
    bank-state arm at that site resolved AWAY from the home occupant. make_prg_fork()'s two
    arms (1, 2) are both non-home, so it only exercises the RETIRE path -- the base ref is
    dead weight there and correctly disappears. This fixture makes one arm resolve TO home
    (X=0), so the base-space reference genuinely describes that arm's reality and MUST
    SURVIVE (as a secondary reference; the overlay ref that path forking places for arm B is
    added with makePrimary=false, so the base ref that was already there for the un-forked
    home case keeps primacy).

    RESET ($C000):
      C000  A2 00        LDX #$00      ; arm A: X = 0 (HOME bank)
      C002  A5 10        LDA $10       ; RAM flag -- genuinely runtime, selects the arm
                                       ;   (AFTER the LDX: LDX sets Z too, so a flag
                                       ;   load before it would decide the BEQ, grm-kdgv)
      C004  F0 02        BEQ $C008     ; ...taken straight to the merge
      C006  A2 02        LDX #$02      ; arm B: X = 2, falls into the merge
      C008  8E DF FF     STX $FFDF     ; THE MERGE SITE: latch <- {0, 2}. Must annotate
                                       ;   "bank -> 0 (bank=0) | 2 (bank=2) [path fork: 2 arms]"
      C00B  20 10 80     JSR $8010     ; base:8010 (survives, primary) AND -> PRG_LO_B2::8010
                                       ;   (overlay, secondary)
      C00E  AD 20 80     LDA $8020     ; base:8020 (survives, primary) AND -> PRG_LO_B2::8020
                                       ;   (overlay, secondary)
      C011  4C 11 C0     JMP $C011     ; self loop

    NMI/IRQ handler ($C020): RTI.

    $FFDF holds $FF so the bus-conflict AND is a no-op for every arm value, exactly as in
    make_prg_fork(). Bank 0 (the home bank, resident in BASE space) carries an RTS at $8010
    and a marker at $8020 so the stock base-space call target is real code; bank 2 carries
    the same at its own $8010/$8020 for the overlay side.

    THE CONTROL IS make_prg_fork(): together the two fixtures pin both halves of grm-bfb's
    survival rule -- retire when no arm is home, keep (as secondary) when some arm is.
    """
    prg = bytearray([0x00] * PRG_SIZE)

    # Bank markers at the first byte of each bank. Bank 3's marker is at file offset
    # 0xC000, which IS CPU $C000 -- RESET's first opcode overwrites it, as in make_prg().
    _bank_markers(prg, PRG_BANKS, PRG_BANK_SIZE)

    # Banks 0 (home) and 2: an RTS at $8010 (the forked JSR's target in both) and a
    # distinct marker at $8020 (the forked data read's target).
    for bank in (0, 2):
        prg[bank * PRG_BANK_SIZE + 0x0010] = 0x60          # RTS
        prg[bank * PRG_BANK_SIZE + 0x0020] = 0xA0 | bank   # marker byte

    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)

    # --- RESET ---
    asm.org(0xC000)
    asm.ldx_imm(0x00)  # arm A: HOME
    asm.lda_zp(0x10)  # runtime flag; sets Z last
    merge = asm.fwd()
    asm.beq(merge)
    asm.ldx_imm(0x02)  # arm B
    asm.bind(merge)
    asm.stx_abs(0xFFDF)  # THE MERGE SITE
    asm.jsr(0x8010)
    asm.lda_abs(0x8020)
    asm.jmp(asm.label())  # self loop

    # --- NMI/IRQ handler ---
    asm.org(0xC020)
    asm.rti()

    # Latch target: $FF so the bus-conflict AND passes every arm value through.
    put(0xFFDF, [0xFF])

    _put_vectors(put, nmi=0xC020, reset=0xC000, irq=0xC020)

    return bytes(prg)


def make_prg_intrawin():
    """INTRA-WINDOW helper resolution through the pinned overlay (bead grm-fj4m).

    A base-space instruction INSIDE the switchable window ($8000, the home bank's bytes) calls
    another routine in that same window. grm-bfb deliberately keeps such a call's base-space
    reference (it is the block's own flow graph) next to the overlay one, so the helper lookup
    saw BOTH flow targets and the HOME bank's function could win even when the dataflow in-state
    fully pins the window to bank 2, where the overlay copy of $8010 is what actually runs.
    Here the two copies differ observably, in the direction the old lookup got wrong:

      bank 0 (home, base space) $8010:   LDX #$01 / STX $FFDF / RTS   ; a constant-bank helper
      bank 2 (overlay PRG_LO_B2) $8010:  RTS                          ; NOT a helper

    RESET ($C000):  JMP $8000               ; home state -> base space, base copy disassembled
    Base $8000 (bank 0's bytes; the window code switches ITSELF to bank 2, so the state on its
    fall-through is pinned to 2 with the code still being walked in base space):
      8000  A2 02        LDX #$02
      8002  8E DF FF     STX $FFDF          ; latch <- 2
      8005  20 10 80     JSR $8010          ; INTRA-window call, bank 2 pinned: really bank 2's RTS
      8008  AD 20 80     LDA $8020          ; bank 2 still (-> PRG_LO_B2::8020) once the overlay
                                            ;   callee is resolved; the base helper would say 1
      800B  4C 0B 80     JMP $800B

    The FIRST analysis round runs before the overlay callee exists as a function, so it falls
    back to base space (helper -> bank 1) and places PRG_LO_B1 references; retargeting is
    additive across rounds, so those stay. What the fix adds is round two's bank-2 resolution,
    and the withdrawal of the helper comment the base callee earned at the JSR.

    Bank 1/2 carry distinct markers at $8020 so the read's overlay target names the bank.
    """
    prg = bytearray([0x00] * PRG_SIZE)
    _bank_markers(prg, PRG_BANKS, PRG_BANK_SIZE)

    def put_bank(bank, off, data):
        base = bank * PRG_BANK_SIZE + off
        prg[base:base + len(data)] = bytes(data)

    # Bank 0 (home): the window code itself, a constant-bank-1 helper at $8010, a marker at $8020.
    put_bank(0, 0x0000, [0xA2, 0x02, 0x8E, 0xDF, 0xFF, 0x20, 0x10, 0x80,
                         0xAD, 0x20, 0x80, 0x4C, 0x0B, 0x80])
    put_bank(0, 0x0010, [0xA2, 0x01, 0x8E, 0xDF, 0xFF, 0x60])
    put_bank(0, 0x0020, [0xA0])
    # Bank 1: marker only (the base helper's destination).
    put_bank(1, 0x0020, [0xA1])
    # Bank 2: the same window code at $8000 (grm-q4ga: once 8002 switches to bank 2, bank 2's
    # bytes are what run, and the JSR at 8005 returns into bank 2's 8008 -- duplicated code is
    # how a real ROM makes that the same LDA), $8010 a bare RTS (not a helper), marker at $8020.
    put_bank(2, 0x0000, [0xA2, 0x02, 0x8E, 0xDF, 0xFF, 0x20, 0x10, 0x80,
                         0xAD, 0x20, 0x80, 0x4C, 0x0B, 0x80])
    put_bank(2, 0x0010, [0x60])
    put_bank(2, 0x0020, [0xA2])

    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)
    asm.org(0xC000)
    asm.jmp(0x8000)
    asm.org(0xC020)
    asm.rti()
    put(0xFFDF, [0xFF])                     # bus-conflict AND is a no-op
    _put_vectors(put, nmi=0xC020, reset=0xC000, irq=0xC020)
    return bytes(prg)


def make_prg_forkbudget():
    """The BUDGET-EXHAUSTED sibling of make_prg_fork() (bead grm-wul): FIVE constants merging
    before the switch, one more than BankDataflowEngine.MAX_LIVE_FORKS_PER_BLOCK (4). Every
    arm resolves -- the enumeration is not the problem -- but the fork is DENIED, the site is
    reported unknown with ValueStop.MULTI_VALUED_AT_MERGE naming the count and the constants,
    and nothing downstream is retargeted (the bank falls back to initial_state 0, the home
    bank, which lives in base space and needs no reference).

    RESET ($C000) -- a compare ladder dispatching on $10, each arm loading its constant:
      C000  A5 10        LDA $10
      C002  F0 11        BEQ $C015     ; arm 1
      C004  C9 01        CMP #$01
      C006  F0 12        BEQ $C01A     ; arm 2
      C008  C9 02        CMP #$02
      C00A  F0 13        BEQ $C01F     ; arm 3
      C00C  C9 03        CMP #$03
      C00E  F0 14        BEQ $C024     ; arm 4
      C010  A2 05        LDX #$05      ; arm 5 (the ladder's default)
      C012  4C 26 C0     JMP $C026
      C015  A2 01        LDX #$01      ; arm 1
      C017  4C 26 C0     JMP $C026
      C01A  A2 02        LDX #$02      ; arm 2
      C01C  4C 26 C0     JMP $C026
      C01F  A2 03        LDX #$03      ; arm 3
      C021  4C 26 C0     JMP $C026
      C024  A2 04        LDX #$04      ; arm 4, falls into the merge
      C026  8E DF FF     STX $FFDF     ; THE MERGE SITE: 5 arms -> DENIED, WARNING
      C029  20 10 80     JSR $8010     ; must NOT be retargeted (bank unknown -> home)
      C02C  4C 2C C0     JMP $C02C

    NMI/IRQ handler ($C030): RTI.

    Five arms rather than seventeen sites: the per-block cap is the cheaper of the two caps
    to exceed in one function, and one fixture per cap would pin the constants' VALUES rather
    than the mechanism. The warning text names both caps either way.
    """
    prg = bytearray([0x00] * PRG_SIZE)

    _bank_markers(prg, PRG_BANKS, PRG_BANK_SIZE)
    for bank in range(1, 3):
        prg[bank * PRG_BANK_SIZE + 0x0010] = 0x60          # RTS, as in make_prg_fork()

    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)

    asm.org(0xC000)
    asm.lda_zp(0x10)
    arm1, arm2, arm3, arm4, merge = (asm.fwd() for _ in range(5))
    asm.beq(arm1)
    asm.cmp_imm(0x01)
    asm.beq(arm2)
    asm.cmp_imm(0x02)
    asm.beq(arm3)
    asm.cmp_imm(0x03)
    asm.beq(arm4)
    asm.ldx_imm(0x05)  # arm 5
    asm.jmp(merge)
    asm.bind(arm1)
    asm.ldx_imm(0x01)
    asm.jmp(merge)
    asm.bind(arm2)
    asm.ldx_imm(0x02)
    asm.jmp(merge)
    asm.bind(arm3)
    asm.ldx_imm(0x03)
    asm.jmp(merge)
    asm.bind(arm4)
    asm.ldx_imm(0x04)  # falls through
    asm.bind(merge)
    asm.stx_abs(0xFFDF)  # THE MERGE SITE
    asm.jsr(0x8010)
    asm.jmp(asm.label())

    asm.org(0xC030)
    asm.rti()

    put(0xFFDF, [0xFF])

    _put_vectors(put, nmi=0xC030, reset=0xC000, irq=0xC030)

    return bytes(prg)


def make_prg_mode():
    """The mode-dependent-layout fixture for nes-modetest (bead grm-aqf); see module doc."""
    prg = bytearray([0x00] * PRG_SIZE)

    # Bank markers at the first byte of each bank, matching the other fixtures' convention.
    # Bank 1's marker is immediately replaced by its RTS routine, and bank 3's by RESET's
    # first opcode -- both intentional (see the module doc's nesmodetest section).
    _bank_markers(prg, PRG_BANKS, PRG_BANK_SIZE)

    # Bank 1 offset 0 (= W8000_M0_B1::8000, the mode-0/bank-1 JSR target): RTS.
    prg[1 * PRG_BANK_SIZE + 0x0000] = 0x60  # RTS

    # Bank 2 offset 0x30 (= WC000_M1_B2::C030, the mode-1/bank-2 JSR target): RTS.
    prg[2 * PRG_BANK_SIZE + 0x0030] = 0x60  # RTS

    # Bank 3 = PRG[last]: the home-mode WC000 window (CPU $C000+) AND the mode-1 W8000
    # window (CPU $8000+). put() addresses it by its home-mode CPU address.
    put = _bank3_putter(prg)
    asm = _bank3_asm(prg)

    # RESET phase (home mode prg_mode=0, bank seeded 0).
    asm.org(0xC000)
    asm.lda_imm(0x01)
    asm.sta_abs(0x5000)  # bank latch -> 1
    asm.jsr(0x8000)  # mode0/bank1 -> W8000_M0_B1::8000
    asm.lda_imm(0x01)
    asm.sta_abs(0x6000)  # mode latch -> 1; bank=1 survives
    asm.jmp(0x8040)  # mode1 -> W8000_M1::8040
    asm.rti()  # NMI/IRQ handler

    # Mode-1 phase; written at PRG 0xC040 == W8000_M1's CPU $8040 (dual-mapped -- the
    # code deliberately runs in the fixed $8000 window; see module doc).
    asm.org(0xC040)
    asm.lda_imm(0x02)
    asm.sta_abs(0x5000)  # bank -> 2 inside overlay
    asm.jsr(0xC030)  # mode1/bank2 -> WC000_M1_B2::C030
    asm.jmp(0x8048)  # self idle

    # Vector table.
    _put_vectors(put, nmi=0xC010, reset=0xC000, irq=0xC010)

    return bytes(prg)


def make_prg_mmc3():
    """The SelectDataBankSwitchStrategy end-to-end fixture (bead grm-6a7.1); see module doc."""
    prg = bytearray([0x00] * MMC3_PRG_SIZE)

    # Bank markers at the first byte of each bank (harmless -- not referenced directly,
    # matches the other fixtures' convention of leaving a visible trace per bank).
    _bank_markers(prg, MMC3_BANKS, MMC3_BANK_SIZE)

    # Bank 2 offset 0 (dual-mapped: W8000_M0_B2::8000 AND WC000_M1_B2::C000): RTS.
    prg[2 * MMC3_BANK_SIZE] = 0x60
    # Bank 3 offset 0 (WA000_B3::A000): RTS.
    prg[3 * MMC3_BANK_SIZE] = 0x60

    # Bank 7 == PRG[last] == the fixed WE000 window; file offset == CPU address (WE000's
    # CPU base $E000 equals its file offset 7 * 0x2000 = 0xE000).
    bank7_base = 7 * MMC3_BANK_SIZE
    assert bank7_base == 0xE000

    def put(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xE000)
        prg[off:off + len(data)] = bytes(data)
    asm = _Asm(prg, 0xE000, bank7_base)

    asm.org(0xE000)
    asm.lda_imm(0x06)  # select R6
    asm.sta_abs(0x8000)  # select=6, prg_mode=0
    asm.lda_imm(0x02)
    asm.sta_abs(0x8001)  # data -> r6=2
    asm.jsr(0x8000)  # F1 -> W8000_M0_B2::8000
    asm.lda_imm(0x00)  # select R0, CHR -- untracked
    asm.sta_abs(0x8000)  # select=0, prg_mode=0
    asm.lda_imm(0xAA)  # arbitrary CHR data byte
    asm.sta_abs(0x8001)  # CHR data -- r6/r7 untouched
    asm.jsr(0x8000)  # F2 -- r6=2 survived -> W8000_M0_B2::8000
    asm.lda_imm(0x07)  # select R7
    asm.sta_abs(0x8000)  # select=7, prg_mode=0
    asm.lda_imm(0x03)
    asm.sta_abs(0x8001)  # data -> r7=3
    asm.jsr(0xA000)  # F3 -> WA000_B3::A000, hoisted, no _M
    asm.lda_imm(0x46)  # select=6, mode bit set
    asm.sta_abs(0x8000)  # select=6, prg_mode=1 -- mode flip
    asm.jsr(0xC000)  # F4 -> WC000_M1_B2::C000
    asm.jmp(asm.label())  # idle loop, fixed home window
    asm.rti()  # NMI/IRQ handler

    # Vector table.
    _put_vectors(put, nmi=0xE032, reset=0xE000, irq=0xE032)

    return bytes(prg)


def make_prg_mmc3_mode(steps):
    """The known-layout-mode fixtures (bead grm-70ih): nesmmc3modetest / nesmmc3splittest.

    Each step is (select_byte, data_byte, jsr_target): `LDA #select / STA $8000` is a literal
    bank-select write -- exactly the site shape NesRomLoader.scanImageMode counts, with bit 6
    of select_byte the vote -- then `LDA #data / STA $8001` latches the bank (data_byte None
    skips it, for a CHR select), then an optional JSR (jsr_target None skips it). Everything
    runs inside the fixed WE000 window like make_prg_mmc3, and every JSR'd bank has an RTS at
    its offset 0, so each target is a real routine in the overlay the loader names for it.
    """
    prg = bytearray([0x00] * MMC3_PRG_SIZE)
    _bank_markers(prg, MMC3_BANKS, MMC3_BANK_SIZE)
    bank7_base = 7 * MMC3_BANK_SIZE
    assert bank7_base == 0xE000

    def put(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xE000)
        prg[off:off + len(data)] = bytes(data)
    asm = _Asm(prg, 0xE000, bank7_base)
    asm.org(0xE000)
    for select, data, target in steps:
        asm.lda_imm(select)
        asm.sta_abs(0x8000)  # the voting site: bit 6 of `select`
        if data is not None:
            asm.lda_imm(data)
            asm.sta_abs(0x8001)
            if select & 7 in (6, 7):  # a PRG register (R6/R7); CHR data is not a bank
                prg[data * MMC3_BANK_SIZE] = 0x60  # RTS at offset 0 of the bank
        if target is not None:
            asm.jsr(target)
    idle = asm.label()
    asm.jmp(idle)
    handler = asm.label()
    asm.rti()
    _put_vectors(put, nmi=handler, reset=0xE000, irq=handler)
    return bytes(prg), handler


# Unanimous: five literal select writes, every one with bit 6 SET -> mode resolves to 1.
MMC3_MODE_STEPS = [
    (0x46, 2, 0xC000),   # r6=2, mode 1: WC000 is the switchable window -> WC000_B2
    (0x47, 3, 0xA000),   # r7=3: WA000 is mode-invariant -> WA000_B3
    (0x40, 0xAA, None),  # select 0 (CHR) data write, untracked
    (0x46, 4, 0xC000),   # r6=4 -> WC000_B4
    (0x46, 5, 0xC000),   # r6=5 -> WC000_B5
]

# Split vote: five literal select writes, FOUR with bit 6 clear and ONE set. A majority rule
# would pick mode 0; the loader must instead decline (not unanimous) and keep every mode.
MMC3_SPLIT_STEPS = [
    (0x06, 2, 0x8000),   # r6=2, mode 0 -> W8000_M0_B2
    (0x07, 3, 0xA000),   # r7=3 -> WA000_B3 (invariant, no qualifier either way)
    (0x06, 4, 0x8000),   # r6=4 -> W8000_M0_B4
    (0x00, 0xAA, None),  # select 0 (CHR) data write, untracked
    (0x46, 5, 0xC000),   # the lone mode-1 vote: r6=5 -> WC000_M1_B5
]


def make_prg_mmc3_2():
    """The requires-on-entry / function-summary fixture (bead grm-6a7.2, design D, M3
    scope) for SelectDataBankSwitchStrategy, extended by bead grm-snu to exercise the
    state-routed depositHelperArgument override. See module doc's nesmmc3test2 section: a
    bare DATA-write-only helper (select assumed already established by its caller) is
    called from callers with select known-and-tracked (R6/R7, routed deposit), known-and-
    untracked (CHR, verified no-op), and genuinely unknown (violation -> WARNING bookmark
    at the JSR, honest poison of R6+R7 only).
    """
    prg = bytearray([0x00] * MMC3_PRG_SIZE)

    _bank_markers(prg, MMC3_BANKS, MMC3_BANK_SIZE)

    # Bank 7 == PRG[last] == the fixed WE000 window; file offset == CPU address, as in
    # make_prg_mmc3() above.
    bank7_base = 7 * MMC3_BANK_SIZE
    assert bank7_base == 0xE000

    def put(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xE000)
        prg[off:off + len(data)] = bytes(data)
    asm = _Asm(prg, 0xE000, bank7_base)

    # RESET ($E000): call CallerA (no violation, routes to r6), CallerB (violation,
    # poisons r6+r7), CallerC (no violation, verified no-op via untracked CHR select),
    # CallerD (no violation, routes to r7), then the grm-67g inbound-argument-cell
    # trio (CallerE positive, CallerF intervening-call control, CallerG self-written-
    # cell control), then idle. The idle loop and NMI/IRQ RTI moved from $E00C/$E00F
    # to $E015/$E018 to make room for the three new dispatch calls.
    asm.org(0xE000)
    asm.jsr(0xE100)  # CallerA
    asm.jsr(0xE120)  # CallerB
    asm.jsr(0xE160)  # CallerC
    asm.jsr(0xE180)  # CallerD
    asm.jsr(0xE220)  # CallerE
    asm.jsr(0xE240)  # CallerF
    asm.jsr(0xE280)  # CallerG -- moved from $E260
    asm.jsr(0xE2C0)  # CallerH -- grm-vgod guard
    asm.jsr(0xE320)  # CallerJ -- grm-qd0u positive
    asm.jsr(0xE360)  # CallerK -- grm-qd0u decline control
    asm.jmp(asm.label())  # idle loop
    asm.rti()  # NMI/IRQ handler

    # CallerA ($E100): establishes select=6 itself before calling the data-only helper
    # -- requiresOnEntry(H) is satisfied here, so no WARNING at CallerA's JSR. bead
    # grm-snu: the routed deposit lands data byte 2 in r6 alone, leaving select=6 and
    # prg_mode=0 untouched (fully known).
    asm.org(0xE100)
    asm.lda_imm(0x06)  # select R6
    asm.sta_abs(0x8000)  # select=6, prg_mode=0 known
    asm.lda_imm(0x02)  # data byte
    asm.jsr(0xE140)  # (H) -- select known, no violation;
                                             # routed deposit -> r6=2
    asm.rts()

    # CallerB ($E120): poisons select via an unresolvable load (plain LDA of an address
    # select-data's hooks.resolveLoad never resolves -- the registers are write-only)
    # immediately before writing $8000, so select is genuinely unknown at its JSR --
    # requiresOnEntry(H) is NOT satisfied here -> WARNING at CallerB's JSR. bead grm-snu:
    # the routed deposit honestly poisons r6+r7 ONLY (never select/prg_mode, which a data
    # write can't reach), rather than the pre-fix DEFAULT deposit that fabricated a known
    # select value out of the data byte.
    asm.org(0xE120)
    asm.lda_abs(0xE200)  # unresolvable -- opaque load
    asm.sta_abs(0x8000)  # select -> unknown
    asm.lda_imm(0x03)  # (data byte -- itself known, doesn't
                                             # matter: H's dispatch needs SELECT, not data)
    asm.jsr(0xE140)  # (H) -- select unknown -> violation
    asm.rts()

    # CallerC ($E160) -- bead grm-snu: establishes select=0 (R0, an untracked CHR
    # register) before calling H. select IS known here, so requiresOnEntry(H) is
    # satisfied (no WARNING) -- but the routed deposit's ownedMask is 0 (verified no-op),
    # so the call site also gets NO bank-> comment, and r6/r7's prior knowledge survives
    # the call untouched.
    asm.org(0xE160)
    asm.lda_imm(0x00)  # select R0, CHR -- untracked
    asm.sta_abs(0x8000)  # select=0, prg_mode=0 known
    asm.lda_imm(0x04)  # data byte -- irrelevant, CHR target
    asm.jsr(0xE140)  # (H) -- select known (CHR) ->
                                             # verified no-op: no comment, no warning
    asm.rts()

    # CallerD ($E180) -- bead grm-snu: establishes select=7 (R7) before calling H. Mirrors
    # CallerA but routes to the OTHER tracked target, proving the routing genuinely reads
    # the tracked select value rather than being hardcoded to R6.
    asm.org(0xE180)
    asm.lda_imm(0x07)  # select R7
    asm.sta_abs(0x8000)  # select=7, prg_mode=0 known
    asm.lda_imm(0x04)  # data byte
    asm.jsr(0xE140)  # (H) -- select known, no violation;
                                             # routed deposit -> r7=4
    asm.rts()

    # H ($E140): the bare data-write helper -- select is assumed already set by the
    # caller (real MMC3 code commonly amortizes one select write across several data
    # writes). Call-site recovery routes through SelectDataBankSwitchStrategy's own
    # depositHelperArgument override (bead grm-snu) rather than the interface DEFAULT.
    asm.org(0xE140)
    asm.sta_abs(0x8001)  # data write; A = caller's argument
    asm.rts()

    # Arbitrary byte CallerB's unresolvable load reads (value itself is irrelevant --
    # the point is that value recovery cannot pin it down at all).
    put(0xE200, [0x00])

    # ------------------------------------------------------------------
    # grm-67g: inbound-argument-cell trio (H2/CallerE/CallerF, H3/CallerG).
    #
    # Each of CallerE/F/G now establishes select+prg_mode ITSELF (LDA #$47 / STA $8000,
    # matching CallerA/C/D's idiom above) before its JSR. Select-data's routed deposit
    # (SelectDataBankSwitchStrategy#depositHelperArgument) needs a KNOWN select to know
    # which register the $8001 data write targets; select is write-only register state
    # that does not survive as "inherited" across a JSR the way a RAM cell does, so
    # relying on state left behind by an earlier, unrelated caller silently poisons the
    # deposit (select UNKNOWN -> no "bank ->" comment at all, criteria G5/CallerB's
    # documented behaviour) rather than warning about it. H2/H3 still additionally
    # perform their OWN $8000 write; the shape under test -- one helper doing both
    # mechanism writes (select+prg_mode via its own constant, bank via an inbound RAM
    # cell) -- is unchanged.
    # ------------------------------------------------------------------

    # H2 ($E210): smb3's FUN_ffc2 transcribed byte for byte -- a two-write helper whose
    # register-select write ($8000) is CONSTANT ($47 -> select=7, prg_mode=1) and whose
    # data write ($8001) is fed from RAM shadow $0720, a cell H2 itself never writes.
    # STA $0721 is the decoy: one byte off the real cell, present so
    # BoardBankAnalyzer#inboundArgumentCell has something to rule out via its `written`
    # set before it settles on $0720.
    asm.org(0xE210)
    asm.lda_imm(0x47)  # select=7, prg_mode=1 -- constant
    asm.sta_abs(0x0721)  # decoy cell, NOT the argument cell
    asm.sta_abs(0x8000)  # select=7, prg_mode=1 known
    asm.lda_abs(0x0720)  # the argument cell -- caller-supplied
    asm.sta_abs(0x8001)  # data write -> r7 = whatever $0720 held
    asm.rts()

    # CallerE ($E220): the positive case -- establishes select=7/prg_mode=1 itself (its
    # own $47 -> $8000, the fixture idiom) so H2's routed deposit has a known select to
    # target, then stores $05 to $0720 immediately before the JSR so the caller-side
    # forward scan (StoredValueScanner#callerCellValue) attributes it cleanly. Right
    # before the JSR it loads A with $03 -- a DECOY distinct from the cell's value,
    # present so a recovered r7=3 would prove the strategy is (wrongly) register-
    # sourcing the bank from A, while r7=5 proves it is genuinely cell-sourced. Both
    # values are IN RANGE (this image ships 8 PRG banks): an out-of-range bank is
    # suppressed on its way out with a value-recovery warning, which would make this
    # criterion fail on a CORRECT recovery and make the controls below pass vacuously.
    # Expect select=7, prg_mode=1, r7=5 (never r7=3), fully known, no warning at the
    # JSR $E210 (E22C).
    asm.org(0xE220)
    asm.lda_imm(0x47)  # select=7, prg_mode=1 -- fixture idiom
    asm.sta_abs(0x8000)  # select=7, prg_mode=1 known
    asm.lda_imm(0x05)  # 5 -- the real bank, IN RANGE
    asm.sta_abs(0x0720)  # the argument cell
    asm.lda_imm(0x03)  # (3 -- DECOY in A, also in range;
                                             # would (wrongly) give r7=3)
    asm.jsr(0xE210)  # (H2) -> select=7/prg_mode=1/r7=5
    asm.rts()

    # Harmless ($E230): an arbitrary intervening subroutine CallerF calls between its
    # store to $0720 and its call to H2 -- content doesn't matter, only that it is a CALL
    # (before grm-hsv.9 a JSR could write anywhere, so the caller-side scan declined across it;
    # now a bare RTS callee is provably clean and is crossed).
    asm.rts()

    # CallerF ($E240): the intervening-call control -- establishes select=7/prg_mode=1
    # itself (same idiom as CallerE), then is otherwise identical to CallerE except a JSR
    # to Harmless sits between the store and the JSR to H2. That breaks
    # forwardedStoreValue's straight-line/no-call requirement, so the $0720 store cannot
    # be attributed across the call. Expect a WARNING at the JSR $E210 (E24D), not a value
    # (no r7=5 claim).
    asm.org(0xE240)
    asm.lda_imm(0x47)  # select=7, prg_mode=1 -- fixture idiom
    asm.sta_abs(0x8000)  # select=7, prg_mode=1 known
    asm.lda_imm(0x05)  # 5
    asm.sta_abs(0x0720)  # the argument cell
    asm.jsr(0xE230)  # (Harmless) -- breaks the forward scan
    asm.jsr(0xE210)  # (H2) -> select=7/prg_mode=1 known,
                                             # r7 UNKNOWN -- WARNING, no "bank ->" for r7
    asm.rts()

    # H3 ($E260) -- moved from $E250 because CallerF now runs through $E250: the
    # self-written-cell control -- same shape as H2, EXCEPT the decoy write lands on
    # $0720 itself (not $0721), so H3 both writes and reads the same cell.
    # inboundArgumentCell's `written` set exists precisely to catch this and decline the
    # cell, so the CALLER's byte is never attributed. What remains is H3's own $47, which
    # valueSuppliedInsideHelper then recovers correctly -- and r7 = 0x47 & 0x3F = 7 is the
    # TRUTH here, because H3 really does write $47 to $8001. The wrong answer to guard
    # against is r7=5, the caller's dead byte -- and 5 is a real bank here, so that wrong
    # answer would be annotated rather than suppressed by the out-of-range guard.
    asm.org(0xE260)
    asm.lda_imm(0x47)  # select=7, prg_mode=1 -- constant
    asm.sta_abs(0x0720)  # SELF-writes the cell it reads below
    asm.sta_abs(0x8000)  # select=7, prg_mode=1 known
    asm.lda_abs(0x0720)  # (reads back H3's OWN $47, not the
                                             # caller's byte)
    asm.sta_abs(0x8001)  # (data write -- r7=7 is correct here;
                                             # r7=5 would be the caller's dead byte)
    asm.rts()

    # CallerG ($E280) -- moved from $E260: establishes select=7/prg_mode=1 itself (same
    # idiom as CallerE/F), then mirrors CallerE's store shape (same $05) so the only
    # variable between this scenario and CallerE's is H3 vs. H2 -- which is what makes
    # the difference in outcome attributable to the self-written cell rather than to the
    # caller. CallerG's own $0720 write is dead: H3 overwrites it before reading it back.
    # 5 is a REAL bank here, so a wrong attribution would be ANNOTATED rather than caught
    # by the out-of-range guard -- which is what makes this a control and not a formality.
    # Expect r7=7 (H3's own byte), and specifically NOT r7=5, at the JSR $E260 (E28A).
    asm.org(0xE280)
    asm.lda_imm(0x47)  # select=7, prg_mode=1 -- fixture idiom
    asm.sta_abs(0x8000)  # select=7, prg_mode=1 known
    asm.lda_imm(0x05)  # 5, but H3 never sees it
    asm.sta_abs(0x0720)  # dead store -- H3 overwrites this
    asm.jsr(0xE260)  # (H3) -> r7=7, never r7=5
    asm.rts()

    # ------------------------------------------------------------------
    # grm-vgod: the MMC3 analogue of nesmirrortest's M8 guard.
    #
    # SelectDataBankSwitchStrategy inherits cacheable() == false and, before grm-vgod,
    # inherited effectDependsOnPriorState() == !cacheable() == true with it -- so EVERY
    # MMC3 switch site that came out unknown for ANY reason declared a bank-known-on-entry
    # requirement, propagated it up the call graph, and warned at its callers. On rcransom
    # and smb2 that produced 12 warnings, all of them naming r6,r7 and none naming select,
    # which is the signature of the required mask being read off the wrong field: a data
    # write's effectMask holds its TARGET registers, while the only prior state such a
    # write actually consumes is selectField, which is never in that mask.
    #
    # H4/CallerH reproduce the shape in the synthetic tier so the fix cannot silently
    # regress. Note the deliberate mirroring of M8's recipe: H4's LAST switch is a plain,
    # always-resolvable immediate, which keeps CallerH's JSR out of the ordinary
    # "helper argument could not be recovered" warning path. That matters because
    # BoardBankAnalyzer.annotateBankRequirementViolations skips any call site already
    # carrying a warning (alreadyWarned, :3703) -- without the resolvable tail the
    # helper-argument warning would land first and MASK the very violation this guards
    # against, exactly as it does at CallerB's $E128 (see grm-mlp2).
    # ------------------------------------------------------------------

    # H4 ($E2A0): two data writes under KNOWN selects, taking no caller argument.
    #   - the first is fed by the same opaque load CallerB uses, so its stored value is
    #     genuinely unrecoverable and r6 comes out unknown. Pre-grm-vgod this site set
    #     ownRequires(H4) = r6 -- not because it needed r6 on entry (knowing r6 would not
    #     have helped; the write overwrites it regardless) but merely because it failed.
    #   - the second is a plain immediate, so r7 resolves.
    asm.org(0xE2A0)
    asm.lda_imm(0x06)  # select R6
    asm.sta_abs(0x8000)  # select=6, prg_mode=0 known
    asm.lda_abs(0xE200)  # unresolvable -- opaque load
    asm.sta_abs(0x8001)  # data write -> r6 UNKNOWN
    asm.lda_imm(0x07)  # select R7
    asm.sta_abs(0x8000)  # select=7, prg_mode=0 known
    asm.lda_imm(0x02)  # data byte -- plain immediate
    asm.sta_abs(0x8001)  # data write -> r7=2, fully known
    asm.rts()

    # Worker ($E2D0): an ORDINARY function that reaches the failing switch through H4
    # rather than performing it inline. This indirection is the whole point of the shape,
    # not incidental structure -- it is what rcransom actually looks like, and it is what
    # keeps CallerH's JSR testable:
    #   - FAITHFUL. Every one of the 12 real-ROM violations landed on a call to a plain
    #     function (FUN_fa54, FUN_e30a, FUN_f587, ...) that CONTAINS or transitively
    #     reaches the failing switch. None landed on a direct call to the helper itself,
    #     because those sites are already claimed by the helper-argument warning.
    #   - TESTABLE. requiresOnEntry propagates along the whole direct-call graph
    #     (BoardBankAnalyzer:3650), so the requirement reaches CallerH through Worker --
    #     but the helper-argument warning fires only at DIRECT calls to a helper, so it
    #     lands on Worker's own JSR at $E2D0 and leaves $E2C0 clean. Without the
    #     indirection the two collide at one address and alreadyWarned (:3703) hides the
    #     violation, which is what G12 exists to detect and what an earlier draft of this
    #     fixture actually did.
    # The trailing JSR to Harmless keeps Worker from being recognized as a call-edge
    # pass-through wrapper for H4 (bead grm-2dr increment 2, nesrelaytest's shape) -- a
    # bare "JSR H4 / RTS" would be exactly that, and would re-attribute CallerH's call to
    # the helper, putting the collision back.
    asm.org(0xE2D0)
    asm.jsr(0xE2A0)  # (H4) -- takes the helper-arg warning
    asm.jsr(0xE230)  # (Harmless) -- not a relay wrapper
    asm.rts()

    # CallerH ($E2C0): calls Worker with r6 UNKNOWN at the call site. It has to poison r6
    # ITSELF, with the same select-then-opaque-load idiom H4 uses -- an earlier draft
    # relied on CallerB's poison still standing here and the guard came out VACUOUS,
    # passing on pre-fix code as well as post-fix. It does not stand: r6 reads back as a
    # known 0 by this point in RESET (see G7/G10's own fully-known "r6=0" comments), and
    # the violation scan's `missing = required & ~callerIn.knownMask()`
    # (BoardBankAnalyzer:3710) then clears the whole mask before it can warn. The
    # requirement must be unsatisfied AT THE CALL SITE, not merely derivable in the callee.
    asm.org(0xE2C0)
    asm.lda_imm(0x06)  # select R6
    asm.sta_abs(0x8000)  # select=6, prg_mode=0 known
    asm.lda_abs(0xE200)  # unresolvable -- opaque load
    asm.sta_abs(0x8001)  # data write -> r6 UNKNOWN here
    asm.jsr(0xE2D0)  # (Worker) -- THE GUARDED SITE
    asm.rts()

    # ------------------------------------------------------------------
    # grm-qd0u: the helper's own select beats the caller's stale one -- plus the NEGATIVE
    # CONTROL that keeps the new walk from overreaching.
    #
    # H5 ($E300) writes select from its own CONSTANT and then a data byte, exactly like
    # smb3's FUN_ffc2. CallerJ ($E320) calls it WITHOUT establishing select itself, which
    # is what real smb3 callers do and what the existing CallerE/F/G trio deliberately
    # avoids -- so this shape had no synthetic coverage at all before now.
    #
    # H6/CallerK are the control. H6's select write is reached by TWO paths carrying
    # DIFFERENT constants, so no single select governs its data write and the deposit must
    # DECLINE rather than pick one. This is the hazard direction that matters: select 6 vs
    # 7 is the difference between "CHR register, ignore" and "PRG R7, annotate", so an
    # over-eager walk here does not merely lose an annotation, it ships a confident WRONG
    # bank. Same reasoning as G10's dead-store control.
    # ------------------------------------------------------------------

    # H5 ($E300): own constant select=6 (R6), then a data write of $03. A caller that
    # establishes NO select of its own must still get r6=3 out of this.
    asm.org(0xE300)
    asm.lda_imm(0x06)  # select R6 -- the helper's own
    asm.sta_abs(0x8000)  # select=6, prg_mode=0
    asm.lda_imm(0x03)  # data byte
    asm.sta_abs(0x8001)  # data write -> r6=3
    asm.rts()

    # CallerJ ($E320): calls H5 with NO select write of its own. MEASURED: tracked select is
    # UNKNOWN at this call site ("assumed from initial: select.0,select.1,select.2"), so
    # pre-grm-qd0u this took the poison branch. That makes CallerJ and Worker's JSR at $E2D0
    # a complementary pair covering BOTH pre-fix failures -- unknown select here, known-but-
    # STALE select (6, routing to the wrong register) there. smb3 exhibits both.
    # Expect r6=3 and no warning. select/prg_mode stay unknown in the comment and that is
    # CORRECT: a data write owns its target field alone and must not fabricate the rest.
    asm.org(0xE320)
    asm.jsr(0xE300)  # H5
    asm.rts()

    # H6 ($E340): the DECLINE control. Two paths reach the select write at $E34A carrying
    # DIFFERENT constants ($06 and $07), so "select is 6 on every path" and "select is 7 on
    # every path" are both false. The straight-line walk must abandon at the control-flow
    # join and fall back to the caller's in-state rather than pick whichever constant it
    # happens to meet walking backward.
    asm.org(0xE340)
    asm.lda_zp(0x10)  # opaque -- decides the branch
    seven, join = asm.fwd(), asm.fwd()
    asm.beq(seven)
    asm.lda_imm(0x06)  # select R6
    asm.bne(join)  # unconditional in practice
    asm.bind(seven)
    asm.lda_imm(0x07)  # select R7
    asm.bind(join)
    asm.sta_abs(0x8000)  # <- JOIN: select is 6 OR 7, unknowable
    asm.lda_imm(0x05)  # data byte -- itself perfectly known
    asm.sta_abs(0x8001)  # data write -> target UNKNOWABLE
    asm.rts()

    # CallerK ($E360): calls H6 with no select of its own either. Because H6 supplies no
    # single select, the deposit must fall back to the caller's tracked select -- and must
    # NOT claim r6=5 or r7=5 off H6's own ambiguous pair. The data byte $05 is a real bank
    # in this 8-bank image, so a wrong claim here would be ANNOTATED rather than caught by
    # the out-of-range guard, which is what makes this a control and not a formality.
    asm.org(0xE360)
    asm.jsr(0xE340)  # H6
    asm.rts()

    # Vector table.
    _put_vectors(put, nmi=0xE021, reset=0xE000, irq=0xE021)

    return bytes(prg)


# nesbankrecdisptest.nes (bead grm-gipk.45): Astyanax's game-state dispatch, synthetic.
# Record table, 3 bytes per record (bank, lo, hi); index premultiplied by 3.
BANKREC_TABLE = 0xE300
BANKREC_RECORDS = (
    # (bank byte, target word, handler bytes at the placed target)
    (0x00, 0x8100, "bank 0, window $8000: LDX #1 / INX / RTS"),
    (0x02, 0x8100, "bank 2, window $8000: same offset, different bank"),
    (0x02, 0xA200, "bank 3 (R7 = 2+1), window $A000"),
    (0x04, 0xA080, "bank 5 (R7 = 4+1), window $A000"),
    (0x04, 0xC100, "fixed range ($C000, bank 6): the bank byte is irrelevant"),
)
BANKREC_END = (0x48, 0x8100)  # a bank byte the 8-bank cart cannot have


def make_prg_bankrec():
    """Bank-qualified record dispatch through a bank-switch helper (bead grm-gipk.45): the
    synthetic stand-in for Astyanax's e07f..e094 on an 8 x 8 KiB MMC3 image.

    Dispatch ($E040): LDA $F2 / TAX / LDA T+1,X / STA $18 / LDA T+2,X / STA $19 /
    LDA T,X / STA $08 / JSR Helper / JMP ($0018), with Helper ($E200) = LDY $08 / select 6 /
    data Y / INY / select 7 / data Y / RTS (R6 = [$08], R7 = [$08] + 1, two select/data
    pairs: no single mechanism write carries the bank). Five records over three switchable
    bank pairs plus one fixed-range target, then a record whose bank byte ($48) the cart
    cannot have, ending the walk. Every banked handler is reachable only through the dispatch.

    NegDispatch ($E060) is the same shape over its own two-record table at $E320, whose
    helper ($E230) has a BRANCH: the bank state after it is not straight-line knowable, so the
    site must decline (NOTE bookmark), and its handlers stay unplaced.
    """
    prg = bytearray([0x00] * MMC3_PRG_SIZE)
    _bank_markers(prg, MMC3_BANKS, MMC3_BANK_SIZE)
    bank7_base = 7 * MMC3_BANK_SIZE
    assert bank7_base == 0xE000

    def put(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xE000)
        prg[off:off + len(data)] = bytes(data)

    def put_bank(bank, cpu_addr, data):
        off = bank * MMC3_BANK_SIZE + (cpu_addr & 0x1FFF)
        prg[off:off + len(data)] = bytes(data)

    asm = _Asm(prg, 0xE000, bank7_base)

    # RESET ($E000): index 6 (record 2), dispatch, then the negative site, then idle.
    asm.org(0xE000)
    asm.lda_imm(0x06)
    asm.sta_zp(0xF2)
    asm.jsr(0xE040)  # Dispatch
    asm.lda_imm(0x00)
    asm.sta_zp(0xF3)
    asm.jsr(0xE060)  # NegDispatch
    asm.jmp(asm.label())  # idle loop
    handler = asm.label()
    asm.rti()  # NMI/IRQ handler

    # Dispatch ($E040).
    asm.org(0xE040)
    asm.lda_zp(0xF2)
    asm.tax()
    asm.lda_absx(BANKREC_TABLE + 1)
    asm.sta_zp(0x18)
    asm.lda_absx(BANKREC_TABLE + 2)
    asm.sta_zp(0x19)
    asm.lda_absx(BANKREC_TABLE)
    asm.sta_zp(0x08)
    asm.jsr(0xE200)  # Helper
    asm._emit([0x6C, 0x18, 0x00])  # JMP ($0018)

    # NegDispatch ($E060): same shape, its own cells and table, a helper with a branch.
    asm.org(0xE060)
    asm.lda_zp(0xF3)
    asm.tax()
    asm.lda_absx(BANKREC_TABLE + 0x21)
    asm.sta_zp(0x1A)
    asm.lda_absx(BANKREC_TABLE + 0x22)
    asm.sta_zp(0x1B)
    asm.lda_absx(BANKREC_TABLE + 0x20)
    asm.sta_zp(0x09)
    asm.jsr(0xE230)  # BranchHelper
    asm._emit([0x6C, 0x1A, 0x00])  # JMP ($001A)

    # Helper ($E200): R6 = [$08], R7 = [$08] + 1.
    asm.org(0xE200)
    asm.ldy_zp(0x08)
    asm.lda_imm(0x06)
    asm.sta_abs(0x8000)
    asm.sty_abs(0x8001)
    asm._emit([0xC8])  # INY
    asm.lda_imm(0x07)
    asm.sta_abs(0x8000)
    asm.sty_abs(0x8001)
    asm.rts()

    # BranchHelper ($E230): the R7 write is conditional.
    asm.org(0xE230)
    asm.ldy_zp(0x09)
    asm.lda_imm(0x06)
    asm.sta_abs(0x8000)
    asm.sty_abs(0x8001)
    skip = asm.fwd()
    asm.beq(skip)
    asm._emit([0xC8])  # INY
    asm.lda_imm(0x07)
    asm.sta_abs(0x8000)
    asm.sty_abs(0x8001)
    asm.bind(skip)
    asm.rts()

    # The records, then the walk-ending record (its bytes are plausible apart from the bank).
    recs = bytearray()
    for bank, word, _ in BANKREC_RECORDS:
        recs += bytes([bank, word & 0xFF, word >> 8])
    recs += bytes([BANKREC_END[0], BANKREC_END[1] & 0xFF, BANKREC_END[1] >> 8])
    put(BANKREC_TABLE, recs)
    # NegDispatch's table: two records that would place, were its helper not declined.
    put(BANKREC_TABLE + 0x20, [0x00, 0x00, 0x82, 0x00, 0x80, 0x83])
    put(BANKREC_TABLE + 0x30, [0x48, 0x00, 0x82])

    # Handlers, each a distinct plausible routine, placed where the records say.
    # $8100 in banks 0 and 2: LDX #n / INX / RTS with distinct n.
    put_bank(0, 0x8100, [0xA2, 0x01, 0xE8, 0x60])
    put_bank(2, 0x8100, [0xA2, 0x02, 0xE8, 0xE8, 0x60])
    # $A200 under R7 = 3 (bank 3): LDY #3 / DEY / RTS.
    put_bank(3, 0xA200, [0xA0, 0x03, 0x88, 0x60])
    # $A080 under R7 = 5 (bank 5): LDA #5 / CLC / ADC #1 / RTS.
    put_bank(5, 0xA080, [0xA9, 0x05, 0x18, 0x69, 0x01, 0x60])
    # $C100: the fixed window (bank 6): LDA #$66 / TAY / RTS.
    put_bank(6, 0xC100, [0xA9, 0x66, 0xA8, 0x60])
    # The negative site's would-be target (record 0 there: bank 0, $8200): were it placed, it
    # would show as a function.
    put_bank(0, 0x8200, [0xA2, 0x0A, 0x60])

    _put_vectors(put, nmi=handler, reset=0xE000, irq=handler)
    return bytes(prg)


class _Fwd:
    """A forward label for `_Asm` branches/jumps (see `_Asm.fwd` / `_Asm.bind`)."""

    def __init__(self):
        self.addr = None
        self.sites = []


class _Asm:
    """Tiny sequential 6502 assembler over a bytearray (bead grm-hsv.1, adopted by every
    code-bearing fixture builder in bead grm-w9ev.4): tracks its own CPU address so
    instruction offsets and branch displacements are computed, not hand-counted, and the
    source reads as mnemonics -- an instruction-order mistake (the grm-kdgv dead arm) shows
    in the source instead of hiding in a byte list. `org(addr)` moves the cursor,
    `label()` is the address of the next instruction, and `fwd()`/`bind()` give forward
    branch targets. Tables, markers and vectors stay as raw bytes via put()."""

    def __init__(self, prg, base_cpu, base_file):
        self.prg = prg
        self.base_cpu = base_cpu
        self.base_file = base_file
        self.cpu = base_cpu

    def label(self):
        return self.cpu

    def org(self, cpu):
        """Move the assembly cursor to CPU address `cpu` (same CPU-to-file mapping)."""
        self.cpu = cpu

    def _emit(self, data):
        off = self.base_file + (self.cpu - self.base_cpu)
        self.prg[off:off + len(data)] = bytes(data)
        self.cpu += len(data)

    def lda_imm(self, v):
        self._emit([0xA9, v & 0xFF])

    def lda_zp(self, addr):
        self._emit([0xA5, addr & 0xFF])

    def sta_zp(self, addr):
        self._emit([0x85, addr & 0xFF])

    def ldx_imm(self, v):
        self._emit([0xA2, v & 0xFF])

    def ldy_imm(self, v):
        self._emit([0xA0, v & 0xFF])

    def dey(self):
        self._emit([0x88])

    def dex(self):
        self._emit([0xCA])

    def fwd(self):
        """A forward label: pass it to a branch/jmp now, `bind()` it where it lands."""
        return _Fwd()

    def bind(self, f):
        """Bind forward label `f` to the current address and patch every use of it."""
        f.addr = self.cpu
        for kind, off, nxt in f.sites:
            if kind == "rel":
                rel = f.addr - nxt
                assert -128 <= rel <= 127, "forward branch target out of range"
                self.prg[off] = rel & 0xFF
            else:
                self.prg[off:off + 2] = bytes([f.addr & 0xFF, f.addr >> 8])

    def _use(self, target, kind, operand_off, nxt):
        """Resolve a target: an int, a bound `_Fwd`, or an unbound `_Fwd` (recorded, 0 for now)."""
        if isinstance(target, _Fwd):
            if target.addr is not None:
                return target.addr
            target.sites.append((kind, self.base_file + (self.cpu - self.base_cpu) + operand_off, nxt))
            return nxt if kind == "rel" else 0
        return target

    def _branch(self, op, target, name):
        target = self._use(target, "rel", 1, self.cpu + 2)
        rel = target - (self.cpu + 2)
        assert -128 <= rel <= 127, f"{name} target out of range"
        self._emit([op, rel & 0xFF])

    def bne(self, target):
        self._branch(0xD0, target, "BNE")

    def sta_abs(self, addr):
        self._emit([0x8D, addr & 0xFF, (addr >> 8) & 0xFF])

    def lsr_a(self):
        self._emit([0x4A])

    def and_imm(self, v):
        self._emit([0x29, v & 0xFF])

    def ora_imm(self, v):
        self._emit([0x09, v & 0xFF])

    def inc_abs(self, addr):
        self._emit([0xEE, addr & 0xFF, (addr >> 8) & 0xFF])

    def jsr(self, addr):
        self._emit([0x20, addr & 0xFF, (addr >> 8) & 0xFF])

    def jmp(self, addr):
        addr = self._use(addr, "abs", 1, 0)
        self._emit([0x4C, addr & 0xFF, (addr >> 8) & 0xFF])

    def lda_absx(self, addr):
        self._emit([0xBD, addr & 0xFF, (addr >> 8) & 0xFF])

    def lda_abs(self, addr):
        self._emit([0xAD, addr & 0xFF, (addr >> 8) & 0xFF])

    def pha(self):
        self._emit([0x48])

    def pla(self):
        self._emit([0x68])

    def rti(self):
        self._emit([0x40])

    def rts(self):
        self._emit([0x60])

    def txa(self):
        self._emit([0x8A])

    def tax(self):
        self._emit([0xAA])

    def tsx(self):
        self._emit([0xBA])

    def asl_a(self):
        self._emit([0x0A])

    def clc(self):
        self._emit([0x18])

    def adc_imm(self, v):
        self._emit([0x69, v & 0xFF])

    def cmp_imm(self, v):
        self._emit([0xC9, v & 0xFF])

    def ldy_zp(self, addr):
        self._emit([0xA4, addr & 0xFF])

    def stx_abs(self, addr):
        self._emit([0x8E, addr & 0xFF, (addr >> 8) & 0xFF])

    def sty_abs(self, addr):
        self._emit([0x8C, addr & 0xFF, (addr >> 8) & 0xFF])

    def bit_abs(self, addr):
        self._emit([0x2C, addr & 0xFF, (addr >> 8) & 0xFF])

    def lda_absy(self, addr):
        self._emit([0xB9, addr & 0xFF, (addr >> 8) & 0xFF])

    def sta_absx(self, addr):
        self._emit([0x9D, addr & 0xFF, (addr >> 8) & 0xFF])

    def sta_absy(self, addr):
        self._emit([0x99, addr & 0xFF, (addr >> 8) & 0xFF])

    def tay(self):
        self._emit([0xA8])

    def sec(self):
        self._emit([0x38])

    def beq(self, target):
        self._branch(0xF0, target, "BEQ")

    def bpl(self, target):
        self._branch(0x10, target, "BPL")

    def inx(self):
        self._emit([0xE8])

    def ldx_abs(self, addr):
        self._emit([0xAE, addr & 0xFF, (addr >> 8) & 0xFF])

    def chain5(self, addr):
        """Emits the fully-unrolled STA/LSR commit chain (5 stores, 4 shifts --
        see machines/nes-serialtest.yaml / SerialShiftBankSwitchStrategy) to
        `addr`; returns the 5 STA instructions' addresses (index 4 = the commit,
        write 5)."""
        addrs = []
        for i in range(5):
            addrs.append(self.label())
            self.sta_abs(addr)
            if i < 4:
                self.lsr_a()
        return addrs


def make_prg_serial():
    """SerialShiftBankSwitchStrategy end-to-end fixture (bead grm-hsv.1) for the
    SYNTHETIC machines/nes-serialtest.yaml board (iNES mapper 222). banking.state is
    mirroring(2)+prg_mode(2)+prg_bank(5), one serial-shift mechanism over the whole
    $8000-$FFFF register range, targets {0: mirroring+prg_mode (Control), 3: prg_bank},
    reset -> prg_mode=3. RESET runs entirely inside the fixed WC000 window (prg_mode
    stays 3/fix-last throughout -- W8000 switches on prg_bank, WC000 = PRG[last] =
    bank 7 = home, so file offset equals CPU address there, as in the other fixtures).

    Eight scenarios, run back-to-back (bead grm-hsv.1's F-* criteria, plus grm-4kc's):
      F-reset:        LDA #$80 / STA $8000 -- bit-7 reset; prg_mode=3 known (idempotent
                       re-assertion of the seeded initial state).
      F-unrolled:     LDA #$05 then the 5x STA/LSR chain to $E000 (canonical PRG target
                       address) -- commits prg_bank=5; JSR $8000 retargets into the
                       bank-5 overlay (W8000_M3_B5, since W8000 is mode-varying and
                       prg_mode=3 is this board's home mode).
      F-noncanonical: LDA #$06 then the chain to $FFF9 -- SAME target (PRG, bits 14:13
                       of $FFF9 == bits 14:13 of $E000) via a non-canonical in-window
                       address (FF1's exact trick) -- commits prg_bank=6; JSR $8000
                       retargets into W8000_M3_B6.
      F-chr-discard:  LDA #$AA then a chain to $A000 (CHR0, target 1 -- no `targets`
                       entry) between the two PRG operations above and the next JSR --
                       recognized, discarded; the following JSR $8000 still retargets to
                       W8000_M3_B6, proving prg_bank survived.
      F-loop:         the counted-loop idiom (the SECONDARY recognizer -- the wiki-
                       canonical form no surveyed commercial game uses): LDA #$03 /
                       LDY #$05 / loop: STA $E000 / LSR A / DEY / BNE loop -- the commit
                       (prg_bank=3) attaches to the BNE itself (computeSwitch matches the
                       branch; no engine hook -- see SerialShiftBankSwitchStrategy's
                       javadoc), the in-loop STA is suppressed (echo, no poison), and the
                       JSR $8000 after the loop retargets into W8000_M3_B3.
      F-unresolvable: LDX #$00 / LDA $C200,X (opaque, indexed) feeding a chain to $E000
                       -- write 1's own bit 7 can't be resolved (the scanner doesn't
                       model LDA<indexed>) -> honest poison/WARNING at write 1; write 5's
                       target is still known (address-derived) but its VALUE degrades to
                       unknown -- no false "bank ->" claim anywhere in the chain.
      F-partial-bit7: LDX #$01 / LDA $C200,X feeding a single, non-chained STA $8000 --
                       bit 7 unresolvable -> poison/WARNING, and critically NOT
                       misclassified as a confident reset (no false prg_mode=3 claim).
      F-rmw-reset:    INC <its own address> -- the self-modifying reset idiom (bionic's
                       RESET, $FFE1: EE E1 FF  INC $FFE1). A read-modify-write into the
                       register range used to poison unconditionally, because
                       storeRegister() knows only STA/STX/STY; but the byte it reads is
                       its own $EE opcode -- knowable by SELF-REFERENCE, with no
                       memory-map reasoning, since whichever bank is mapped the byte read
                       is the one the CPU just fetched as this opcode. Bit 7 set -> reset
                       -> prg_mode=3. Placed immediately after F-partial-bit7 so it
                       restores prg_mode from UNKNOWN rather than re-asserting a known 3.

    Vectors: RESET -> the chain above; NMI/IRQ -> a lone RTI right after the idle loop.
    """
    prg = bytearray([0x00] * SERIAL_PRG_SIZE)

    _bank_markers(prg, SERIAL_BANKS, PRG_BANK_SIZE)  # bank marker, matching the other fixtures

    # JSR $8000 targets: banks 3 (F-loop), 5, and 6, each an RTS at their window-local
    # offset 0 (replacing the marker byte, as in nesmodetest/nesmmc3test).
    prg[3 * PRG_BANK_SIZE] = 0x60
    prg[5 * PRG_BANK_SIZE] = 0x60
    prg[6 * PRG_BANK_SIZE] = 0x60

    # Bank 7 == PRG[last] == the fixed WC000 window (prg_mode=3, this board's home mode);
    # file offset equals CPU address there (bank7_base == 0xC000... no: WC000 is 16 KiB
    # at CPU $C000, and bank 7's FILE offset is 7*0x4000 = 0x1C000, so CPU $C000+x maps to
    # file 0x1C000+x -- the asm helper's base_file/base_cpu pair encodes that translation).
    bank7_base = 7 * PRG_BANK_SIZE

    def put7(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xC000)
        prg[off:off + len(data)] = bytes(data)

    asm = _Asm(prg, 0xC000, bank7_base)

    labels = {}
    labels['reset'] = asm.label()
    asm.lda_imm(0x80)
    labels['f_reset'] = asm.label()
    asm.sta_abs(0x8000)                      # F-reset: bit-7 set -> prg_mode=3 known

    asm.lda_imm(0x05)
    unrolled = asm.chain5(0xE000)            # F-unrolled: canonical PRG target
    labels['f_unrolled_write1'] = unrolled[0]
    labels['f_unrolled_commit'] = unrolled[4]
    labels['f_unrolled_jsr'] = asm.label()
    asm.jsr(0x8000)

    asm.lda_imm(0x06)
    noncanon = asm.chain5(0xFFF9)            # F-noncanonical: same target, odd address
    labels['f_noncanonical_commit'] = noncanon[4]
    labels['f_noncanonical_jsr'] = asm.label()
    asm.jsr(0x8000)

    asm.lda_imm(0xAA)
    chrdiscard = asm.chain5(0xA000)          # F-chr-discard: CHR0, recognized/discarded
    labels['f_chr_discard_commit'] = chrdiscard[4]
    labels['f_chr_discard_jsr'] = asm.label()
    asm.jsr(0x8000)

    # F-loop: the counted-loop idiom (secondary recognizer; see module doc).
    asm.lda_imm(0x03)                        # seed: prg_bank 3
    labels['f_loop_counter'] = asm.label()
    asm.ldy_imm(0x05)                        # trip count 5
    labels['f_loop_head'] = asm.label()
    asm.sta_abs(0xE000)                      # in-loop STA (suppressed: echo, no poison)
    asm.lsr_a()
    asm.dey()
    labels['f_loop_bne'] = asm.label()
    asm.bne(labels['f_loop_head'])           # the commit site (prg_bank=3)
    labels['f_loop_jsr'] = asm.label()
    asm.jsr(0x8000)                          # -> W8000_M3_B3::8000

    asm.ldx_imm(0x00)
    labels['f_unresolvable_load'] = asm.label()
    asm.lda_absx(0xC200)                     # opaque indexed load -- unresolvable seed
    unresolvable = asm.chain5(0xE000)        # F-unresolvable
    labels['f_unresolvable_write1'] = unresolvable[0]
    labels['f_unresolvable_commit'] = unresolvable[4]

    asm.ldx_imm(0x01)
    labels['f_partial_load'] = asm.label()
    asm.lda_absx(0xC200)                     # opaque indexed load, reused table
    labels['f_partial_write'] = asm.label()
    asm.sta_abs(0x8000)                      # F-partial-bit7: isolated, not chained

    # F-rmw-reset (bead grm-4kc): the self-modifying reset idiom, transcribed in shape from
    # Bionic Commando's RESET ($FFE1: EE E1 FF  INC $FFE1). Deliberately placed HERE, directly
    # after F-partial-bit7 -- that scenario poisons all three fields, so this reset is visibly
    # restoring prg_mode from UNKNOWN to a known 3 rather than idempotently re-asserting a
    # value that was already known, which is what it would be anywhere else in this fixture.
    labels['f_rmw_reset'] = asm.label()
    asm.inc_abs(labels['f_rmw_reset'])       # INC <itself>: reads its own $EE opcode -> $EF

    # F-rep-*: the repeated-value run (recognizer A1, bead grm-hsv): five plain STAs of one
    # unshifted register, no LSR between them (ultimaav's $F313 shape). Each store contributes
    # bit 0 of the register, so the commit is 0x00 or 0x1F.
    asm.lda_imm(0x00)
    rep0 = []
    for _ in range(5):
        rep0.append(asm.label())
        asm.sta_abs(0xE000)
    labels['f_rep0_commit'] = rep0[4]        # prg_bank=0
    labels['f_rep0_write1'] = rep0[0]

    asm.lda_imm(0x01)
    rep1 = []
    for _ in range(5):
        rep1.append(asm.label())
        asm.sta_abs(0xE000)
    labels['f_rep1_commit'] = rep1[4]        # prg_bank=0x1F
    labels['f_rep1_write1'] = rep1[0]

    # A join into the middle of the run (BEQ over stores 1-2 into store 3): no run of 5 can
    # be attributed, so every store poisons.
    asm.lda_imm(0x00)
    joinmid = asm.fwd()
    asm.beq(joinmid)
    labels['f_repjoin_s1'] = asm.label()
    asm.sta_abs(0xE000)
    asm.sta_abs(0xE000)
    asm.bind(joinmid)
    labels['f_repjoin_s3'] = asm.label()
    asm.sta_abs(0xE000)
    asm.sta_abs(0xE000)
    labels['f_repjoin_s5'] = asm.label()
    asm.sta_abs(0xE000)

    # A 4-store run is not a commit: poison.
    asm.lda_imm(0x00)
    rep4 = []
    for _ in range(4):
        rep4.append(asm.label())
        asm.sta_abs(0xE000)
    labels['f_rep4_s1'] = rep4[0]
    labels['f_rep4_s4'] = rep4[3]

    # F-loopinc (bead grm-hsv.6): counted loop with an inert INC between the counter init and
    # the loop head (ultimaav $F355 shape). Still the counted-loop commit: prg_bank=2.
    asm.lda_imm(0x02)
    asm.ldx_imm(0x05)
    asm.inc_abs(0x0720)
    labels['f_loopinc_head'] = asm.label()
    asm.sta_abs(0xE000)
    asm.lsr_a()
    asm.dex()
    labels['f_loopinc_bne'] = asm.label()
    asm.bne(labels['f_loopinc_head'])

    # F-loopdex / F-looptax: the in-between instruction clobbers the counter (DEX makes the
    # trip count 4, TAX makes it A), so the loop is not recognized and its STA poisons.
    asm.lda_imm(0x02)
    asm.ldx_imm(0x05)
    asm.dex()
    labels['f_loopdex_head'] = asm.label()
    asm.sta_abs(0xE000)
    asm.lsr_a()
    asm.dex()
    labels['f_loopdex_bne'] = asm.label()
    asm.bne(labels['f_loopdex_head'])

    asm.lda_imm(0x02)
    asm.ldx_imm(0x05)
    asm.tax()
    labels['f_looptax_head'] = asm.label()
    asm.sta_abs(0xE000)
    asm.lsr_a()
    asm.dex()
    labels['f_looptax_bne'] = asm.label()
    asm.bne(labels['f_looptax_head'])

    # F-decbeq (bead grm-hsv.5): zelda2's RESET shape. X is 0, then INX makes it 1, and a vblank
    # wait loop (LDA $2002 / BPL / DEX / BEQ back) lets X leave as $FF -- bit 7 set -- so the
    # STX $8000 is a reset (prg_mode=3). Placed after the looptax poison, so prg_mode arrives
    # UNKNOWN and the reset visibly restores it.
    asm.ldx_imm(0x00)
    asm.inx()
    labels['f_decbeq_head'] = asm.label()
    asm.lda_abs(0x2002)
    asm.bpl(labels['f_decbeq_head'])
    asm.dex()
    asm.beq(labels['f_decbeq_head'])
    labels['f_decbeq_reset'] = asm.label()
    asm.stx_abs(0x8000)

    # F-decbeq-unk (negative): same loop, but X is unknown on entry (LDX from RAM), so the exit
    # value is not derivable. Preceded by an unresolvable isolated write so prg_mode is UNKNOWN
    # again: the STX must warn and must not claim prg_mode=3.
    asm.ldx_imm(0x01)
    asm.lda_absx(0xC200)
    asm.sta_abs(0x8000)
    asm.ldx_abs(0x0300)
    labels['f_decbequ_head'] = asm.label()
    asm.lda_abs(0x2002)
    asm.bpl(labels['f_decbequ_head'])
    asm.dex()
    asm.beq(labels['f_decbequ_head'])
    labels['f_decbequ_reset'] = asm.label()
    asm.stx_abs(0x8000)

    labels['idle'] = asm.label()
    asm.jmp(labels['idle'])                  # idle loop, in the fixed home WC000 window
    labels['rti'] = asm.label()
    asm.rti()                                # NMI/IRQ handler

    # Unrelated data table backing the two "unresolvable" indexed loads above.
    put7(0xC200, [0x11, 0x22])

    # Vector table.
    _put_vectors(put7, nmi=labels['rti'], reset=labels['reset'], irq=labels['rti'])

    return bytes(prg), labels


def make_prg_mmc1():
    """SerialShiftBankSwitchStrategy end-to-end fixture for the REAL machines/nes-mmc1.yaml
    board (bead grm-hsv.2, iNES mapper 1). Metroid-shaped (128 KiB, 8 x 16 KiB banks; see
    scratchpad's mmc1-idioms.md ground-truth survey of Zelda1/FF1/Metroid), and -- unlike
    nesserialtest.nes's chain5()-inline-in-caller shapes -- built around a genuine JSR'd
    SWITCH HELPER subroutine (the dominant real-world idiom every surveyed game uses: a
    fully unrolled 5x STA/LSR chain reached via JSR, never inlined at the call site), so
    this fixture is what actually exercises BoardBankAnalyzer.findHelpers/
    recoverCallArgument for SerialShiftBankSwitchStrategy -- nesserialtest never did,
    since every one of its chains lived directly in the caller.

    banking.state is mirroring(2)+prg_mode(2)+prg_bank(5), matching nes-serialtest.yaml
    exactly; nes-mmc1.yaml's one difference is byte-accurate 32K-mode (prg_mode 0/1)
    addressing via the new `>>` maps: operator (bead grm-hsv.2) -- not exercised by this
    fixture, which stays in prg_mode 3 (fix-last, home) and prg_mode 2 (fix-first) only,
    the two modes real MMC1 games actually run PRG switches in.

    RESET runs entirely inside the fixed-last WC000 window (prg_mode=3, the reset-dance
    convention/this board's home mode) until the deliberate mode-2 transition near the
    end. PRG is 8 x 16 KiB banks; bank 7 == PRG[last] == WC000's home content, so CPU
    $C000+x equals file offset (bank 7 base)+x throughout -- the asm objects below encode
    that translation the same way nesserialtest's did.

    Six separate code regions (six `_Asm` instances sharing one `prg` buffer):
      main   @ $C000: RESET flow -- reset dance, two helper-mediated PRG switches with a
             CHR chain sandwiched between them, the three relay/mid-body call sites, the
             prg_mode->2 transition, and the unresolvable-value call site.
      helper @ $C200: SwitchBank -- the shared 5x STA/LSR chain to $E000 (canonical PRG
             target address, register bits 14:13 of $E000 == target 3), ending RTS. Every
             PRG switch in `main` reaches this ONE subroutine via JSR, Zelda1/FF1/Metroid-
             style (LDA #imm / JSR SwitchBank) -- this is what makes findHelpers see a
             call site rather than an inline chain.
      shadow @ $C250: the grm-nju two-convention helper -- `LDA $65` then the same chain.
      saver  @ $C2A0: the grm-mu7 save/restore helper -- `PHA / LDA #$01 / STA $0103 / PLA`
             then the same chain. Castlevania 2's FUN_c187 byte for byte: the prologue
             clobbers the argument register and then puts it back, so the argument DOES
             reach the chain and the call must resolve. It is the shadow helper's opposite
             number, and the pair is what forces the guard to distinguish a clobber that
             loses the argument from one that does not.
      relay  @ $C280: two 3-byte jump-table slots, one per grm-nju idiom (see below).
      target @ $C300: a lone RTS -- the JSR target that must retarget into the mode-2
             layout's switchable WC000 overlay after the transition (see below).

    THE grm-nju IDIOMS (call sites 5-7, transcribed in shape from Bionic Commando, whose
    every bank switch routes through a jump table and which resolved ZERO bank values
    before this). A call's flow target is not always where control lands:

      $C280  JMP $C200   -- targets a function ENTRY, so Ghidra types it thunk_FUN_c200.
                            The thunk is a different Function than the helper, so a
                            helper map keyed on Function missed it.
      $C283  JMP $C250   -- likewise a thunk, to the shadow helper's own entry.
      $C286  JMP $C252   -- targets MID-BODY, so Ghidra cannot type it a thunk and leaves
                            it an ordinary one-instruction function. It is not the helper
                            and contains no switch site, so the map missed it too.

    Both misses were SILENT: calledHelper returned null and runDataflow folded the call as
    a no-op on bank state -- neither an annotation nor a warning. The shadow helper exists
    to make $C252 genuinely mid-body: its $C250 prologue reloads the bank from RAM, so the
    function has two argument conventions (entering at $C250 ignores A; entering at $C252
    takes the bank in A), and only the second is the one the relay uses.

      LDA #$03 / JSR $C280  -- call site 5: resolves prg_bank=3 through the thunk form.
      JSR $8000             -- -> W8000_M3_B3::8000, proving the reference retarget too.
      JSR $C283             -- call site 6: the shadow helper's OWN entry, where the bank
                               comes from $65 and A is stale. Must DECLINE with a warning:
                               reaching a helper is not the same as knowing its argument.
                               Recovering this one needs cross-function store forwarding
                               and belongs to grm-mej.3, not here.
      LDA #$04 / JSR $C286  -- call site 7: resolves prg_bank=4 through the mid-body form.
      JSR $8000             -- -> W8000_M3_B4::8000.
      LDA #$06 / JSR $C283  -- call site 8 (bead grm-mu7): the shadow helper's own entry
                               a second time, now with a KNOWN bank in A. Must decline
                               too -- the prologue clobbers A before the chain reads it,
                               so the caller's value is not the helper's argument no
                               matter how well the scan resolved it. Site 6's twin, and
                               the only one of the two that can tell the prologue check
                               apart from "the scan found nothing".

    RESET ($C000, seed prg_mode=3/prg_bank=0/mirroring=0):
      LDA #$80 / STA $8000             -- reset dance: bit-7 write, prg_mode forced 3
                                           (home, idempotent re-assertion of the seed).
      LDA #$02 / JSR SwitchBank        -- call site 1 (helper argReg='A'): commits
                                           prg_bank=2 via the shared helper.
      JSR $8000                        -- retargets to W8000_M3_B2::8000 (mode3 is home;
                                           bank 2 is non-home -> _M3_B2 overlay).
      LDA #$AA + a 5x STA/LSR chain to $A000 (CHR0, target 1, no `targets` entry -- same
                                           no-poison contract nesserialtest's F-chr-discard
                                           exercises): recognized, discarded; prg_bank must
                                           SURVIVE, proven by the next switch below.
      LDA #$05 / JSR SwitchBank        -- call site 2 (SAME helper, different immediate):
                                           commits prg_bank=5.
      JSR $8000                        -- retargets to W8000_M3_B5::8000 (bank 5 also
                                           non-home for W8000 -> _M3_B5 overlay). If
                                           prg_bank had been clobbered by the CHR chain,
                                           this would retarget somewhere else or fail --
                                           this JSR is therefore also indirect proof the
                                           CHR write stayed a no-op on prg_bank.
      LDA #$07 / JSR SwitchBank        -- call site 3 (SAME helper, third immediate,
                                           deliberately == `last`): commits prg_bank=7 --
                                           see the mode-2 design note below for why 7. NOT
                                           followed by a JSR $8000 (unlike sites 1/2): bank
                                           7 IS the fixed-last bank WC000's home window
                                           already shows, i.e. this fixture's own running
                                           code -- a JSR $8000 here would dual-map into
                                           RESET itself rather than a clean routine, which
                                           is not the retargeting shape this call site is
                                           for (it exists purely to stage prg_bank=7 ahead
                                           of the mode flip).
      LDA #$08 + a 5x STA/LSR chain to $8000 (Control, target 0): commits mirroring=0,
                                           prg_mode=2 (fix-first) -- the mode transition.
      JSR $C300                        -- retargets to WC000_M2_B7::C300 (see design note).
      LDX #$00 / LDA $C400,X / JSR SwitchBank -- call site 4: an opaque indexed load (the
                                           scanner does not model indexed addressing, same
                                           as nesserialtest's F-unresolvable) feeds the SAME
                                           helper's argReg='A'. recoverCallArgument's
                                           backward scan for A fails to resolve -> honest
                                           WARNING bookmark, no false "bank ->" claim --
                                           the Metroid-mailbox analog for the *call-site*
                                           value-recovery path specifically (nesserialtest's
                                           F-unresolvable exercised the same failure mode
                                           for an inline chain's own seed, not a helper
                                           call's recovered argument).
      JMP $<self>                      -- idle loop.
      RTI                              -- NMI/IRQ handler.

    Mode-2 transition design (the control-flow-discipline puzzle the bead's brief calls
    out): in prg_mode 3, $8000 switches and $C000 is fixed-last; in prg_mode 2, $8000 is
    fixed-first and $C000 switches -- there is no window fixed in BOTH modes, so code
    physically resident at $C0xx during the transition would normally get its own ground
    pulled out from under it. This fixture sidesteps that by making the SWITCHED WINDOW's
    content identical across the transition instead of avoiding the switched window: call
    site 3 above deliberately commits prg_bank=7, which is also `last` (the same physical
    bank WC000's fixed-last mapping already showed) -- so when the mode-2 chain flips
    prg_mode to 2, WC000 becomes switchable at the CURRENT prg_bank (7), which maps the
    exact same bytes it mapped as the fixed window a moment ago. Every instruction from
    RESET through the post-switch JSR $C300 physically sits in that one never-moving bank
    (which is also why call site 3 above is deliberately NOT followed by a JSR into the
    W8000 window the way sites 1/2 are -- bank 7 IS this running code, not a separate
    routine); the only thing that changes is which *symbolic* window name a reference
    into it resolves through (WC000 before the flip, WC000_M2_B7 after) -- exactly the
    same dual-mapped-bytes pattern nesmmc3test's W8000_M0_B2/WC000_M1_B2 already
    established for MMC3, now reproduced for a mode-dependent-layout mechanism whose
    windows don't share a common fixed anchor the way MMC3's WA000/WE000 do.
    """
    prg = bytearray([0x00] * MMC1_PRG_SIZE)

    _bank_markers(prg, MMC1_BANKS, PRG_BANK_SIZE)  # bank marker, matching the other fixtures

    # Bank 2/5's JSR targets (W8000_M3_B2::8000 / W8000_M3_B5::8000): RTS, replacing the
    # marker byte, as in nesserialtest/nesmmc3test. Bank 7 is deliberately NOT given a
    # separate RTS here -- it IS this fixture's running code (see the mode-2 design note).
    prg[2 * PRG_BANK_SIZE] = 0x60
    prg[5 * PRG_BANK_SIZE] = 0x60
    # Banks 3 and 4 likewise, for the two grm-nju relay call sites' follow-up JSR $8000.
    prg[3 * PRG_BANK_SIZE] = 0x60
    prg[4 * PRG_BANK_SIZE] = 0x60
    # Bank 1 likewise, for the grm-mu7 save/restore call site's follow-up JSR $8000.
    prg[1 * PRG_BANK_SIZE] = 0x60

    bank7_base = 7 * PRG_BANK_SIZE

    def put7(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xC000)
        prg[off:off + len(data)] = bytes(data)

    main = _Asm(prg, 0xC000, bank7_base)
    helper = _Asm(prg, 0xC200, bank7_base + 0x200)
    shadow = _Asm(prg, 0xC250, bank7_base + 0x250)
    relay = _Asm(prg, 0xC280, bank7_base + 0x280)
    saver = _Asm(prg, 0xC2A0, bank7_base + 0x2A0)
    target = _Asm(prg, 0xC300, bank7_base + 0x300)

    labels = {}

    # --- helper @ $C200: the shared SwitchBank subroutine (Zelda1/FF1/Metroid idiom) ---
    labels['switch_bank'] = helper.label()
    helper.chain5(0xE000)
    helper.rts()

    # --- shadow helper @ $C250: Bionic Commando's FUN_dca8 shape (bead grm-nju).
    # A prologue that reloads the bank from a RAM shadow, then the same 5x chain. The
    # consequence is that the function has TWO argument conventions: entering at $C250
    # takes the bank from $65 and ignores A entirely, while entering at $C252 -- the
    # chain's first write, which the game reaches by jumping straight there -- takes it
    # in A. Ghidra keeps $C252 mid-body, so a helper model keyed on the containing
    # function can only describe one of the two, and describes it at the wrong entry.
    labels['shadow_entry'] = shadow.label()
    shadow.lda_zp(0x65)
    labels['shadow_midbody'] = shadow.label()
    shadow.chain5(0xE000)
    shadow.rts()

    # --- saver helper @ $C2A0: Castlevania 2's FUN_c187 shape (bead grm-mu7, second
    # increment). A prologue that CLOBBERS the argument register and then puts it back:
    #
    #     PHA / LDA #$01 / STA $0103 / PLA / <the same 5x chain>
    #
    # The `LDA #$01` writes A before the chain's first store, so a guard that asks only
    # "does anything write argReg between entry and the first site" declines here -- and
    # that is exactly what the first version of grm-mu7's guard did, silently destroying
    # three real ROMs (kicarus -215 overlay instrs, dodge -10692, cv2 -2 bank comments)
    # while all 45 synthetic goldens stayed green, because not one of them saved and
    # restored. This helper exists so the SYNTHETIC gate covers the idiom: the real-ROM
    # tier is not part of build-and-test.sh, so it cannot be what protects this.
    labels['saver_entry'] = saver.label()
    saver.pha()
    saver.lda_imm(0x01)
    saver.sta_abs(0x0103)                    # the side effect the argument is saved across
    saver.pla()                              # ...and here it comes back
    saver.chain5(0xE000)
    saver.rts()

    # --- relay table @ $C280: the 3-byte jump-table slots real cartridges route bank
    # switches through (bionic's $D6BB/$D6E2/$D751). Ghidra types the two slots below
    # differently for reasons that have nothing to do with the game: the first targets a
    # function entry and becomes a thunk, the second targets mid-body and stays an
    # ordinary one-instruction function. Both were invisible to the old
    # getFunctionAt-based call-site lookup, and both must now resolve.
    # SLOT ORDER IS LOad-BEARING, and it is bionic's. Ghidra's thunk analysis creates a
    # function at each thunk's DESTINATION, so whichever of $C250/$C252 it reaches first
    # becomes a function entry -- and if that were $C252 there would be no mid-body entry
    # left to model. Bionic wins this race by address order ($D6BB->$DCA8 precedes
    # $D6E2->$DCAA), so the shadow-entry slot is placed below the mid-body slot here for
    # the same reason. VerifyBankTest asserts the resulting shape rather than assuming it.
    labels['relay_to_entry'] = relay.label()
    relay.jmp(labels['switch_bank'])
    labels['relay_to_shadow'] = relay.label()
    relay.jmp(labels['shadow_entry'])
    labels['relay_to_midbody'] = relay.label()
    relay.jmp(labels['shadow_midbody'])

    # --- target @ $C300: the post-mode-switch WC000_M2_B7 JSR target ---
    labels['mode2_target'] = target.label()
    target.rts()

    # --- main @ $C000: RESET flow ---
    labels['reset'] = main.label()
    main.lda_imm(0x80)
    labels['f_reset'] = main.label()
    main.sta_abs(0x8000)                     # reset dance: bit-7 set -> prg_mode=3 known

    labels['call1_imm'] = main.label()
    main.lda_imm(0x02)                       # bank 2
    labels['call1_jsr'] = main.label()
    main.jsr(labels['switch_bank'])          # call site 1 (argReg='A') -> prg_bank=2
    labels['call1_use_jsr'] = main.label()
    main.jsr(0x8000)                         # -> W8000_M3_B2::8000

    main.lda_imm(0xAA)
    chrchain = main.chain5(0xA000)           # CHR0 chain: recognized, discarded
    labels['chr_commit'] = chrchain[4]

    labels['call2_imm'] = main.label()
    main.lda_imm(0x05)                       # bank 5
    labels['call2_jsr'] = main.label()
    main.jsr(labels['switch_bank'])          # call site 2 (SAME helper) -> prg_bank=5
    labels['call2_use_jsr'] = main.label()
    main.jsr(0x8000)                         # -> W8000_M3_B5::8000

    # --- the three grm-nju call sites, all before the mode flip (prg_mode still 3, so
    # W8000 is the switchable window and the follow-up JSRs retarget through it). They
    # sit here rather than after the flip so the bank-7 staging immediately below still
    # runs last, leaving the mode-2 transition narrative exactly as it was. ---
    labels['relay_entry_imm'] = main.label()
    main.lda_imm(0x03)                       # bank 3, passed in A
    labels['relay_entry_jsr'] = main.label()
    main.jsr(labels['relay_to_entry'])       # call site 5: JSR -> relay -> SwitchBank
    labels['relay_entry_use_jsr'] = main.label()
    main.jsr(0x8000)                         # -> W8000_M3_B3::8000, proving the retarget

    # Call site 6: the shadow helper's OWN entry, reached through its own relay slot. The
    # bank comes from $65, not from A, and A here is whatever the JSR above left --
    # unknown. It must decline with an honest WARNING rather than attribute a stale
    # register. It is ALSO what gives the fixture its shape: this is the thunk whose
    # destination Ghidra turns into FUN_C250 with a body spanning $C252, which is what
    # leaves $C252 a mid-body address rather than a function of its own. It therefore
    # comes BEFORE the mid-body call site, as it does in bionic.
    labels['shadow_jsr'] = main.label()
    main.jsr(labels['relay_to_shadow'])      # -> prg_bank unknown (poisoned)

    labels['relay_mid_imm'] = main.label()
    main.lda_imm(0x04)                       # bank 4, passed in A
    labels['relay_mid_jsr'] = main.label()
    main.jsr(labels['relay_to_midbody'])     # call site 7: JSR -> relay -> $C252 mid-body
    labels['relay_mid_use_jsr'] = main.label()
    main.jsr(0x8000)                         # -> W8000_M3_B4::8000, proving the retarget

    # Call site 9 (bead grm-mu7, second increment): the SAVE/RESTORE helper. Its prologue
    # clobbers A and then restores it across the stack, so the argument really does reach
    # the chain and this MUST resolve -- it is call site 8's opposite number. Together the
    # two pin the distinction the guard has to draw: site 8 clobbers and never restores
    # (decline), site 9 clobbers and restores (resolve). A guard that only asks "was argReg
    # written" cannot tell them apart, and answers site 9 wrong.
    #
    # Placed BEFORE site 8 on purpose: site 8's honest poison has to be the last thing to
    # touch prg_bank before call site 3, or M14b's downstream-propagation check loses the
    # very unknown it asserts.
    labels['saver_imm'] = main.label()
    main.lda_imm(0x01)                       # bank 1, saved and restored by the helper
    labels['saver_jsr'] = main.label()
    main.jsr(labels['saver_entry'])          # call site 9 -> prg_bank=1, NOT declined
    labels['saver_use_jsr'] = main.label()
    main.jsr(0x8000)                         # -> W8000_M3_B1::8000, proving the retarget

    # Call site 8 (bead grm-mu7): the shadow helper's OWN entry AGAIN, but this time with
    # a KNOWN bank in A. It is call site 6's A/B twin and the only one of the pair that
    # can prove WHY the engine declines.
    #
    # Site 6 declines with A unknown, so its decline is equally explained by "the backward
    # scan found nothing" -- the same reason M9 already covers. This one leaves A fully
    # known, in range, and otherwise unused by the fixture, so the scan succeeds and the
    # ONLY remaining reason to decline is the prologue clobber itself: $C250's `LDA $65`
    # overwrites A before the chain that reads it. Before grm-mu7 nothing checked that,
    # and this call site reported a confident prg_bank=6 -- a WRONG bank, which this
    # engine rates strictly worse than no bank, since findHelpers necessarily takes
    # argReg='A' from the chain's STA and cannot see that the prologue got there first.
    #
    # Placed here, between site 7's follow-up JSR and the bank-7 staging below, so the
    # honest poison it deposits is immediately overwritten by call site 3's known
    # prg_bank=7 and cannot reach the mode-2 transition's narrative.
    #
    # One deliberate side effect of that placement: call site 3's JSR now runs with
    # prg_bank unknown on entry, so the bank-requirement scan flags it -- an extra WARNING
    # bookmark at $C044 that sits alongside its own fully-resolved prg_bank=7 annotation.
    # That is kept rather than designed around, because it proves the decline PROPAGATES
    # instead of merely suppressing a comment; VerifyBankTest's M14b pins it, and explains
    # both why it lands there and why the requirement itself is imprecise (grm-izu).
    labels['clobber_imm'] = main.label()
    main.lda_imm(0x06)                       # a KNOWN bank the helper must NOT believe
    labels['clobber_jsr'] = main.label()
    main.jsr(labels['relay_to_shadow'])      # -> prg_bank unknown (honest poison), NOT 6

    labels['call3_imm'] = main.label()
    main.lda_imm(0x07)                       # bank 7 (== last; see mode-2 design note)
    labels['call3_jsr'] = main.label()
    main.jsr(labels['switch_bank'])          # call site 3 (SAME helper) -> prg_bank=7
                                              # (no follow-up JSR $8000 -- see design note)

    main.lda_imm(0x08)                       # mirroring=0, prg_mode=2 (fix-first)
    modechain = main.chain5(0x8000)          # Control (target 0) chain
    labels['mode_commit'] = modechain[4]
    labels['mode2_jsr'] = main.label()
    main.jsr(labels['mode2_target'])         # -> WC000_M2_B7::C300 (post-switch)

    main.ldx_imm(0x00)
    labels['unresolvable_load'] = main.label()
    main.lda_absx(0xC400)                    # opaque indexed load -- unresolvable seed
    labels['unresolvable_jsr'] = main.label()
    main.jsr(labels['switch_bank'])          # call site 4 -> recoverCallArgument fails

    labels['idle'] = main.label()
    main.jmp(labels['idle'])                 # idle loop
    labels['rti'] = main.label()
    main.rti()                               # NMI/IRQ handler

    # Unrelated data table backing the unresolvable indexed load above.
    put7(0xC400, [0x33, 0x44])

    # Vector table.
    _put_vectors(put7, nmi=labels['rti'], reset=labels['reset'], irq=labels['rti'])

    return bytes(prg), labels


def make_prg_mmc1_override():
    """Placement-override + provenance fixture for machines/nes-mmc1.yaml (bead grm-hsv.3).

    Proves the two halves of the user bank-placement override the loader accepts as
    `-loader-placement W8000:5` (window:bank; colon separator, not '=' -- cmd.exe's
    analyzeHeadless.bat splits arg values on '=') and BoardBankAnalyzer applies:
      1. OVERRIDE FIRES where dataflow left the switchable bank unknown -- a JSR $8000
         after an *unresolvable* prg_bank commit retargets into W8000_B5 (the pinned
         bank), tagged "[user override]", instead of the home-bank fallback.
      2. FLOW WINS over the override where dataflow DID recover the bank -- a later JSR
         $8000 after a KNOWN prg_bank=3 commit retargets into W8000_B3 (not the pinned
         B5); the override is inert, no "[user override]" tag.

    All in prg_mode 3 (home). The reset dance makes the whole state known (prg_mode=3,
    prg_bank=0, mirroring=0 -- same as nesmmc1test's M1), so an *unresolvable* switch is
    needed to drive prg_bank genuinely unknown: an opaque indexed load (LDA $C400,X --
    recoverCallArgument/StoredValueScanner does not model indexed addressing) seeds the
    unrolled commit chain, exactly nesserialtest's F-unresolvable / nesmmc1test's call-4
    idiom, but here for an INLINE chain's own seed. Main runs entirely in the fixed-last
    WC000 window (bank 7 == PRG[last]); banks 3 and 5 hold a lone RTS at offset 0 so the
    two retargeted JSR targets disassemble.

    RESET ($C000, seed prg_mode=3/prg_bank=0/mirroring=0):
      C000 LDA #$80 / C002 STA $8000   -- reset dance: whole state known ([switch-value flow]).
      C005 LDX #$00
      C007 LDA $C400,X                 -- opaque indexed load: A unresolvable.
      C00A chain5($E000)               -- commits prg_bank UNKNOWN (commit STA5 @ C01A).
      C01D JSR $8000                   -- prg_bank unknown -> OVERRIDE -> W8000_B5::8000.
      C020 LDA #$03
      C022 chain5($E000)               -- commits prg_bank=3 KNOWN (commit STA5 @ C032).
      C035 JSR $8000                   -- prg_bank=3 known -> FLOW WINS -> W8000_B3::8000.
      C038 JMP $C038                   -- idle loop.
      C03B RTI                         -- NMI/IRQ handler.
    """
    prg = bytearray([0x00] * MMC1_PRG_SIZE)

    _bank_markers(prg, MMC1_BANKS, PRG_BANK_SIZE)  # bank marker, matching the other fixtures

    # Banks 3 and 5's JSR targets (W8000_B3::8000 / W8000_B5::8000): lone RTS,
    # replacing the marker byte, as in nesmmc1test's bank 2/5 targets.
    prg[3 * PRG_BANK_SIZE] = 0x60
    prg[5 * PRG_BANK_SIZE] = 0x60

    bank7_base = 7 * PRG_BANK_SIZE

    def put7(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xC000)
        prg[off:off + len(data)] = bytes(data)

    main = _Asm(prg, 0xC000, bank7_base)
    labels = {}

    labels['reset'] = main.label()
    main.lda_imm(0x80)
    labels['f_reset'] = main.label()
    main.sta_abs(0x8000)                     # reset dance: whole state known

    main.ldx_imm(0x00)
    labels['opaque_load'] = main.label()
    main.lda_absx(0xC400)                    # opaque indexed load -> A unresolvable
    uchain = main.chain5(0xE000)             # commits prg_bank UNKNOWN
    labels['unknown_commit'] = uchain[4]
    labels['override_jsr'] = main.label()
    main.jsr(0x8000)                         # prg_bank unknown -> override -> W8000_B5

    main.lda_imm(0x03)                        # known seed
    fchain = main.chain5(0xE000)             # commits prg_bank=3 KNOWN
    labels['known_commit'] = fchain[4]
    labels['flow_jsr'] = main.label()
    main.jsr(0x8000)                         # prg_bank=3 known -> flow wins -> W8000_B3

    labels['idle'] = main.label()
    main.jmp(labels['idle'])                 # idle loop
    labels['rti'] = main.label()
    main.rti()                               # NMI/IRQ handler

    # Unrelated data table backing the unresolvable indexed load above.
    put7(0xC400, [0x33, 0x44])

    # Vector table.
    _put_vectors(put7, nmi=labels['rti'], reset=labels['reset'], irq=labels['rti'])

    return bytes(prg), labels


def make_prg_mmc3_override():
    """Placement-override fixture for machines/nes-mmc3.yaml reaching the INTERIOR of the
    bank-knowledge lattice (bead grm-iqq): a PARTIALLY-known multi-bit bank field at a
    retarget site, the state grm-v6o's predicate fix is about.

    nesmmc1overridetest exercises only the lattice's two ENDPOINTS -- prg_bank fully unknown
    (override fires) and fully known (flow wins) -- and grm-iqq measured that MMC1's
    serial-shift strategy CANNOT produce a partial field: an accumulator clobber mid-chain
    abandons the commit, collapsing to fully unknown. So the pre-grm-v6o predicate
    ((knownMask & positionedMask) != 0, "intersects") and the fixed one (== positionedMask,
    "contains") were indistinguishable on every fixture, and the bug survived a board that
    had a dedicated override fixture. MMC3's select/data strategy DOES carry partial
    per-bit knowledge into a field (SelectDataBankSwitchStrategy.setFieldFromByte keeps
    StoredValueScanner's mask-algebra bits), which is what makes this board the right one.

    The partial state is built the way real drivers build it: an opaque indexed load
    (LDA $E400,X -- StoredValueScanner does not model indexed addressing, so A is
    unresolvable) followed by ORA #$01, which the mask algebra turns into "bit 0 = 1, bits
    1-7 unknown" -- the same shape as megaman2's real `LDA $2a / AND #7` sites. Deposited
    through a KNOWN select=7, that write lands in r7 as a partial field.

    Loaded with `-loader-placement WA000:5`. WA000 (r7's window) is mode-invariant, so the
    override's overlay is the hoisted `WA000_B5`, no _M suffix. The discriminating site is
    partial_jsr: under the OLD predicate a partial r7 counted as known, the unknown bits
    backfilled from initial_state (r7=1), giving effective r7 = 1 | 1 = 1 = the HOME bank --
    i.e. the JSR would stay in base with no overlay reference at all; under the FIXED
    predicate the override fires and it retargets into WA000_B5. The partial's known bit
    (bit 0 = 1) is deliberately CONSISTENT with bank 5 (0b101): whether partial knowledge
    that contradicts an override should veto it is a policy nobody has ruled on, and this
    fixture does not pin one.

    Main runs entirely in the fixed WE000 window (bank 7 == PRG[last], file offset $E000 ==
    CPU address, as in make_prg_mmc3); banks 3 and 5 hold a lone RTS at offset 0 so the
    retargeted JSR targets disassemble. Bank 1 (r7's home) keeps its marker byte.

    RESET ($E000, seed select=0/prg_mode=0/r6=0/r7=1 from initial_state):
      E000 LDA #$07 / E002 STA $8000   -- select=7 (R7), prg_mode=0.
      E005 LDA #$03 / E007 STA $8001   -- r7=3 KNOWN (data write through known select).
      E00A JSR $A000                   -- r7=3 known -> FLOW WINS -> WA000_B3::A000.
      E00D LDX #$00
      E00F LDA $E400,X                 -- opaque indexed load: A unresolvable.
      E012 ORA #$01                    -- mask algebra: bit 0 = 1 known, bits 1-7 unknown.
      E014 STA $8001                   -- r7 PARTIAL: r7.0=1 known, r7.1-5 unknown.
      E017 JSR $A000                   -- r7 partial -> OVERRIDE -> WA000_B5::A000.
      E01A LDA $E400,X                 -- opaque again.
      E01D STA $8001                   -- r7 fully UNKNOWN (endpoint control).
      E020 JSR $A000                   -- r7 unknown -> OVERRIDE -> WA000_B5::A000.
      E023 JMP $E023                   -- idle loop.
      E026 RTI                         -- NMI/IRQ handler.
    """
    prg = bytearray([0x00] * MMC3_PRG_SIZE)

    _bank_markers(prg, MMC3_BANKS, MMC3_BANK_SIZE)  # bank marker, matching the other fixtures

    # Banks 3 and 5's JSR targets (WA000_B3::A000 / WA000_B5::A000): lone RTS, replacing
    # the marker byte, as in nesmmc3test's bank 3 target.
    prg[3 * MMC3_BANK_SIZE] = 0x60
    prg[5 * MMC3_BANK_SIZE] = 0x60

    bank7_base = 7 * MMC3_BANK_SIZE
    assert bank7_base == 0xE000

    def put7(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xE000)
        prg[off:off + len(data)] = bytes(data)

    main = _Asm(prg, 0xE000, bank7_base)
    labels = {}

    labels['reset'] = main.label()
    main.lda_imm(0x07)
    labels['select7'] = main.label()
    main.sta_abs(0x8000)                     # select=7 (R7), prg_mode=0

    main.lda_imm(0x03)
    labels['known_commit'] = main.label()
    main.sta_abs(0x8001)                     # r7=3 KNOWN
    labels['flow_jsr'] = main.label()
    main.jsr(0xA000)                         # flow wins -> WA000_B3

    main.ldx_imm(0x00)
    labels['opaque_load'] = main.label()
    main.lda_absx(0xE400)                    # opaque indexed load -> A unresolvable
    labels['partial_ora'] = main.label()
    main.ora_imm(0x01)                       # bit 0 = 1 known, rest unknown
    labels['partial_commit'] = main.label()
    main.sta_abs(0x8001)                     # r7 PARTIAL
    labels['partial_jsr'] = main.label()
    main.jsr(0xA000)                         # partial -> override -> WA000_B5

    labels['opaque_load2'] = main.label()
    main.lda_absx(0xE400)                    # opaque again
    labels['unknown_commit'] = main.label()
    main.sta_abs(0x8001)                     # r7 fully UNKNOWN
    labels['unknown_jsr'] = main.label()
    main.jsr(0xA000)                         # unknown -> override -> WA000_B5

    labels['idle'] = main.label()
    main.jmp(labels['idle'])                 # idle loop
    labels['rti'] = main.label()
    main.rti()                               # NMI/IRQ handler

    # Unrelated data table backing the unresolvable indexed loads above.
    put7(0xE400, [0x33, 0x44])

    # Vector table.
    _put_vectors(put7, nmi=labels['rti'], reset=labels['reset'], irq=labels['rti'])

    return bytes(prg), labels


def make_prg_mmc3_mirror():
    """Bank-MIRROR read-back on a SELECT-DATA board (bead grm-sen5) -- the MMC3 sibling of
    nesmirrortest, for machines/nes-mmc3.yaml. Until grm-sen5, SelectDataBankSwitchStrategy
    never overrode observeMirrors, so the BankMirrors set BoardBankAnalyzer derives was
    dropped on the floor for every MMC3 title; this fixture is the Tier-3 proof that it is
    consumed now, and -- the design content that is NEW here rather than a transcription of
    nesmirrortest -- that it is consumed PER WINDOW.

    THE PER-WINDOW PROBLEM. MMC3 has two switchable PRG windows behind separate registers:
    $A000-$BFFF is R7 in both prg_modes (WA000, mode-invariant, hoisted); $8000-$9FFF is R6
    in prg_mode 0 and fixed in prg_mode 1 (W8000, mode-varying). So the byte at an
    identifying offset is a function of WHICH window it was read from, and of prg_mode for
    the varying one. BankMirrors.romIdentifyingOffsets scans mode-invariant windows only, and
    records the window's bank field beside each offset (BankMirrors.identifyingField); the
    strategy answers from THAT field, never from the register the byte is about to be stored
    to, and refuses whenever the proof is missing.

    IDENTIFYING OFFSET IS $100 OF EVERY BANK (WA000 -> $A100), not offset 0: offset 0 is
    where this family's fixtures put their JSR-target RTS, which deliberately BREAKS the
    byte==bank pattern there (as it does on nesmmc3test) so $A000 does not also qualify.
    $E100 (bank 7's copy) must stay clear of code, so RESET keeps to $E000-$E0FF and every
    function lives at $E200+.

    Home: r6=0, r7=1, prg_mode=0, so base WA000 is bank 1 and every bank below is reached
    through a hoisted WA000_B<n> or a mode-qualified W8000_M0_B<n> overlay. Banks 2..5 hold
    an RTS at offset 0 for the retargeted JSRs.

    RESET ($E000): six dispatch calls, then idle.

    Relatch ($E200) -- nesmirrortest's C005/C008 on MMC3:
      LDA #$07 / STA $8000            ; select 7, prg_mode 0
      LDA #$03 / STA $8001            ; r7 = 3
      LDA $A100                       ; ROM_IDENTIFYING (WA000 = R7's window): reads 3
      STA $8001                       ; MM1: r7 := 3 FROM THE MIRROR, fully known, no '?'
      JSR $A000                       ; MM2: retargets into WA000_B3::A000, load-bearing
      LDA $A100                       ; the same read at a HELPER CALL SITE --
      JSR H                           ; MM3: r7=3 via H, resolved caller-side through
                                      ; SelectDataBankSwitchStrategy.callerSideHooks
      RTS

    CrossCopy ($E240) -- THE PER-WINDOW PROOF. R6 and R7 are set to DIFFERENT known values,
    then R7's identifying byte is committed through select 6:
      LDA #$06 / STA $8000 / LDA #$02 / STA $8001     ; r6 = 2
      LDA #$07 / STA $8000 / LDA #$04 / STA $8001     ; r7 = 4
      LDA #$06 / STA $8000                            ; select 6 again
      LDA $A100                       ; R7's byte (4) -- NOT R6's, NOT the target's
      STA $8001                       ; MM4: r6 := 4 (a wrong per-window attribution
                                      ; would say 2, the target's own stale value)
      JSR $8000                       ; MM5: -> W8000_M0_B4::8000, not B2
      RTS

    ModeOne ($E280) -- WA000 is R7 under prg_mode 1 as well:
      LDA #$47 / STA $8000            ; select 7, prg_mode 1
      LDA #$05 / STA $8001            ; r7 = 5
      LDA $A100 / STA $8001           ; MM6: r7 := 5, prg_mode=1, fully known
      JSR $A000                       ; MM7: -> WA000_B5::A000 (hoisted, no _M)
      LDA #$07 / STA $8000            ; back to prg_mode 0 for what follows
      RTS

    SaveRestore ($E2C0) -- TMNT's cec0/cf0b on MMC3, and H2's ruling (grm-mej.2):
      LDA #$07 / STA $8000 / LDA #$03 / STA $8001     ; r7 = 3
      LDA $A100                       ; read the live bank back (3)...
      STA $59                         ; ...stash it -- the walk from the next write types
      STA $8001                       ; $59 SAVE_SLOT (read-back, then re-commit; MM8:
                                      ; this re-commit itself resolves r7=3 via the mirror)
      LDA #$02 / JSR H                ; switch to bank 2 through the helper (r7=2)
      JSR $A000                       ; -> WA000_B2::A000
      LDA $59 / JSR H                 ; MM9: the restore through the helper from the slot
                                      ; must NOT claim r7=2 (in-state) -- the slot holds 3,
                                      ; carried forward since grm-mej.24 (the JSR above is
                                      ; a call into an overlay, a known bank)
      LDA $59 / STA $8001             ; MM10: the direct restore, same ruling: r7 UNKNOWN
      RTS

    VaryingWindow ($E300) -- refuse where the proof is missing:
      LDA #$07 / STA $8000 / LDA #$03 / STA $8001     ; r7 = 3
      LDA $8100                       ; W8000's $100 holds its bank number too, but W8000
                                      ; is mode-varying and never content-scanned...
      STA $8001                       ; MM11: ...so r7 comes out UNKNOWN, not r6's value
      RTS

    CallerH ($E340) -> Worker ($E360) -> Leaf ($E380) -- grm-mej.2 SS2d, POSITIVE direction
    (nesmirrortest's M9/M10 shape, nesmmc3test2's CallerH/Worker/H4 addresses):
      Leaf:    LDA #$07 / STA $8000 / LDA $A100 / STA $8001 / RTS
               ; reads the mirror; with r7 UNKNOWN on entry the mirror answers
               ; non-null-but-unknown, so the per-site effectDependsOnPriorState reports
               ; a genuine bank-known-on-entry requirement on r7
      Worker:  JSR Leaf / JSR Harmless / RTS   ; the hop (see nesmmc3test2 for why)
      CallerH: LDA #$07 / STA $8000 / LDA $E400 (opaque) / STA $8001   ; r7 UNKNOWN here
               JSR Worker              ; MM12: "requirement violated" naming r7, and MM13:
                                       ; naming FUN_e360 (arrived by propagation)
               RTS
    CallerQ ($E3A0) -> WorkerQ ($E3C0) -> LeafQ ($E3E0) -- the NEGATIVE control, on a
    board whose mirror set is NON-EMPTY (nesmmc3test2's G11 runs with no mirrors at all,
    so it cannot see the probe path):
      LeafQ:   LDA #$07 / STA $8000 / LDA $E400 / STA $8001 / RTS   ; fails for an
               ; UNRELATED reason (opaque load, not a mirror)
      CallerQ: same poison as CallerH, JSR WorkerQ   ; MM14: NO "requirement violated"
    Harmless ($E3F8): RTS.   H ($E3FC): STA $8001 / RTS (nesmmc3test2's bare data helper).
    """
    prg = bytearray([0x00] * MMC3_PRG_SIZE)

    IDENT_OFFSET = 0x0100

    _bank_markers(prg, MMC3_BANKS, MMC3_BANK_SIZE)                  # marker (broken below)
    _bank_markers(prg, MMC3_BANKS, MMC3_BANK_SIZE, IDENT_OFFSET)    # the identifying byte

    # JSR targets: lone RTS at offset 0 of banks 2..5 (WA000_B<n>::A000 / W8000_M0_B<n>::8000).
    # Replacing the marker byte also breaks byte==bank at offset 0, so only $100 qualifies.
    for bank in (2, 3, 4, 5):
        prg[bank * MMC3_BANK_SIZE] = 0x60

    bank7_base = 7 * MMC3_BANK_SIZE
    assert bank7_base == 0xE000

    def put7(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xE000)
        prg[off:off + len(data)] = bytes(data)

    labels = {}
    H = 0xE3FC
    HARMLESS = 0xE3F8

    # --- RESET ($E000) ---
    main = _Asm(prg, 0xE000, bank7_base)
    labels['reset'] = main.label()
    main.jsr(0xE200)                         # Relatch
    main.jsr(0xE240)                         # CrossCopy
    main.jsr(0xE280)                         # ModeOne
    main.jsr(0xE2C0)                         # SaveRestore
    main.jsr(0xE300)                         # VaryingWindow
    main.jsr(0xE340)                         # CallerH (positive guard)
    main.jsr(0xE3A0)                         # CallerQ (negative control)
    labels['idle'] = main.label()
    main.jmp(labels['idle'])
    labels['rti'] = main.label()
    main.rti()
    assert main.label() < 0xE100, "RESET must not reach bank 7's identifying byte at $E100"

    # --- Relatch ($E200) ---
    a = _Asm(prg, 0xE200, bank7_base + 0x200)
    labels['relatch'] = a.label()
    a.lda_imm(0x07); a.sta_abs(0x8000)       # select 7, prg_mode 0
    a.lda_imm(0x03); a.sta_abs(0x8001)       # r7 = 3
    a.lda_abs(0xA100)                        # ROM_IDENTIFYING (R7's window)
    labels['relatch_commit'] = a.label()
    a.sta_abs(0x8001)                        # MM1: r7 := 3 from the mirror
    labels['relatch_jsr'] = a.label()
    a.jsr(0xA000)                            # MM2: -> WA000_B3::A000
    a.lda_abs(0xA100)                        # the same read, at a helper call site
    labels['relatch_helper_jsr'] = a.label()
    a.jsr(H)                                 # MM3: r7=3 via H (caller-side mirror)
    a.rts()

    # --- CrossCopy ($E240) ---
    a = _Asm(prg, 0xE240, bank7_base + 0x240)
    labels['crosscopy'] = a.label()
    a.lda_imm(0x06); a.sta_abs(0x8000)
    a.lda_imm(0x02); a.sta_abs(0x8001)       # r6 = 2
    a.lda_imm(0x07); a.sta_abs(0x8000)
    a.lda_imm(0x04); a.sta_abs(0x8001)       # r7 = 4
    a.lda_imm(0x06); a.sta_abs(0x8000)       # select 6
    a.lda_abs(0xA100)                        # R7's byte (4)
    labels['crosscopy_commit'] = a.label()
    a.sta_abs(0x8001)                        # MM4: r6 := 4 (not 2)
    labels['crosscopy_jsr'] = a.label()
    a.jsr(0x8000)                            # MM5: -> W8000_M0_B4::8000
    a.rts()

    # --- ModeOne ($E280) ---
    a = _Asm(prg, 0xE280, bank7_base + 0x280)
    labels['modeone'] = a.label()
    a.lda_imm(0x47); a.sta_abs(0x8000)       # select 7, prg_mode 1
    a.lda_imm(0x05); a.sta_abs(0x8001)       # r7 = 5
    a.lda_abs(0xA100)
    labels['modeone_commit'] = a.label()
    a.sta_abs(0x8001)                        # MM6: r7 := 5, prg_mode=1
    labels['modeone_jsr'] = a.label()
    a.jsr(0xA000)                            # MM7: -> WA000_B5::A000
    a.lda_imm(0x07); a.sta_abs(0x8000)       # prg_mode back to 0
    a.rts()

    # --- SaveRestore ($E2C0) ---
    a = _Asm(prg, 0xE2C0, bank7_base + 0x2C0)
    labels['saverestore'] = a.label()
    a.lda_imm(0x07); a.sta_abs(0x8000)
    a.lda_imm(0x03); a.sta_abs(0x8001)       # r7 = 3
    a.lda_abs(0xA100)                        # read the live bank back
    labels['save_store'] = a.label()
    a.sta_zp(0x59)                           # stash -> $59 (SAVE_SLOT)
    labels['save_recommit'] = a.label()
    a.sta_abs(0x8001)                        # MM8: re-commit r7 := 3 via the mirror
    a.lda_imm(0x02)
    labels['save_switch_jsr'] = a.label()
    a.jsr(H)                                 # r7 = 2 via H
    labels['save_bank2_jsr'] = a.label()
    a.jsr(0xA000)                            # -> WA000_B2::A000
    a.lda_zp(0x59)
    labels['restore_helper_jsr'] = a.label()
    a.jsr(H)                                 # MM9: must NOT claim r7=2
    a.lda_zp(0x59)
    labels['restore_direct'] = a.label()
    a.sta_abs(0x8001)                        # MM10: r7 UNKNOWN
    a.rts()

    # --- VaryingWindow ($E300) ---
    a = _Asm(prg, 0xE300, bank7_base + 0x300)
    labels['varying'] = a.label()
    a.lda_imm(0x07); a.sta_abs(0x8000)
    a.lda_imm(0x03); a.sta_abs(0x8001)       # r7 = 3
    a.lda_abs(0x8100)                        # W8000's byte -- mode-varying, never derived
    labels['varying_commit'] = a.label()
    a.sta_abs(0x8001)                        # MM11: r7 UNKNOWN
    a.rts()

    # --- CallerH ($E340) / Worker ($E360) / Leaf ($E380): the positive guard ---
    a = _Asm(prg, 0xE340, bank7_base + 0x340)
    labels['callerh'] = a.label()
    a.lda_imm(0x07); a.sta_abs(0x8000)
    a.lda_abs(0xE400)                        # opaque
    a.sta_abs(0x8001)                        # r7 UNKNOWN here
    labels['callerh_jsr'] = a.label()
    a.jsr(0xE360)                            # MM12/MM13: THE GUARDED SITE
    a.rts()

    a = _Asm(prg, 0xE360, bank7_base + 0x360)
    labels['worker'] = a.label()
    labels['worker_jsr'] = a.label()
    a.jsr(0xE380)                            # Leaf
    a.jsr(HARMLESS)                          # not a relay wrapper
    a.rts()

    a = _Asm(prg, 0xE380, bank7_base + 0x380)
    labels['leaf'] = a.label()
    a.lda_imm(0x07); a.sta_abs(0x8000)
    a.lda_abs(0xA100)                        # the mirror, with r7 unknown on entry
    labels['leaf_commit'] = a.label()
    a.sta_abs(0x8001)
    a.rts()

    # --- CallerQ ($E3A0) / WorkerQ ($E3C0) / LeafQ ($E3E0): the negative control ---
    a = _Asm(prg, 0xE3A0, bank7_base + 0x3A0)
    labels['callerq'] = a.label()
    a.lda_imm(0x07); a.sta_abs(0x8000)
    a.lda_abs(0xE400)
    a.sta_abs(0x8001)                        # r7 UNKNOWN here too
    labels['callerq_jsr'] = a.label()
    a.jsr(0xE3C0)                            # MM14: no violation
    a.rts()

    a = _Asm(prg, 0xE3C0, bank7_base + 0x3C0)
    labels['workerq'] = a.label()
    a.jsr(0xE3E0)                            # LeafQ
    a.jsr(HARMLESS)
    a.rts()

    a = _Asm(prg, 0xE3E0, bank7_base + 0x3E0)
    labels['leafq'] = a.label()
    a.lda_imm(0x07); a.sta_abs(0x8000)
    a.lda_abs(0xE400)                        # opaque -- NOT a mirror
    labels['leafq_commit'] = a.label()
    a.sta_abs(0x8001)
    a.rts()
    assert a.label() <= HARMLESS

    # --- Harmless ($E3F8), H ($E3FC) ---
    a = _Asm(prg, HARMLESS, bank7_base + (HARMLESS - 0xE000))
    labels['harmless'] = a.label()
    a.rts()
    a = _Asm(prg, H, bank7_base + (H - 0xE000))
    labels['h'] = a.label()
    a.sta_abs(0x8001)
    a.rts()

    # Unrelated byte behind the opaque loads.
    put7(0xE400, [0x33])

    # Vector table.
    _put_vectors(put7, nmi=labels['rti'], reset=labels['reset'], irq=labels['rti'])

    return bytes(prg), labels


ID_BANKS = 16   # nesmmc3idtest: 16 x 8K, rcransom's own PRG size (see make_prg_mmc3_id)


def mmc3_id_byte(bank):
    """nesmmc3idtest's byte at IDENT_OFFSET for `bank`: (bank-1)/2 on the odd banks, $F1 on
    the exempt fixed bank 15 (rcransom's own value there), $EB junk on the even banks."""
    if bank == ID_BANKS - 1:
        return 0xF1
    return bank >> 1 if bank & 1 else 0xEB


def make_prg_mmc3_id():
    """The (bank-1)/2 identifying byte (bead grm-km4f) -- the shape of River City
    Ransom's real ROM-identifying mirror, for machines/nes-mmc3.yaml. nesmmc3mirrortest
    (make_prg_mmc3_mirror, above) proves the byte==bank IDENTITY encoding is derived and
    consumed; this fixture proves the NON-identity SHIFT encoding grm-km4f adds --
    BankMirrors.romIdentifyingOffsets admitting (shift=1, low=1) with a 3-bank floor of
    VERIFIED banks, and the EXEMPT-top-two-banks tolerance that keeps a real ROM's fixed
    last bank from vetoing the whole offset.

    THE FACT, from rcransom's pinned image (see km4f-design.md): byte $1FFF of every 8K
    PRG bank, read back through R7's window, equals (bank-1)/2 on every ODD bank (fed1
    always sets r7 = 2*index+1, so R7 is odd whenever it is set through the helper);
    even banks hold junk (never selected into R7 at runtime), and the highest-numbered
    bank (15, exactly as on rcransom) is the `PRG[last]` fixed bank and holds junk too, NOT
    the honest encoding -- it is EXEMPT, never selected into a switchable window on a
    real cartridge, so a mismatch there must not veto the offset.

    THIS FIXTURE'S BANK MAP (16 x 8K banks, 128K total -- ID_BANKS, twice the family's
    MMC3_BANKS, because the shift form's floor is MIN_SHIFTED_IDENTIFYING_BANKS = 4 and an
    8-bank cartridge has only three non-exempt odd banks; this is rcransom's real size):
        bank:  0   1   2   3   4   5   6   7   8   9   a   b   c   d   e   f
        byte: EB  00* EB  01  EB  02  EB  03  EB  04  EB  05  EB  06  EB  F1
                                                          (* bank 1 is home; never re-read)
    Odd non-exempt banks 1..13 satisfy byte == (bank-1)/2 (0..6): seven matches, the
    same seven rcransom has. Bank 15 is odd (congruent) but EXEMPT (the two
    highest-numbered realized banks of the window, 14 and 15) and deliberately holds
    $F1, NOT 7 -- rcransom's own bank 15 byte -- proving an exempt-bank mismatch is
    TOLERATED rather than vetoing the offset. Even banks hold $EB junk and are simply
    never congruent to (shift=1, low=1), so they never enter the admission check for
    this offset at all.

    IDENTIFYING OFFSET IS $1FF0 OF EVERY BANK (WA000 -> $BFF0), NOT the literal $1FFF
    rcransom uses: bank 15 is the fixed WE000 bank (PRG[last]) here as there,
    so its copy of offset $1FFF would be $FFFF -- the IRQ vector's high byte, and
    $1FFA-$1FFF generally collides with the NMI/RESET/IRQ vector table. $1FF0 keeps the
    same "near the end of the bank" flavour rcransom's shape has while bank 15's copy
    ($FFF0) stays clear of both code and the vector table ($FFFA-$FFFF).

    Home: r6=0, r7=1, prg_mode=0 (same as nesmmc3mirrortest). Banks 2..5 hold a lone
    RTS at offset 0 (WA000_B<n>::A000 JSR targets), exactly as the sibling's fixtures
    do -- offset 0 deliberately breaks any byte==bank identity pattern there, so this
    fixture's self-check can assert NO offset K satisfies identity over every bank
    (the only admissible reading anywhere in this image is the shift=1/low=1 one).

    H16 ($E3C0): rcransom's own FUN_fed1, VERBATIM (already recovered on the real ROM,
    so its shape is proven) minus its trailing `CMP $BFFF` sanity check. Takes a 16K
    bank index `i` in A -- read back off the stack via TSX/LDA $0102,X rather than off
    the accumulator directly, since A is clobbered for the register-select writes in
    between -- and sets r6 = 2*i (select 6, data = i<<1), r7 = 2*i+1 (select 7, data =
    (i<<1)+1):
        PHA / TXA / PHA / LDA #$06 / STA $FB / STA $8000 / TSX / LDA $0102,X / ASL A /
        STA $FC / STA $8001 / LDA #$07 / STA $FB / STA $8000 / LDA $0102,X / ASL A /
        CLC / ADC #$01 / STA $FD / STA $8001 / PLA / TAX / PLA / RTS

    RESET ($E000): five dispatch calls, then idle; RTI handler right after.

    Trampoline ($E200) -- rcransom's fa43 in spirit: establish a KNOWN pair through
    H16, read the mirror back (capturing the byte that identifies the CURRENT bank),
    switch away, then use the STASHED byte as H16's own argument to restore the
    original pair -- the mirror byte and H16's index argument are the same 4-bit
    value, so this is rcransom's own idiom for saving/restoring a PRG pair via its
    ROM-identifying signature rather than via a plain latch:
        LDA #$01 / JSR H16                ; r6=2, r7=3 (known)
        LDA $BFF0                         ; mirror read: r7=3 (odd, verified) -> byte 1
        PHA
        LDA #$02 / JSR H16                ; r6=4, r7=5
        JSR $A000                         ; -> WA000_B5::A000
        PLA
        JSR H16                           ; ID1: resolves to r6=2,r7=3 (grm-mej.3 increment 3) --
                                          ; the PLA pairs to its PHA across the two intervening
                                          ; JSRs (findMatchingPush steps over a call), and the
                                          ; resumed walk resolves the mirror read against the
                                          ; tracked state AT THE PHA (r7=3), not at this call
                                          ; site (r7=5, the confidently wrong post-switch bank)
        JSR $A000                         ; ID2: consequently retargeted into WA000_B3
        RTS

    Direct ($E240) -- the same read/restore with no intervening switch, so the mirror
    byte feeds H16 straight from the accumulator (no stack round-trip needed to prove
    the shape works with the byte immediately live):
        LDA #$01 / JSR H16 / LDA $BFF0 / JSR H16     ; ID3: r6=2, r7=3 fully known
        RTS

    Even ($E280) -- an INCONGRUENT bank (r7 = 4, even) committed by direct register
    writes rather than through H16, so the identifying read must refuse: r7's low bit
    is known and 0, which does not match this offset's low=1, so byte $BFF0 (junk,
    $EB here) cannot be answered from the mirror at all -- and, just as importantly,
    that unresolved byte must not go on to produce a confident junk-derived r6/r7 pair
    when it feeds H16:
        LDA #$07 / STA $8000 / LDA #$04 / STA $8001  ; r7 = 4 (even), by direct write
        LDA $BFF0 / JSR H16                          ; ID4: r7 NOT fully known
        RTS

    Exempt ($E2C0) -- a CONGRUENT bank (r7 = 15, odd) that is nonetheless UNVERIFIED:
    bank 15 is one of the two exempt top banks, so its junk byte did not veto the
    offset -- but an exempt bank enters `verified` only when its byte agrees, and this
    one's does not. The coverage check must refuse here even though the low-bit
    congruence check alone would pass:
        LDA #$07 / STA $8000 / LDA #$0F / STA $8001  ; r7 = 15, realized but UNVERIFIED
        LDA $BFF0 / JSR H16                          ; ID5: r7 NOT fully known
        RTS

    Unknown ($E300) -- r7 genuinely opaque (an indexed load from an unresolvable
    address), so the identifying read must refuse for the ORIGINAL reason engine-wide
    unresolvability always refuses for, with a warning already live from the opaque
    commit itself:
        LDA #$07 / STA $8000                         ; select 7
        LDX #$00 / LDA $E400,X / STA $8001            ; r7 OPAQUE (warning)
        LDA $BFF0 / JSR H16                           ; ID6: unknown, warning present
        RTS

    Derivation criteria (checked directly against the annotation, independent of any
    particular scenario above): ID7 -- a label `bank_id_bff0` exists at $BFF0 (WA000's
    base) with an EOL comment containing "bank mirror:", "ROM_IDENTIFYING", and text
    naming the non-identity encoding (matched loosely against "bank-1", since the exact
    wording is BankMirrors.IdentifyingEncoding.describe()'s to choose). ID8 -- no
    `bank_id_` label exists at any OTHER address (in particular not at offset 0, which
    is broken by the RTS targets, and not at any of the junk-byte offsets). `bank_id_9ff0`
    is the one allowed extra (grm-mej.18): RESET locks prg_mode 0, so the mode-0 W8000
    window is scanned too, and it shows the same bank offset $1FF0 through R6.
    """
    prg = bytearray([0x00] * (ID_BANKS * MMC3_BANK_SIZE))

    IDENT_OFFSET = 0x1FF0

    for bank in range(ID_BANKS):
        prg[bank * MMC3_BANK_SIZE + IDENT_OFFSET] = mmc3_id_byte(bank)

    # JSR $A000 targets: lone RTS at offset 0 of banks 2..5 (WA000_B<n>::A000), exactly
    # as nesmmc3mirrortest's banks are -- and this breaks any byte==bank identity
    # pattern at offset 0, so the self-check below can assert identity is nowhere
    # admissible in this image.
    for bank in (2, 3, 4, 5):
        prg[bank * MMC3_BANK_SIZE] = 0x60

    bank7_base = (ID_BANKS - 1) * MMC3_BANK_SIZE   # bank 15, the fixed WE000 bank
    assert bank7_base == 0x1E000

    def put7(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xE000)
        prg[off:off + len(data)] = bytes(data)

    labels = {}
    H16 = 0xE3C0

    # --- RESET ($E000) ---
    main = _Asm(prg, 0xE000, bank7_base)
    labels['reset'] = main.label()
    main.jsr(0xE200)                         # Trampoline
    main.jsr(0xE240)                         # Direct
    main.jsr(0xE280)                         # Even
    main.jsr(0xE2C0)                         # Exempt
    main.jsr(0xE300)                         # Unknown
    labels['idle'] = main.label()
    main.jmp(labels['idle'])
    labels['rti'] = main.label()
    main.rti()

    # --- Trampoline ($E200) ---
    a = _Asm(prg, 0xE200, bank7_base + 0x200)
    labels['trampoline'] = a.label()
    a.lda_imm(0x01)
    a.jsr(H16)                               # r6=2, r7=3
    labels['tramp_read1'] = a.label()
    a.lda_abs(0xBFF0)                        # mirror: r7=3 (odd) -> byte 1
    a.pha()
    a.lda_imm(0x02)
    a.jsr(H16)                               # r6=4, r7=5
    labels['tramp_jsr1'] = a.label()
    a.jsr(0xA000)                            # -> WA000_B5::A000
    a.pla()
    labels['id1_jsr'] = a.label()
    a.jsr(H16)                               # ID1: unknown today (PLA across calls; grm-mej.3)
    labels['id2_jsr'] = a.label()
    a.jsr(0xA000)                            # ID2: not retargeted (pending grm-mej.3)
    a.rts()

    # --- Direct ($E240) ---
    a = _Asm(prg, 0xE240, bank7_base + 0x240)
    labels['direct'] = a.label()
    a.lda_imm(0x01)
    a.jsr(H16)                               # r6=2, r7=3
    labels['direct_read'] = a.label()
    a.lda_abs(0xBFF0)                        # mirror: byte 1, r7=3 live
    labels['id3_jsr'] = a.label()
    a.jsr(H16)                               # ID3: r6=2, r7=3 fully known
    a.rts()

    # --- Even ($E280) ---
    a = _Asm(prg, 0xE280, bank7_base + 0x280)
    labels['even'] = a.label()
    a.lda_imm(0x07); a.sta_abs(0x8000)
    a.lda_imm(0x04)
    labels['even_commit'] = a.label()
    a.sta_abs(0x8001)                        # r7 = 4 (even), direct write
    labels['even_read'] = a.label()
    a.lda_abs(0xBFF0)                        # incongruent: cannot answer from the mirror
    labels['id4_jsr'] = a.label()
    a.jsr(H16)                               # ID4: r7 NOT fully known
    a.rts()

    # --- Exempt ($E2C0) ---
    a = _Asm(prg, 0xE2C0, bank7_base + 0x2C0)
    labels['exempt'] = a.label()
    a.lda_imm(0x07); a.sta_abs(0x8000)
    a.lda_imm(0x0F)
    labels['exempt_commit'] = a.label()
    a.sta_abs(0x8001)                        # r7 = 15, realized but UNVERIFIED (exempt)
    labels['exempt_read'] = a.label()
    a.lda_abs(0xBFF0)                        # congruent but unverified
    labels['id5_jsr'] = a.label()
    a.jsr(H16)                               # ID5: r7 NOT fully known
    a.rts()

    # --- Unknown ($E300) ---
    a = _Asm(prg, 0xE300, bank7_base + 0x300)
    labels['unknown'] = a.label()
    a.lda_imm(0x07); a.sta_abs(0x8000)       # select 7
    a.ldx_imm(0x00)
    labels['unknown_load'] = a.label()
    a.lda_absx(0xE400)                       # opaque
    labels['unknown_commit'] = a.label()
    a.sta_abs(0x8001)                        # r7 OPAQUE -> warning
    labels['unknown_read'] = a.label()
    a.lda_abs(0xBFF0)
    labels['id6_jsr'] = a.label()
    a.jsr(H16)                               # ID6: unknown, warning present
    a.rts()

    # --- H16 ($E3C0): rcransom's FUN_fed1, verbatim minus its CMP $BFFF tail ---
    a = _Asm(prg, H16, bank7_base + (H16 - 0xE000))
    labels['h16'] = a.label()
    a.pha()
    a.txa()
    a.pha()
    a.lda_imm(0x06)
    a.sta_zp(0xFB)
    a.sta_abs(0x8000)
    a.tsx()
    a.lda_absx(0x0102)
    a.asl_a()
    a.sta_zp(0xFC)
    a.sta_abs(0x8001)
    a.lda_imm(0x07)
    a.sta_zp(0xFB)
    a.sta_abs(0x8000)
    a.lda_absx(0x0102)
    a.asl_a()
    a.clc()
    a.adc_imm(0x01)
    a.sta_zp(0xFD)
    a.sta_abs(0x8001)
    a.pla()
    a.tax()
    a.pla()
    a.rts()
    labels['h16_end'] = a.label()
    assert labels['h16_end'] <= 0xE400, "H16 must not reach the opaque byte at $E400"

    # Unrelated byte behind the opaque load.
    put7(0xE400, [0x33])

    # Vector table.
    _put_vectors(put7, nmi=labels['rti'], reset=labels['reset'], irq=labels['rti'])

    return bytes(prg), labels


def make_prg_wrapper():
    """Pass-through-wrapper fixture (bead grm-2dr, increment 1) for the REAL
    machines/nes-mmc1.yaml board (iNES mapper 1) -- same board descriptor as
    make_prg_mmc1(), left byte-identical by this fixture living entirely on its own.

    Exercises BoardBankAnalyzer's new pass-through-wrapper recognition: a function that
    (a) writes no mechanism itself, (b) is a straight run of plain fall-through
    instructions -- no branch, no jump, no JSR, not terminal -- and (c) whose LAST
    instruction falls through exactly into the ENTRY of a real bank-switch helper (or of
    another such wrapper), must now have calls landing on it resolve their bank argument,
    because the argument register survives across the wrapper body into the helper's
    prologue. Two real-ROM shapes motivate this: Castlevania 2's FUN_c183 (STA $1C) ->
    FUN_c185 (LDA $1C) -> FUN_c187 (the MMC1 chain), and TMNT's FUN_cea5 (STA $21) ->
    FUN_cea7 (the chain).

    `nesmmc1test`/`nesuxhelpertest` contain no fallthrough-wrapper shape at all, so a
    prior helper-prologue change (grm-mu7) regressed three real ROMs while all 45
    synthetic goldens stayed green -- this fixture exists to close that coverage gap
    without touching those two (make_prg_mmc1() stays untouched, keeping nesmmc1test.dump
    byte-identical).

    Five contiguous helper/wrapper REGIONS, each its own `_Asm` with an EXPLICIT base
    address chosen so a wrapper's last byte abuts its helper's first byte exactly (the
    whole point of the shape under test), plus `main` (the RESET flow):

      wrap1 @ $C100: single_wrapper (`STA $20`, 2 bytes, preserves A) falls straight into
             single_helper (chain5($E000) + RTS) at $C102 -- the simplest positive case.
      wrap2 @ $C140: outer_wrapper (`STA $21`) falls into inner_wrapper (`LDA $21`) falls
             into helper2 (chain5($E000) + RTS) -- the Castlevania 2 stacked shape, and
             the only real test of the fixpoint (a wrapper falling into ANOTHER wrapper).
      neg1  @ $C180: jsr_pred (`JSR harmless_target` then falls through) -> helper3 --
             negative control: a JSR in the body disqualifies it as a wrapper even though
             it still falls through into a real helper's entry. Pins the boundary the
             increment does NOT cover: blmaster's FUN_e61b reaches its helper via JSR, not
             fallthrough, and stays out of scope.
      harmless @ $C1F0: jsr_pred's harmless JSR target (a lone RTS).
      neg2  @ $C200: rts_pred (`LDA #imm` / `RTS`) is immediately adjacent to helper4 --
             contiguous in address, exactly like the positive cases -- but TERMINAL, so it
             never falls through. Negative control: adjacency alone must not be mistaken
             for the fallthrough shape.

    Every wrapper AND every helper is also reached by a direct JSR of its own (`main`'s
    call sites below), so each gets its own Ghidra Function -- the design depends on
    `getFunctionAt(wrapperEntry)`/`getFunctionAt(helperEntry)` being non-null.

    RESET ($C000, seed prg_mode=3/prg_bank=0/mirroring=0, same reset dance as
    make_prg_mmc1()):
      LDA #$80 / STA $8000             -- reset dance: prg_mode=3 known.

      LDA #$03 / JSR single_wrapper    -- W1: resolves prg_bank=3 through the wrapper.
      JSR $8000                        -- -> W8000_B3::8000, proving the retarget.
      LDA #$06 / JSR single_wrapper    -- W2: SAME wrapper, distinct immediate ->
                                           prg_bank=6, distinguishable from W1.
      JSR $8000                        -- -> W8000_B6::8000.

      LDA #$04 / JSR outer_wrapper     -- W3: the OUTER call of the stacked pair. Must
                                           resolve: `STA $21` then `LDA $21` is a
                                           same-cell save/restore, which the prologue
                                           guard (extended from grm-mu7's stack-based
                                           PHA/PLA case) already models -> prg_bank=4.
      JSR $8000                        -- -> W8000_B4::8000.
      JSR inner_wrapper                -- W4: the INNER call, entering directly at
                                           `LDA $21` with no immediate beforehand. Must
                                           NOT resolve: from this entry point the body is
                                           just `LDA $21` -- an opaque read of an untracked
                                           zero-page shadow, the same category as
                                           nesmmc1test's `LDA $65` shadow helper. Honest
                                           WARNING, no "bank ->" claim.

      LDA #$07 / JSR jsr_pred          -- W6 (negative control 1): the JSR-bodied
                                           predecessor. Must NOT resolve at all -- not
                                           recognized as a wrapper, so the call is
                                           ordinary and untouched by this feature.
      LDA #$01 / JSR rts_pred          -- W7 (negative control 2): the RTS-terminal
                                           predecessor. Must NOT resolve -- terminal, so
                                           it never reaches helper4 by fallthrough despite
                                           sitting immediately next to it.

      LDA #$02 / JSR single_helper     -- fixture integrity: direct call to single_helper
                                           itself (bypassing the wrapper) -- ordinary
                                           helper call, must still resolve prg_bank=2, and
                                           forces single_helper to be its own Function.
      LDA #$05 / JSR helper2           -- likewise for helper2 -> prg_bank=5.
      LDA #$01 / JSR helper3           -- likewise for helper3 -> prg_bank=1 (helper3 is a
                                           genuine helper; only jsr_pred fails to forward
                                           into it).
      LDA #$07 / JSR helper4           -- likewise for helper4 -> prg_bank=7 (helper4 is a
                                           genuine helper; only rts_pred fails to forward
                                           into it).

      JMP $<self>                      -- idle loop.
      RTI                              -- NMI/IRQ handler.
    """
    prg = bytearray([0x00] * MMC1_PRG_SIZE)

    _bank_markers(prg, MMC1_BANKS, PRG_BANK_SIZE)  # bank marker, matching make_prg_mmc1()

    # JSR $8000 targets for the three RESOLVING wrapper call sites (W1/W2/W3): RTS,
    # replacing the marker byte, as in make_prg_mmc1(). Banks used only by the
    # fixture-integrity direct calls (2, 5, 1, 7) need no RTS -- nothing retargets
    # against them.
    prg[3 * PRG_BANK_SIZE] = 0x60  # W8000_B3::8000 (single wrapper, call A)
    prg[6 * PRG_BANK_SIZE] = 0x60  # W8000_B6::8000 (single wrapper, call B)
    prg[4 * PRG_BANK_SIZE] = 0x60  # W8000_B4::8000 (stacked pair, outer call)

    bank7_base = 7 * PRG_BANK_SIZE

    def put7(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xC000)
        prg[off:off + len(data)] = bytes(data)

    labels = {}

    # --- wrap1 @ $C100: single forwarding wrapper, contiguous with its helper ---
    wrap1 = _Asm(prg, 0xC100, bank7_base + 0x100)
    labels['single_wrapper'] = wrap1.label()
    wrap1.sta_zp(0x20)                        # writes no mechanism; A survives untouched
    labels['single_helper'] = wrap1.label()   # falls straight through -- addresses abut
    wrap1.chain5(0xE000)
    wrap1.rts()

    # --- wrap2 @ $C140: stacked pair (Castlevania 2 shape), both contiguous ---
    wrap2 = _Asm(prg, 0xC140, bank7_base + 0x140)
    labels['outer_wrapper'] = wrap2.label()
    wrap2.sta_zp(0x21)                        # save A to $21
    labels['inner_wrapper'] = wrap2.label()   # abuts outer_wrapper exactly
    wrap2.lda_zp(0x21)                        # restore A from $21 (round-trips the value)
    labels['helper2'] = wrap2.label()         # abuts inner_wrapper exactly
    wrap2.chain5(0xE000)
    wrap2.rts()

    # --- harmless @ $C1F0: jsr_pred's harmless JSR target (built before neg1 so neg1 can
    # reference its label rather than a bare literal) ---
    harmless = _Asm(prg, 0xC1F0, bank7_base + 0x1F0)
    labels['harmless_target'] = harmless.label()
    harmless.rts()

    # --- neg1 @ $C180: negative control 1 -- a JSR in the body disqualifies it as a
    # wrapper even though it still falls through into a real helper's entry ---
    neg1 = _Asm(prg, 0xC180, bank7_base + 0x180)
    labels['jsr_pred'] = neg1.label()
    neg1.jsr(labels['harmless_target'])       # a JSR -- not a "plain fall-through" body
    labels['helper3'] = neg1.label()          # abuts jsr_pred exactly regardless
    neg1.chain5(0xE000)
    neg1.rts()

    # --- neg2 @ $C200: negative control 2 -- terminal (RTS), so despite sitting
    # immediately next to a real helper it never reaches it by fallthrough ---
    neg2 = _Asm(prg, 0xC200, bank7_base + 0x200)
    labels['rts_pred'] = neg2.label()
    neg2.lda_imm(0x09)                        # arbitrary; this function never forwards it
    labels['rts_pred_rts'] = neg2.label()
    neg2.rts()                                # terminal -- control flow stops here
    labels['helper4'] = neg2.label()          # adjacent in address, NOT in control flow
    neg2.chain5(0xE000)
    neg2.rts()

    # --- main @ $C000: RESET flow ---
    main = _Asm(prg, 0xC000, bank7_base)
    labels['reset'] = main.label()
    main.lda_imm(0x80)
    labels['f_reset'] = main.label()
    main.sta_abs(0x8000)                      # reset dance: prg_mode=3 known

    # W1: single wrapper, call A -- bank 3.
    labels['w1a_imm'] = main.label()
    main.lda_imm(0x03)
    labels['w1a_jsr'] = main.label()
    main.jsr(labels['single_wrapper'])
    labels['w1a_use_jsr'] = main.label()
    main.jsr(0x8000)                          # -> W8000_B3::8000

    # W2: single wrapper, call B -- SAME wrapper, bank 6 (distinct immediate).
    labels['w1b_imm'] = main.label()
    main.lda_imm(0x06)
    labels['w1b_jsr'] = main.label()
    main.jsr(labels['single_wrapper'])
    labels['w1b_use_jsr'] = main.label()
    main.jsr(0x8000)                          # -> W8000_B6::8000

    # W3: stacked pair, OUTER call -- bank 4; must resolve (same-cell save/restore).
    labels['w2_imm'] = main.label()
    main.lda_imm(0x04)
    labels['w2_jsr'] = main.label()
    main.jsr(labels['outer_wrapper'])
    labels['w2_use_jsr'] = main.label()
    main.jsr(0x8000)                          # -> W8000_B4::8000

    # W4: stacked pair, INNER call -- no immediate; must NOT resolve (untracked shadow).
    labels['w3_jsr'] = main.label()
    main.jsr(labels['inner_wrapper'])

    # W6 (negative control 1): JSR-bodied predecessor; must NOT resolve at all.
    labels['w4_imm'] = main.label()
    main.lda_imm(0x07)
    labels['w4_jsr'] = main.label()
    main.jsr(labels['jsr_pred'])

    # W7 (negative control 2): RTS-terminal predecessor; must NOT resolve at all.
    labels['w5_imm'] = main.label()
    main.lda_imm(0x01)
    labels['w5_jsr'] = main.label()
    main.jsr(labels['rts_pred'])

    # Fixture integrity: direct JSRs to every helper's OWN entry (bypassing the
    # wrapper/negative-control predecessor above it), so each becomes its own Ghidra
    # Function and resolves normally as an ordinary helper call.
    labels['direct1_imm'] = main.label()
    main.lda_imm(0x02)
    labels['direct1_jsr'] = main.label()
    main.jsr(labels['single_helper'])
    labels['direct2_imm'] = main.label()
    main.lda_imm(0x05)
    labels['direct2_jsr'] = main.label()
    main.jsr(labels['helper2'])
    labels['direct3_imm'] = main.label()
    main.lda_imm(0x01)
    labels['direct3_jsr'] = main.label()
    main.jsr(labels['helper3'])
    labels['direct4_imm'] = main.label()
    main.lda_imm(0x07)
    labels['direct4_jsr'] = main.label()
    main.jsr(labels['helper4'])

    labels['idle'] = main.label()
    main.jmp(labels['idle'])                  # idle loop
    labels['rti'] = main.label()
    main.rti()                                # NMI/IRQ handler

    # Vector table.
    _put_vectors(put7, nmi=labels['rti'], reset=labels['reset'], irq=labels['rti'])

    return bytes(prg), labels


def make_prg_relay():
    """Call-edge-wrapper fixture (bead grm-2dr, increment 2) for the REAL
    machines/nes-mmc1.yaml board (iNES mapper 1).

    A SEPARATE ROM from neswrappertest.nes on purpose, for the same reason that one is
    separate from nesmmc1test.nes: `neswrappertest.dump` staying byte-identical is the
    proof that increment 2 did not disturb increment 1's pass-through recognition, and
    extending it would destroy exactly that signal.

    Exercises BoardBankAnalyzer.findCallEdgeWrappers: a function that (a) writes no
    mechanism itself, (b) reaches a real bank-switch helper by an interior JSR rather
    than by falling through into it, (c) makes exactly ONE such call, and (d) reaches
    that call unconditionally with the caller's argument register intact, must now have
    calls landing on IT resolve their bank argument. blmaster's FUN_e61b is the real-ROM
    shape: `STA $DB` on entry, A reloaded from that shadow, then `$e627 JSR $e63c` into
    the MMC1 chain -- twelve call sites, none of them recovered before this.

    ADMISSION NEEDS TWO GATES AND THE NEGATIVE CONTROLS BELOW PIN BOTH SEPARATELY,
    because neither subsumes the other. `branch_pred` is the important one: a branch does
    NOT make argumentSurvivesPrologue decline (a nonzero getFlows() only clears its
    straight-line state and the walk continues), so a prefix that branches around the
    relay but never touches A passes the VALUE gate and must be rejected by the
    STRUCTURAL one (isPassThroughInto over the prefix).

    Regions, each its own `_Asm` with an explicit base address. Unlike
    make_prg_wrapper()'s, these do NOT need to abut -- the relay is a JSR, so the helpers
    live in their own block:

      relay_wrapper @ $C100: `STA $22` / `LDA $22` / `JSR relay_helper` / `RTS` -- the
             blmaster shape and the only ADMITTED function here. The store/reload pair is
             load-bearing: it is what grm-mu7's argumentCells/argumentReloadSource model
             recognizes, and without it the `LDA` would read as a plain clobber.
      two_call_pred @ $C120: `JSR relay_helper` / `JSR helper_b` / `RTS` -- negative
             control: TWO known-helper calls, so the effect at its return is not either
             helper's. This is the rule that also keeps blmaster's FUN_eb98 out.
      nonhelper_pred @ $C140: `JSR harmless_target` / `RTS` -- negative control: calls
             something that is not a helper at all, so there is no relay to key on and
             the call stays ordinary.
      branch_pred @ $C160: `BNE +2` / `LDX #$00` / `JSR helper_branch` / `RTS` --
             negative control for the STRUCTURAL gate specifically. Nothing here writes
             A, so the value gate accepts the prefix; the branch must reject it anyway,
             because the relay is not reached unconditionally.
      clobber_pred @ $C180: `LDA #$01` / `JSR helper_clobber` / `RTS` -- negative control
             for the VALUE gate specifically: structurally a perfect pass-through into
             its relay, but it eats the caller's argument first, so the caller's byte is
             not this helper's argument.
      harmless @ $C1A0: nonhelper_pred's JSR target (a lone RTS).
      helpers @ $C200: relay_helper, helper_b, helper_branch, helper_clobber -- four
             ordinary MMC1 chain5($E000)+RTS helpers, one per region above so a rejected
             predecessor cannot be confused with a broken helper.

    RESET ($C000, same reset dance as make_prg_mmc1()):
      LDA #$80 / STA $8000             -- prg_mode=3 known.

      LDA #$03 / JSR relay_wrapper     -- R1: MUST resolve prg_bank=3 through the relay.
      JSR $8000                        -- -> W8000_B3::8000, proving the retarget.
      LDA #$06 / JSR relay_wrapper     -- R2: SAME wrapper, distinct immediate ->
                                          prg_bank=6, so the recovery is per-call-site
                                          rather than a constant folded onto the wrapper.
      JSR $8000                        -- -> W8000_B6::8000.

      LDA #$07 / JSR two_call_pred     -- R3: must NOT resolve (exactly-one rule).
      LDA #$07 / JSR nonhelper_pred    -- R4: must NOT resolve (no helper call at all).
      LDA #$05 / JSR branch_pred       -- R5: must NOT resolve (structural gate).
      LDA #$03 / JSR clobber_pred      -- R6: must NOT resolve (value gate).

      LDA #$02 / JSR relay_helper      -- fixture integrity: every helper is also called
      LDA #$05 / JSR helper_b             directly, so each gets its own Ghidra Function
      LDA #$01 / JSR helper_branch        and resolves normally. This is what proves the
      LDA #$04 / JSR helper_clobber       negative controls fail on their OWN shape
                                          rather than because their helper is broken.
      JMP $<self>                      -- idle loop.
      RTI                              -- NMI/IRQ handler.
    """
    prg = bytearray([0x00] * MMC1_PRG_SIZE)

    _bank_markers(prg, MMC1_BANKS, PRG_BANK_SIZE)  # bank marker, matching make_prg_mmc1()

    # JSR $8000 targets for the two RESOLVING call sites (R1/R2): RTS, replacing the
    # marker byte, as in make_prg_mmc1(). Banks reached only by the fixture-integrity
    # direct calls need no RTS -- nothing retargets against them.
    prg[3 * PRG_BANK_SIZE] = 0x60  # W8000_B3::8000 (relay wrapper, call A)
    prg[6 * PRG_BANK_SIZE] = 0x60  # W8000_B6::8000 (relay wrapper, call B)

    bank7_base = 7 * PRG_BANK_SIZE

    def put7(cpu_addr, data):
        off = bank7_base + (cpu_addr - 0xC000)
        prg[off:off + len(data)] = bytes(data)

    labels = {}

    # --- helpers @ $C200: four ordinary MMC1 helpers, built first so the predecessor
    # regions below can reference their labels rather than bare literals ---
    helpers = _Asm(prg, 0xC200, bank7_base + 0x200)
    labels['relay_helper'] = helpers.label()
    helpers.chain5(0xE000)
    helpers.rts()
    labels['helper_b'] = helpers.label()
    helpers.chain5(0xE000)
    helpers.rts()
    labels['helper_branch'] = helpers.label()
    helpers.chain5(0xE000)
    helpers.rts()
    labels['helper_clobber'] = helpers.label()
    helpers.chain5(0xE000)
    helpers.rts()

    # --- harmless @ $C1A0: nonhelper_pred's JSR target ---
    harmless = _Asm(prg, 0xC1A0, bank7_base + 0x1A0)
    labels['harmless_target'] = harmless.label()
    harmless.rts()

    # --- relay_wrapper @ $C100: THE POSITIVE CASE (blmaster FUN_e61b's shape) ---
    relay = _Asm(prg, 0xC100, bank7_base + 0x100)
    labels['relay_wrapper'] = relay.label()
    relay.sta_zp(0x22)                        # stash the caller's bank in the shadow
    relay.lda_zp(0x22)                        # reload it -- the save/restore pair
    labels['relay_wrapper_jsr'] = relay.label()
    relay.jsr(labels['relay_helper'])         # the relay call
    relay.rts()

    # --- two_call_pred @ $C120: negative control -- two known-helper calls ---
    neg_two = _Asm(prg, 0xC120, bank7_base + 0x120)
    labels['two_call_pred'] = neg_two.label()
    neg_two.jsr(labels['relay_helper'])
    neg_two.jsr(labels['helper_b'])
    neg_two.rts()

    # --- nonhelper_pred @ $C140: negative control -- the only call is to a non-helper ---
    neg_non = _Asm(prg, 0xC140, bank7_base + 0x140)
    labels['nonhelper_pred'] = neg_non.label()
    neg_non.jsr(labels['harmless_target'])
    neg_non.rts()

    # --- branch_pred @ $C160: negative control for the STRUCTURAL gate. Nothing writes
    # A, so the value gate accepts this prefix; the branch must reject it anyway ---
    neg_branch = _Asm(prg, 0xC160, bank7_base + 0x160)
    labels['branch_pred'] = neg_branch.label()
    neg_branch.bne(0xC164)                    # skips the LDX; either way reaches the JSR
    labels['branch_pred_ldx'] = neg_branch.label()
    neg_branch.ldx_imm(0x00)                  # deliberately does NOT touch A
    labels['branch_pred_jsr'] = neg_branch.label()
    neg_branch.jsr(labels['helper_branch'])
    neg_branch.rts()

    # --- clobber_pred @ $C180: negative control for the VALUE gate. Structurally a
    # perfect pass-through into its relay, but it eats the caller's argument first ---
    neg_clobber = _Asm(prg, 0xC180, bank7_base + 0x180)
    labels['clobber_pred'] = neg_clobber.label()
    neg_clobber.lda_imm(0x01)                 # supplies its own value, ignoring the caller
    labels['clobber_pred_jsr'] = neg_clobber.label()
    neg_clobber.jsr(labels['helper_clobber'])
    neg_clobber.rts()

    # --- main @ $C000: RESET flow ---
    main = _Asm(prg, 0xC000, bank7_base)
    labels['reset'] = main.label()
    main.lda_imm(0x80)
    labels['f_reset'] = main.label()
    main.sta_abs(0x8000)                      # reset dance: prg_mode=3 known

    # R1: the relay wrapper, call A -- bank 3. MUST resolve.
    labels['r1_imm'] = main.label()
    main.lda_imm(0x03)
    labels['r1_jsr'] = main.label()
    main.jsr(labels['relay_wrapper'])
    labels['r1_use_jsr'] = main.label()
    main.jsr(0x8000)                          # -> W8000_B3::8000

    # R2: SAME wrapper, bank 6 -- proves per-call-site recovery, not a folded constant.
    labels['r2_imm'] = main.label()
    main.lda_imm(0x06)
    labels['r2_jsr'] = main.label()
    main.jsr(labels['relay_wrapper'])
    labels['r2_use_jsr'] = main.label()
    main.jsr(0x8000)                          # -> W8000_B6::8000

    # R3-R6: the four negative controls; none may produce a "bank ->" claim.
    labels['r3_imm'] = main.label()
    main.lda_imm(0x07)
    labels['r3_jsr'] = main.label()
    main.jsr(labels['two_call_pred'])
    labels['r4_imm'] = main.label()
    main.lda_imm(0x07)
    labels['r4_jsr'] = main.label()
    main.jsr(labels['nonhelper_pred'])
    labels['r5_imm'] = main.label()
    main.lda_imm(0x05)
    labels['r5_jsr'] = main.label()
    main.jsr(labels['branch_pred'])
    labels['r6_imm'] = main.label()
    main.lda_imm(0x03)
    labels['r6_jsr'] = main.label()
    main.jsr(labels['clobber_pred'])

    # Fixture integrity: a direct JSR to every helper's own entry, so each becomes its
    # own Ghidra Function and resolves as an ordinary helper call. This is what makes the
    # negative controls above evidence about THEIR shape rather than about their helper.
    labels['direct1_imm'] = main.label()
    main.lda_imm(0x02)
    labels['direct1_jsr'] = main.label()
    main.jsr(labels['relay_helper'])
    labels['direct2_imm'] = main.label()
    main.lda_imm(0x05)
    labels['direct2_jsr'] = main.label()
    main.jsr(labels['helper_b'])
    labels['direct3_imm'] = main.label()
    main.lda_imm(0x01)
    labels['direct3_jsr'] = main.label()
    main.jsr(labels['helper_branch'])
    labels['direct4_imm'] = main.label()
    main.lda_imm(0x04)
    labels['direct4_jsr'] = main.label()
    main.jsr(labels['helper_clobber'])

    labels['idle'] = main.label()
    main.jmp(labels['idle'])                  # idle loop
    labels['rti'] = main.label()
    main.rti()                                # NMI/IRQ handler

    # Vector table.
    _put_vectors(put7, nmi=labels['rti'], reset=labels['reset'], irq=labels['rti'])

    return bytes(prg), labels


def make_prg_nromsub():
    """SUB-WINDOW PRG image (bead grm-7e5o): an 8 KiB NROM PRG, which is SMALLER than
    either of the board's two 16 KiB windows and therefore mirrors to fill them.

    This is the synthetic stand-in for the three real images that motivated the bead --
    both Galaxian (J) revisions and Controller Test Program (J) -- none of which can be
    shipped. Like them it declares its size through NES 2.0's EXPONENT form (h[4] = 0x34,
    h[9] low nibble = 0x0F: E = 13, M = 0, so 2^13 = 8192 bytes), because the linear form
    counts 16 KiB units and simply cannot express half of one. See InesHeader.nes2RomSize.

    WHAT THE HARDWARE DOES, and what this fixture pins: the missing high address lines are
    not connected, so the 8 KiB chip appears FOUR times across $8000-$FFFF -- twice in
    PRG_LO ($8000-$BFFF) and twice in PRG_HI ($C000-$FFFF). The loader places the first
    copy of each window as the real FileBytes-backed block and the second as a byte-mapped
    view of it.

    Image layout (offsets; each appears at four CPU addresses 0x2000 apart):
      0x0000  A9 5A       LDA #$5A     -- at $8000, $A000, $C000 and $E000
      0x0002  4C 02 E0    JMP $E002    -- idle loop, targeting ITSELF in the top mirror
      0x0005  40          RTI          -- NMI/IRQ handler, at $E005
      0x1000  C3                       -- a second marker, at $9000/$B000/$D000/$F000
      0x1FFA  05 E0                    -- NMI  -> $E005
      0x1FFC  00 E0                    -- RESET-> $E000
      0x1FFE  05 E0                    -- IRQ  -> $E005

    EVERY EXECUTABLE ADDRESS HERE IS IN A MIRROR ON PURPOSE. RESET points at $E000, which
    lives in PRG_HI_mirror_e000 (byte-mapped), and the vector table at $FFFA-$FFFF does
    too. So the fixture fails if the mirrors are missing, if they are not disassemblable,
    or if the loader's vector read does not reduce the CPU address modulo the image -- the
    three ways this feature can be half-built.
    """
    prg = bytearray([0x00] * NROMSUB_SIZE)
    asm = _Asm(prg, 0xE000, 0x0000)
    asm.lda_imm(NROMSUB_A)
    asm.jmp(asm.label())  # itself
    asm.rti()
    prg[0x1000] = NROMSUB_MARKER
    prg[0x1FFA] = 0x05              # NMI -> $E005
    prg[0x1FFB] = 0xE0
    prg[0x1FFC] = 0x00              # RESET -> $E000
    prg[0x1FFD] = 0xE0
    prg[0x1FFE] = 0x05              # IRQ -> $E005
    prg[0x1FFF] = 0xE0
    return bytes(prg)


MMC1_VARY_YAML = """# Planted by run-banktest.sh for the nesmmc1varytest fixture (bead grm-ic5). Synthetic.
schema: 2

game:
  id: nesmmc1varytest
  title: "MMC1 layout_mode_varies fixture (synthetic)"
  board: nes_mmc1
  identity:
    prg_sha256: "{prg}"
    file_sha256: "{file}"
  provenance: "synthetic: tools/banktest/fixtures/mknesbanktest.py (nesmmc1test bytes)"

banking:
  layout_mode_varies: true
"""


def _write_rom(outdir, filename, prg, mapper=MAPPER, prg_banks=None,
               nes2_prg_exponent=False):
    # prg_banks is the iNES header's PRG-size field, defined by the format in 16 KiB
    # units -- NOT this module's per-board bank size (8 KiB for MMC3/MMC2, 16 KiB for
    # everyone else). Leave it None (the normal case) and it's derived from the payload,
    # so no call site has to know or restate the units. Pass it explicitly only to
    # deliberately declare a wrong/unusual header (e.g. NES 2.0 exponent form, malformed
    # loader-degrade fixtures).
    if prg_banks is None:
        assert len(prg) % 0x4000 == 0, \
            "PRG payload %d is not a whole number of 16 KiB iNES units" % len(prg)
        prg_banks = len(prg) // 0x4000
    rom = bankgen.ines_header(prg_banks, 0, mapper, nes2_prg_exponent) + prg
    path = bankgen.write_bytes(outdir, filename, rom)
    print("wrote %s (%d bytes)" % (path, len(rom)))


def main():
    outdir = bankgen.outdir_arg(__file__)

    prg = make_prg()

    # Sanity-check the hand-computed addresses/encodings before writing. Bank 3's file
    # offset (3 * 0x4000 = 0xC000) equals PRG_HI's CPU base, so -- as in put() above --
    # a bank-3 byte's index into `prg` equals its CPU address directly.
    assert len(prg) == PRG_SIZE
    assert 3 * PRG_BANK_SIZE == 0xC000
    assert prg[0 * PRG_BANK_SIZE] == 0x00
    assert prg[1 * PRG_BANK_SIZE] == 0x01
    assert prg[2 * PRG_BANK_SIZE] == 0x02
    assert prg[2 * PRG_BANK_SIZE + 5] == 0x60  # RTS at bank 2's $8005
    assert prg[0xC000] == 0xA9  # LDA opcode at RESET ($C000)
    assert prg[0xC002] == 0x8D  # STA opcode at $C002
    assert (prg[0xC003] | (prg[0xC004] << 8)) == 0xFFF0
    assert prg[0xC005] == 0x20  # JSR opcode at $C005
    assert (prg[0xC006] | (prg[0xC007] << 8)) == 0x8005
    assert prg[0xC008] == 0x4C  # JMP opcode at $C008
    assert (prg[0xC009] | (prg[0xC00A] << 8)) == 0xC008
    assert prg[0xC00B] == 0x40  # RTI (NMI/IRQ handler)
    assert prg[0xFFF0] == 0x02  # bus-conflict byte at $FFF0
    _assert_vectors(prg, "nesbanktest", handler=0xC00B, reset=0xC000)

    _write_rom(outdir, "nesbanktest.nes", prg)

    prg2 = make_prg2()

    # Sanity-check the 3-deep JSR chain fixture before writing.
    assert len(prg2) == PRG_SIZE
    assert prg2[0 * PRG_BANK_SIZE] == 0x00
    assert prg2[1 * PRG_BANK_SIZE] == 0x01
    assert prg2[2 * PRG_BANK_SIZE] == 0x02
    b1 = 1 * PRG_BANK_SIZE
    b2 = 2 * PRG_BANK_SIZE
    assert prg2[b1 + 0x0010] == 0x20  # JSR opcode, bank 1 routine at $8010
    assert (prg2[b1 + 0x0011] | (prg2[b1 + 0x0012] << 8)) == 0xC020
    assert prg2[b1 + 0x0013] == 0x60  # RTS
    assert prg2[b2 + 0x0005] == 0x20  # JSR opcode, bank 2 routine at $8005
    assert (prg2[b2 + 0x0006] | (prg2[b2 + 0x0007] << 8)) == 0xC010
    assert prg2[b2 + 0x0008] == 0x60  # RTS
    assert prg2[0xC000] == 0xA9  # LDA opcode at RESET ($C000)
    assert prg2[0xC002] == 0x8D  # STA opcode at $C002
    assert (prg2[0xC003] | (prg2[0xC004] << 8)) == 0xFFE2
    assert prg2[0xC005] == 0x20  # JSR opcode at $C005
    assert (prg2[0xC006] | (prg2[0xC007] << 8)) == 0x8005
    assert prg2[0xC008] == 0x4C  # JMP opcode at $C008
    assert (prg2[0xC009] | (prg2[0xC00A] << 8)) == 0xC008
    assert prg2[0xC00B] == 0x40  # RTI (NMI/IRQ handler)
    assert prg2[0xC010] == 0xA9  # LDA opcode, trampoline1
    assert prg2[0xC012] == 0x8D  # STA opcode
    assert (prg2[0xC013] | (prg2[0xC014] << 8)) == 0xFFE1
    assert prg2[0xC015] == 0x20  # JSR opcode at $C015
    assert (prg2[0xC016] | (prg2[0xC017] << 8)) == 0x8010
    assert prg2[0xC01A] == 0x8D  # STA opcode (restore bank 2)
    assert (prg2[0xC01B] | (prg2[0xC01C] << 8)) == 0xFFE2
    assert prg2[0xC01D] == 0x60  # RTS
    assert prg2[0xC020] == 0xA9  # LDA opcode, trampoline2
    assert prg2[0xC022] == 0x8D  # STA opcode
    assert (prg2[0xC023] | (prg2[0xC024] << 8)) == 0xFFE3
    assert prg2[0xC025] == 0x20  # JSR opcode at $C025
    assert (prg2[0xC026] | (prg2[0xC027] << 8)) == 0x8030
    assert prg2[0xC02A] == 0x8D  # STA opcode (restore bank 1)
    assert (prg2[0xC02B] | (prg2[0xC02C] << 8)) == 0xFFE1
    assert prg2[0xC02D] == 0x60  # RTS
    assert prg2[0xC030] == 0x60  # RTS (bank-3 routine, dual-mapped w/ PRG_HI $C030)
    assert prg2[0xFFE0] == 0x00 and prg2[0xFFE1] == 0x01
    assert prg2[0xFFE2] == 0x02 and prg2[0xFFE3] == 0x03
    _assert_vectors(prg2, "nesbanktest2", handler=0xC00B, reset=0xC000)

    _write_rom(outdir, "nesbanktest2.nes", prg2)

    prgux = make_prg_uxhelper()

    # Sanity-check the helper-argument fixture (bead grm-hum) before writing.
    assert len(prgux) == PRG_SIZE
    # Banks 0-2 only: bank 3's marker lives at file offset 0xC000, which IS CPU $C000, so
    # RESET's first opcode overwrites it. Same in make_prg(); the marker is a convenience
    # for reading a hex dump, not something the fixture's criteria depend on.
    for bank in range(PRG_BANKS - 1):
        assert prgux[bank * PRG_BANK_SIZE] == bank
    assert prgux[3 * PRG_BANK_SIZE] == 0xA0  # LDY, i.e. RESET won the overlap
    assert prgux[1 * PRG_BANK_SIZE + 0x0010] == 0x60  # RTS at bank 1's $8010
    assert prgux[2 * PRG_BANK_SIZE + 0x0005] == 0x60  # RTS at bank 2's $8005
    # RESET
    assert prgux[0xC000] == 0xA0 and prgux[0xC001] == 0x02      # LDY #$02
    assert prgux[0xC002] == 0x20                                 # JSR
    assert (prgux[0xC003] | (prgux[0xC004] << 8)) == 0xC140
    assert prgux[0xC005] == 0x20
    assert (prgux[0xC006] | (prgux[0xC007] << 8)) == 0x8005
    assert prgux[0xC008] == 0xA4 and prgux[0xC009] == 0x10       # LDY $10
    assert prgux[0xC00A] == 0x20
    assert (prgux[0xC00B] | (prgux[0xC00C] << 8)) == 0xC140
    assert prgux[0xC00D] == 0x20
    assert (prgux[0xC00E] | (prgux[0xC00F] << 8)) == 0xC120
    assert prgux[0xC010] == 0x20
    assert (prgux[0xC011] | (prgux[0xC012] << 8)) == 0x8010
    assert prgux[0xC013] == 0x20
    assert (prgux[0xC014] | (prgux[0xC015] << 8)) == 0xC170
    assert prgux[0xC016] == 0x20
    assert (prgux[0xC017] | (prgux[0xC018] << 8)) == 0xC160
    assert prgux[0xC019] == 0x20
    assert (prgux[0xC01A] | (prgux[0xC01B] << 8)) == 0x8020
    assert prgux[0xC01C] == 0xA9 and prgux[0xC01D] == 0x09       # LDA #$09
    assert prgux[0xC01E] == 0x8D
    assert (prgux[0xC01F] | (prgux[0xC020] << 8)) == 0xFFD9
    assert prgux[0xC021] == 0x20                                 # JSR PingA
    assert (prgux[0xC022] | (prgux[0xC023] << 8)) == 0xC180
    assert prgux[0xC024] == 0x20                                 # JSR PingB
    assert (prgux[0xC025] | (prgux[0xC026] << 8)) == 0xC190
    assert prgux[0xC027] == 0x4C
    assert (prgux[0xC028] | (prgux[0xC029] << 8)) == 0xC027
    assert prgux[0xC02A] == 0x40                                 # RTI
    # PingA / PingB: the mutual tail-call cycle (bead grm-432)
    assert prgux[0xC180] == 0xA9 and prgux[0xC181] == 0x01
    assert prgux[0xC182] == 0x8D
    assert (prgux[0xC183] | (prgux[0xC184] << 8)) == 0xFFD1
    assert prgux[0xC185] == 0x4C                                 # JMP -- tail call, not JSR
    assert (prgux[0xC186] | (prgux[0xC187] << 8)) == 0xC190      # ... into PingB
    assert prgux[0xC190] == 0xA9 and prgux[0xC191] == 0x02
    assert prgux[0xC192] == 0x8D
    assert (prgux[0xC193] | (prgux[0xC194] << 8)) == 0xFFD2
    assert prgux[0xC195] == 0x4C                                 # JMP -- tail call, not JSR
    assert (prgux[0xC196] | (prgux[0xC197] << 8)) == 0xC180      # ... back into PingA
    # TailSwitch / SetBank2: the inter-function tail call
    assert prgux[0xC160] == 0xA9 and prgux[0xC161] == 0x03
    assert prgux[0xC162] == 0x8D
    assert (prgux[0xC163] | (prgux[0xC164] << 8)) == 0xFFD3
    assert prgux[0xC165] == 0x4C                                 # JMP -- tail call, not JSR
    assert (prgux[0xC166] | (prgux[0xC167] << 8)) == 0xC170
    assert prgux[0xC170] == 0xA9 and prgux[0xC171] == 0x02
    assert prgux[0xC172] == 0x8D
    assert (prgux[0xC173] | (prgux[0xC174] << 8)) == 0xFFD2
    assert prgux[0xC175] == 0x60                                 # RTS
    assert prgux[2 * PRG_BANK_SIZE + 0x0020] == 0x60             # bank 2 @ $8020
    # TwoSwitch ($C120): both switch sites, and the index chain between them
    assert prgux[0xC120] == 0xA9 and prgux[0xC121] == 0x03
    assert prgux[0xC122] == 0x8D
    assert (prgux[0xC123] | (prgux[0xC124] << 8)) == 0xFFD3
    assert prgux[0xC125] == 0xA9 and prgux[0xC126] == 0x00
    assert prgux[0xC127] == 0x0A                                 # ASL A
    assert prgux[0xC128] == 0xAA                                 # TAX
    assert prgux[0xC129] == 0xBD                                 # LDA abs,X
    assert (prgux[0xC12A] | (prgux[0xC12B] << 8)) == 0xD81E
    assert prgux[0xC12C] == 0xA8                                 # TAY
    assert prgux[0xC12D] == 0x99                                 # STA abs,Y
    assert (prgux[0xC12E] | (prgux[0xC12F] << 8)) == 0xFFD0
    assert prgux[0xC130] == 0x60                                 # RTS
    # SelectBank ($C140): the Contra idiom
    assert prgux[0xC140] == 0xB9                                 # LDA abs,Y
    assert (prgux[0xC141] | (prgux[0xC142] << 8)) == 0xFFD0
    assert prgux[0xC143] == 0x99                                 # STA abs,Y
    assert (prgux[0xC144] | (prgux[0xC145] << 8)) == 0xFFD0
    assert prgux[0xC146] == 0x60                                 # RTS
    # Tables. The bank table must be the identity so the bus-conflict AND is a no-op for a
    # correctly recovered bank; the index table must NOT be, or a scan that read the wrong
    # one would still produce the expected answer and the test would prove nothing.
    assert list(prgux[0xFFD0:0xFFD4]) == [0x00, 0x01, 0x02, 0x03]
    assert prgux[0xFFD9] == 0x09
    assert prgux[0xD81E] == 0x01
    assert 0xD81E not in range(0xFFD0, 0xFFD4)
    # Vectors.
    # $C02A, not the $C01B this asserted for months: see the vector-table comment in
    # make_prg_uxhelper() and _assert_vectors()'s docstring (bead grm-o59).
    _assert_vectors(prgux, "nesuxhelpertest", handler=0xC02A, reset=0xC000)

    _write_rom(outdir, "nesuxhelpertest.nes", prgux)

    prgskip = make_prg_skip()

    # Sanity-check the skip-idiom fixture (bead grm-pfp) before writing. The carriers are
    # checked BYTE BY BYTE rather than as whole instructions on purpose: the whole point of
    # this fixture is that two different instruction streams read the same bytes, so an
    # encoding typo here would not fail loudly -- it would quietly produce a ROM in which
    # the hidden entry is not the instruction the criteria expect.
    assert len(prgskip) == PRG_SIZE
    for bank in range(PRG_BANKS - 1):
        assert prgskip[bank * PRG_BANK_SIZE] == bank
    assert prgskip[3 * PRG_BANK_SIZE] == 0x20  # JSR, i.e. RESET won the bank-3 overlap
    assert prgskip[1 * PRG_BANK_SIZE + 0x0010] == 0x60  # RTS at bank 1's $8010
    assert prgskip[2 * PRG_BANK_SIZE + 0x0005] == 0x60  # RTS at bank 2's $8005
    # RESET
    assert prgskip[0xC000] == 0x20
    assert (prgskip[0xC001] | (prgskip[0xC002] << 8)) == 0xC150  # site A, VISIBLE entry
    assert prgskip[0xC003] == 0x20
    assert (prgskip[0xC004] | (prgskip[0xC005] << 8)) == 0x8005
    assert prgskip[0xC006] == 0x20
    assert (prgskip[0xC007] | (prgskip[0xC008] << 8)) == 0xC158  # site A, HIDDEN entry
    assert prgskip[0xC009] == 0x20
    assert (prgskip[0xC00A] | (prgskip[0xC00B] << 8)) == 0x8010
    assert prgskip[0xC00C] == 0x20
    assert (prgskip[0xC00D] | (prgskip[0xC00E] << 8)) == 0xC170  # site B, visible entry
    assert prgskip[0xC00F] == 0x20
    assert (prgskip[0xC010] | (prgskip[0xC011] << 8)) == 0xC180  # the WEAK decoy
    # The two direct latch calls, which are what make each latch its own Ghidra function
    # (see the docstring -- without them the recovered offcut entry is a stub inside
    # another function's body and no exit effect can be recovered for it).
    assert prgskip[0xC012] == 0xA9 and prgskip[0xC013] == 0x00
    assert prgskip[0xC014] == 0x20
    assert (prgskip[0xC015] | (prgskip[0xC016] << 8)) == 0xC15A  # Latch A entry
    assert prgskip[0xC017] == 0xA9 and prgskip[0xC018] == 0x00
    assert prgskip[0xC019] == 0x20
    assert (prgskip[0xC01A] | (prgskip[0xC01B] << 8)) == 0xC175  # Latch B entry
    assert prgskip[0xC01C] == 0x4C
    assert (prgskip[0xC01D] | (prgskip[0xC01E] << 8)) == 0xC01C
    assert prgskip[0xC01F] == 0x40                               # RTI
    # Site A. The visible entry's own switch, then the carrier hiding LDA #$01, then the
    # shared tail both entries converge on.
    assert prgskip[0xC150] == 0xA9 and prgskip[0xC151] == 0x02
    assert prgskip[0xC152] == 0x8D                               # STA abs -- visible switch
    assert (prgskip[0xC153] | (prgskip[0xC154] << 8)) == 0xFFD2
    assert prgskip[0xC155] == 0xA9 and prgskip[0xC156] == 0x02   # LDA #$02 (latch argument)
    assert prgskip[0xC157] == 0x2C                               # BIT abs -- the carrier
    assert prgskip[0xC158] == 0xA9 and prgskip[0xC159] == 0x01   # ... == LDA #$01 offcut
    assert (prgskip[0xC158] | (prgskip[0xC159] << 8)) == 0x01A9  # ... == the BIT's operand
    assert prgskip[0xC15A] == 0xAA                               # TAX -- the shared tail
    assert prgskip[0xC15B] == 0x9D                               # STA abs,X
    assert (prgskip[0xC15C] | (prgskip[0xC15D] << 8)) == 0xFFD0
    assert prgskip[0xC15E] == 0x60
    # The visible and hidden banks MUST differ, or the retarget criteria prove nothing:
    # a repair that merged the two streams would land on the right answer by coincidence.
    assert prgskip[0xC156] != prgskip[0xC159]
    # Site B: carrier plus shared tail, with the LDA/LDA corroboration the STRONG tier
    # needs, and -- critically -- no JSR/JMP anywhere in the image naming $C173. If that
    # ever stops holding, site B silently becomes a second REFERENCED case and the STRONG
    # tier loses its only end-to-end coverage.
    assert prgskip[0xC170] == 0xA9 and prgskip[0xC171] == 0x02
    assert prgskip[0xC172] == 0x2C                               # BIT abs -- the carrier
    assert prgskip[0xC173] == 0xA9 and prgskip[0xC174] == 0x01   # ... == LDA #$01 offcut
    assert prgskip[0xC175] == 0xAA                               # TAX -- the shared tail
    assert prgskip[0xC176] == 0x9D
    assert (prgskip[0xC177] | (prgskip[0xC178] << 8)) == 0xFFD0
    assert prgskip[0xC179] == 0x60
    assert prgskip.count(bytes([0x20, 0x73, 0xC1])) == 0  # no JSR $C173 anywhere
    assert prgskip.count(bytes([0x4C, 0x73, 0xC1])) == 0  # no JMP $C173 anywhere
    # Site C ($C180): the WEAK decoy. A5 10 is a genuine LDA $10, not a planted skip.
    assert prgskip[0xC180] == 0x38                               # SEC (mnemonic != LDA)
    assert prgskip[0xC181] == 0x2C                               # BIT abs
    assert prgskip[0xC182] == 0xA5 and prgskip[0xC183] == 0x10   # ... == LDA $10 offcut
    assert (prgskip[0xC182] | (prgskip[0xC183] << 8)) == 0x10A5  # ... == the BIT's operand
    assert prgskip[0xC184] == 0x60                               # RTS -- the shared tail
    assert prgskip.count(bytes([0x20, 0x82, 0xC1])) == 0  # no JSR $C182 anywhere
    assert prgskip.count(bytes([0x4C, 0x82, 0xC1])) == 0  # no JMP $C182 anywhere
    # Bank table (identity, so the bus-conflict AND is a no-op) and vectors. $FFD2 doubles
    # as the visible entry's own store target, and holds 0x02 for the same reason.
    assert list(prgskip[0xFFD0:0xFFD4]) == [0x00, 0x01, 0x02, 0x03]
    _assert_vectors(prgskip, "nesskiptest", handler=0xC01F, reset=0xC000)

    _write_rom(outdir, "nesskiptest.nes", prgskip)

    prgmirror = make_prg_mirrortest()

    # Sanity-check the bank-mirror fixture (bead grm-mej.2 increment 2) before writing.
    assert len(prgmirror) == PRG_SIZE
    IDENT_OFFSET = 0x0200
    for bank in range(PRG_BANKS):
        assert prgmirror[bank * PRG_BANK_SIZE + IDENT_OFFSET] == bank
    assert prgmirror[2 * PRG_BANK_SIZE + 0x0005] == 0x60  # RTS at bank 2's $8005
    # RESET
    assert prgmirror[0xC000] == 0xA9 and prgmirror[0xC001] == 0x02        # LDA #$02
    assert prgmirror[0xC002] == 0x8D
    assert (prgmirror[0xC003] | (prgmirror[0xC004] << 8)) == 0xFFD2
    assert prgmirror[0xC005] == 0xAD                                      # LDA $8200
    assert (prgmirror[0xC006] | (prgmirror[0xC007] << 8)) == 0x8200
    assert prgmirror[0xC008] == 0x8D
    assert (prgmirror[0xC009] | (prgmirror[0xC00A] << 8)) == 0xFFD2
    assert prgmirror[0xC00B] == 0x20                                      # JSR $8005
    assert (prgmirror[0xC00C] | (prgmirror[0xC00D] << 8)) == 0x8005
    assert prgmirror[0xC00E] == 0xA9 and prgmirror[0xC00F] == 0x01        # LDA #$01
    assert prgmirror[0xC010] == 0x85 and prgmirror[0xC011] == 0x42        # STA $42
    assert prgmirror[0xC012] == 0x8D
    assert (prgmirror[0xC013] | (prgmirror[0xC014] << 8)) == 0xFFD1
    assert prgmirror[0xC015] == 0xA9 and prgmirror[0xC016] == 0x03        # LDA #$03
    assert prgmirror[0xC017] == 0x85 and prgmirror[0xC018] == 0x42        # STA $42
    assert prgmirror[0xC019] == 0x8D
    assert (prgmirror[0xC01A] | (prgmirror[0xC01B] << 8)) == 0xFFD3
    assert prgmirror[0xC01C] == 0xA5 and prgmirror[0xC01D] == 0x42        # LDA $42
    assert prgmirror[0xC01E] == 0x8D
    assert (prgmirror[0xC01F] | (prgmirror[0xC020] << 8)) == 0xFFD3
    assert prgmirror[0xC021] == 0xA9 and prgmirror[0xC022] == 0x01        # LDA #$01
    assert prgmirror[0xC023] == 0x85 and prgmirror[0xC024] == 0x42        # STA $42
    assert prgmirror[0xC025] == 0xA5 and prgmirror[0xC026] == 0x42        # LDA $42
    assert prgmirror[0xC027] == 0x8D
    assert (prgmirror[0xC028] | (prgmirror[0xC029] << 8)) == 0xFFD1
    assert prgmirror[0xC02A] == 0xAD                                      # LDA $8200
    assert (prgmirror[0xC02B] | (prgmirror[0xC02C] << 8)) == 0x8200
    assert prgmirror[0xC02D] == 0x85 and prgmirror[0xC02E] == 0x59        # STA $59
    assert prgmirror[0xC02F] == 0x8D
    assert (prgmirror[0xC030] | (prgmirror[0xC031] << 8)) == 0xFFD1
    assert prgmirror[0xC032] == 0xA5 and prgmirror[0xC033] == 0x30        # LDA $30
    assert prgmirror[0xC034] == 0x8D
    assert (prgmirror[0xC035] | (prgmirror[0xC036] << 8)) == 0xFFDA
    assert prgmirror[0xC037] == 0x20                                      # JSR $C100
    assert (prgmirror[0xC038] | (prgmirror[0xC039] << 8)) == 0xC100
    assert prgmirror[0xC03A] == 0x20                                      # JSR $C140
    assert (prgmirror[0xC03B] | (prgmirror[0xC03C] << 8)) == 0xC140
    assert prgmirror[0xC03D] == 0x4C                                      # JMP $C03D
    assert (prgmirror[0xC03E] | (prgmirror[0xC03F] << 8)) == 0xC03D
    assert prgmirror[0xC0F0] == 0x40                                      # RTI (moved)
    # FUN_C100 (the SS2d guard fixture)
    assert prgmirror[0xC100] == 0xA5 and prgmirror[0xC101] == 0x59        # LDA $59
    assert prgmirror[0xC102] == 0x8D
    assert (prgmirror[0xC103] | (prgmirror[0xC104] << 8)) == 0xFFDB
    assert prgmirror[0xC105] == 0xA5 and prgmirror[0xC106] == 0x31        # LDA $31
    assert prgmirror[0xC107] == 0x8D
    assert (prgmirror[0xC108] | (prgmirror[0xC109] << 8)) == 0xFFDC
    assert prgmirror[0xC10A] == 0xA9 and prgmirror[0xC10B] == 0x01        # LDA #$01
    assert prgmirror[0xC10C] == 0x8D
    assert (prgmirror[0xC10D] | (prgmirror[0xC10E] << 8)) == 0xFFD1
    # grm-mlp2: MirrorLeaf/WorkerM/CallerP -- the three-level chain that makes the
    # requirement-violation diagnostic observable (see make_prg_mirrortest for why).
    assert prgmirror[0xC120] == 0xA5 and prgmirror[0xC121] == 0x42        # LDA $42 (mirror)
    assert prgmirror[0xC122] == 0x8D
    assert (prgmirror[0xC123] | (prgmirror[0xC124] << 8)) == 0xFFDB
    assert prgmirror[0xC125] == 0x60                                      # MirrorLeaf RTS
    assert prgmirror[0xC130] == 0x20                                      # JSR $C120
    assert (prgmirror[0xC131] | (prgmirror[0xC132] << 8)) == 0xC120
    assert prgmirror[0xC133] == 0xA9 and prgmirror[0xC134] == 0x01        # LDA #$01
    assert prgmirror[0xC135] == 0x8D
    assert (prgmirror[0xC136] | (prgmirror[0xC137] << 8)) == 0xFFD1
    assert prgmirror[0xC138] == 0x60                                      # WorkerM RTS
    assert prgmirror[0xC140] == 0xA5 and prgmirror[0xC141] == 0x33        # LDA $33 (poison)
    assert prgmirror[0xC142] == 0x8D
    assert (prgmirror[0xC143] | (prgmirror[0xC144] << 8)) == 0xFFDA
    assert prgmirror[0xC145] == 0x20                                      # JSR $C130
    assert (prgmirror[0xC146] | (prgmirror[0xC147] << 8)) == 0xC130
    assert prgmirror[0xC148] == 0x60                                      # CallerP RTS
    assert prgmirror[0xC10F] == 0x60                                      # RTS
    # Latch target table.
    assert prgmirror[0xFFD1] == 0x01
    assert prgmirror[0xFFD2] == 0x02
    assert prgmirror[0xFFD3] == 0x03
    assert prgmirror[0xFFDA] == 0xFF
    assert prgmirror[0xFFDB] == 0xFF
    assert prgmirror[0xFFDC] == 0xFF
    # Vectors.
    _assert_vectors(prgmirror, "nesmirrortest", handler=0xC0F0, reset=0xC000)

    _write_rom(outdir, "nesmirrortest.nes", prgmirror)

    prgnmi = make_prg_nmi()

    # Sanity-check the interrupt-entry fixture (bead grm-913) before writing.
    assert len(prgnmi) == PRG_SIZE
    for bank in range(PRG_BANKS - 1):  # bank 3's marker is stomped by RESET, as in make_prg()
        assert prgnmi[bank * PRG_BANK_SIZE] == bank
    # RESET
    assert prgnmi[0xC000] == 0xA9 and prgnmi[0xC001] == 0x02          # LDA #$02
    assert prgnmi[0xC002] == 0x85 and prgnmi[0xC003] == 0x42          # STA $42
    assert prgnmi[0xC004] == 0x8D
    assert (prgnmi[0xC005] | (prgnmi[0xC006] << 8)) == 0xFFD2
    assert prgnmi[0xC007] == 0xA9 and prgnmi[0xC008] == 0x01          # LDA #$01
    assert prgnmi[0xC009] == 0x85 and prgnmi[0xC00A] == 0x42          # STA $42
    assert prgnmi[0xC00B] == 0x8D
    assert (prgnmi[0xC00C] | (prgnmi[0xC00D] << 8)) == 0xFFD1
    assert prgnmi[0xC00E] == 0xA5 and prgnmi[0xC00F] == 0x42          # LDA $42 (control)
    assert prgnmi[0xC010] == 0x8D
    assert (prgnmi[0xC011] | (prgnmi[0xC012] << 8)) == 0xFFD1
    assert prgnmi[0xC013] == 0x4C                                     # JMP self loop
    assert (prgnmi[0xC014] | (prgnmi[0xC015] << 8)) == 0xC013
    # NMI/IRQ handler -- the interrupt-exit bank restore
    assert prgnmi[0xC020] == 0xA5 and prgnmi[0xC021] == 0x42          # LDA $42
    assert prgnmi[0xC022] == 0x8D
    assert (prgnmi[0xC023] | (prgnmi[0xC024] << 8)) == 0xFFDF
    assert prgnmi[0xC025] == 0x40                                     # RTI
    # Latch targets: identity bytes for the resolvable sites, 0xFF for the handler's, so
    # the bus-conflict AND cannot launder an unresolved store into a value.
    assert prgnmi[0xFFD1] == 0x01 and prgnmi[0xFFD2] == 0x02
    assert prgnmi[0xFFDF] == 0xFF
    # The handler is NOT a bare RTI here -- it starts with LDA $42 (A5), which is the whole
    # point of the fixture, so the vector self-check is told what to expect.
    _assert_vectors(prgnmi, "nesnmitest", handler=0xC020, reset=0xC000,
                    opcode=0xA5, opcode_name="LDA zp")

    _write_rom(outdir, "nesnmitest.nes", prgnmi)

    prgfork = make_prg_fork()

    # Sanity-check the path-forking fixture (bead grm-wul) before writing.
    assert len(prgfork) == PRG_SIZE
    for bank in range(PRG_BANKS - 1):  # bank 3's marker is stomped by RESET, as in make_prg()
        assert prgfork[bank * PRG_BANK_SIZE] == bank
    for bank in (1, 2):
        assert prgfork[bank * PRG_BANK_SIZE + 0x0010] == 0x60          # RTS at $8010
        assert prgfork[bank * PRG_BANK_SIZE + 0x0020] == (0xA0 | bank)  # marker at $8020
    assert prgfork[0xC000] == 0xA2 and prgfork[0xC001] == 0x01        # LDX #$01
    assert prgfork[0xC002] == 0xA5 and prgfork[0xC003] == 0x10        # LDA $10 (sets Z last)
    assert prgfork[0xC004] == 0xF0 and prgfork[0xC005] == 0x02        # BEQ +2 -> $C008
    assert 0xC006 + prgfork[0xC005] == 0xC008
    assert prgfork[0xC006] == 0xA2 and prgfork[0xC007] == 0x02        # LDX #$02
    assert prgfork[0xC008] == 0x8E                                    # STX abs
    assert (prgfork[0xC009] | (prgfork[0xC00A] << 8)) == 0xFFDF
    assert prgfork[0xC00B] == 0x20                                    # JSR
    assert (prgfork[0xC00C] | (prgfork[0xC00D] << 8)) == 0x8010
    assert prgfork[0xC00E] == 0xAD                                    # LDA abs
    assert (prgfork[0xC00F] | (prgfork[0xC010] << 8)) == 0x8020
    assert prgfork[0xC011] == 0x4C                                    # JMP self loop
    assert (prgfork[0xC012] | (prgfork[0xC013] << 8)) == 0xC011
    assert prgfork[0xFFDF] == 0xFF
    _assert_vectors(prgfork, "nesforktest", handler=0xC020, reset=0xC000)

    _write_rom(outdir, "nesforktest.nes", prgfork)

    prgforkhome = make_prg_forkhome()

    # Sanity-check the survival-rule fixture (bead grm-bfb) before writing.
    assert len(prgforkhome) == PRG_SIZE
    for bank in range(PRG_BANKS - 1):  # bank 3's marker is stomped by RESET, as in make_prg()
        assert prgforkhome[bank * PRG_BANK_SIZE] == bank
    for bank in (0, 2):
        assert prgforkhome[bank * PRG_BANK_SIZE + 0x0010] == 0x60          # RTS at $8010
        assert prgforkhome[bank * PRG_BANK_SIZE + 0x0020] == (0xA0 | bank)  # marker at $8020
    assert prgforkhome[0xC000] == 0xA2 and prgforkhome[0xC001] == 0x00    # LDX #$00 (arm A: HOME)
    assert prgforkhome[0xC002] == 0xA5 and prgforkhome[0xC003] == 0x10    # LDA $10 (sets Z last)
    assert prgforkhome[0xC004] == 0xF0 and prgforkhome[0xC005] == 0x02    # BEQ +2 -> $C008
    assert 0xC006 + prgforkhome[0xC005] == 0xC008
    assert prgforkhome[0xC006] == 0xA2 and prgforkhome[0xC007] == 0x02    # LDX #$02
    assert prgforkhome[0xC008] == 0x8E                                    # STX abs
    assert (prgforkhome[0xC009] | (prgforkhome[0xC00A] << 8)) == 0xFFDF
    assert prgforkhome[0xC00B] == 0x20                                    # JSR
    assert (prgforkhome[0xC00C] | (prgforkhome[0xC00D] << 8)) == 0x8010
    assert prgforkhome[0xC00E] == 0xAD                                    # LDA abs
    assert (prgforkhome[0xC00F] | (prgforkhome[0xC010] << 8)) == 0x8020
    assert prgforkhome[0xC011] == 0x4C                                    # JMP self loop
    assert (prgforkhome[0xC012] | (prgforkhome[0xC013] << 8)) == 0xC011
    assert prgforkhome[0xFFDF] == 0xFF
    _assert_vectors(prgforkhome, "nesforkhometest", handler=0xC020, reset=0xC000)

    _write_rom(outdir, "nesforkhometest.nes", prgforkhome)

    prgintra = make_prg_intrawin()

    # Sanity-check the intra-window fixture (bead grm-fj4m) before writing.
    assert len(prgintra) == PRG_SIZE
    assert prgintra[0x0000:0x0005] == bytes([0xA2, 0x02, 0x8E, 0xDF, 0xFF])   # LDX #2 / STX $FFDF
    assert prgintra[0x0005:0x0008] == bytes([0x20, 0x10, 0x80])               # JSR $8010
    assert prgintra[0x0010:0x0016] == bytes([0xA2, 0x01, 0x8E, 0xDF, 0xFF, 0x60])  # base: helper
    assert prgintra[2 * PRG_BANK_SIZE + 0x0010] == 0x60                       # B2 copy: RTS
    assert prgintra[2 * PRG_BANK_SIZE:2 * PRG_BANK_SIZE + 0x0E] == prgintra[0:0x0E]  # B2 dup
    assert prgintra[0xC000:0xC003] == bytes([0x4C, 0x00, 0x80])               # JMP $8000
    _assert_vectors(prgintra, "nesintrawintest", handler=0xC020, reset=0xC000)

    _write_rom(outdir, "nesintrawintest.nes", prgintra)

    prgfb = make_prg_forkbudget()

    # Sanity-check the budget-exhausted sibling (bead grm-wul) before writing: every branch
    # lands on its arm's LDX, every arm reaches the merge, and the merge is the STX.
    assert len(prgfb) == PRG_SIZE
    for bank in range(PRG_BANKS - 1):
        assert prgfb[bank * PRG_BANK_SIZE] == bank
    assert prgfb[0xC000] == 0xA5 and prgfb[0xC001] == 0x10            # LDA $10
    for beq_at, arm_at, value in ((0xC002, 0xC015, 1), (0xC006, 0xC01A, 2),
                                  (0xC00A, 0xC01F, 3), (0xC00E, 0xC024, 4)):
        assert prgfb[beq_at] == 0xF0, hex(beq_at)                     # BEQ
        assert beq_at + 2 + prgfb[beq_at + 1] == arm_at, hex(beq_at)  # ...to its arm
        assert prgfb[arm_at] == 0xA2 and prgfb[arm_at + 1] == value   # LDX #value
    for cmp_at, value in ((0xC004, 1), (0xC008, 2), (0xC00C, 3)):
        assert prgfb[cmp_at] == 0xC9 and prgfb[cmp_at + 1] == value   # CMP #value
    assert prgfb[0xC010] == 0xA2 and prgfb[0xC011] == 0x05            # LDX #$05 (arm 5)
    for jmp_at in (0xC012, 0xC017, 0xC01C, 0xC021):
        assert prgfb[jmp_at] == 0x4C, hex(jmp_at)                     # JMP
        assert (prgfb[jmp_at + 1] | (prgfb[jmp_at + 2] << 8)) == 0xC026, hex(jmp_at)
    assert prgfb[0xC026] == 0x8E                                      # STX abs (the merge)
    assert (prgfb[0xC027] | (prgfb[0xC028] << 8)) == 0xFFDF
    assert prgfb[0xC029] == 0x20                                      # JSR
    assert (prgfb[0xC02A] | (prgfb[0xC02B] << 8)) == 0x8010
    assert prgfb[0xC02C] == 0x4C                                      # JMP self loop
    assert (prgfb[0xC02D] | (prgfb[0xC02E] << 8)) == 0xC02C
    assert prgfb[0xFFDF] == 0xFF
    _assert_vectors(prgfb, "nesforkbudgettest", handler=0xC030, reset=0xC000)

    _write_rom(outdir, "nesforkbudgettest.nes", prgfb)

    prgm = make_prg_mode()

    # Sanity-check the mode-dependent-layout fixture before writing (bead grm-aqf).
    assert len(prgm) == PRG_SIZE
    assert prgm[0 * PRG_BANK_SIZE] == 0x00  # bank 0 marker
    assert prgm[1 * PRG_BANK_SIZE] == 0x60  # bank 1's RTS replaced its marker (W8000_M0_B1::8000)
    assert prgm[2 * PRG_BANK_SIZE] == 0x02  # bank 2 marker
    assert prgm[2 * PRG_BANK_SIZE + 0x30] == 0x60  # RTS at WC000_M1_B2::C030
    # RESET phase (home mode).
    assert prgm[0xC000] == 0xA9  # LDA opcode at RESET ($C000)
    assert prgm[0xC002] == 0x8D  # STA opcode at $C002
    assert (prgm[0xC003] | (prgm[0xC004] << 8)) == 0x5000  # bank latch
    assert prgm[0xC005] == 0x20  # JSR opcode at $C005
    assert (prgm[0xC006] | (prgm[0xC007] << 8)) == 0x8000
    assert prgm[0xC008] == 0xA9  # LDA opcode at $C008
    assert prgm[0xC00A] == 0x8D  # STA opcode at $C00A
    assert (prgm[0xC00B] | (prgm[0xC00C] << 8)) == 0x6000  # mode latch
    assert prgm[0xC00D] == 0x4C  # JMP opcode at $C00D
    assert (prgm[0xC00E] | (prgm[0xC00F] << 8)) == 0x8040
    assert prgm[0xC010] == 0x40  # RTI (NMI/IRQ handler)
    # Mode-1 phase at PRG 0xC040 (executes as W8000_M1::8040).
    assert prgm[0xC040] == 0xA9  # LDA opcode at $8040
    assert prgm[0xC042] == 0x8D  # STA opcode at $8042
    assert (prgm[0xC043] | (prgm[0xC044] << 8)) == 0x5000  # bank latch inside overlay
    assert prgm[0xC045] == 0x20  # JSR opcode at $8045
    assert (prgm[0xC046] | (prgm[0xC047] << 8)) == 0xC030
    assert prgm[0xC048] == 0x4C  # JMP opcode at $8048
    assert (prgm[0xC049] | (prgm[0xC04A] << 8)) == 0x8048  # self idle
    # Vectors.
    _assert_vectors(prgm, "nesmodetest", handler=0xC010, reset=0xC000)

    _write_rom(outdir, "nesmodetest.nes", prgm, mapper=MAPPER_MODETEST)

    prgm3 = make_prg_mmc3()

    # Sanity-check the MMC3 select-data fixture before writing (bead grm-6a7.1).
    assert len(prgm3) == MMC3_PRG_SIZE
    for bank in range(MMC3_BANKS):
        if bank in (2, 3, 7):
            continue  # markers overwritten by routine RTS / RESET code below
        assert prgm3[bank * MMC3_BANK_SIZE] == bank
    assert prgm3[2 * MMC3_BANK_SIZE] == 0x60  # RTS: W8000_M0_B2::8000 / WC000_M1_B2::C000
    assert prgm3[3 * MMC3_BANK_SIZE] == 0x60  # RTS: WA000_B3::A000
    assert prgm3[0xE000] == 0xA9  # LDA opcode at RESET ($E000)
    assert prgm3[0xE002] == 0x8D and prgm3[0xE003] == 0x00 and prgm3[0xE004] == 0x80
    assert prgm3[0xE005] == 0xA9
    assert prgm3[0xE007] == 0x8D and prgm3[0xE008] == 0x01 and prgm3[0xE009] == 0x80
    assert prgm3[0xE00A] == 0x20  # JSR opcode at E00A
    assert (prgm3[0xE00B] | (prgm3[0xE00C] << 8)) == 0x8000
    assert prgm3[0xE00D] == 0xA9
    assert prgm3[0xE00F] == 0x8D and prgm3[0xE010] == 0x00 and prgm3[0xE011] == 0x80
    assert prgm3[0xE012] == 0xA9 and prgm3[0xE013] == 0xAA
    assert prgm3[0xE014] == 0x8D and prgm3[0xE015] == 0x01 and prgm3[0xE016] == 0x80
    assert prgm3[0xE017] == 0x20  # JSR opcode at E017
    assert (prgm3[0xE018] | (prgm3[0xE019] << 8)) == 0x8000
    assert prgm3[0xE01A] == 0xA9 and prgm3[0xE01B] == 0x07
    assert prgm3[0xE01C] == 0x8D and prgm3[0xE01D] == 0x00 and prgm3[0xE01E] == 0x80
    assert prgm3[0xE01F] == 0xA9 and prgm3[0xE020] == 0x03
    assert prgm3[0xE021] == 0x8D and prgm3[0xE022] == 0x01 and prgm3[0xE023] == 0x80
    assert prgm3[0xE024] == 0x20  # JSR opcode at E024
    assert (prgm3[0xE025] | (prgm3[0xE026] << 8)) == 0xA000
    assert prgm3[0xE027] == 0xA9 and prgm3[0xE028] == 0x46
    assert prgm3[0xE029] == 0x8D and prgm3[0xE02A] == 0x00 and prgm3[0xE02B] == 0x80
    assert prgm3[0xE02C] == 0x20  # JSR opcode at E02C
    assert (prgm3[0xE02D] | (prgm3[0xE02E] << 8)) == 0xC000
    assert prgm3[0xE02F] == 0x4C  # JMP opcode at E02F (self loop)
    assert (prgm3[0xE030] | (prgm3[0xE031] << 8)) == 0xE02F
    assert prgm3[0xE032] == 0x40  # RTI (NMI/IRQ handler)
    _assert_vectors(prgm3, "nesmmc3test", handler=0xE032, reset=0xE000)

    _write_rom(outdir, "nesmmc3test.nes", prgm3, mapper=MAPPER_MMC3)

    prgm3b = make_prg_mmc3_2()

    # Sanity-check the requires-on-entry fixture before writing (bead grm-6a7.2, extended
    # by grm-snu with CallerC/CallerD, and by grm-67g with the H2/CallerE/CallerF and
    # H3/CallerG inbound-argument-cell trio).
    assert len(prgm3b) == MMC3_PRG_SIZE
    assert prgm3b[0xE000] == 0x20 and (prgm3b[0xE001] | (prgm3b[0xE002] << 8)) == 0xE100
    assert prgm3b[0xE003] == 0x20 and (prgm3b[0xE004] | (prgm3b[0xE005] << 8)) == 0xE120
    assert prgm3b[0xE006] == 0x20 and (prgm3b[0xE007] | (prgm3b[0xE008] << 8)) == 0xE160
    assert prgm3b[0xE009] == 0x20 and (prgm3b[0xE00A] | (prgm3b[0xE00B] << 8)) == 0xE180
    assert prgm3b[0xE100] == 0xA9 and prgm3b[0xE101] == 0x06  # CallerA: LDA #$06
    assert prgm3b[0xE102] == 0x8D and (prgm3b[0xE103] | (prgm3b[0xE104] << 8)) == 0x8000
    assert prgm3b[0xE107] == 0x20 and (prgm3b[0xE108] | (prgm3b[0xE109] << 8)) == 0xE140
    assert prgm3b[0xE10A] == 0x60  # CallerA RTS
    assert prgm3b[0xE120] == 0xAD and (prgm3b[0xE121] | (prgm3b[0xE122] << 8)) == 0xE200
    assert prgm3b[0xE123] == 0x8D and (prgm3b[0xE124] | (prgm3b[0xE125] << 8)) == 0x8000
    assert prgm3b[0xE128] == 0x20 and (prgm3b[0xE129] | (prgm3b[0xE12A] << 8)) == 0xE140
    assert prgm3b[0xE12B] == 0x60  # CallerB RTS
    assert prgm3b[0xE160] == 0xA9 and prgm3b[0xE161] == 0x00  # CallerC: LDA #$00
    assert prgm3b[0xE162] == 0x8D and (prgm3b[0xE163] | (prgm3b[0xE164] << 8)) == 0x8000
    assert prgm3b[0xE167] == 0x20 and (prgm3b[0xE168] | (prgm3b[0xE169] << 8)) == 0xE140
    assert prgm3b[0xE16A] == 0x60  # CallerC RTS
    assert prgm3b[0xE180] == 0xA9 and prgm3b[0xE181] == 0x07  # CallerD: LDA #$07
    assert prgm3b[0xE182] == 0x8D and (prgm3b[0xE183] | (prgm3b[0xE184] << 8)) == 0x8000
    assert prgm3b[0xE187] == 0x20 and (prgm3b[0xE188] | (prgm3b[0xE189] << 8)) == 0xE140
    assert prgm3b[0xE18A] == 0x60  # CallerD RTS
    assert prgm3b[0xE140] == 0x8D and (prgm3b[0xE141] | (prgm3b[0xE142] << 8)) == 0x8001
    assert prgm3b[0xE143] == 0x60  # H RTS

    # grm-67g: inbound-argument-cell trio dispatch (moved the idle loop/RTI to make room).
    assert prgm3b[0xE00C] == 0x20 and (prgm3b[0xE00D] | (prgm3b[0xE00E] << 8)) == 0xE220
    assert prgm3b[0xE00F] == 0x20 and (prgm3b[0xE010] | (prgm3b[0xE011] << 8)) == 0xE240
    assert prgm3b[0xE012] == 0x20 and (prgm3b[0xE013] | (prgm3b[0xE014] << 8)) == 0xE280
    # grm-vgod/grm-qd0u: CallerH/CallerJ/CallerK dispatch (idle loop/RTI moved down again).
    assert prgm3b[0xE015] == 0x20 and (prgm3b[0xE016] | (prgm3b[0xE017] << 8)) == 0xE2C0
    assert prgm3b[0xE018] == 0x20 and (prgm3b[0xE019] | (prgm3b[0xE01A] << 8)) == 0xE320
    assert prgm3b[0xE01B] == 0x20 and (prgm3b[0xE01C] | (prgm3b[0xE01D] << 8)) == 0xE360
    assert prgm3b[0xE01E] == 0x4C and (prgm3b[0xE01F] | (prgm3b[0xE020] << 8)) == 0xE01E
    assert prgm3b[0xE021] == 0x40  # RTI (NMI/IRQ handler)

    # H2 ($E210): the smb3 FUN_ffc2 shape -- constant select write, data from $0720.
    assert prgm3b[0xE210] == 0xA9 and prgm3b[0xE211] == 0x47  # LDA #$47
    assert prgm3b[0xE212] == 0x8D and (prgm3b[0xE213] | (prgm3b[0xE214] << 8)) == 0x0721
    assert prgm3b[0xE215] == 0x8D and (prgm3b[0xE216] | (prgm3b[0xE217] << 8)) == 0x8000
    assert prgm3b[0xE218] == 0xAD and (prgm3b[0xE219] | (prgm3b[0xE21A] << 8)) == 0x0720
    assert prgm3b[0xE21B] == 0x8D and (prgm3b[0xE21C] | (prgm3b[0xE21D] << 8)) == 0x8001
    assert prgm3b[0xE21E] == 0x60  # H2 RTS

    # CallerE ($E220): positive case -- establishes select itself, stores the real bank
    # ($1B/27) immediately before the call, then loads a DECOY ($3F/63) into A right
    # before the JSR so a recovered r7=3 would expose register-sourcing. Both are in range
    # (8 PRG banks); an out-of-range bank is suppressed with a value-recovery warning.
    assert prgm3b[0xE220] == 0xA9 and prgm3b[0xE221] == 0x47  # LDA #$47
    assert prgm3b[0xE222] == 0x8D and (prgm3b[0xE223] | (prgm3b[0xE224] << 8)) == 0x8000
    assert prgm3b[0xE225] == 0xA9 and prgm3b[0xE226] == 0x05  # LDA #$05
    assert prgm3b[0xE227] == 0x8D and (prgm3b[0xE228] | (prgm3b[0xE229] << 8)) == 0x0720
    assert prgm3b[0xE22A] == 0xA9 and prgm3b[0xE22B] == 0x03  # LDA #$03 (decoy)
    assert prgm3b[0xE22C] == 0x20 and (prgm3b[0xE22D] | (prgm3b[0xE22E] << 8)) == 0xE210
    assert prgm3b[0xE22F] == 0x60  # CallerE RTS

    assert prgm3b[0xE230] == 0x60  # Harmless RTS

    # CallerF ($E240): intervening-call control -- establishes select itself, otherwise
    # identical to CallerE but with a JSR to Harmless breaking the forward scan.
    assert prgm3b[0xE240] == 0xA9 and prgm3b[0xE241] == 0x47  # LDA #$47
    assert prgm3b[0xE242] == 0x8D and (prgm3b[0xE243] | (prgm3b[0xE244] << 8)) == 0x8000
    assert prgm3b[0xE245] == 0xA9 and prgm3b[0xE246] == 0x05  # LDA #$05
    assert prgm3b[0xE247] == 0x8D and (prgm3b[0xE248] | (prgm3b[0xE249] << 8)) == 0x0720
    assert prgm3b[0xE24A] == 0x20 and (prgm3b[0xE24B] | (prgm3b[0xE24C] << 8)) == 0xE230
    assert prgm3b[0xE24D] == 0x20 and (prgm3b[0xE24E] | (prgm3b[0xE24F] << 8)) == 0xE210
    assert prgm3b[0xE250] == 0x60  # CallerF RTS

    # H3 ($E260) -- moved from $E250: self-written-cell control -- decoy write lands on
    # $0720 itself.
    assert prgm3b[0xE260] == 0xA9 and prgm3b[0xE261] == 0x47  # LDA #$47
    assert prgm3b[0xE262] == 0x8D and (prgm3b[0xE263] | (prgm3b[0xE264] << 8)) == 0x0720
    assert prgm3b[0xE265] == 0x8D and (prgm3b[0xE266] | (prgm3b[0xE267] << 8)) == 0x8000
    assert prgm3b[0xE268] == 0xAD and (prgm3b[0xE269] | (prgm3b[0xE26A] << 8)) == 0x0720
    assert prgm3b[0xE26B] == 0x8D and (prgm3b[0xE26C] | (prgm3b[0xE26D] << 8)) == 0x8001
    assert prgm3b[0xE26E] == 0x60  # H3 RTS

    # CallerG ($E280) -- moved from $E260: establishes select itself, then mirrors
    # CallerE's store shape exactly against H3 instead of H2.
    assert prgm3b[0xE280] == 0xA9 and prgm3b[0xE281] == 0x47  # LDA #$47
    assert prgm3b[0xE282] == 0x8D and (prgm3b[0xE283] | (prgm3b[0xE284] << 8)) == 0x8000
    assert prgm3b[0xE285] == 0xA9 and prgm3b[0xE286] == 0x05  # LDA #$05
    assert prgm3b[0xE287] == 0x8D and (prgm3b[0xE288] | (prgm3b[0xE289] << 8)) == 0x0720
    assert prgm3b[0xE28A] == 0x20 and (prgm3b[0xE28B] | (prgm3b[0xE28C] << 8)) == 0xE260
    assert prgm3b[0xE28D] == 0x60  # CallerG RTS

    # H4 ($E2A0) -- grm-vgod: r6 from an opaque load (unrecoverable), then r7 from a plain
    # immediate. The trailing IMMEDIATE is load-bearing, not decoration: it keeps CallerH's
    # JSR out of the "helper argument could not be recovered" path, without which the
    # alreadyWarned mask would hide the very violation G11 guards against.
    assert prgm3b[0xE2A0] == 0xA9 and prgm3b[0xE2A1] == 0x06  # LDA #$06 (select R6)
    assert prgm3b[0xE2A2] == 0x8D and (prgm3b[0xE2A3] | (prgm3b[0xE2A4] << 8)) == 0x8000
    assert prgm3b[0xE2A5] == 0xAD and (prgm3b[0xE2A6] | (prgm3b[0xE2A7] << 8)) == 0xE200
    assert prgm3b[0xE2A8] == 0x8D and (prgm3b[0xE2A9] | (prgm3b[0xE2AA] << 8)) == 0x8001
    assert prgm3b[0xE2AB] == 0xA9 and prgm3b[0xE2AC] == 0x07  # LDA #$07 (select R7)
    assert prgm3b[0xE2AD] == 0x8D and (prgm3b[0xE2AE] | (prgm3b[0xE2AF] << 8)) == 0x8000
    assert prgm3b[0xE2B0] == 0xA9 and prgm3b[0xE2B1] == 0x02  # LDA #$02 (plain immediate)
    assert prgm3b[0xE2B2] == 0x8D and (prgm3b[0xE2B3] | (prgm3b[0xE2B4] << 8)) == 0x8001
    assert prgm3b[0xE2B5] == 0x60  # H4 RTS

    # Worker ($E2D0) -- grm-vgod: reaches H4 by a call, plus a second call so it is not a
    # call-edge pass-through wrapper. Both are load-bearing; see the generator comment.
    assert prgm3b[0xE2D0] == 0x20 and (prgm3b[0xE2D1] | (prgm3b[0xE2D2] << 8)) == 0xE2A0
    assert prgm3b[0xE2D3] == 0x20 and (prgm3b[0xE2D4] | (prgm3b[0xE2D5] << 8)) == 0xE230
    assert prgm3b[0xE2D6] == 0x60  # Worker RTS

    # CallerH ($E2C0) -- grm-vgod: calls Worker with r6 unknown on entry (CallerB poisoned
    # it and nothing since re-established it), which is what makes the pre-fix violation's
    # `missing` mask non-empty.
    assert prgm3b[0xE2C0] == 0xA9 and prgm3b[0xE2C1] == 0x06  # LDA #$06 (select R6)
    assert prgm3b[0xE2C2] == 0x8D and (prgm3b[0xE2C3] | (prgm3b[0xE2C4] << 8)) == 0x8000
    assert prgm3b[0xE2C5] == 0xAD and (prgm3b[0xE2C6] | (prgm3b[0xE2C7] << 8)) == 0xE200
    assert prgm3b[0xE2C8] == 0x8D and (prgm3b[0xE2C9] | (prgm3b[0xE2CA] << 8)) == 0x8001
    assert prgm3b[0xE2CB] == 0x20 and (prgm3b[0xE2CC] | (prgm3b[0xE2CD] << 8)) == 0xE2D0
    assert prgm3b[0xE2CE] == 0x60  # CallerH RTS

    # H5/CallerJ ($E300/$E320) -- grm-qd0u positive: helper's own constant select, caller
    # establishes none. H6/CallerK ($E340/$E360) -- the decline control: two paths carry
    # DIFFERENT select constants into one select write, so no single select governs.
    assert prgm3b[0xE300] == 0xA9 and prgm3b[0xE301] == 0x06  # LDA #$06 (H5's own select)
    assert prgm3b[0xE302] == 0x8D and (prgm3b[0xE303] | (prgm3b[0xE304] << 8)) == 0x8000
    assert prgm3b[0xE305] == 0xA9 and prgm3b[0xE306] == 0x03  # LDA #$03 (data)
    assert prgm3b[0xE307] == 0x8D and (prgm3b[0xE308] | (prgm3b[0xE309] << 8)) == 0x8001
    assert prgm3b[0xE30A] == 0x60  # H5 RTS
    assert prgm3b[0xE320] == 0x20 and (prgm3b[0xE321] | (prgm3b[0xE322] << 8)) == 0xE300
    assert prgm3b[0xE323] == 0x60  # CallerJ RTS

    assert prgm3b[0xE344] == 0xA9 and prgm3b[0xE345] == 0x06  # one path: LDA #$06
    assert prgm3b[0xE348] == 0xA9 and prgm3b[0xE349] == 0x07  # other path: LDA #$07
    assert prgm3b[0xE34A] == 0x8D and (prgm3b[0xE34B] | (prgm3b[0xE34C] << 8)) == 0x8000
    assert prgm3b[0xE34D] == 0xA9 and prgm3b[0xE34E] == 0x05  # LDA #$05 (data, in range)
    assert prgm3b[0xE34F] == 0x8D and (prgm3b[0xE350] | (prgm3b[0xE351] << 8)) == 0x8001
    assert prgm3b[0xE352] == 0x60  # H6 RTS
    assert prgm3b[0xE360] == 0x20 and (prgm3b[0xE361] | (prgm3b[0xE362] << 8)) == 0xE340
    assert prgm3b[0xE363] == 0x60  # CallerK RTS

    _assert_vectors(prgm3b, "nesmmc3test2", handler=0xE021, reset=0xE000)

    _write_rom(outdir, "nesmmc3test2.nes", prgm3b, mapper=MAPPER_MMC3)

    # grm-gipk.45: bank-qualified record dispatch through a bank-switch helper.
    prgbr = make_prg_bankrec()
    assert len(prgbr) == MMC3_PRG_SIZE
    assert prgbr[0xE040] == 0xA5 and prgbr[0xE041] == 0xF2 and prgbr[0xE042] == 0xAA
    assert prgbr[0xE052] == 0x20 and prgbr[0xE055] == 0x6C  # JSR Helper; JMP (P)
    assert prgbr[0xE200] == 0xA4 and prgbr[0xE201] == 0x08  # Helper: LDY $08
    assert prgbr[0xE300:0xE303] == bytes([0x00, 0x00, 0x81])  # record 0
    assert prgbr[0xE300 + 15] == 0x48  # the walk-ending record's bank byte
    _assert_vectors(prgbr, "nesbankrecdisptest", handler=0xE00E + 3, reset=0xE000)
    _write_rom(outdir, "nesbankrecdisptest.nes", prgbr, mapper=MAPPER_MMC3)

    for fname, steps in (("nesmmc3modetest", MMC3_MODE_STEPS),
                         ("nesmmc3splittest", MMC3_SPLIT_STEPS)):
        prgmm, handler = make_prg_mmc3_mode(steps)
        # Byte-level self-check (grm-70ih): re-derive every instruction from `steps`.
        assert len(prgmm) == MMC3_PRG_SIZE
        pc = 0xE000
        for select, data, target in steps:
            assert prgmm[pc] == 0xA9 and prgmm[pc + 1] == select
            assert prgmm[pc + 2] == 0x8D
            assert (prgmm[pc + 3] | (prgmm[pc + 4] << 8)) == 0x8000
            pc += 5
            if data is not None:
                assert prgmm[pc] == 0xA9 and prgmm[pc + 1] == data
                assert prgmm[pc + 2] == 0x8D
                assert (prgmm[pc + 3] | (prgmm[pc + 4] << 8)) == 0x8001
                assert (select & 7 not in (6, 7)) or prgmm[data * MMC3_BANK_SIZE] == 0x60
                pc += 5
            if target is not None:
                assert prgmm[pc] == 0x20
                assert (prgmm[pc + 1] | (prgmm[pc + 2] << 8)) == target
                pc += 3
        assert prgmm[pc] == 0x4C and (prgmm[pc + 1] | (prgmm[pc + 2] << 8)) == pc
        assert handler == pc + 3 and prgmm[handler] == 0x40
        votes = [(sel >> 6) & 1 for sel, _, _ in steps]
        assert len(votes) >= 4  # NesRomLoader.MIN_MODE_EVIDENCE_SITES
        assert (set(votes) == {1}) == (fname == "nesmmc3modetest")
        assert (len(set(votes)) == 2) == (fname == "nesmmc3splittest")
        _assert_vectors(prgmm, fname, handler=handler, reset=0xE000)
        _write_rom(outdir, fname + ".nes", prgmm, mapper=MAPPER_MMC3)

    prgs, labels = make_prg_serial()

    # Sanity-check the serial-shift fixture before writing (bead grm-hsv.1).
    assert len(prgs) == SERIAL_PRG_SIZE
    assert prgs[3 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_M3_B3::8000 (F-loop)
    assert prgs[5 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_M3_B5::8000
    assert prgs[6 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_M3_B6::8000
    bank7_file_base = 7 * PRG_BANK_SIZE
    assert prgs[bank7_file_base + 0x0200] == 0x11 and prgs[bank7_file_base + 0x0201] == 0x22
    vec = bank7_file_base + 0x3FFA  # CPU $FFFA -> file offset (bank 7 base + $3FFA)
    assert (prgs[vec + 2] | (prgs[vec + 3] << 8)) == labels['reset']  # RESET @ $FFFC
    assert (prgs[vec + 0] | (prgs[vec + 1] << 8)) == labels['rti']    # NMI @ $FFFA
    assert (prgs[vec + 4] | (prgs[vec + 5] << 8)) == labels['rti']    # IRQ @ $FFFE
    # A1 repeated-value scenarios: each is straight-line `LDA #v` then N x `STA $E000`
    # (8D 00 E0); the criteria address them by label, so pin the bytes here.
    def _serial_byte(cpu):
        return prgs[bank7_file_base + (cpu - 0xC000)]
    for key in ('f_rep0_write1', 'f_rep0_commit', 'f_rep1_write1', 'f_rep1_commit',
                'f_repjoin_s1', 'f_repjoin_s3', 'f_repjoin_s5', 'f_rep4_s1', 'f_rep4_s4'):
        a = labels[key]
        assert (_serial_byte(a), _serial_byte(a + 1), _serial_byte(a + 2)) == (0x8D, 0x00, 0xE0), key
    for key, v in (('f_rep0_write1', 0x00), ('f_rep1_write1', 0x01)):
        assert _serial_byte(labels[key] - 2) == 0xA9 and _serial_byte(labels[key] - 1) == v, key
    assert labels['f_rep0_commit'] == labels['f_rep0_write1'] + 12
    assert labels['f_rep1_commit'] == labels['f_rep1_write1'] + 12
    assert labels['f_repjoin_s5'] == labels['f_repjoin_s3'] + 6
    assert labels['f_rep4_s4'] == labels['f_rep4_s1'] + 9
    # LDA #0 / BEQ +6 (over stores 1-2, landing on store 3) directly before the join scenario
    assert [_serial_byte(labels['f_repjoin_s1'] - 4 + i) for i in range(4)] == [0xA9, 0x00, 0xF0, 0x06]
    assert labels['f_repjoin_s3'] == labels['f_repjoin_s1'] + 6
    # grm-hsv.6 counted loops with a filler between the counter init and the head
    #   LDA #2 / LDX #5 / INC $0720 / loop: STA $E000 / LSR A / DEX / BNE loop
    def _sb(a, n):
        return [_serial_byte(a + i) for i in range(n)]
    assert _sb(labels['f_loopinc_head'] - 7, 7) == [0xA9, 0x02, 0xA2, 0x05, 0xEE, 0x20, 0x07]
    assert _sb(labels['f_loopinc_head'], 3) == [0x8D, 0x00, 0xE0]
    assert _sb(labels['f_loopinc_bne'] - 2, 3) == [0x4A, 0xCA, 0xD0]
    assert _serial_byte(labels['f_loopinc_bne'] + 1) == 0xF9  # BNE back 7
    assert _sb(labels['f_loopdex_head'] - 1, 1) == [0xCA]
    assert _sb(labels['f_looptax_head'] - 1, 1) == [0xAA]
    # grm-hsv.5 DEX/BEQ exit: LDX #0 / INX / L: LDA $2002 / BPL L / DEX / BEQ L / STX $8000
    h = labels['f_decbeq_head']
    assert _sb(h - 3, 3) == [0xA2, 0x00, 0xE8]
    assert _sb(h, 9) == [0xAD, 0x02, 0x20, 0x10, 0xFB, 0xCA, 0xF0, 0xF8, 0x8E]
    assert labels['f_decbeq_reset'] == h + 8
    assert _sb(labels['f_decbeq_reset'], 3) == [0x8E, 0x00, 0x80]
    h = labels['f_decbequ_head']
    assert _sb(h - 3, 3) == [0xAE, 0x00, 0x03]
    assert _sb(h, 9) == [0xAD, 0x02, 0x20, 0x10, 0xFB, 0xCA, 0xF0, 0xF8, 0x8E]
    assert _sb(labels['f_decbequ_reset'], 3) == [0x8E, 0x00, 0x80]
    print("nesserialtest labels: " +
          ", ".join("%s=$%04X" % (k, v) for k, v in labels.items()))

    _write_rom(outdir, "nesserialtest.nes", prgs, mapper=MAPPER_SERIALTEST)

    prgm1, m1labels = make_prg_mmc1()

    # Sanity-check the real MMC1 fixture before writing (bead grm-hsv.2).
    assert len(prgm1) == MMC1_PRG_SIZE
    assert prgm1[2 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_M3_B2::8000
    assert prgm1[5 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_M3_B5::8000
    assert prgm1[3 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_M3_B3::8000 (grm-nju relay site)
    assert prgm1[4 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_M3_B4::8000 (grm-nju mid-body site)
    m1bank7_base = 7 * PRG_BANK_SIZE
    assert (m1labels['switch_bank']) == 0xC200
    assert (m1labels['mode2_target']) == 0xC300
    # grm-nju regions. The mid-body entry must be the shadow helper's chain write 1 and
    # must NOT be its function entry -- that difference is the whole point of the fixture.
    assert (m1labels['shadow_entry']) == 0xC250
    assert (m1labels['shadow_midbody']) == 0xC252
    assert (m1labels['relay_to_entry']) == 0xC280
    assert (m1labels['relay_to_shadow']) == 0xC283
    assert (m1labels['relay_to_midbody']) == 0xC286
    # The shadow-ENTRY relay must sit below the MID-BODY relay, and its call site must
    # come first -- see the slot-order note in make_prg_mmc1().
    assert m1labels['relay_to_shadow'] < m1labels['relay_to_midbody']
    assert m1labels['shadow_jsr'] < m1labels['relay_mid_jsr']
    assert prgm1[m1bank7_base + 0x250] == 0xA5  # LDA zp opcode: the shadow prologue
    assert prgm1[m1bank7_base + 0x252] == 0x8D  # STA opcode: shadow chain write 1
    assert prgm1[m1bank7_base + 0x280] == 0x4C  # JMP opcode: relay to a function entry
    assert prgm1[m1bank7_base + 0x283] == 0x4C  # JMP opcode: relay to the shadow entry
    assert prgm1[m1bank7_base + 0x286] == 0x4C  # JMP opcode: relay into a function body
    assert (prgm1[m1bank7_base + 0x281] | (prgm1[m1bank7_base + 0x282] << 8)) == 0xC200
    assert (prgm1[m1bank7_base + 0x284] | (prgm1[m1bank7_base + 0x285] << 8)) == 0xC250
    assert (prgm1[m1bank7_base + 0x287] | (prgm1[m1bank7_base + 0x288] << 8)) == 0xC252
    # The three new call sites must sit before the bank-7 staging that precedes the mode
    # flip, or the mode-2 transition this fixture also pins would no longer hold.
    assert m1labels['relay_entry_jsr'] < m1labels['call3_jsr']
    assert m1labels['relay_mid_jsr'] < m1labels['call3_jsr']
    assert m1labels['shadow_jsr'] < m1labels['call3_jsr']
    assert prgm1[m1bank7_base + 0x200] == 0x8D  # STA opcode, helper's chain write 1
    assert prgm1[m1bank7_base + 0x300] == 0x60  # RTS at the mode-2 JSR target
    assert prgm1[m1bank7_base + 0x000] == 0xA9  # LDA opcode at RESET ($C000)
    assert prgm1[m1bank7_base + 0x002] == 0x8D  # STA opcode (reset dance) at $C002
    assert (prgm1[m1bank7_base + 0x003] | (prgm1[m1bank7_base + 0x004] << 8)) == 0x8000
    vec1 = m1bank7_base + 0x3FFA  # CPU $FFFA -> file offset (bank 7 base + $3FFA)
    assert (prgm1[vec1 + 2] | (prgm1[vec1 + 3] << 8)) == m1labels['reset']  # RESET @ $FFFC
    assert (prgm1[vec1 + 0] | (prgm1[vec1 + 1] << 8)) == m1labels['rti']    # NMI @ $FFFA
    assert (prgm1[vec1 + 4] | (prgm1[vec1 + 5] << 8)) == m1labels['rti']    # IRQ @ $FFFE
    print("nesmmc1test labels: " +
          ", ".join("%s=$%04X" % (k, v) for k, v in m1labels.items()))

    _write_rom(outdir, "nesmmc1test.nes", prgm1, mapper=MAPPER_MMC1)

    # grm-ic5: the SAME bytes under two more names. MMC1 now assumes its power-on layout mode
    # (3) when nothing states one, so nesmmc1test -- which deliberately commits prg_mode 2 at
    # runtime -- is imported with the loader option off; these two cover the other routes:
    #   nesmmc1varytest.nes      imported with nesmmc1varytest.yaml planted by run-banktest.sh
    #                            (banking: layout_mode_varies: true) -> every mode's blocks kept
    #   nesmmc1mismatchtest.nes  imported with DEFAULT options -> mode 3 assumed, and the
    #                            analyzer's mode lock bookmarks the mismatch WARNING
    _write_rom(outdir, "nesmmc1varytest.nes", prgm1, mapper=MAPPER_MMC1)
    _write_rom(outdir, "nesmmc1mismatchtest.nes", prgm1, mapper=MAPPER_MMC1)
    m1rom = bankgen.ines_header(len(prgm1) // 0x4000, 0, MAPPER_MMC1) + prgm1
    with open(os.path.join(outdir, "nesmmc1varytest.yaml"), "w", newline="\n") as f:
        f.write(MMC1_VARY_YAML.format(prg=hashlib.sha256(prgm1).hexdigest(),
                                      file=hashlib.sha256(m1rom).hexdigest()))

    # nesmmc1overridetest.nes (bead grm-hsv.3): user placement override + provenance.
    prgm1o, m1olabels = make_prg_mmc1_override()
    m1obank7_base = 7 * PRG_BANK_SIZE
    assert prgm1o[3 * PRG_BANK_SIZE] == 0x60  # RTS at W8000_B3::8000 target
    assert prgm1o[5 * PRG_BANK_SIZE] == 0x60  # RTS at W8000_B5::8000 target
    assert prgm1o[m1obank7_base + 0x002] == 0x8D  # STA opcode (reset dance) at $C002
    assert prgm1o[m1obank7_base + 0x007] == 0xBD  # LDA abs,X opcode (opaque load) at $C007
    veco = m1obank7_base + 0x3FFC
    assert (prgm1o[veco] | (prgm1o[veco + 1] << 8)) == m1olabels['reset']  # RESET @ $FFFC
    print("nesmmc1overridetest labels: " +
          ", ".join("%s=$%04X" % (k, v) for k, v in m1olabels.items()))

    _write_rom(outdir, "nesmmc1overridetest.nes", prgm1o, mapper=MAPPER_MMC1)

    # nesmmc3overridetest.nes (bead grm-iqq): override fires on a PARTIALLY-known r7.
    prgm3o, m3olabels = make_prg_mmc3_override()
    m3obank7_base = 7 * MMC3_BANK_SIZE
    assert prgm3o[3 * MMC3_BANK_SIZE] == 0x60  # RTS at WA000_B3::A000 target
    assert prgm3o[5 * MMC3_BANK_SIZE] == 0x60  # RTS at WA000_B5::A000 target
    assert prgm3o[1 * MMC3_BANK_SIZE] == 0x01  # r7's home bank keeps its marker
    assert prgm3o[m3obank7_base + 0x002:m3obank7_base + 0x005] == b'\x8d\x00\x80'  # STA $8000
    assert prgm3o[m3obank7_base + 0x007:m3obank7_base + 0x00A] == b'\x8d\x01\x80'  # STA $8001
    assert prgm3o[m3obank7_base + 0x00F] == 0xBD  # LDA abs,X opcode (opaque load) at $E00F
    assert prgm3o[m3obank7_base + 0x012:m3obank7_base + 0x014] == b'\x09\x01'  # ORA #$01
    assert prgm3o[m3obank7_base + 0x014:m3obank7_base + 0x017] == b'\x8d\x01\x80'  # partial STA
    assert prgm3o[m3obank7_base + 0x017:m3obank7_base + 0x01A] == b'\x20\x00\xa0'  # JSR $A000
    assert m3olabels['partial_jsr'] == 0xE017 and m3olabels['unknown_jsr'] == 0xE020
    _assert_vectors(prgm3o, "nesmmc3overridetest", handler=m3olabels['rti'],
                    reset=m3olabels['reset'])
    print("nesmmc3overridetest labels: " +
          ", ".join("%s=$%04X" % (k, v) for k, v in m3olabels.items()))

    _write_rom(outdir, "nesmmc3overridetest.nes", prgm3o, mapper=MAPPER_MMC3)

    # nesmmc3mirrortest.nes (bead grm-sen5): bank-mirror read-back on a select-data board,
    # per window. See make_prg_mmc3_mirror()'s docstring.
    prgm3m, m3mlabels = make_prg_mmc3_mirror()
    m3mbank7_base = 7 * MMC3_BANK_SIZE
    assert len(prgm3m) == MMC3_PRG_SIZE
    for bank in range(MMC3_BANKS):
        assert prgm3m[bank * MMC3_BANK_SIZE + 0x100] == bank     # byte $100 == bank, every bank
    for bank in (2, 3, 4, 5):
        assert prgm3m[bank * MMC3_BANK_SIZE] == 0x60             # RTS targets break offset 0
    assert prgm3m[0] == 0 and prgm3m[1 * MMC3_BANK_SIZE] == 1    # markers elsewhere intact
    assert prgm3m[m3mbank7_base + 0x100] == 7                    # $E100 is bank 7's copy
    assert m3mlabels['reset'] == 0xE000 and m3mlabels['relatch'] == 0xE200
    assert m3mlabels['crosscopy'] == 0xE240 and m3mlabels['modeone'] == 0xE280
    assert m3mlabels['saverestore'] == 0xE2C0 and m3mlabels['varying'] == 0xE300
    assert m3mlabels['callerh'] == 0xE340 and m3mlabels['worker'] == 0xE360
    assert m3mlabels['leaf'] == 0xE380 and m3mlabels['callerq'] == 0xE3A0
    assert m3mlabels['workerq'] == 0xE3C0 and m3mlabels['leafq'] == 0xE3E0
    assert m3mlabels['harmless'] == 0xE3F8 and m3mlabels['h'] == 0xE3FC
    # Relatch: LDA $A100 / STA $8001 / JSR $A000 / LDA $A100 / JSR H
    assert prgm3m[m3mbank7_base + 0x20A:m3mbank7_base + 0x213] == \
        b'\xad\x00\xa1\x8d\x01\x80\x20\x00\xa0'
    assert prgm3m[m3mbank7_base + 0x213:m3mbank7_base + 0x219] == b'\xad\x00\xa1\x20\xfc\xe3'
    assert m3mlabels['relatch_commit'] == 0xE20D and m3mlabels['relatch_jsr'] == 0xE210
    assert m3mlabels['relatch_helper_jsr'] == 0xE216
    # CrossCopy: ... LDA #$06 / STA $8000 / LDA $A100 / STA $8001 / JSR $8000
    assert prgm3m[m3mbank7_base + 0x254:m3mbank7_base + 0x260] == \
        b'\xa9\x06\x8d\x00\x80\xad\x00\xa1\x8d\x01\x80\x20'
    assert m3mlabels['crosscopy_commit'] == 0xE25C and m3mlabels['crosscopy_jsr'] == 0xE25F
    # ModeOne: LDA #$47 / STA $8000 / LDA #$05 / STA $8001 / LDA $A100 / STA $8001 / JSR $A000
    assert prgm3m[m3mbank7_base + 0x280:m3mbank7_base + 0x291] == \
        b'\xa9\x47\x8d\x00\x80\xa9\x05\x8d\x01\x80\xad\x00\xa1\x8d\x01\x80\x20'
    assert m3mlabels['modeone_commit'] == 0xE28D and m3mlabels['modeone_jsr'] == 0xE290
    # SaveRestore: LDA $A100 / STA $59 / STA $8001 / LDA #$02 / JSR H / JSR $A000 /
    #              LDA $59 / JSR H / LDA $59 / STA $8001
    assert prgm3m[m3mbank7_base + 0x2CA:m3mbank7_base + 0x2E2] == \
        b'\xad\x00\xa1\x85\x59\x8d\x01\x80\xa9\x02\x20\xfc\xe3\x20\x00\xa0' \
        b'\xa5\x59\x20\xfc\xe3\xa5\x59\x8d'
    assert m3mlabels['save_store'] == 0xE2CD and m3mlabels['save_recommit'] == 0xE2CF
    assert m3mlabels['save_switch_jsr'] == 0xE2D4 and m3mlabels['save_bank2_jsr'] == 0xE2D7
    assert m3mlabels['restore_helper_jsr'] == 0xE2DC and m3mlabels['restore_direct'] == 0xE2E1
    # VaryingWindow: LDA $8100 / STA $8001
    assert prgm3m[m3mbank7_base + 0x30A:m3mbank7_base + 0x310] == b'\xad\x00\x81\x8d\x01\x80'
    assert m3mlabels['varying_commit'] == 0xE30D
    # CallerH: LDA $E400 / STA $8001 / JSR $E360;  Leaf: LDA $A100 / STA $8001
    assert prgm3m[m3mbank7_base + 0x345:m3mbank7_base + 0x34E] == \
        b'\xad\x00\xe4\x8d\x01\x80\x20\x60\xe3'
    assert m3mlabels['callerh_jsr'] == 0xE34B and m3mlabels['worker_jsr'] == 0xE360
    assert prgm3m[m3mbank7_base + 0x385:m3mbank7_base + 0x38B] == b'\xad\x00\xa1\x8d\x01\x80'
    # CallerQ: LDA $E400 / STA $8001 / JSR $E3C0;  LeafQ: LDA $E400 / STA $8001
    assert prgm3m[m3mbank7_base + 0x3A5:m3mbank7_base + 0x3AE] == \
        b'\xad\x00\xe4\x8d\x01\x80\x20\xc0\xe3'
    assert m3mlabels['callerq_jsr'] == 0xE3AB
    assert prgm3m[m3mbank7_base + 0x3E5:m3mbank7_base + 0x3EB] == b'\xad\x00\xe4\x8d\x01\x80'
    assert prgm3m[m3mbank7_base + 0x3F8] == 0x60                                  # Harmless
    assert prgm3m[m3mbank7_base + 0x3FC:m3mbank7_base + 0x400] == b'\x8d\x01\x80\x60'  # H
    _assert_vectors(prgm3m, "nesmmc3mirrortest", handler=m3mlabels['rti'],
                    reset=m3mlabels['reset'])
    print("nesmmc3mirrortest labels: " +
          ", ".join("%s=$%04X" % (k, v) for k, v in m3mlabels.items()))

    _write_rom(outdir, "nesmmc3mirrortest.nes", prgm3m, mapper=MAPPER_MMC3)

    # nesmmc3idtest.nes (bead grm-km4f): the (bank-1)/2 identifying byte -- rcransom's
    # non-identity ROM_IDENTIFYING encoding, on the same select-data board. See
    # make_prg_mmc3_id()'s docstring.
    prgid, idlabels = make_prg_mmc3_id()
    idbank7_base = (ID_BANKS - 1) * MMC3_BANK_SIZE
    assert len(prgid) == ID_BANKS * MMC3_BANK_SIZE == 0x20000
    assert idbank7_base == 0x1E000
    IDENT_OFFSET = 0x1FF0
    assert [mmc3_id_byte(b) for b in range(ID_BANKS)] ==         [0xEB, 0, 0xEB, 1, 0xEB, 2, 0xEB, 3, 0xEB, 4, 0xEB, 5, 0xEB, 6, 0xEB, 0xF1]
    for bank in range(ID_BANKS):
        assert prgid[bank * MMC3_BANK_SIZE + IDENT_OFFSET] == mmc3_id_byte(bank)
    for bank in (2, 3, 4, 5):
        assert prgid[bank * MMC3_BANK_SIZE] == 0x60             # RTS at WA000_B<n>::A000
    # No identity (byte == bank) offset exists anywhere in this image -- the ONLY
    # admissible encoding here is the non-identity shift=1/low=1 one.
    assert not any(
        all(prgid[bank * MMC3_BANK_SIZE + k] == bank for bank in range(ID_BANKS))
        for k in range(MMC3_BANK_SIZE)
    ), "an identity offset exists in nesmmc3idtest's image -- that defeats the fixture"
    assert idlabels['reset'] == 0xE000 and idlabels['idle'] == 0xE00F
    assert idlabels['rti'] == 0xE012
    assert idlabels['trampoline'] == 0xE200 and idlabels['direct'] == 0xE240
    assert idlabels['even'] == 0xE280 and idlabels['exempt'] == 0xE2C0
    assert idlabels['unknown'] == 0xE300 and idlabels['h16'] == 0xE3C0
    # RESET: five JSRs (Trampoline/Direct/Even/Exempt/Unknown), then JMP idle.
    assert prgid[idbank7_base:idbank7_base + 0x12] == \
        b'\x20\x00\xe2\x20\x40\xe2\x20\x80\xe2\x20\xc0\xe2\x20\x00\xe3\x4c\x0f\xe0'
    # Trampoline: LDA #$01 / JSR H16 / LDA $BFF0 / PHA / LDA #$02 / JSR H16 / JSR $A000 /
    #             PLA / JSR H16 / JSR $A000 / RTS
    assert prgid[idbank7_base + 0x200:idbank7_base + 0x218] == \
        b'\xa9\x01\x20\xc0\xe3\xad\xf0\xbf\x48\xa9\x02\x20\xc0\xe3\x20\x00\xa0' \
        b'\x68\x20\xc0\xe3\x20\x00\xa0'
    assert idlabels['tramp_read1'] == 0xE205 and idlabels['id1_jsr'] == 0xE212
    assert idlabels['id2_jsr'] == 0xE215
    # Direct: LDA #$01 / JSR H16 / LDA $BFF0 / JSR H16 / RTS
    assert prgid[idbank7_base + 0x240:idbank7_base + 0x24B] == \
        b'\xa9\x01\x20\xc0\xe3\xad\xf0\xbf\x20\xc0\xe3'
    assert idlabels['direct_read'] == 0xE245 and idlabels['id3_jsr'] == 0xE248
    # Even: LDA #$07 / STA $8000 / LDA #$04 / STA $8001 / LDA $BFF0 / JSR H16 / RTS
    assert prgid[idbank7_base + 0x280:idbank7_base + 0x291] == \
        b'\xa9\x07\x8d\x00\x80\xa9\x04\x8d\x01\x80\xad\xf0\xbf\x20\xc0\xe3\x60'
    assert idlabels['even_commit'] == 0xE287 and idlabels['id4_jsr'] == 0xE28D
    # Exempt: LDA #$07 / STA $8000 / LDA #$0F / STA $8001 / LDA $BFF0 / JSR H16 / RTS
    assert prgid[idbank7_base + 0x2C0:idbank7_base + 0x2D1] == \
        b'\xa9\x07\x8d\x00\x80\xa9\x0f\x8d\x01\x80\xad\xf0\xbf\x20\xc0\xe3\x60'
    assert idlabels['exempt_commit'] == 0xE2C7 and idlabels['id5_jsr'] == 0xE2CD
    # Unknown: LDA #$07 / STA $8000 / LDX #$00 / LDA $E400,X / STA $8001 / LDA $BFF0 /
    #          JSR H16 / RTS
    assert prgid[idbank7_base + 0x300:idbank7_base + 0x314] == \
        b'\xa9\x07\x8d\x00\x80\xa2\x00\xbd\x00\xe4\x8d\x01\x80\xad\xf0\xbf\x20\xc0\xe3\x60'
    assert idlabels['unknown_commit'] == 0xE30A and idlabels['id6_jsr'] == 0xE310
    # H16 == rcransom's FUN_fed1, verbatim minus its CMP $BFFF tail.
    assert prgid[idbank7_base + 0x3C0:idbank7_base + 0x3EB] == (
        b'\x48\x8a\x48\xa9\x06\x85\xfb\x8d\x00\x80\xba\xbd\x02\x01\x0a\x85\xfc\x8d\x01\x80'
        b'\xa9\x07\x85\xfb\x8d\x00\x80\xbd\x02\x01\x0a\x18\x69\x01\x85\xfd\x8d\x01\x80'
        b'\x68\xaa\x68\x60'
    )
    assert idlabels['h16_end'] == 0xE3EB
    assert prgid[idbank7_base + 0x400] == 0x33                  # unrelated byte, $E400
    _assert_vectors(prgid, "nesmmc3idtest", handler=idlabels['rti'], reset=idlabels['reset'])
    print("nesmmc3idtest labels: " +
          ", ".join("%s=$%04X" % (k, v) for k, v in idlabels.items()))

    _write_rom(outdir, "nesmmc3idtest.nes", prgid, mapper=MAPPER_MMC3)

    # neswrappertest.nes (bead grm-2dr, increment 1): pass-through-wrapper fixture.
    prgw, wlabels = make_prg_wrapper()
    wbank7_base = 7 * PRG_BANK_SIZE
    assert len(prgw) == MMC1_PRG_SIZE
    assert prgw[3 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_B3::8000 (W1)
    assert prgw[6 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_B6::8000 (W2)
    assert prgw[4 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_B4::8000 (W3)
    # The wrapper/helper pairs must abut exactly -- that IS the shape under test.
    assert wlabels['single_helper'] == wlabels['single_wrapper'] + 2   # STA $20 is 2 bytes
    assert wlabels['inner_wrapper'] == wlabels['outer_wrapper'] + 2    # STA $21 is 2 bytes
    assert wlabels['helper2'] == wlabels['inner_wrapper'] + 2          # LDA $21 is 2 bytes
    assert wlabels['helper3'] == wlabels['jsr_pred'] + 3               # JSR is 3 bytes
    # The negative control is adjacent but NOT reachable by fallthrough (RTS in between).
    assert wlabels['helper4'] == wlabels['rts_pred'] + 3               # LDA #imm + RTS
    assert prgw[wbank7_base + 0x100] == 0x85  # STA zp opcode: single_wrapper
    assert prgw[wbank7_base + 0x102] == 0x8D  # STA abs opcode: single_helper chain write 1
    assert prgw[wbank7_base + 0x140] == 0x85  # STA zp opcode: outer_wrapper
    assert prgw[wbank7_base + 0x142] == 0xA5  # LDA zp opcode: inner_wrapper
    assert prgw[wbank7_base + 0x144] == 0x8D  # STA abs opcode: helper2 chain write 1
    assert prgw[wbank7_base + 0x180] == 0x20  # JSR opcode: jsr_pred
    assert prgw[wbank7_base + 0x183] == 0x8D  # STA abs opcode: helper3 chain write 1
    assert prgw[wbank7_base + 0x200] == 0xA9  # LDA imm opcode: rts_pred
    assert prgw[wbank7_base + 0x202] == 0x60  # RTS: rts_pred is terminal
    assert prgw[wbank7_base + 0x203] == 0x8D  # STA abs opcode: helper4 chain write 1
    vecw = wbank7_base + 0x3FFA  # CPU $FFFA -> file offset (bank 7 base + $3FFA)
    assert (prgw[vecw + 2] | (prgw[vecw + 3] << 8)) == wlabels['reset']  # RESET @ $FFFC
    assert (prgw[vecw + 0] | (prgw[vecw + 1] << 8)) == wlabels['rti']    # NMI @ $FFFA
    assert (prgw[vecw + 4] | (prgw[vecw + 5] << 8)) == wlabels['rti']    # IRQ @ $FFFE
    print("neswrappertest labels: " +
          ", ".join("%s=$%04X" % (k, v) for k, v in wlabels.items()))

    _write_rom(outdir, "neswrappertest.nes", prgw, mapper=MAPPER_MMC1)

    # nesrelaytest.nes (bead grm-2dr, increment 2): call-edge-wrapper fixture.
    prgr, rlabels = make_prg_relay()
    rbank7_base = 7 * PRG_BANK_SIZE
    assert len(prgr) == MMC1_PRG_SIZE
    assert prgr[3 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_B3::8000 (R1)
    assert prgr[6 * PRG_BANK_SIZE] == 0x60  # RTS: W8000_B6::8000 (R2)
    # The relay wrapper's shape IS the thing under test: store, reload, then the JSR.
    assert prgr[rbank7_base + 0x100] == 0x85  # STA zp opcode: relay_wrapper entry
    assert prgr[rbank7_base + 0x102] == 0xA5  # LDA zp opcode: the reload
    assert prgr[rbank7_base + 0x104] == 0x20  # JSR opcode: the relay call
    assert rlabels['relay_wrapper_jsr'] == rlabels['relay_wrapper'] + 4  # 2 + 2 bytes
    # Unlike a pass-through wrapper, the relay target must NOT abut the wrapper.
    assert rlabels['relay_helper'] > rlabels['relay_wrapper'] + 8
    # Negative controls must really be in the shape their names claim.
    assert prgr[rbank7_base + 0x120] == 0x20  # JSR: two_call_pred's first call
    assert prgr[rbank7_base + 0x123] == 0x20  # JSR: ...and its second, the disqualifier
    assert prgr[rbank7_base + 0x160] == 0xD0  # BNE opcode: branch_pred
    assert prgr[rbank7_base + 0x162] == 0xA2  # LDX imm: does NOT touch A (value gate passes)
    assert prgr[rbank7_base + 0x164] == 0x20  # JSR: branch_pred's relay
    assert rlabels['branch_pred_jsr'] == 0xC164  # the BNE's own target: both paths reach it
    assert prgr[rbank7_base + 0x180] == 0xA9  # LDA imm: clobber_pred eats the argument
    assert prgr[rbank7_base + 0x182] == 0x20  # JSR: clobber_pred's relay
    vecr = rbank7_base + 0x3FFA  # CPU $FFFA -> file offset (bank 7 base + $3FFA)
    assert (prgr[vecr + 2] | (prgr[vecr + 3] << 8)) == rlabels['reset']  # RESET @ $FFFC
    assert (prgr[vecr + 0] | (prgr[vecr + 1] << 8)) == rlabels['rti']    # NMI @ $FFFA
    assert (prgr[vecr + 4] | (prgr[vecr + 5] << 8)) == rlabels['rti']    # IRQ @ $FFFE
    print("nesrelaytest labels: " +
          ", ".join("%s=$%04X" % (k, v) for k, v in rlabels.items()))

    _write_rom(outdir, "nesrelaytest.nes", prgr, mapper=MAPPER_MMC1)

    # nesbandaitest.nes (bead grm-9ty): Bandai FCG/LZ93D50 register-file decode fixture.
    prgb = make_prg_bandai()
    assert len(prgb) == PRG_SIZE
    assert prgb[2 * PRG_BANK_SIZE + 0x0005] == 0x60  # RTS: PRG_LO_B2::8005 target
    bbank3_base = 3 * PRG_BANK_SIZE
    assert prgb[bbank3_base + 0x0000] == 0xA9 and prgb[bbank3_base + 0x0001] == 0x02  # LDA #$02
    assert prgb[bbank3_base + 0x0002] == 0x8D and \
        (prgb[bbank3_base + 0x0003] | (prgb[bbank3_base + 0x0004] << 8)) == 0x8008  # STA $8008
    assert prgb[bbank3_base + 0x0007] == 0x8D and \
        (prgb[bbank3_base + 0x0008] | (prgb[bbank3_base + 0x0009] << 8)) == 0x8000  # STA $8000 decoy
    assert prgb[bbank3_base + 0x000F] == 0x20 and \
        (prgb[bbank3_base + 0x0010] | (prgb[bbank3_base + 0x0011] << 8)) == 0x8005  # JSR $8005
    assert (prgb[bbank3_base + 0x3FFC] | (prgb[bbank3_base + 0x3FFD] << 8)) == 0xC000  # RESET vec
    _write_rom(outdir, "nesbandaitest.nes", prgb, mapper=MAPPER_BANDAI)

    # nesmmc2test.nes (bead grm-tas): MMC2 PRG bank-select + address-decode fixture.
    prgm2 = make_prg_mmc2()
    assert len(prgm2) == MMC2_PRG_SIZE
    assert prgm2[2 * MMC2_BANK_SIZE + 0x0005] == 0x60  # RTS: W8000_B2::8005 target
    assert prgm2[0xE000] == 0xA9 and prgm2[0xE001] == 0x02        # LDA #$02
    assert prgm2[0xE002] == 0x8D and \
        (prgm2[0xE003] | (prgm2[0xE004] << 8)) == 0xA005          # STA $A005
    assert prgm2[0xE005] == 0xA9 and prgm2[0xE006] == 0x05        # LDA #$05 (decoy)
    assert prgm2[0xE007] == 0x8D and \
        (prgm2[0xE008] | (prgm2[0xE009] << 8)) == 0xB000          # STA $B000 (decoy)
    assert prgm2[0xE00A] == 0x20 and \
        (prgm2[0xE00B] | (prgm2[0xE00C] << 8)) == 0x8005          # JSR $8005
    assert prgm2[0xE00D] == 0x4C and \
        (prgm2[0xE00E] | (prgm2[0xE00F] << 8)) == 0xE00D          # JMP $E00D
    assert prgm2[0xE010] == 0x40                                   # RTI
    _assert_vectors(prgm2, "nesmmc2test", handler=0xE010, reset=0xE000)
    _write_rom(outdir, "nesmmc2test.nes", prgm2, mapper=MAPPER_MMC2)

    # nesmmc5test.nes (bead grm-fxm): MMC5 within-mode bank switch + PRG mode change.
    prgm5 = make_prg_mmc5()
    assert len(prgm5) == MMC5_PRG_SIZE
    assert prgm5[1 * MMC5_BANK_SIZE] == 0x60       # RTS: W8000 mode3/bank1 overlay::8000
    # bank_5117's image-relative seed resolves to the last 8 KiB bank (grm-y0ml), so the
    # mode-3 $E000-$FFFF window maps file 0xE000-0xFFFF: file offset == CPU address here.
    m5 = lambda cpu: cpu - 0xE000 + MMC5_TOP_BANK * MMC5_BANK_SIZE
    assert prgm5[m5(0xE000)] == 0xA9 and prgm5[m5(0xE001)] == 0x01  # LDA #$01
    assert prgm5[m5(0xE002)] == 0x8D and \
        (prgm5[m5(0xE003)] | (prgm5[m5(0xE004)] << 8)) == 0x5114   # STA $5114
    assert prgm5[m5(0xE005)] == 0x20 and \
        (prgm5[m5(0xE006)] | (prgm5[m5(0xE007)] << 8)) == 0x8000   # JSR $8000
    assert prgm5[m5(0xE008)] == 0xA9 and prgm5[m5(0xE009)] == 0x00  # LDA #$00
    assert prgm5[m5(0xE00A)] == 0x8D and \
        (prgm5[m5(0xE00B)] | (prgm5[m5(0xE00C)] << 8)) == 0x5100   # STA $5100
    assert prgm5[m5(0xE00D)] == 0x4C and \
        (prgm5[m5(0xE00E)] | (prgm5[m5(0xE00F)] << 8)) == 0x8100   # JMP $8100
    assert prgm5[m5(0xE020)] == 0x40          # RTI
    # The mode-0 self-loop, at the file offset mode 0's 32 KiB window puts CPU $8100 with
    # the resolved bank_5117 in effect ((7 >> 2) * 0x8000 + 0x100 = 0x8100).
    mode0_loop = ((MMC5_TOP_BANK >> 2) * 0x8000) + 0x0100
    assert prgm5[mode0_loop] == 0x4C and \
        (prgm5[mode0_loop + 1] | (prgm5[mode0_loop + 2] << 8)) == 0x8100
    # Bespoke vector check, NOT _assert_vectors: that helper resolves the handler through
    # "the last 16 KiB is mapped at $C000", which is not this board's arrangement (mode 3
    # has separate 8 KiB $C000 and $E000 windows fed by DIFFERENT registers, and only the
    # $E000 one holds the image's top bank). It happens to compute the same offset for a
    # handler above $E000, but agreeing by coincidence is not the same as being right.
    assert prgm5[m5(0xFFFA)] | (prgm5[m5(0xFFFB)] << 8) == 0xE020  # NMI
    assert prgm5[m5(0xFFFC)] | (prgm5[m5(0xFFFD)] << 8) == 0xE000  # RESET
    assert prgm5[m5(0xFFFE)] | (prgm5[m5(0xFFFF)] << 8) == 0xE020  # IRQ
    _write_rom(outdir, "nesmmc5test.nes", prgm5, mapper=MAPPER_MMC5)

    # nesmmc5wraptest.nes (bead grm-p25h): out-of-range bank number that the hardware
    # truncates, plus an in-range control on the same image. See make_prg_mmc5wrap().
    prgm5w = make_prg_mmc5wrap()
    assert len(prgm5w) == MMC5_PRG_SIZE
    # The mask this fixture asserts against is the REALIZED bank count, and on this image
    # every MMC5 window realizes exactly banks 0..7 -- so 41 & 7 = 1 and 3 stays 3.
    assert MMC5_BANKS == 8 and (MMC5_BANKS & (MMC5_BANKS - 1)) == 0
    assert 41 & (MMC5_BANKS - 1) == 1
    assert prgm5w[1 * MMC5_BANK_SIZE] == 0x60      # RTS: W8000 mode3/bank1 (wrapped target)
    assert prgm5w[3 * MMC5_BANK_SIZE] == 0x60      # RTS: WA000 mode3/bank3 (control)
    assert prgm5w[m5(0xE000)] == 0xA9 and prgm5w[m5(0xE001)] == 0x29  # LDA #$29 (41)
    assert prgm5w[m5(0xE002)] == 0x8D and \
        (prgm5w[m5(0xE003)] | (prgm5w[m5(0xE004)] << 8)) == 0x5114    # STA $5114
    assert prgm5w[m5(0xE005)] == 0x20 and \
        (prgm5w[m5(0xE006)] | (prgm5w[m5(0xE007)] << 8)) == 0x8000    # JSR $8000
    assert prgm5w[m5(0xE008)] == 0xA9 and prgm5w[m5(0xE009)] == 0x03  # LDA #$03
    assert prgm5w[m5(0xE00A)] == 0x8D and \
        (prgm5w[m5(0xE00B)] | (prgm5w[m5(0xE00C)] << 8)) == 0x5115    # STA $5115
    assert prgm5w[m5(0xE00D)] == 0x20 and \
        (prgm5w[m5(0xE00E)] | (prgm5w[m5(0xE00F)] << 8)) == 0xA000    # JSR $A000
    assert prgm5w[m5(0xE010)] == 0x4C and \
        (prgm5w[m5(0xE011)] | (prgm5w[m5(0xE012)] << 8)) == 0xE010    # JMP $E010
    assert prgm5w[m5(0xE020)] == 0x40                                  # RTI
    # Bespoke vector check for the same reason nesmmc5test's is bespoke (see above).
    assert prgm5w[m5(0xFFFA)] | (prgm5w[m5(0xFFFB)] << 8) == 0xE020  # NMI
    assert prgm5w[m5(0xFFFC)] | (prgm5w[m5(0xFFFD)] << 8) == 0xE000  # RESET
    assert prgm5w[m5(0xFFFE)] | (prgm5w[m5(0xFFFF)] << 8) == 0xE020  # IRQ
    _write_rom(outdir, "nesmmc5wraptest.nes", prgm5w, mapper=MAPPER_MMC5)

    # nesnromsubtest.nes (bead grm-7e5o): an 8 KiB NROM PRG -- SMALLER than either 16 KiB
    # window, so the image mirrors four times across $8000-$FFFF.
    prgsub = make_prg_nromsub()

    assert len(prgsub) == NROMSUB_SIZE
    assert prgsub[0x0000] == 0xA9 and prgsub[0x0001] == NROMSUB_A   # LDA #$5A
    assert prgsub[0x0002] == 0x4C and \
        (prgsub[0x0003] | (prgsub[0x0004] << 8)) == 0xE002          # JMP $E002 (itself)
    assert prgsub[0x0005] == 0x40                                    # RTI
    assert prgsub[0x1000] == NROMSUB_MARKER
    # Bespoke vector check rather than _assert_vectors(): that helper locates the handler as
    # `len(prg) - 0x4000 + (handler - 0xC000)`, i.e. it assumes the fixed window is the image's
    # last 16 KiB. On an image SMALLER than one window that offset is negative and the premise
    # is simply wrong -- which is the whole point of this fixture. Here every CPU address
    # reduces modulo the 8 KiB image instead.
    sub = lambda cpu: cpu % NROMSUB_SIZE
    assert prgsub[sub(0xFFFA)] | (prgsub[sub(0xFFFA) + 1] << 8) == 0xE005  # NMI
    assert prgsub[sub(0xFFFC)] | (prgsub[sub(0xFFFC) + 1] << 8) == 0xE000  # RESET
    assert prgsub[sub(0xFFFE)] | (prgsub[sub(0xFFFE) + 1] << 8) == 0xE005  # IRQ
    assert prgsub[sub(0xE005)] == 0x40, "NMI/IRQ vector no longer points at the RTI"
    assert prgsub[sub(0xE000)] == 0xA9, "RESET vector no longer points at the LDA"

    # prg_banks is the EXPONENT byte here, not a unit count: 0x34 is E=13, M=0 -> 2^13 = 8192.
    # This is the one call site in this file that needs the explicit argument its docstring
    # warns about, and the reason that escape hatch exists.
    _write_rom(outdir, "nesnromsubtest.nes", prgsub, mapper=MAPPER_NROM,
               prg_banks=0x34, nes2_prg_exponent=True)


if __name__ == "__main__":
    main()
