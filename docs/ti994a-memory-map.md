# How the TI-99/4A fits Programs, languages and the descriptor schema

Bead: `grm-1.12.1`. Decides the models for the TI-99/4A epic (`grm-1.12`) before its languages
(`grm-1.12.2`, `grm-1.12.6`), descriptor (`grm-1.12.4`) and loaders assume one. Counterpart of
[apple2-memory-map.md](apple2-memory-map.md) and [atari8-memory-map.md](atari8-memory-map.md).
Written 2026-12-23.

Hardware facts are tagged **[hw]** and sourced in section 9. **[schema]** marks facts about this
repo, **[proto]** results of the prototype in `tools/recon/ti99/regmodel/`. Anything not checked
says so. TI writes hexadecimal as `>8300` and numbers bits from the most significant, 0; this file
follows the first habit and not the second.

## 0. Recommendation

- **CPU registers are a register file in the language**, not RAM at the workspace pointer. An
  analyzer marks the few places where that differs from the hardware (section 1).
- **Two Programs for a cartridge:** one for ROM in the TMS9900 language, one for GROM in a GPL
  language (section 2).
- **CRU accesses are p-code user operations. Video RAM is not in the memory map** (section 3).
- **One machine, `ti994a`, with the 32K expansion** (section 4).
- **ROM pages are windows and overlays**, as on the other machines (section 5).
- **No schema change is needed for the first descriptor.** One analyzer gate had to change, so that
  the 6502 analyzers do not run on TI programs (section 6).

## 1. Registers

### The problem **[hw]**

R0-R15 are sixteen words of ordinary RAM starting at the address in WP. `LWPI` changes WP. `BLWP`
calls through a {WP, PC} vector and leaves the caller's WP, PC and ST in R13-R15 of the NEW
workspace; `RTWP` returns through them. The processor has no stack: `BL` leaves the return address
in R11, and `B *R11` returns. A program can also reach a register by its address: with WP = >8300,
`@>8302` is R1 and `@>8303` is its low byte.

### What was tried **[proto]**

One prototype language in which a context field picks how a register operand is modelled, and nine
small routines decompiled in each mode.

| Mode | A register is | Result |
|---|---|---|
| 0 | RAM at WP + 2n, WP a p-code register | Exact. The C is `unaff_WP[3] = unaff_WP[3] + unaff_WP[4]`. No parameters, no results, no switch. |
| 0w | the same, WP assumed at function entry | Named RAM cells. No parameters or results; the jump table is not recovered. |
| 1 | RAM at a WP held in context | As 0w. |
| 1, workspace left out of the compiler spec's `<global>` | the same | **Wrong C**: the body of a loop that sums bytes disappears. Rejected. |
| 2 | a register in a register space | Parameters, results, `switch` with its four cases, returns recognized. Wrong where a register is reached by address. |

The same routine, which sums R1 bytes at R0, in modes 0w and 2:

```c
_UNK_8306 = 0;                                    int sum(byte *param_1,int param_2)
do {                                              {
  _UNK_8308 = (uint)*_UNK_8300;                     int iVar1;
  _UNK_8306 = _UNK_8306 + (uint)*_UNK_8300;         iVar1 = 0;
  _DAT_8302 = _DAT_8302 + -1;                       do {
  _UNK_8300 = _UNK_8300 + 1;                          iVar1 = iVar1 + (uint)*param_1;
} while (_DAT_8302 != 0);                             ...
_UNK_8300 = (byte *)_UNK_8306;                      return iVar1;
```

**Decision: mode 2, with mode 0 kept in the same language.** Mode 2 does not need WP to be known: a
routine reads the same whatever workspace it runs in. WP is only needed to find aliases, so an
unknown WP costs a repair and not the whole routine. Mode 0 is the exact one: the semantic tests
(`grm-1.12.3`) use it, and a user can choose it for a routine that plays tricks. Mode 1 is dropped.

### Where mode 2 is wrong, and the repair

1. **A register reached by a constant address.** `MOV @>8302,R3` read stale RAM. Repair **[proto]**:
   context bits on that one instruction say "this operand is byte n of the workspace", and the
   language then uses the register. It works for words, for low bytes (`MOVB @>8303,R0`), and for
   source and destination. The analyzer sets the bits where WP is known and the address is within 32
   bytes of it. **The fields must be `noflow`**; without that the disassembler overwrites them.
2. **Another workspace inside one routine**, typically `LWPI >83E0`, a call to a console routine,
   and `LWPI` back. Without a repair the two workspaces share registers, and `R0` after the switch
   back was the value given to the console routine. Repair **[proto]**: a second register file, which
   the context selects for the instructions between the two `LWPI`s.
3. **`BLWP` arguments.** The callee reads the caller's registers as `*R13` and `@2n(R13)`, that is
   from RAM, where mode 2 does not put them. In the callee this reads well (`unaff_R13[1]`). In the
   caller, a register that the callee changed kept its old value in the C. Repair (`grm-1.12.11`):
   context on the `BLWP` names the caller's registers that the routine reads and writes, and the
   instruction then copies those to RAM before the call and back after it.
4. **A computed pointer into the workspace.** Not detectable in general. Not modelled.

### As built (`grm-1.12.2`)

`data/languages/tms9900.slaspec`, id `TMS9900:BE:16:retro`. The prototype's modes became two context
bits, so that a new Program is in the readable model with nothing set:

| Prototype mode | Context | Notes |
|---|---|---|
| 2, register file | `wsRam=0`, `wsAlt=0` | the default |
| 3, second register file | `wsRam=0`, `wsAlt=1` | `noflow`: it covers the addresses it is set on |
| 0, RAM at WP | `wsRam=1` | flows; use it for emulation |

- `sal`/`sab`/`sar` and `dal`/`dab`/`dar` mark an aliased operand as in the prototype. `cwp` is the
  known WP, 0 where it is not known.
- In the register-file models `BLWP` and `XOP` do not store the caller's WP, PC and ST anywhere.
- `JH` and `JLE` leave out the manual's EQ test in the register-file models. It is redundant after a
  comparison, and the decompiler would print it every time. It matters only after `TB`, `COC` or
  `CZC`, which change EQ alone.
- R0 to R9 are declared as inputs. A call that only passes its caller's registers through still
  shows no arguments until the callee has a signature.
- A call made in the second workspace needs a prototype on X0-X9: `__asm2`, see below.

### As built: the workspace analyzer (`grm-1.12.11`)

`TmsWorkspaceAnalyzer` ("TI-99/4A Workspaces") does the three repairs. It works everything out again
on each run and writes only the differences.

- **WP at each function**, from all its callers, through `LWPI`, `BL`, jumps to other functions, and
  jumps into the middle of one (Burger Builder). It is set only where all of them agree. Code that the
  console starts has WP >83E0, except where the header has a {workspace, start} pair (Popeye).
- **Going back to the console is not a return.** A routine that sets WP to >83E0 and leaves does not
  come back to its caller (Parsec, >7CD0), so it does not count for the WP after the call.
- **`BLWP @vector`**: the vector becomes two pointers, the start a function with the convention
  `__blwp` (no register arguments, no result), the workspace a label `WS_xxxx`.
- **Caller's registers**: `cr0`-`cr15` and `cw0`-`cw15` on the `BLWP`. They are found by following
  `*R13`, `*R13+` and `@2n(R13)` through the routine and the `BL`s in it, and fixed addresses that
  are inside the caller's workspace.
- **Second workspace in a function**: `wsAlt` on that code. A routine called only from such code gets
  `wsAlt` as a whole and the convention `__asm2` (X0-X9 in, X0 out).

Limits: a pointer into the workspace that is computed (repair 4); more than two workspaces in one
function, where only two are told apart (the analyzer logs how many functions); two workspaces that
overlap in RAM, whose shared registers are not connected.

Measured on five cartridges: WP is known at 264 of 266 functions (Parsec has the other two), and 204
`BLWP`s are marked (Burger Builder 144, Popeye 51, Parsec 9).

### Rules for the language bead

- The current WP is also a context field, set by `LWPI` with `globalset` so that it follows the
  flow. A `BLWP` target's WP comes from its vector, which SLEIGH cannot read: the analyzer sets it.
- After a `BLWP`, p-code must put the caller's WP back for the decompiler (the prototype keeps it in
  a temporary).
- The compiler spec needs a dummy stack pointer. **Without one the decompiler process dies [proto]**.
- `B *R11` is a separate constructor with a `return`. A return through a copy (`MOV R11,R10` ...
  `B *R10`) was recognized by the decompiler without help **[proto]**.
- There is no calling convention. The prototype declares R0-R3 as inputs and R0 as the result, and
  then a call that passes its own caller's R0 and R1 through shows no arguments. Try a longer list.
- A byte operation on a register uses its high byte and keeps the low one **[hw]**.

## 2. GROM and GPL

- GROM is not in the CPU's memory. The CPU writes an address to >9C02 and reads bytes at >9800, and
  the address counts up **[hw]**. a real GROM holds 6K in each 8K
  step. GROMs 0 to 2 are in the console and a cartridge can have 3 to 7, from >6000 **[hw]**.
- Third-party cartridges that emulate GROM (MAME `gromemu`) fill the whole 8K, up to >FFFF **[hw]**. So
  the loader must not drop or refuse data in the last 2K of a step.
- **GROM is its own Program.** A Ghidra Program has one language, and GPL is not TMS9900 code; the
  address ranges overlap too. The same was done for the SPC700 and the 1541.
- The GPL language's default space is GROM. CPU RAM and video RAM are two more spaces in it, because
  GPL operands name them directly.
- **Loading (`grm-1.12.7`):** `TiCartridgeLoader` makes a second Program, "NAME (GROM)", when the
  cartridge has a GROM; `TiGromLoader` loads a `.g` dump or a package without ROM by itself. Descriptor
  blocks and symbol sets do work in a language's second space, so `cpu` gets the memory and the
  scratchpad names of `machines/ti994a.yaml`. `vram` is one block of 16K.
- **Entries** are those of each header's power-up, program, DSR and subprogram lists. The lists of a
  ROM header have the same form.
- **`XML >nn`:** the high digit picks one of 16 tables, listed at >0CFA in the console ROM, and the low
  digit a word in it; group 7 is >6010 and group F is >8300, in RAM. `GplXmlAnalyzer` reads the word
  from the copy of the ROM in `cpu` and writes `xml: machine code at >6324, from >6010`.
- **Machine code that GPL copies to RAM (`grm-1.12.29`).** `XML >F0` to `>FF` jump through the words from
  >8300. When a `MOVE` from GROM and that word are both constants, `GplMachineCode` places the code at
  import: at its address in RAM, or in an overlay `GROM_CODE_<GROM address>` for the scratchpad, where
  several pieces share the same bytes. It goes into the cartridge's TMS9900 Program; a GROM without ROM gets
  a second Program for it. `tools/recon/ti99/gromcode.py` counts them: of 197 dumps 24 have such an `XML`,
  46 in all, 17 with constants (Disk Utilities, U-Boat Jagd, Mini Memory, Frogger, Popeye). The last write
  before the `XML` by address counts, which is a guess about the order. A piece that ends in a call that
  never returns gets an Error bookmark at its end.
- **Hidden names:** a DSR or subprogram name can begin with >80, so that nobody can type it. SMU Electrical
  Engineering Library has a list of them.
- **Headless analysis:** stock Ghidra analyzes and runs scripts on the first Program of an import only,
  so the GROM's is saved but not analyzed. Import the `.g` file by itself for that.
- Links between the two Programs are comments and labels, as for the 1541.

### The GPL language (`GPL:BE:16:retro`, `grm-1.12.6`)

The formats and effects come from the interpreter in the console ROM: main loop >0070, tables >0C36,
>0C3E, >0BFE and >0C4E, operand decoder >077A, `MOVE` >061E, `FMT` >04DE. `tools/recon/ti99/gpl_walk.py`
is a second decoder, written from the same reading; on Parsec's GROM both give the same 375
instructions.

Another source agrees (`grm-1.12.28`): `tools/recon/ti99/gpl_cases.py` makes 1062 cases, every opcode
with every operand form, and compares them with the disassembler and assembler of xdt99 (`xdg99` 3.5.2,
`xga99` 3.6.5). `GplDecodeCasesTest` holds our language to the same cases. No difference was an error of
ours; the interpreter decides each one:

- `COINC` is >ED and >EF in xdt99. The interpreter runs the same routine for >EC and >EE, so our names
  are `COINC` for those and `DCOINC` for >ED and >EF. The console GROM uses >ED at >4570.
- The three bytes after `COINC` are read by the interpreter, so they are part of our instruction.
- `DFETCH`, `DPUSH` and three of the four forms of `IO` are missing in xdt99. The console GROM uses
  `IO` >F4 at >13E8.
- `MOVE` with a source in RAM and the index bit set: the interpreter ignores the bit, xdt99 refuses it.

- **Spaces:** `grom` (code), `cpu` and `vram`. An operand of one byte is an address from >8300.
- **Condition:** `BR` and `BS` clear the condition bit, taken or not. So a second `BR` always
  jumps, as after `CASE`. `CALL` clears it too, and most instructions leave it alone: `BR`, `ST`, `BR`
  is a test and then a jump past the other case. `GplInlineBytes.unconditional` finds these. The
  status bits are registers; the byte >837C is not tied to them.
- **`RTN` and `RTNC`:** a routine returns the condition, `RTN` always 0. There are no parameters.
- **`FMT`:** its items are instructions of their own, chosen by the context field `fmt` (0 outside,
  else 1 more than the open loops). `HTEXT` and `VTEXT` jump over their text, which stays data.
- **`MOVE`** gives `move(inVram(0x3fe0), inGrom(0x6bbe), 6)`: destination, source, count.
- **`CASE`:** `GplCaseAnalyzer` makes the `BR`s after it the targets of a `switch`.
  They are set before Ghidra's own switch analyzer runs, which would read past the row.
- **`CALL` arguments:** a routine can read the bytes after its `CALL` with `FETCH`. `GplInlineBytes`
  counts them by following the routine to its `RTN`: a fixed number, a list up to a constant, or a
  number that the fetched bytes decide. `GplArgumentDataAnalyzer` makes them data before disassembly
  and `GplInlineBytesAnalyzer` goes on after them. A routine that loops over the bytes up to an end byte
  is followed with the bytes of each call: a fetched byte is known until something is stored over it
  (`grm-1.12.43`). So is a constant that the routine stores, as entries do that share a body, also after `INC` and
  `DEC`, so a list with its length in front is counted. A `CASE` on a known byte goes one way. Each known
  byte can double the states at a branch, so when there are too many the count is tried again without `INC` and
  `DEC`, and then with only the fetched bytes (Video Chess, `grm-1.12.48`). A way that
  goes to code which the program runs outside of any `CALL`, such as its menu, does not come back, and is left out when
  the routine has no count otherwise (Diagnostic Tests). What a call takes does not depend on which call is asked
  about first (`grm-1.12.50`). A routine can also add a constant to its return address on the stack, `*@>8373`
  (`DADD`, `DINC`, `DINCT`), without a `FETCH`; that counts the same when every way through the routine does
  it. When only some do, it is a return past the `BR` after the `CALL`, and that is code. Computer Math Games III and IV copy
  the address and read a text from there up to >FF, a byte that the code never names: it takes >F1 away and
  compares with >E (`grm-1.12.48`). `TiStaleErrorsAnalyzer` then removes the disassembler's error marks that came from
  code which is gone. The console's routines are listed by hand,
  from the console GROMs (MAME's `ti99_4a`): >0010 takes one byte (>08 or >0A), >001A and >001C two (the
  address of a message of BASIC; the error >001C does not come back), >001E four (it runs a BASIC program in GROM:
  the start and the end of its table of lines), the others none. In eleven titles the program itself follows
  the four bytes, so nothing goes on there (`grm-1.12.43`).
- **Error exits (`grm-1.12.30`):** >8373 points to the return addresses of GPL. A routine that stores a
  constant there can give up its callers, so nothing follows a `CALL` of it but its argument bytes. When an
  `RTN` follows, it goes to the outermost caller, which can be the one at hand (Diagnostic Tests). Extended
  BASIC's calls of its error routine stand in a row, each with one byte for the message.
- **`XML` arguments (`grm-1.12.30`):** machine code can read bytes after the `XML` too, through `*R13`, the
  GROM read port. `ExtendedBasicXml` lists them for Extended BASIC v100, v110 and V2.5 and Super Extended
  Basic, which share the code: >74, >7F and >8F take one byte, >7E 2 after >00, 4 after >02 and else 1, >84 3
  from >03 on and else 1. >75 continues the parser and never comes back. >8F with >02 is a `CASE` on the
  next BASIC token, over the `BR`s after it; with >00 it uses the row of the >02 after it.
- **Known gaps:** `XML` arguments in other titles are decoded as code; `*@>837C` is a pop, but a store to >837D does not show as writing
  the screen; opcodes >14 to >1F, >98 to >9F, >F0 to >F3 and >FC to >FF are not decoded.

## 3. Video RAM and the CRU

- **Video RAM**, 16K behind >8800 and >8C00-8C02 **[hw]**, holds no TMS9900 code **[hw]**. It is not
  mapped. The ports analyzer (`grm-1.12.13`) writes the address in a comment. If references turn out
  to be wanted, an overlay named `VRAM` can be added without changing the language.
- **CRU**: 4096 single bits, addressed by R12 plus a displacement **[hw]**. `SBO`, `SBZ`, `TB`, `LDCR`
  and `STCR` become user operations with the bit address, count and value as inputs, so the
  decompiler keeps them and an analyzer can name the bit. R12 holds twice the bit number **[hw]**.

### As built: the ports analyzer (`grm-1.12.13`)

`TmsPortsAnalyzer` ("TI-99/4A Ports") writes a comment, starting with `port:`, where the value is
constant: the video RAM address with read or write, or the video register, on the second byte; the
GROM address on its second byte; each sound byte, with the frequency once both halves of a period are
known; speech commands; a store to `SOUND_LIST`; and the bits of each CRU instruction, with their
names from `TI_CRU_BIT`. Values that are not constant get no comment.

- `TmsConstants` keeps known bytes by RAM address, because programs send the low byte of a register by
  its address: `MOVB @>8301,@>8C02`.
- R13 = >9800 and R15 = >8C02 in the console's workspace, from the console ROM at >0024, so
  `MOVB R1,*R15` is found. A program that uses >83FA or >83FE for something else, in another routine,
  would be read wrongly.
- **Calls are followed** (`grm-1.12.24`), because most programs give the address to a small routine.
  The routine is run with what the caller knows, and the comment goes on the call. R11 is then the real
  return address, so words after the call are read from ROM, and `B *Rn` is a return only when Rn has
  that address. It gives up at 3 levels, 96 instructions, code that is not there, or an unknown jump;
  after such a call a half-sent address is taken to be finished, and nothing else is known.
- **Interrupt hook** (`grm-1.12.15`): a constant stored to `USER_INT_HOOK` >83C4 becomes the function
  `interrupt_hook`, entered with WP >83E0 as the console does it (ROM >0AA0).
- An access that is the same for every caller has its comment inside the routine only.
- A word store to a video port sends its high byte only. For the other ports it says nothing.
- **Sound lists are not marked as data.** The console plays them from video RAM or GROM, never from
  cartridge ROM (`SOUND_LIST` >83CC), so their address is not one of this Program.
- Measured on five cartridges: 209 comments (Burger Builder 98, Parsec 71, Popeye 18, Extended BASIC
  12, Alpiner 10), of which 17 were found without following calls.

## 4. Memory map and machine

| Range | Contents **[hw]** | Descriptor |
|---|---|---|
| >0000-1FFF | console ROM, 8K; vectors at the start | region, user ROM slot |
| >2000-3FFF | low memory expansion, 8K | RAM |
| >4000-5FFF | ROM of one peripheral card, chosen by a CRU bit | region, optional user slot for the disk controller |
| >6000-7FFF | cartridge ROM | region, or windows (section 5) |
| >8000-82FF | the scratchpad again: 256 bytes, not fully decoded | region with a comment, no bytes |
| >8300-83FF | scratchpad RAM; the console uses >83C0-83FF | RAM, named cells |
| >8400 | sound, write | I/O |
| >8800, >8802 | video data and status, read | I/O |
| >8C00, >8C02 | video data and address, write | I/O |
| >9000, >9400 | speech read, speech write | I/O |
| >9800, >9802 | GROM data and address, read | I/O |
| >9C00, >9C02 | GROM data and address, write | I/O |
| >A000-FFFF | high memory expansion, 24K | RAM |

- **One machine.** The console alone has no RAM but the scratchpad, so a program that runs there runs
  the same with the expansion present. The 99/4 differs in its ROMs; it is out of scope.
- Each port repeats through its 1K block. Reads and writes have separate addresses, so no register
  needs the read/write union that the Atari has.
- **Cards share >4000-5FFF.** Which one is on is not tracked. A loaded program never lands there.
- Vectors, each a {WP, PC} pair: reset at >0000, the console's interrupt at >0004, XOP 1 at >0044
  and XOP 2 at >0048, and `LOAD` at >FFFC **[hw]**. XOP 1 leads to >FFD8 on some consoles.
- The console's interrupt routine calls the address in a user hook cell, >83C4, on the 4A **[hw]**. The
  console ROM does `MOV @>83C4,R12`, `JEQ`, `BL *R12` at >0AB0: 0 means no hook, and the hook runs with
  WP = >83E0.
- **WP at entry:** the console runs in >83E0, so a program started from the menu is taken to begin
  there until it does `LWPI`. Not checked against the console ROM.

### As built (`grm-1.12.4`)

`machines/ti994a.yaml`; `Ti994aDescriptorLoadTest` loads it into Programs. Each fact names its source
in the file.

- Ports are labels with the Editor/Assembler's names (`VDPWA`, `GRMRD`), not structures.
- The scratchpad cells were checked one by one against the console ROM's code. The manual says the
  screen time-out at >83D6 counts down; the ROM adds 2 at each interrupt and blanks the screen at 0.
- CRU bits are the enum `TI_CRU_BIT` in the type archive, by bit number (half of R12). Nothing applies
  it yet: `grm-1.12.13`.
- The console ROM slot takes one 8K file. MAME keeps two 4K halves (even and odd bytes), which have to
  be interleaved first; a half alone is refused.
- The console GROMs have no slot here. They belong to the GROM Program (`grm-1.12.7`).

### As built: the console's names (`grm-1.12.12`)

No list with a clear licence was found, so the names and numbers are from the Editor/Assembler manual, typed by hand, and
each address was checked in the console's ROM and GROM.

- `ti-console-rom` (on): the keyboard scan >000E, the ways back into the GPL interpreter (>0060, >0070), and the
  floating point routines. The table at >0CFA has a table of routines for each group of `XML` numbers: `XML >06` is entry
  6 of group 0, >0D80, `FADD`. All 12 numbers in the manual lead to the address that it lists or that the table holds.
- `ti-console-grom` (on), in a GROM Program: the routines at >0010 to >004A that `GPLLNK` and `CALL` use. The GROM Program
  also has the ROM's names, in its `cpu` space, as plain labels.
- `ti-fp-cells` (off): `FAC` >834A, `ARG` >835C, `VSPTR` >836E and the cells of a device call. Most cartridges use this
  RAM for their own variables, and the names would be wrong there.
- `ti-ea-utilities` and `ti-xb-utilities`: the routines in low RAM, for programs loaded from a file.

### As built: linked routines and file control blocks (`grm-1.12.14`)

- `TmsLinkedCallsAnalyzer` comments a `BLWP` with one word after it: `link: GPLLNK >0034: ACCEPT_TONE, ...`. The names
  come from the symbol sets above. Most programs have copies of these routines, told by what they do: DSRLNK has
  `AI R12,>0100` (the next card) or puts the word in >836D for the console, GPLLNK leaves through `B @>0060`, XMLLNK reads the table at >0CFA. In 70 programs from
  disks it named 165 calls. The other 480 go to the programs' own routines; ten of these have the word 8 or 10, for a
  delay.
- `GplXmlAnalyzer` gives the same names to `XML >06` and so on in GPL, also without a console ROM.
- `TiPabAnalyzer` types a constant file control block (`TI_PAB`) and its name, with a comment such as `PAB: open, DIS/VAR
  80, output; buffer >1000 in video RAM`. It looks for a device name after nine bytes that fit and its length,
  because the program copies the block to video RAM and nothing points to it there. `tools/recon/ti99/pabs.py` counts
  them: 308 in 932 programs from disks, 73 in 198 GROMs, 15 in 163 ROMs. A block that the program builds, or one whose
  name is typed in, is not found.

### As built: text (`grm-1.12.16`)

- **Two forms:** ASCII, and ASCII + >60, which is how TI BASIC and Extended BASIC keep characters on the screen (charset
  `x-ti-basic-screen`, types `TiScreenString` and `TiScreenPascalString`). The two have no byte in common. Small letters
  are shown as small capitals; the listing shows them as they are.
- **Evidence:** graphics often read as letters, and TI text seldom ends in a 0, so something must give the length:
  - the text of a GPL `HTEXT` or `VTEXT`; ASCII is accepted as it is, the other form must read as words;
  - what a GPL `MOVE` copies from a constant GROM address, when the count is constant too;
  - a byte with the length before the text;
  - R1 and R2 at a `BL` or `BLWP`, when they are constant (`TmsPortsAnalyzer`): VMBW takes the address and count there.
- **Words:** except in `HTEXT`, three letters in a row, a vowel, and three quarters letters or digits. In the higher form
  also only capitals, and no four codes in order: games draw pictures with those.
- In 174 GROMs this and Ghidra's own search type some 12,600 texts, in 91 cartridge ROMs 510 and in 70 programs from
  disks 950, and the code found stays the same.
- **Not found:** a table of texts of one length, and text whose address or length is computed or stands in words after
  the call.

## 5. Cartridge ROM pages **[hw]**

| MAME type | Entries | Pages |
|---|---|---|
| `standard` | 241 | none: up to 8K ROM and five GROMs |
| `gromemu` | 35 | emulated GROM; the ROM, if more than 8K, is paged by address like `paged16k` but with more pages |
| `paged16k` | 28 | 8K at >6000. A write to >6000, >6004... gives page 0; to >6002, >6006... page 1 |
| `paged12k` | 2 | Extended BASIC: >6000-6FFF fixed, 4K pages at >7000, picked as above |
| `mbx` | 10 | >6000-6BFF fixed, 1K RAM at >6C00, 4K pages at >7000 picked by the VALUE written to >6FFE |
| `paged7` | 1 | 4K pages at >7000 picked by a write to >7000, >7002, >7004 or >7006 |
| `paged379i` | none in the list | up to 128K; bits 1-4 of the address, inverted |
| `super` | 1 | 32K RAM in four pages, picked through the CRU |
| `minimem` | 1 | 4K ROM at >6000, 4K RAM at >7000 |

- Page 0 is the home block and the others are overlays. Do `paged16k`, `gromemu` and `paged12k`
  first, all picked by address; `mbx` when a title needs it.
- **The address picks the page and the value does not matter**, except for `mbx`, which is a plain
  `register-write`. The strategy is `address-latch`, which finds the store by its p-code.
- The console writes a word as two bytes, low byte first **[hw]**, so a word write to >6002 also
  touches >6003. It picks the same page.

### As built: the cartridge loader (`grm-1.12.5`)

`TiCartridgeLoader` reads a raw dump or a `.rpk` package. Page 0 is in `CART_ROM`, and the others are
overlays `CART_PAGE_B1` and up, made by the loader. When every page has the same 4K at >6000, only
>7000-7FFF is an overlay.

- **Header lists.** Each start address becomes a function with the name from the list. An odd address
  is rounded down, as the CPU does. Many dumps hold other data in the header's unused words, so a
  list that leaves the ROM is ignored; only a bad program list in page 0 refuses the file.
- **Entry table.** A ROM started by GPL usually has no header. `XML >70`-`>7F` jump through the words at
  >6010, `>80`-`>8F` through those at >6030 (console ROM, table at >0CFA). Nothing gives the length, so
  reading stops at the first word that cannot be a code address, or where the code begins. The
  functions are `XML_70` and so on.
- **Workspace vector.** Frogger, Popeye and Q-Bert (Parker Brothers) start with >55, a count, and a
  {workspace, start} pair at >6002. That start is labelled `start`. How their GROM uses it was not checked.
- **ROM or GROM.** Both start with >AA and lists at >6000. The first instruction of each program tells
  them apart: in 284 titles all 86 ROM pages with a program list pass, and 2 of 155 GROMs do.
- **Dumps in several files.** C is the ROM, D its second page, G the GROM, as the extension or the last
  letter of the name. The others are looked for beside the file, in its zip, and in the zips beside
  that. A 12K cartridge dumped this way has its fixed 4K in both files.
- **Which files are claimed.** Preferred: a package, a ROM with a program list that starts like code,
  and a `.c` file without a header when its GROM is with it. Other `.c`, `.d` and `.bin` files of a
  possible size are offered only.
- **Not loaded:** GROM, which is reported with its program names (`grm-1.12.7`), and packages for the
  boards `mbx`, `super`, `pagedcru` and `paged7`, which are refused with the reason. No real `.rpk`
  was at hand: the reader is tested on packages made from MAME's description of the format.

### As built: page switching (`grm-1.12.10`)

`tools/recon/ti99/pageswitch.py` finds the switches in 26 paged cartridges. There are three styles:

- **The code after the store is other code.** Dig Dug, Shamus, Computer War, Pole Position, Jungle Hunt,
  Star Runner and others. The next instruction comes from the new page, at the next address.
  `TiPageSwitchAnalyzer` continues there. A store with the language's `page` bit ends with a call, because
  the decompiler follows only calls into another address space, and a reference gives the target.
- **The routine that switches is in both pages**, or in the 4K that does not change. Extended BASIC, Strike
  Three, Barrage, Micro Pinball II. The store gets a comment, and the code stays in one piece.
- **The page address is in RAM** and the store goes through it. Pac-Man, Ms. Pac-Man, Donkey Kong, Moon
  Patrol. All four do it in a far-call routine, see the next section.

Where all 8K switches, code is always in a page itself, so its page is known. Where only >7000-7FFF
does (`paged12k`), `TiBankingAnalyzer` tracks the page along the flow and sends calls and
accesses from the fixed 4K to the right one.

### As built: calls into the other ROM page (`grm-1.12.33`)

Many paged cartridges have a far-call routine in every page. It switches the page, jumps to an address that the
words after the `BL` give, and comes back. `TiFarCall` runs that routine for each call, with everything it does
not know left open, until it jumps to a computed address. So it needs no list of forms. Those seen: the word is
the address (Barrage, Micro Pinball II), the second of two words is (Micro Tennis), it is a number in a table
(Strike Three), or it goes into a `B @x` written to RAM (Junkman Junior).

`TiFarCallAnalyzer` gives the call the routine in the other page as its target, makes the words data and
goes on after them. Barrage goes from 32 to 2512 instructions. An address that is in a register before the call
is not found, nor is one behind a condition.

Pac-Man, Ms. Pac-Man, Donkey Kong and Moon Patrol keep the address that selects the current page in a RAM word
(>83BE, >8304 or >8300). Their routine flips it with `XOR` and stores through it (`grm-1.12.32`). The
start-up code of each page sets the word to its own page, `LI R0,>6022 / MOV R0,@>8304`, so
`TiFarCall.pageCells` finds the word and its value in the ROM, and the run starts with it. Pac-Man goes from 1784
to 2623 instructions.

### As built: BASIC programs (`grm-1.12.17`)

`TiProgramLoader` also loads BASIC programs, in either form that Extended BASIC saves. `TiBasicProgram` reads them.

| | PROGRAM file | INT/VAR 254 file |
|---|---|---|
| header | check, table end, table start, top | first record: `>ABCD`, table start, table end, check, top |
| then | the memory from start to top | the same, in records |

The check is end XOR start, negated for a protected program. The table has a number and an address for each line, the
highest line first. The byte before that address is the length, and the line ends with 0. Of 5577 different programs on
disks, all but 35 of the PROGRAM kind read without a fault.

Most files were saved from video RAM. The loader puts every program where Extended BASIC runs it with the memory
expansion, ending at `>FFE7`, and corrects the table. Hidden machine code is written for that place.

`CALL LINK("NAME")` looks the name up in a table that goes down from `>3FF8`. A program with hidden code writes its own
entry there with `CALL LOAD`. `TiBasicProgram` reads those that have constant values, so `TiBasicAnalyzer` can mark the
code. It does the same for the interrupt hook at `>83C4`. What `CALL LOAD` writes to low RAM is loaded too. A name that
comes from an object file, `CALL LOAD("DSK1.X")`, needs that file. The loader looks for it beside the program, also in a
disk image, and loads it as Extended BASIC does (`grm-1.12.41`): at the first free address, `>24F4` at first, with its
names below those in the table. On disks, 217 such files are beside their program and define 311 of the names.

Most hidden code runs in low RAM. The program first starts a small routine, `CALL LINK("A")` at `>FF30`, that copies four
words to `>2000`, the names up to `>3FFF` and the code to `>24F4` (`grm-1.12.39`). The lengths and addresses are in a
block that the routine names, and they must fit each other. All 225 programs with this routine do. They resolve 1417 of
the 1446 names that those programs start. The loader makes the same copy, and every name in the table becomes a function.

`CALL INIT` puts Extended BASIC's routines at `>2000` to `>24F3`, with vectors from `>2008` (NUMASG) to `>2034` (ERR). They are
the symbol set `ti-xb-utilities`, for BASIC programs only.

### As built: jump tables (`grm-1.12.26`, `grm-1.12.37`)

The decompiler does not know that the CPU reads words at even addresses only, nor often how long a table is. In 90
cartridges it got 17 of about 55 tables wrong (Parsec, Frogger, Q*bert, Extended BASIC), and missed others.
`TmsJumpTableAnalyzer` runs before the stock switch analyzer and reads the tables itself. `TmsJumpTableOverrideAnalyzer`
gives them to the decompiler, so that the C has them too.

`TmsJumpTable` looks back from the `B` for the word that is loaded from a table. It does with each word what the code does
on the way to the jump: nothing, when the words are addresses, or for instance `ANDI R2,>FF / AI R2,>6606`. The table
ends before a word that leads to no code, at its own lowest target, where the table of another jump begins, or at the
limit that a `CI` gives. Without such a load, `B @x(Rn)` can jump into a row of `B @y` or `JMP`. An entry can have more
than one word: Frogger's list at >6160 has pairs, `MOV *R4+,R8 / MOV *R4+,R10 / B *R8`.

The labels of an override are in a namespace inside the function. Stock Ghidra's scan for contiguous functions reads a
switch as a jump to its first case and tries to make a function there. With such a label that fails, after the case was
taken out of its function: a thousand bytes of Parsec were in no function, and had lost their port comments. So the TI
loaders turn that scan off (`TiAnalysisDefaults`), and `ContiguousFunctionJumpAnalyzer` runs in its place (`grm-q83o`).

`FunctionBodiesAnalyzer` (`grm-1.12.38`; it runs on the 6502 family, 65816 and SPC700 too, `grm-th0u`, `grm-oz3m`)
adds code that is in no function to the function that jumps to it, and makes a function of the target of a computed
call, or of a jump from another bank (`grm-x4bg`). It runs after the stock constant analysis, which finds some targets
only while the code is in no function.
In a program that was imported before this, the option is still on, and the analyzer writes no overrides.

`TmsNegativeTable` is for one form more. Extended BASIC runs a statement by its token with `AI R7,>FEAC / JGT /
MOV @>69FC(R7),R7 / JLT / B *R7`. The index is never above 0, so the table ends at `>69FC` and is read backwards.

### As built: the program loader (`grm-1.12.8`)

`TiProgramLoader` reads what the Editor/Assembler runs, into `machines/ti994a-ea.yaml`: the console with 32K
and the Editor/Assembler's routines (`VSBW` >210C and so on) in low RAM. The numbers are from 1378 disks, read with
`tools/recon/ti99/diskfiles.py`: 1250 memory images and 1134 object files.

- **Memory image** (option 5): a word that says whether another file follows (>FFFF or 0), a length, a load
  address, then the bytes. The length counts these 6 bytes in 870 files and not in 340, so it is only an upper
  limit. The next file has the same name with the last letter one higher; it is looked for beside the first
  and loaded with it. The program starts at the first file's load address.
- **Object code** (option 3): 80-byte records of tagged words, as text or compressed. Relocatable code goes
  to >A000, or where the option says. A `REF` is a chain through the words that need the name. The
  Editor/Assembler's names get their address; others stay 0 and are in the relocation table with their name.
  A `DEF` is a label, and a function when it begins like a routine.
- **Containers:** TIFILES and v9t9 headers, 128 bytes each, give the file type. A raw file is taken when its
  length word is exact or its records are complete.
- **Not loaded:** files over the console ROM or ports, and BASIC programs (`grm-1.12.17`).

### As built: disk images (`grm-1.12.9`)

`TiDiskFileSystem` opens a sector dump (`.dsk`, 90K to 360K, up to 768 more bytes for a bad-sector map) as a
flat container. All 1378 disks read: 13670 files, and one left out for a bad sector list.

- Sector 0 has the name, the number of sectors at 10 and `DSK` at 13; sector 1 lists the file descriptors.
- A descriptor gives the pieces of a file from byte 28, three bytes each: 12 bits for the first sector, 12 for
  the number of the piece's last sector counted in the file.
- **A member is the file in a TIFILES container**, because the type is only in the descriptor. The program
  loader reads it, and finds the later files of a split program on the same disk.
- Characters that a path cannot have become `_`, so `GAME/O` is `GAME_O`. The disk's own name is an attribute.
- Track dumps (PC99) are not read: none of the disks is one.

## 6. What in this repo assumes a 6502 **[schema]**

- **Fixed (`grm-1.12.22`):** the shared gate accepted any CPU with 16-bit addresses. It is now
  `AnalyzerGates.is6502OrSpc700`, by processor name, and no analyzer of this extension runs on a plain
  TMS9900 program (`AnalyzerGatesTest`). An analyzer meant for the TI must say so.
- **Fixed (same bead):** `PointerTableAnalyzer` reads its words in the program's byte order.
- `inline_calls` types its word and pointer arguments through Ghidra data types, which follow the
  Program's byte order. Its call matching is for `JSR`; `BLWP @DSRLNK` needs `grm-1.12.14`.
- **Words after `BL` and `BLWP` (`grm-1.12.23`):** `TmsInlineWordsAnalyzer` follows the called
  routine's code to count the words it reads through R11 or R14, on every path. About one routine in
  ten takes some. A list with an end marker has no count that holds
  for every call. It is counted for each call, from the words there, when the routine tests them with
  `CI`, also after `SWPB` or `ANDI` (`grm-1.12.44`): Donkey Kong and Moon Patrol send words to the video
  chip up to one with the low byte >81.
- **Loops over the arguments (`grm-1.12.45`)**, from Moon Patrol, Donkey Kong and Ms. Pac-Man:
  - A word that the routine counts with, such as a place on the screen, is forgotten at the first `INC`.
  - If that gives no count, the numbers that the routine puts in registers are followed too, for
    a list that is read with a counter. A call on the way forgets the registers that it can change.
  - A far call or a list call inside the routine takes its own words.
  - Moon Patrol >70C2 reads its word with `MOV *R11,R3` and returns to it. A word below >0200 is no
    instruction, and the CPU goes on after it, so it becomes data.
  - Zeros after a far call mean that it does not come back (Ms. Pac-Man, page 1 >73D4).
- **Pieces of code of one size (`grm-1.12.45`):** `MOVB x,R6 / SRL R6,5 / AI R6,base / B *R6` jumps to one of
  several pieces of 8 bytes. `TmsJumpTable` counts those that begin with `B` or `BL`, and the one after them.
- **Back in its own workspace (`grm-1.12.40`):** a routine that `BLWP` started can use the console's registers with `LWPI
  >83E0` and then go back to its own with `LWPI`. Its R14 is then still there. The vector says which workspace is its own.
  Copies of DSRLNK in Infocom's loaders and five other programs do this.
- **Return address in the last branch (`grm-1.12.40`):** `MOV R11,@x`, where x is the operand of the `B @>0000` at the
  end. 41 of 932 disk programs have such routines.
- **More of the same (`grm-1.12.35`)**, from programs on disk:
  - A return address on a stack in a register (`MOV R11,*R10+`, later `DECT R10`, `MOV *R10,R11`) is followed.
  - When no count holds for every call, the routine is followed with the words of the call at hand. So an
    address, a length and that much text are skipped (Parsec on disk, >A91C).
  - A copy of GPLLNK takes its word and leaves through >0060 in the console.
  - A routine that a `BLWP` routine calls can take words through R14 as well (EDITINST).
  - **c99 programs:** `BL *R12` calls the function whose address is the next word, through code in the
    scratchpad, and `BL R15` is a push. A program with at least three of each is taken for one, and its calls
    get a reference to the function. RAMPAGE goes from 103 to 5582 instructions with it.
- `ParamReturnAnalyzer` looks for A, X, Y and carry, so it stays off. The register file makes most of
  its work unnecessary.
- `MapCompiler` takes the address width from the language id, so nothing there needs a change.
- `BankContext` lists the bank analyzers by class. The TI's is not there, because only 6502 and SPC700
  analyzers ask it (`grm-1.12.10`).

## 7. Files

`machines/ti994a.yaml`; `machines/fragments/` pieces only when a second machine needs them. GROM gets
`machines/ti994a-grom.yaml`. Languages: `data/languages/tms9900.*` and `gpl.*`, processors `TMS9900`
and `GPL`, both `BE:16`.

## 8. What each bead does with this

| Bead | From this file |
|---|---|
| `grm-1.12.2` language | Section 1, starting from the prototype. |
| `grm-1.12.3` vectors | Done: every case runs in mode 0 and, where it applies, in mode 2 ([testing.md](testing.md)). |
| `grm-1.12.4` descriptor | Section 4. |
| `grm-1.12.5` cartridges | Section 5's types. |
| `grm-1.12.6`, `.7` GPL, GROM | Section 2. |
| `grm-1.12.10` paging | Section 5: address mask, and stores found without 6502 names. |
| `grm-1.12.11` workspaces | Done, see section 1. |
| `grm-1.12.13` ports | Section 3. |

## 9. Sources

- Texas Instruments, *TI-99/4A Editor/Assembler* manual: section 24.2 (memory, GROM addresses, video
  RAM), 24.3.1 (scratchpad), 24.3.2 (CRU), 24.3.3 (interrupts), 4.1 (addressing), and the `XOP`
  section. Read from a scan's text layer, which is often misread; addresses were cross-checked with
  MAME where both have them. The text layer lost the addresses of the cells >83C2-83DF (manual page 406,
  "24.3.1"); they were read from the console ROM's code instead.
- A TI-99/4A console ROM (SHA-256 of the joined 8K starts `599da51e`): scratchpad cells, interrupt
  routine. Addresses only; no code was copied.
- Texas Instruments, *TMS 9900 Microprocessor Data Manual*: byte operands, vectors.
- MAME: `ti/ti99_4x.cpp`, `bus/ti99/internal/datamux.cpp` (decoding and mirrors),
  `bus/ti99/gromport/cartridges.cpp` (page schemes), `cpu/tms9900/tms9900.cpp`,
  `hash/ti99_cart.xml` (counts). Facts only; no code or tables were copied.
- Not used: Thierry Nouspikel's TI-99 pages, the reference most others cite. The site refuses
  automated downloads. A person should check the cartridge header and GPL details there.
