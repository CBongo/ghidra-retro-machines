/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package retromachines.dispatch;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import ghidra.app.util.PseudoDisassembler;
import ghidra.app.util.PseudoInstruction;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;

import retromachines.flow.EntryReferences;
import retromachines.flow.MosOperands;
import retromachines.w65816.dispatch.W65816JumpTables;
/**
 * Pure(ish) logic for grm-j2kl: the "JSR inline jump table" / SMB "JumpEngine" idiom. A
 * subroutine ({@code JMP (P)} through a zero-page pointer {@code P}) pops its OWN return
 * address off the stack and indexes a word table laid out immediately after the {@code JSR}
 * that called it, rather than ever returning to the caller. Ghidra, not knowing this, disassembles
 * the table bytes as ordinary fall-through code and never reaches any of the real targets.
 *
 * <p><b>The dispatcher shape</b> (see the bead for the worked SMB and db3 examples): a bounded,
 * branch-free instruction run that
 * <ol>
 * <li>doubles the dispatch index in {@code A} with a single {@code ASL A} and captures it in
 * {@code Y} with {@code TAY} -- BEFORE it is clobbered by the {@code PLA}s below (the index may
 * also arrive in {@code X} and be copied over by a leading {@code TXA}, as in megaman's 9562,
 * grm-gipk.31);</li>
 * <li>pops the just-pushed return address with {@code PLA / STA zp} (low byte) then
 * {@code PLA / STA zp+1} (high byte) -- the two bytes of a pointer {@code loAddr}/{@code loAddr+1}
 * that, at the call site, equals {@code JSR+2};</li>
 * <li>reads {@code LDA (loAddr),Y} at {@code Y = 2*index + 1} and stores it to a zero-page cell
 * {@code p} -- entry {@code index}'s low byte, which sits at {@code JSR+3 + 2*index} (the table
 * immediately after the {@code JSR});</li>
 * <li>increments {@code Y} and repeats the indirect load, storing to {@code p+1} -- the entry's
 * high byte;</li>
 * <li>terminates with {@code JMP (p)} -- the actual dispatch.</li>
 * </ol>
 * Harmless register-save/restore noise (a {@code STY}/{@code STX} before the index is captured,
 * a restoring {@code LDY} after both loads, as in the db3 shape; or an ABSOLUTE save into a RAM
 * cell that the {@code LDY} reads back, as in punchout's aea3, grm-4kgk) is tolerated; anything else --
 * in particular a conditional branch, or an inline-ARGUMENT routine that pops, modifies and
 * re-pushes its return address before an {@code RTS} -- is declined.
 *
 * <p><b>Per call site</b> ({@link #tableEntries}), the table right after the {@code JSR} is
 * bounded by the lowest target lying after it, or by the first word that cannot be a target;
 * see {@link #scanTable}.
 *
 * @see <a href="urn:bead:grm-j2kl">grm-j2kl</a>
 */
public final class InlineJumpTableDispatch {

	/** "About 24 instructions" per the design: the dispatcher body's straight-line walk budget. */
	private static final int MAX_DISPATCHER_STEPS = 24;

	/** {@code JMP abs} trampolines followed before the dispatcher body (grm-gipk.26). */
	private static final int MAX_TRAMPOLINE_HOPS = 2;

	/** Hard cap on how many table entries a single call site may contribute (design: 128). */
	public static final int MAX_TABLE_ENTRIES = 128;

	private InlineJumpTableDispatch() {
	}

	/**
	 * Whether the instructions starting at {@code entry} are conclusively recognized as (or
	 * conclusively NOT) a JSR-inline-jump-table dispatcher body. Returns {@code null} --
	 * inconclusive, do not cache -- if the walk runs off the end of currently disassembled code;
	 * the caller should retry later once more of the program is disassembled.
	 */
	public static Boolean recognizeDispatcher(Program program, Address entry) {
		Listing listing = program.getListing();

		int aslCount = 0;
		// The index arrived in X and was copied to A (megaman 9562 and kin, grm-gipk.31).
		boolean indexFromX = false;
		boolean ySet = false;
		int yOffset = 0;
		int plaCount = 0;
		Address loAddr = null;
		Address hiAddr = null;
		int loadCount = 0;
		Address pAddr = null;
		Integer firstLoadYOffset = null;
		// The PHA/PLA variant (grm-gipk.4, megaman3 8023): the lo byte is parked on the stack
		// instead of stored. 0 = not in use; 1 = lo byte pushed, awaiting the hi load; 2 = hi byte
		// stored at hiVectorAddr, awaiting the balancing PLA; 3 = PLA'd and stored, vector complete.
		int parkState = 0;
		// The TAX/STX variant (grm-gipk.26, metroid_u c27c): the same parked-lo-byte states, with
		// the lo byte waiting in X (TAX) and landing in the vector's low cell by STX, not PLA/STA.
		boolean parkedInX = false;
		Address hiVectorAddr = null;
		// ABSOLUTE register saves (punchout aea3: STY $04c9 ... LDY $04c9, grm-4kgk; cv2 9e7e saves
		// both X and Y, grm-gipk.32): the RAM cells written, which a restore must read back.
		List<Address> absoluteSaves = new ArrayList<>(2);
		// lifeforce ef1a (grm-gipk.32): the lo byte parked in a zero-page TEMP cell (STA $03), the
		// hi byte stored into the vector, then LDA $03 / STA $00 completes it.
		boolean parkedInCell = false;
		Address parkedCell = null;
		// bionic d7e1 (grm-gipk.32): the X-parked lo byte stored (STX p) BEFORE the hi (STA p+1).
		Address xStoredLo = null;
		// dbz_datach c9f0 (grm-gipk.32): the popped pointer bumped by CLC / ADC #1 ... ADC #0 in place
		// of an INY, so the first entry load runs at Y = 2*index, not 2*index + 1.
		boolean carryCleared = false;
		int pointerBias = 0;
		boolean hiCarryAdded = false;

		// What the NEXT instruction is required to be, set by PLA / the indirect-Y load.
		final int PENDING_NONE = 0;
		final int PENDING_PLA_STORE = 1;
		final int PENDING_LOAD_STORE = 2;
		int pending = PENDING_NONE;

		// A plain JMP abs trampoline (metroid_u's banked "$8024: JMP $C27C", grm-gipk.26) pushes
		// nothing, so the dispatcher behind it still pops the JSR's own return address.
		Address pc = entry;
		for (int hop = 0; hop < MAX_TRAMPOLINE_HOPS; hop++) {
			Instruction instr = listing.getInstructionAt(pc);
			if (instr == null) {
				return null;
			}
			if (opcodeByte(instr) != 0x4c) {
				break;
			}
			Address[] flows = instr.getFlows();
			if (flows.length != 1 || flows[0].equals(pc)) {
				return Boolean.FALSE;
			}
			pc = flows[0];
		}
		for (int step = 0; step < MAX_DISPATCHER_STEPS; step++) {
			Instruction instr = listing.getInstructionAt(pc);
			if (instr == null) {
				return null; // not (yet) disassembled -- inconclusive
			}
			Shape shape = shapeOf(instr);
			FlowType ft = instr.getFlowType();

			// The terminator: JMP (p), only valid once both bytes of the entry are loaded.
			if (loadCount == 2 && pending == PENDING_NONE && isIndirectJump(instr) &&
				zeroPageIndirectOperand(instr) != null &&
				zeroPageIndirectOperand(instr).equals(pAddr)) {
				return Boolean.TRUE;
			}

			if (ft.isConditional() || ft.isCall()) {
				return Boolean.FALSE;
			}
			if (ft.isJump() || ft.isTerminal()) {
				// Any other jump/return (including a plain JMP, or RTS/RTI as in the distinct
				// inline-ARGUMENT idiom) is not this shape.
				return Boolean.FALSE;
			}

			if (pending == PENDING_PLA_STORE) {
				if (parkState == 0 && plaCount == 1 && !carryCleared &&
					Integer.valueOf(0).equals(MosOperands.constantCarry(instr))) {
					carryCleared = true;
					pc = instr.getFallThrough();
					continue;
				}
				if (parkState == 0 && plaCount == 1 && carryCleared && pointerBias == 0 &&
					isAdcImmediate(instr, 1)) {
					pointerBias = 1;
					pc = instr.getFallThrough();
					continue;
				}
				if (parkState == 0 && plaCount == 2 && pointerBias == 1 && !hiCarryAdded &&
					isAdcImmediate(instr, 0)) {
					hiCarryAdded = true;
					pc = instr.getFallThrough();
					continue;
				}
				if (parkState == 0 && ((carryCleared && pointerBias == 0) ||
					(plaCount == 2 && pointerBias == 1 && !hiCarryAdded))) {
					return Boolean.FALSE; // a half-done pointer bump
				}
				Address zp = directZeroPageStoreAddress(instr);
				if (shape != Shape.STA || zp == null) {
					return Boolean.FALSE;
				}
				if (parkState == 2) {
					// the parked lo byte lands in the cell just below the stored hi byte
					if (hiVectorAddr == null || !hiVectorAddr.equals(zp.add(1))) {
						return Boolean.FALSE;
					}
					pAddr = zp;
					parkState = 3;
					loadCount = 2;
					pending = PENDING_NONE;
					pc = instr.getFallThrough();
					continue;
				}
				if (plaCount == 1) {
					loAddr = zp;
				}
				else { // plaCount == 2
					if (loAddr == null || !zp.equals(loAddr.add(1))) {
						return Boolean.FALSE;
					}
					hiAddr = zp;
				}
				pending = PENDING_NONE;
				pc = instr.getFallThrough();
				continue;
			}
			if (pending == PENDING_LOAD_STORE) {
				// The Y restore may also sit BETWEEN the high-byte load and its store (tmnt's
				// c702: LDA ($00),Y; LDY $03; STA $03; JMP ($0002), grm-qa5z) -- harmless there
				// too, since LDY leaves A alone and Y is not read again.
				if (loadCount == 1 && isYRestore(instr, absoluteSaves)) {
					pc = instr.getFallThrough();
					continue;
				}
				// The lo byte goes on the stack instead of into a cell (megaman3 JumpEngine).
				if (loadCount == 0 && parkState == 0 && (shape == Shape.PHA || shape == Shape.TAX)) {
					parkState = 1;
					parkedInX = shape == Shape.TAX;
					pending = PENDING_NONE;
					pc = instr.getFallThrough();
					continue;
				}
				if (parkState == 1 && parkedInX && xStoredLo == null && shape == Shape.STX) {
					xStoredLo = directZeroPageStoreAddress(instr);
					if (xStoredLo == null) {
						return Boolean.FALSE;
					}
					pc = instr.getFallThrough();
					continue;
				}
				Address zp = directZeroPageStoreAddress(instr);
				if (shape != Shape.STA || zp == null) {
					return Boolean.FALSE;
				}
				if (parkState == 1 && xStoredLo != null) {
					// the hi byte lands just above the already-stored lo byte: vector complete
					if (!zp.equals(xStoredLo.add(1))) {
						return Boolean.FALSE;
					}
					pAddr = xStoredLo;
					parkState = 3;
					loadCount = 2;
					pending = PENDING_NONE;
					pc = instr.getFallThrough();
					continue;
				}
				if (parkState == 1) {
					// hi byte stored; the balancing PLA must now pop the lo byte into zp-1.
					hiVectorAddr = zp;
					parkState = 2;
				}
				else if (loadCount == 0) {
					pAddr = zp;
				}
				else { // loadCount == 1, second (high) byte
					if (pAddr == null) {
						return Boolean.FALSE;
					}
					if (!zp.equals(pAddr.add(1))) {
						// lifeforce: the first store went to a temp cell; the vector's lo byte is
						// copied in from it after this hi store (LDA temp / STA zp-1).
						if (parkState != 0 || zp.getOffset() == 0) {
							return Boolean.FALSE;
						}
						parkedInCell = true;
						parkedCell = pAddr;
						hiVectorAddr = zp;
						parkState = 2;
						pending = PENDING_NONE;
						pc = instr.getFallThrough();
						continue;
					}
				}
				if (parkState != 2) {
					loadCount++;
				}
				pending = PENDING_NONE;
				pc = instr.getFallThrough();
				continue;
			}

			switch (shape) {
				case TXA:
					// The index in X (TXA / ASL A / TAY, grm-gipk.31): only once, before the ASL.
					if (indexFromX || aslCount != 0 || ySet || plaCount != 0) {
						return Boolean.FALSE;
					}
					indexFromX = true;
					break;
				case ASL:
					if (!isAccumulatorMode(instr) || ySet) {
						return Boolean.FALSE;
					}
					aslCount++;
					break;
				case TAY:
					if (ySet || aslCount != 1) {
						return Boolean.FALSE;
					}
					ySet = true;
					yOffset = 0;
					break;
				case INY:
					if (!ySet) {
						// cv3 e886 (grm-gipk.32): a second entry whose callers load the doubled
						// index into Y themselves (LDY $0565 / JSR $e886), so the walk opens with
						// the INY. Only as the very first instruction.
						if (step != 0 || aslCount != 0 || indexFromX || plaCount != 0 ||
							!absoluteSaves.isEmpty()) {
							return Boolean.FALSE;
						}
						ySet = true;
						yOffset = 0;
					}
					yOffset++;
					break;
				case DEY:
					if (!ySet) {
						return Boolean.FALSE;
					}
					yOffset--;
					break;
				case PLA:
					if (parkState == 1 || parkState == 3) {
						return Boolean.FALSE; // PLA before the hi load, or a second one
					}
					if (parkState == 2) {
						if (parkedInX || parkedInCell) {
							return Boolean.FALSE; // nothing was pushed to balance
						}
						pending = PENDING_PLA_STORE; // balances the parked PHA
						break;
					}
					if (loAddr != null && hiAddr == null && plaCount != 1) {
						return Boolean.FALSE; // stray PLA between the pair and its use
					}
					if (plaCount >= 2) {
						return Boolean.FALSE;
					}
					plaCount++;
					pending = PENDING_PLA_STORE;
					break;
				case LDA: {
					if (parkedInCell && parkState == 2) {
						Address from = directZeroPageLoadA(instr);
						if (from == null || !from.equals(parkedCell)) {
							return Boolean.FALSE;
						}
						pending = PENDING_PLA_STORE; // the same STA zp-1 completion as the PHA form
						break;
					}
					Address indirectBase = indirectIndexedYOperand(instr);
					if (indirectBase == null || hiAddr == null || !indirectBase.equals(loAddr) ||
						!ySet || loadCount >= 2 || parkState >= 2) {
						return Boolean.FALSE;
					}
					if (parkState == 1) { // second (high) load of the PHA/PLA variant
						if (firstLoadYOffset == null || yOffset != firstLoadYOffset + 1) {
							return Boolean.FALSE;
						}
					}
					else if (loadCount == 0) {
						if (yOffset + pointerBias != 1) {
							return Boolean.FALSE;
						}
						firstLoadYOffset = yOffset;
					}
					else { // loadCount == 1
						if (firstLoadYOffset == null || yOffset != firstLoadYOffset + 1) {
							return Boolean.FALSE;
						}
					}
					pending = PENDING_LOAD_STORE;
					break;
				}
				case STY:
				case STX: {
					if (parkedInX && parkState == 2) {
						// the X-parked lo byte lands just below the stored hi byte
						Address zp = shape == Shape.STX ? directZeroPageStoreAddress(instr) : null;
						if (zp == null || hiVectorAddr == null || !hiVectorAddr.equals(zp.add(1))) {
							return Boolean.FALSE;
						}
						pAddr = zp;
						parkState = 3;
						loadCount = 2;
						break;
					}
					// Harmless register-save noise, only before the index is captured: to zero page,
					// or to an absolute RAM cell (never a mechanism register -- that is a bank switch).
					if (ySet) {
						return Boolean.FALSE;
					}
					if (directZeroPageStoreAddress(instr) == null) {
						Address cell = absoluteRamRegisterSave(program, instr);
						if (cell == null || absoluteSaves.size() >= 2 || absoluteSaves.contains(cell)) {
							return Boolean.FALSE;
						}
						absoluteSaves.add(cell);
					}
					break;
				}
				case LDY: {
					// Harmless restore, only after both loads are done.
					if (loadCount != 2 || !isYRestore(instr, absoluteSaves)) {
						return Boolean.FALSE;
					}
					break;
				}
				case LDX: {
					// Harmless X restore (metroid_u c27c: LDX $69), only after both loads are done.
					if (loadCount != 2 || !isXRestore(instr, absoluteSaves)) {
						return Boolean.FALSE;
					}
					break;
				}
				default:
					return Boolean.FALSE;
			}

			Address fallThrough = instr.getFallThrough();
			if (fallThrough == null) {
				return Boolean.FALSE;
			}
			pc = fallThrough;
		}
		return Boolean.FALSE; // budget exhausted without reaching JMP (p)
	}

	// ---------------------------------------------------------------------
	// Per call site: bound and read the table right after the JSR.
	// ---------------------------------------------------------------------

	/**
	 * One call site's table scan: how the table was ended and the entries kept. Exposed so the
	 * analyzer can log a per-site line and tests can assert on the cut.
	 */
	static final class CallSiteScan {
		final Address tableStart;
		final Cut cut;
		final List<Address> kept;
		/** Tail entries dropped as implausible (only for {@link Cut#INVALID_WORD}). */
		final List<Address> trimmed;
		/** For {@link Cut#ENTRY_REFERENCED}: {@code from <source> (<kind>)}; else null. */
		final String endNote;

		private CallSiteScan(Address tableStart, Cut cut, List<Address> kept,
				List<Address> trimmed, String endNote) {
			this.endNote = endNote;
			this.tableStart = tableStart;
			this.cut = cut;
			this.trimmed = trimmed;
			this.kept = kept;
		}
	}

	/** How a call site's table was ended; see {@link #scanTable}. */
	enum Cut {
		/** The table ran into the lowest target seen so far that lies after the table start. */
		ABOVE_TABLE_TARGET,
		/**
		 * The next entry position is the destination of an existing FLOW reference whose source
		 * lies outside the table (before {@code tableStart}, or in a different address space) --
		 * real code, not a table entry (grm-rnf0; zelda's {@code e691 BEQ $e6b8} into what would
		 * otherwise look like this table's 10th word). A positive bound like
		 * {@link #ABOVE_TABLE_TARGET}: no tail trim, since nothing here is implausible.
		 */
		RAN_INTO_CODE,
		/**
		 * The next entry position carries some OTHER reference from outside the table (not a FLOW
		 * one from before it, which is {@link #RAN_INTO_CODE}): another table's data pointer, a
		 * dispatcher's table load, code reached from after the table (grm-gipk.16.7; see {@link
		 * EntryReferences}). Positive like {@link #RAN_INTO_CODE}: no tail trim.
		 */
		ENTRY_REFERENCED,
		/** The next word is not a usable target (unmapped, RAM/IO, or into the table itself). */
		INVALID_WORD,
		/** Neither happened within {@link #MAX_TABLE_ENTRIES}; the site is declined. */
		DECLINED
	}

	/**
	 * The table entries a {@code JSR} to a recognized dispatcher carries, starting at
	 * {@code jsrAddr + jsr.getLength()} (normally {@code jsrAddr + 3} on 6502), in the JSR's own
	 * address space. Never throws; returns an empty list if nothing usable is found.
	 */
	static List<Address> tableEntries(Program program, Address jsrAddr) {
		Instruction jsr = program.getListing().getInstructionAt(jsrAddr);
		if (jsr == null) {
			return List.of();
		}
		Address tableStart = jsrAddr.add(jsr.getLength());
		return tableEntriesAt(program, tableStart);
	}

	/** As {@link #tableEntries}, but given the table's start address directly (test seam). */
	static List<Address> tableEntriesAt(Program program, Address tableStart) {
		return scanTable(program, tableStart).kept;
	}

	/**
	 * As {@link #tableEntriesAt}, but returns the full {@link CallSiteScan} diagnostics instead of
	 * just the kept entries.
	 *
	 * <p><b>The bound.</b> Words are read in order and the table ends at whichever comes first:
	 * <ul>
	 * <li>the next entry would start at or past the lowest target seen so far that lies after
	 * the table start ({@link Cut#ABOVE_TABLE_TARGET}). JumpEngine tables are laid out
	 * immediately before a handler, so the table ends where that handler begins. Targets BELOW
	 * the table are ignored for this purpose. Handlers routinely sit on both sides of their
	 * table, which is why {@link JumpTableBound#bound}'s {@code LOWEST_TARGET} rule (which
	 * declines as soon as any target is below the table) is not used here: measured on smb it
	 * declined 7 of 12 real tables, all of which this rule bounds exactly -- 921e 3, 92cb 8,
	 * aee2 4, b04f 13, bdc0 9, c282 55 (the enemy-ID table), c892 34;</li>
	 * <li>the next word is not a usable target: unmapped, uninitialized or volatile memory, or
	 * pointing into the table itself ({@link Cut#INVALID_WORD}). smb's 8218 ends this way, at
	 * {@code 00a0} (the {@code LDY #$00} of the next routine), not at a target. Nothing positive
	 * ended such a table, so the words before the invalid one may already be the next routine's
	 * bytes: the tail is trimmed back while its target is implausible ({@link
	 * #plausibleTarget});</li>
	 * <li>otherwise, after {@link #MAX_TABLE_ENTRIES} the site is declined outright ({@link
	 * Cut#DECLINED}, zero entries): nothing ended the table, so no length can be trusted.</li>
	 * </ul>
	 * An earlier draft also stopped at a target falling inside an existing instruction. That is
	 * wrong at this stage: until the call site is repaired, the table's own mis-decode can
	 * straddle a real handler (921e's first target 9224 sits right after the table).
	 */
	static CallSiteScan scanTable(Program program, Address tableStart) {
		return scanTable(program, tableStart, Set.of());
	}

	/**
	 * As {@link #scanTable(Program, Address)}, where {@code own} are the dispatch's own
	 * instructions (the {@code JSR}), whose references never count as {@link Cut#ENTRY_REFERENCED}.
	 */
	static CallSiteScan scanTable(Program program, Address tableStart, Set<Address> own) {
		AddressSpace space = tableStart.getAddressSpace();
		Memory memory = program.getMemory();
		ReferenceManager refMgr = program.getReferenceManager();

		List<Address> trimmed = new ArrayList<>();
		List<EntryReferences.Extent> extents =
			List.of(new EntryReferences.Extent(tableStart, 2L * (MAX_TABLE_ENTRIES + 1)));
		// One position PAST the cap is read, so a table of exactly MAX_TABLE_ENTRIES still sees the
		// cut that ends it (dbz_datach cd73: 128 words, then its lowest target, grm-gipk.32);
		// anything longer ends by the cap with no reason, and is declined below.
		TableScorer.Result<Address, Cut> walked = TableScorer.walk(MAX_TABLE_ENTRIES + 1, (i, before) -> {
			long entryOffset = tableStart.getOffset() + 2L * i;
			if (entryOffset >= lowestAbove(tableStart, before)) {
				return TableScorer.Entry.rejected(Cut.ABOVE_TABLE_TARGET);
			}
			Address entryAddr = tableStart.add(2L * i);
			if (ranIntoCode(refMgr, tableStart, entryAddr)) {
				return TableScorer.Entry.rejected(Cut.RAN_INTO_CODE);
			}
			Address targetAddr = readTarget(memory, space, tableStart, i);
			if (targetAddr == null) {
				return TableScorer.Entry.rejected(Cut.INVALID_WORD);
			}
			EntryReferences.Hit hit =
				i >= 1 ? EntryReferences.find(program, entryAddr, extents, own) : null;
			if (hit != null && hit.strong()) {
				return TableScorer.Entry.rejected(Cut.ENTRY_REFERENCED);
			}
			return TableScorer.Entry.accepted(targetAddr, hit == null ? List.of()
					: List.of(new TableScorer.Term<>(Cut.ENTRY_REFERENCED, W65816JumpTables.LABEL_P)));
		}, TableScorer.HARD_ONLY);
		List<Address> kept = new ArrayList<>(walked.targets());
		Cut cut = walked.endedBy() == null || kept.size() > MAX_TABLE_ENTRIES ? Cut.DECLINED
				: walked.endedBy();
		if (cut == Cut.DECLINED) {
			kept.clear();
		}
		else if (cut == Cut.INVALID_WORD) {
			// Nothing positive ended this table, so its tail may be the following routine's bytes
			// read as words. Over-read entries can only ever be at the tail: trim them from the
			// end. An entry with a plausible target stops the trim, so no entry before it is
			// ever judged. A CROSS-WINDOW entry is also never judged here (grm-rnf0): its bytes
			// are read through the table's own (wrong) bank, so plausibleTarget's verdict on them
			// is meaningless -- only the state-side resolution (BoardBankAnalyzer) can tell
			// whether it is real, once it knows which bank is actually live there.
			while (!kept.isEmpty() && !isCrossWindow(program, tableStart, kept.get(kept.size() - 1)) &&
				!plausibleTarget(program, kept.get(kept.size() - 1))) {
				trimmed.add(0, kept.remove(kept.size() - 1));
			}
		}
		String endNote = null;
		if (cut == Cut.ENTRY_REFERENCED) {
			EntryReferences.Hit h = EntryReferences.find(program,
				tableStart.add(2L * kept.size()), extents, own);
			endNote = h == null ? null : h.describe();
		}
		return new CallSiteScan(tableStart, cut, List.copyOf(kept), List.copyOf(trimmed), endNote);
	}

	/** The lowest of {@code before} lying after the table start, else MAX_VALUE. */
	private static long lowestAbove(Address tableStart, List<Address> before) {
		long lowest = Long.MAX_VALUE;
		for (Address t : before) {
			if (t.getOffset() > tableStart.getOffset()) {
				lowest = Math.min(lowest, t.getOffset());
			}
		}
		return lowest;
	}

	/**
	 * Whether an existing FLOW reference lands at {@code entryAddr} from outside the table --
	 * source strictly before {@code tableStart}, or in a different address space -- meaning this
	 * position is real code the table's own mis-decoded bytes ran into, not a table entry
	 * (grm-rnf0, {@link Cut#RAN_INTO_CODE}). A reference FROM inside the table itself (the
	 * table's own fallthrough garbage, not yet repaired) does not count.
	 */
	private static boolean ranIntoCode(ReferenceManager refMgr, Address tableStart, Address entryAddr) {
		for (Reference ref : refMgr.getReferencesTo(entryAddr)) {
			if (!ref.getReferenceType().isFlow()) {
				continue;
			}
			Address from = ref.getFromAddress();
			if (!from.getAddressSpace().equals(tableStart.getAddressSpace()) ||
				from.getOffset() < tableStart.getOffset()) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether {@code target} -- a table entry resolved by {@link #resolveTarget} -- lands in a
	 * BANKED window (bead grm-rnf0; same notion as {@link SplitDispatchTableAnalyzer#isBanked})
	 * other than the block the table itself lives in. Such a target's bytes, read through the
	 * table's own (base/physical) space, belong to whichever bank the table's HOME block there
	 * holds -- usually not the bank actually live when the dispatcher runs -- so this class must
	 * neither disassemble there nor judge it with {@link #plausibleTarget}; only the state-side
	 * resolution in {@code BoardBankAnalyzer}, which knows the live bank state at the call site,
	 * can tell whether it is real.
	 */
	static boolean isCrossWindow(Program program, Address tableStart, Address target) {
		Memory memory = program.getMemory();
		MemoryBlock tableBlock = memory.getBlock(tableStart);
		MemoryBlock targetBlock = memory.getBlock(target);
		if (tableBlock == null || targetBlock == null || tableBlock.equals(targetBlock)) {
			return false;
		}
		return SplitDispatchTableAnalyzer.isBanked(program, targetBlock);
	}

	/** How many instructions {@link #decodesAsCode} decodes before accepting a target. */
	private static final int PLAUSIBLE_DECODE_STEPS = 8;

	/**
	 * Whether {@code target} could be a handler entry: it does not fall strictly inside an
	 * existing instruction or on defined data, and the bytes there decode along fall-through for
	 * {@link #PLAUSIBLE_DECODE_STEPS} instructions (or up to a return/jump) with no undefined
	 * opcode and no {@code BRK}. An existing instruction starting exactly at {@code target} is
	 * accepted outright. Used only on the tail of a table that ended at an invalid word; see
	 * {@link #scanTable}.
	 */
	public static boolean plausibleTarget(Program program, Address target) {
		Listing listing = program.getListing();
		if (listing.getInstructionAt(target) != null) {
			return true;
		}
		if (listing.getInstructionContaining(target) != null) {
			return false; // mid-instruction of existing code
		}
		if (listing.getDefinedDataContaining(target) != null) {
			return false;
		}
		return decodesAsCode(program, target, false);
	}

	/**
	 * The bytes-only half of {@link #plausibleTarget}: whether the bytes at {@code target} decode
	 * along fall-through for {@link #PLAUSIBLE_DECODE_STEPS} instructions (or up to a return/jump)
	 * with no undefined opcode and no {@code BRK}. Consults no listing state, so the answer does
	 * not depend on what analysis has already disassembled -- what {@code JumpTableBoundAnalyzer}'s
	 * grm-0pen cut needs, since it runs before the over-read it judges is laid down.
	 * <p>
	 * {@code stopAtCall} also accepts at the first call: the bytes after a {@code JSR} are often
	 * the callee's INLINE ARGUMENTS, not instructions (db3's {@code c7a0 LDA #0 / JSR $db47} is
	 * followed by the argument byte {@code 13}, an undefined opcode), so decoding past one rejects
	 * real handlers.
	 */
	public static boolean decodesAsCode(Program program, Address target, boolean stopAtCall) {
		PseudoDisassembler dis = new PseudoDisassembler(program);
		Address at = target;
		for (int i = 0; i < PLAUSIBLE_DECODE_STEPS; i++) {
			PseudoInstruction instr;
			try {
				instr = dis.disassemble(at);
			}
			catch (Exception e) {
				return false; // undefined opcode, or bytes run out mid-instruction
			}
			if (instr == null || "BRK".equals(instr.getMnemonicString())) {
				return false;
			}
			FlowType flow = instr.getFlowType();
			if (flow.isTerminal() || (flow.isJump() && !flow.isConditional()) ||
				(stopAtCall && flow.isCall())) {
				return true;
			}
			at = instr.getFallThrough();
			if (at == null) {
				return true;
			}
		}
		return true;
	}

	/**
	 * Entry {@code i}'s target, or null when that word cannot be a target: unreadable, pointing
	 * into the table itself (up to and including this entry), or landing outside initialized,
	 * non-volatile memory.
	 */
	private static Address readTarget(Memory memory, AddressSpace space, Address tableStart,
			int i) {
		Address entryAddr;
		int lo;
		int hi;
		try {
			entryAddr = tableStart.add(2L * i);
			lo = memory.getByte(entryAddr) & 0xff;
			hi = memory.getByte(entryAddr.add(1)) & 0xff;
		}
		catch (MemoryAccessException | RuntimeException e) {
			return null;
		}
		long target = lo | (hi << 8);
		if (target >= tableStart.getOffset() && target <= entryAddr.getOffset() + 1) {
			return null;
		}
		Address targetAddr = resolveTarget(space, memory, target);
		if (targetAddr == null) {
			return null;
		}
		MemoryBlock block = memory.getBlock(targetAddr);
		if (block == null || !block.isInitialized() || block.isVolatile()) {
			return null;
		}
		return targetAddr;
	}

	/**
	 * Resolves a raw table-entry offset to an {@link Address}, preferring {@code space} (the
	 * table's own address space -- the site's overlay bank, for a table inside a banked window)
	 * but falling back to the underlying physical/base space when {@code space} is itself an
	 * overlay AND has no memory block at that offset. A banked window's overlay space only has a
	 * block over the SWITCHABLE range; an offset landing in the fixed (non-switchable) part of the
	 * address map -- always represented in the base space, exactly like a direct {@code JSR}/
	 * {@code JMP} from that overlay into the fixed bank resolves -- would otherwise look unmapped
	 * purely because it was looked up in the wrong space object, not because it is actually
	 * unreachable. An offset inside the switchable range that resolves to a DIFFERENT bank's copy
	 * is deliberately left alone: that is cross-bank retargeting, explicitly out of scope for this
	 * class (see the class javadoc) and left to the existing machinery (grm-v60).
	 */
	static Address resolveTarget(AddressSpace space, Memory memory, long target) {
		Address inSpace;
		try {
			inSpace = space.getAddress(target);
		}
		catch (RuntimeException e) {
			return null;
		}
		if (memory.getBlock(inSpace) != null) {
			return inSpace;
		}
		AddressSpace physical = space.getPhysicalSpace();
		if (physical.equals(space)) {
			return inSpace; // not an overlay -- nothing else to try
		}
		try {
			Address inPhysical = physical.getAddress(target);
			return memory.getBlock(inPhysical) != null ? inPhysical : inSpace;
		}
		catch (RuntimeException e) {
			return inSpace;
		}
	}

	// ---------------------------------------------------------------------
	// Small instruction-shape helpers (raw opcode bytes, like IndirectJumpConstantPointer's).
	// ---------------------------------------------------------------------

	/** What the dispatcher walk takes an instruction for, read off its p-code. */
	private enum Shape {
		ASL, TAY, TAX, TXA, INY, DEY, PLA, PHA, LDA, LDX, LDY, STA, STX, STY, OTHER
	}

	private static Shape shapeOf(Instruction instr) {
		switch (MosOperands.stackOp(instr)) {
			case PULL_A:
				return Shape.PLA;
			case PUSH_A:
				return Shape.PHA;
			default:
				break;
		}
		switch (MosOperands.loadedRegister(instr)) {
			case 'A':
				return Shape.LDA;
			case 'X':
				return Shape.LDX;
			case 'Y':
				return Shape.LDY;
			default:
				break;
		}
		Character from = MosOperands.transferSource(instr, 'Y');
		if (from != null && from == 'A') {
			return Shape.TAY;
		}
		from = MosOperands.transferSource(instr, 'X');
		if (from != null && from == 'A') {
			return Shape.TAX;
		}
		from = MosOperands.transferSource(instr, 'A');
		if (from != null && from == 'X') {
			return Shape.TXA;
		}
		if (MosOperands.incrementsBy(instr, 'Y', 1)) {
			return Shape.INY;
		}
		if (MosOperands.incrementsBy(instr, 'Y', -1)) {
			return Shape.DEY;
		}
		Character stored = MosOperands.storeRegister(instr);
		if (stored != null) {
			return switch (stored) {
				case 'A' -> Shape.STA;
				case 'X' -> Shape.STX;
				case 'Y' -> Shape.STY;
				default -> Shape.OTHER;
			};
		}
		return MosOperands.isAslAccumulator(instr) ? Shape.ASL : Shape.OTHER;
	}

	private static boolean isAccumulatorMode(Instruction instr) {
		return MosOperands.isAslAccumulator(instr);
	}

	/** {@code JMP} with the plain absolute-indirect operand (opcode {@code 0x6c}). */
	private static boolean isIndirectJump(Instruction instr) {
		FlowType ft = instr.getFlowType();
		return ft.isJump() && ft.isComputed() && opcodeByte(instr) == 0x6c;
	}

	/** The pointer cell of a {@code JMP ($nnnn)}, when that cell is a zero-page address
	 *  (high byte zero) -- null otherwise (not zero page, or not readable). */
	private static Address zeroPageIndirectOperand(Instruction instr) {
		Address a = absoluteOperand(instr);
		return (a != null && a.getOffset() <= 0xff) ? a : null;
	}

	/** {@code STA $nn} (direct zero-page, opcode {@code 0x85}) -- the store address, or null. */
	private static Address directZeroPageStoreAddress(Instruction instr) {
		// also STY $nn (0x84) / STX $nn (0x86) for the harmless-save case
		int op = opcodeByte(instr);
		Character stored = MosOperands.storeRegister(instr);
		if (stored != null && ((stored == 'A' && op == 0x85) || (stored == 'Y' && op == 0x84) ||
			(stored == 'X' && op == 0x86))) {
			return zeroPageOperand(instr);
		}
		return null;
	}

	/** {@code LDY $nn} (direct zero-page, opcode {@code 0xa4}) -- the load address, or null. */
	private static Address directZeroPageLoadAddress(Instruction instr) {
		if (MosOperands.loadedRegister(instr) != 'Y' || opcodeByte(instr) != 0xa4) {
			return null;
		}
		return zeroPageOperand(instr);
	}

	/**
	 * {@code STY $nnnn} / {@code STX $nnnn} (absolute, opcodes {@code 0x8c}/{@code 0x8e}) into a
	 * RAM cell -- the cell, or null. RAM here means a non-volatile block that is writable or has no
	 * bytes behind it; a store into ROM (an NES mapper register) or IO is a mechanism write, never
	 * save noise.
	 */
	private static Address absoluteRamRegisterSave(Program program, Instruction instr) {
		int op = opcodeByte(instr);
		Character stored = MosOperands.storeRegister(instr);
		if (stored == null || !((stored == 'Y' && op == 0x8c) || (stored == 'X' && op == 0x8e))) {
			return null;
		}
		Address cell = absoluteOperand(instr);
		if (cell == null) {
			return null;
		}
		MemoryBlock block = program.getMemory().getBlock(cell);
		if (block == null || block.isVolatile() || (block.isInitialized() && !block.isWrite())) {
			return null;
		}
		return cell;
	}

	/** {@code LDX $nn} (zero page, {@code 0xa6}), or {@code LDX} of an absolute save cell. */
	private static boolean isXRestore(Instruction instr, List<Address> absoluteSaves) {
		if (MosOperands.loadedRegister(instr) != 'X') {
			return false;
		}
		int op = opcodeByte(instr);
		return op == 0xa6 || (op == 0xae && absoluteSaves.contains(absoluteOperand(instr)));
	}

	/** {@code LDA $nn} (direct zero page, opcode {@code 0xa5}) -- the load address, or null. */
	private static Address directZeroPageLoadA(Instruction instr) {
		if (MosOperands.loadedRegister(instr) != 'A' || opcodeByte(instr) != 0xa5) {
			return null;
		}
		return zeroPageOperand(instr);
	}

	/** {@code ADC #value} (immediate, opcode {@code 0x69}). */
	private static boolean isAdcImmediate(Instruction instr, int value) {
		if (opcodeByte(instr) != 0x69) {
			return false;
		}
		Integer v = MosOperands.immediateOperandValue(instr);
		return v != null && v == value;
	}

	/** The Y restore: {@code LDY $nn}, or {@code LDY $nnnn} (opcode {@code 0xac}) reading back a
	 *  cell an absolute save wrote. */
	private static boolean isYRestore(Instruction instr, List<Address> absoluteSaves) {
		if (directZeroPageLoadAddress(instr) != null) {
			return true;
		}
		return MosOperands.loadedRegister(instr) == 'Y' && opcodeByte(instr) == 0xac &&
			absoluteSaves.contains(absoluteOperand(instr));
	}

	/** {@code LDA ($nn),Y} (indirect indexed, opcode {@code 0xb1}) -- the zero-page base address
	 *  (i.e. {@code $nn}), or null. */
	private static Address indirectIndexedYOperand(Instruction instr) {
		if (MosOperands.loadedRegister(instr) != 'A' || opcodeByte(instr) != 0xb1) {
			return null;
		}
		return zeroPageOperand(instr);
	}

	private static Address zeroPageOperand(Instruction instr) {
		try {
			if (instr.getLength() != 2) {
				return null;
			}
			int zp = instr.getByte(1) & 0xff;
			return instr.getMinAddress().getAddressSpace().getAddress(zp);
		}
		catch (MemoryAccessException | RuntimeException e) {
			return null;
		}
	}

	/** The raw 16-bit absolute operand of a 3-byte instruction (e.g. {@code JMP ($nnnn)}). */
	private static Address absoluteOperand(Instruction instr) {
		try {
			if (instr.getLength() != 3) {
				return null;
			}
			int lo = instr.getByte(1) & 0xff;
			int hi = instr.getByte(2) & 0xff;
			return instr.getMinAddress().getAddressSpace().getAddress((hi << 8) | lo);
		}
		catch (MemoryAccessException | RuntimeException e) {
			return null;
		}
	}

	private static int opcodeByte(Instruction instr) {
		try {
			return instr.getByte(0) & 0xff;
		}
		catch (MemoryAccessException e) {
			return -1;
		}
	}
}
