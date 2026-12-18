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
package retromachines.w65816.dispatch;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;

import retromachines.dispatch.InlineJumpTableDispatch;
import retromachines.w65816.W65816Shapes;
/**
 * The 65816 inline jump table (grm-gipk.46), the {@code JSL} twin of {@link InlineJumpTableDispatch}:
 * a routine that pops the three-byte return address of its {@code JSL} into a long pointer in
 * direct page, indexes a table laid out immediately AFTER the {@code JSL} with it, and ends in
 * {@code JML [dp]}, never returning to the call site. Super Mario World's {@code ExecutePtr}
 * ({@code $00:86DF}, word entries in the caller's bank) and {@code ExecutePtrLong} ({@code $00:86FA},
 * long entries) are the two instances, called from 85 sites.
 *
 * <p>The dispatcher is recognized by shape, from its decoded straight-line body (no branch, no
 * call, at most {@link #MAX_STEPS} instructions), never by address:
 * <ol>
 * <li>pulls totalling three bytes, each stored (the pull's own register) to the direct-page cells
 * {@code P}, {@code P+1}...: the return address (PBR:PC-1 of the {@code JSL}'s last byte) now sits
 * in a long pointer at {@code P};</li>
 * <li>the index is doubled ({@code ASL A}) or tripled ({@code STA t / ASL A / ADC t}), moved with
 * {@code TAY}, and bumped by exactly one {@code INY} (the pushed address is the byte BEFORE the
 * table), so {@code LDA [P],Y} reads entry {@code i} from just past the {@code JSL}'s operand;</li>
 * <li>one or more {@code LDA [P],Y}, each stored to direct page, build the pointer {@code J} that
 * a final {@code JML [J]} jumps through. The entry width follows from which of {@code J..J+2}
 * the loads fill: all three means 3-byte entries that carry their bank; only {@code J, J+1}
 * (with {@code J == P}, so the bank byte is still the popped return bank) means 2-byte entries
 * in the caller's bank. The index scaling must agree (tripled with three, doubled with two).</li>
 * </ol>
 * Direct page is taken to be zero, as in SMW: {@code J} must be below $100 so the absolute cell the
 * {@code JML} reads is the direct-page cell the {@code STA} wrote.
 */
final class W65816InlineJumpTable {

	/** The dispatcher body's straight-line walk budget. */
	static final int MAX_STEPS = 48;

	/** Hard cap on how many table entries one call site may contribute. */
	static final int MAX_TABLE_ENTRIES = 128;

	private W65816InlineJumpTable() {
	}

	/**
	 * A recognized dispatcher: {@code stride} is the table entry width (2: offset only, caller's
	 * bank; 3: offset and bank), {@code m}/{@code x} the width flags in force at the final
	 * {@code JML} when the dispatcher sets them (null: unchanged from the call site).
	 */
	record Shape(int stride, Integer m, Integer x) {}

	/** {@code shape} null with {@code conclusive}: not a dispatcher; not conclusive: not yet decoded. */
	record Outcome(Shape shape, boolean conclusive) {}

	private static final Outcome PENDING = new Outcome(null, false);
	private static final Outcome NO = new Outcome(null, true);

	private record Store(int cell, int bytes) {}

	private static int op(Instruction in, int i) {
		try {
			return in.getByte(i) & 0xff;
		}
		catch (Exception e) {
			return -1;
		}
	}

	private static int operand16(Instruction in) {
		int lo = op(in, 1);
		int hi = op(in, 2);
		return lo < 0 || hi < 0 ? -1 : lo | hi << 8;
	}

	/** Recognizes the dispatcher at {@code entry}; see the class comment. */
	static Outcome recognize(Program program, Address entry) {
		Listing listing = program.getListing();
		Register mReg = program.getRegister("ctx_MF");
		Instruction in = listing.getInstructionAt(entry);
		if (in == null) {
			return PENDING;
		}
		int pulled = 0;
		List<Store> pullStores = new ArrayList<>();
		int pendingStore = -1;   // opcode the next instruction must be, after a pull
		int pendingBytes = 0;
		int tmpCell = -1;
		boolean sawAsl = false;
		boolean sawAdc = false;
		boolean sawTay = false;
		boolean sawLoad = false;
		int inyBeforeLoad = 0;
		int ptr = -1;
		List<Store> loadStores = new ArrayList<>();
		Integer m = null;
		Integer x = null;
		for (int step = 0; step < MAX_STEPS; step++) {
			int opcode = op(in, 0);
			if (opcode < 0) {
				return NO;
			}
			if (pendingStore >= 0) {
				if (opcode != pendingStore) {
					return NO;
				}
				pullStores.add(new Store(op(in, 1), pendingBytes));
				pendingStore = -1;
			}
			else {
				switch (opcode) {
					case 0x68, 0x7a, 0xfa -> {   // PLA PLY PLX
						W65816Shapes.Pull pull = W65816Shapes.pull(in);
						if (sawLoad || pull == null) {
							return NO;
						}
						pulled += pull.bytes();
						pendingBytes = pull.bytes();
						pendingStore = opcode == 0x68 ? 0x85 : opcode == 0x7a ? 0x84 : 0x86;
					}
					case 0xc2, 0xe2 -> {   // REP SEP
						int bits = op(in, 1);
						int v = opcode == 0xe2 ? 1 : 0;
						if ((bits & 0x20) != 0) {
							m = v;
						}
						if ((bits & 0x10) != 0) {
							x = v;
						}
					}
					case 0x29, 0x84, 0xa4, 0x86, 0xa6 -> {
						// AND #imm, and Y/X saved or restored through direct page: no effect here.
					}
					case 0x85 -> {   // STA dp
						if (sawLoad) {
							Integer width = widthOfM(in, mReg, m);
							if (width == null) {
								return NO;
							}
							loadStores.add(new Store(op(in, 1), width));
						}
						else {
							tmpCell = op(in, 1);
						}
					}
					case 0x0a -> sawAsl = true;
					case 0x65 -> {   // ADC dp
						if (!sawAsl || sawTay || op(in, 1) != tmpCell) {
							return NO;
						}
						sawAdc = true;
					}
					case 0xa8 -> {   // TAY
						if (!sawAsl || sawTay) {
							return NO;
						}
						sawTay = true;
					}
					case 0xc8 -> {   // INY
						if (sawTay && !sawLoad) {
							inyBeforeLoad++;
						}
					}
					case 0xb7 -> {   // LDA [dp],Y
						int dp = op(in, 1);
						if (!sawTay || pulled != 3 || inyBeforeLoad != 1 ||
							(ptr >= 0 && ptr != dp)) {
							return NO;
						}
						ptr = dp;
						sawLoad = true;
					}
					case 0xdc -> {   // JML [abs]
						return conclude(in, pulled, pullStores, loadStores, ptr, sawAdc, m, x);
					}
					default -> {
						return NO;
					}
				}
			}
			Address next = in.getFallThrough();
			if (next == null) {
				return NO;
			}
			in = listing.getInstructionAt(next);
			if (in == null) {
				return PENDING;
			}
		}
		return NO;
	}

	private static Integer widthOfM(Instruction in, Register mReg, Integer m) {
		if (m != null) {
			return m == 0 ? 2 : 1;
		}
		if (mReg == null) {
			return null;
		}
		java.math.BigInteger v = in.getValue(mReg, false);
		return v == null ? null : v.intValue() == 0 ? 2 : 1;
	}

	private static Outcome conclude(Instruction jml, int pulled, List<Store> pullStores,
			List<Store> loadStores, int ptr, boolean tripled, Integer m, Integer x) {
		int j = operand16(jml);
		if (ptr < 0 || pulled != 3 || j < 0 || j >= 0x100) {
			return NO;
		}
		// The three popped bytes were stored contiguously from the pointer cell P.
		int expected = ptr;
		for (Store s : pullStores) {
			if (s.cell() != expected) {
				return NO;
			}
			expected += s.bytes();
		}
		Set<Integer> filled = new HashSet<>();
		for (Store s : loadStores) {
			for (int k = 0; k < s.bytes(); k++) {
				filled.add(s.cell() + k);
			}
		}
		boolean low = filled.contains(j) && filled.contains(j + 1);
		boolean bank = filled.contains(j + 2);
		if (!low) {
			return NO;
		}
		if (bank && tripled) {
			return new Outcome(new Shape(3, m, x), true);
		}
		if (!bank && !tripled && j == ptr) {
			return new Outcome(new Shape(2, m, x), true);
		}
		return NO;
	}
}
