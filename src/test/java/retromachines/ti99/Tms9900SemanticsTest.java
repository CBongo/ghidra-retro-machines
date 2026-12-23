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
package retromachines.ti99;

import static org.junit.Assert.assertEquals;

import java.math.BigInteger;

import org.junit.Before;
import org.junit.Test;

import ghidra.pcode.emu.PcodeEmulator;
import ghidra.pcode.emu.PcodeThread;
import ghidra.pcode.exec.PcodeArithmetic;
import ghidra.pcode.exec.PcodeArithmetic.Purpose;
import ghidra.pcode.exec.PcodeExecutorStatePiece.Reason;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Language;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;

import retromachines.recovery.EmulationRecovery;
import retromachines.support.AbstractBundledLanguageTest;

/**
 * Runs single TMS9900 instructions and checks registers, memory and status against values worked
 * out by hand from the data manual (bead grm-1.12.2). Every register case runs in both register
 * models, which must agree. This is a smoke test: vectors from an independent emulator are
 * grm-1.12.3.
 */
public class Tms9900SemanticsTest extends AbstractBundledLanguageTest {

	private static final int WP = 0x8300;
	private static final int CODE = 0xa000;
	private static final String[] FLAGS = { "LGT", "AGT", "EQ", "C", "OV", "OP" };
	private static final String FLAG_LETTERS = "LAECOP";

	private Language language;
	private PcodeEmulator emulator;
	private PcodeArithmetic<byte[]> arithmetic;
	private PcodeThread<byte[]> thread;
	private boolean ram;
	private int nextCode;

	@Before
	public void setUp() throws Exception {
		language = newBuilder("Test", Tms9900LanguageTest.LANGUAGE_ID).getProgram().getLanguage();
	}

	private Address at(int offset) {
		return language.getAddressFactory().getDefaultAddressSpace().getAddress(offset & 0xffff);
	}

	private void start(boolean registersInRam) {
		EmulationRecovery.releaseUseropSymbols(emulator);
		ram = registersInRam;
		nextCode = CODE;
		emulator = new PcodeEmulator(language);
		arithmetic = emulator.getSharedState().getArithmetic();
		thread = emulator.newThread();
		for (String f : FLAGS) {
			setCpu(f, 0);
		}
		setCpu("XF", 0);
		setCpu("IM", 0);
		setCpu("WP", WP);
		for (int i = 0; i < 16; i++) {
			reg(i, 0);
		}
	}

	private void setCpu(String name, int value) {
		Register r = language.getRegister(name);
		thread.getState().setVar(r, arithmetic.fromConst(value, r.getMinimumByteSize()));
	}

	private int cpu(String name) {
		return (int) arithmetic.toLong(
			thread.getState().getVar(language.getRegister(name), Reason.INSPECT), Purpose.INSPECT);
	}

	private void word(int address, int value) {
		thread.getState().setByte(at(address), (byte) (value >> 8));
		thread.getState().setByte(at(address + 1), (byte) value);
	}

	private int word(int address) {
		int high = thread.getState().inspectByte(at(address)) & 0xff;
		int low = thread.getState().inspectByte(at(address + 1)) & 0xff;
		return high << 8 | low;
	}

	private void reg(int n, int value) {
		if (ram) {
			word(WP + 2 * n, value);
		}
		else {
			setCpu("R" + n, value);
		}
	}

	private int reg(int n) {
		return ram ? word(WP + 2 * n) : cpu("R" + n);
	}

	/** Runs one instruction, each at a fresh address: the thread caches what it has decoded. */
	private void step(int... code) {
		int start = nextCode;
		nextCode += 0x100;
		for (int i = 0; i < code.length; i++) {
			word(start + 2 * i, code[i]);
		}
		goTo(start);
	}

	private void goTo(int address) {
		thread.overrideCounter(at(address));
		thread.overrideContext(new RegisterValue(language.getRegister("wsRam"),
			BigInteger.valueOf(ram ? 1 : 0)));
		thread.stepInstruction();
	}

	private String flags() {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < FLAGS.length; i++) {
			if (cpu(FLAGS[i]) != 0) {
				sb.append(FLAG_LETTERS.charAt(i));
			}
		}
		return sb.toString();
	}

	/** Steps {@code op} with R1, R2, R3 given and checks them and the status, in both models. */
	private void check(int op, int r1, int r2, int r3, int want1, int want2, int want3,
			String wantFlags) {
		for (boolean inRam : new boolean[] { false, true }) {
			start(inRam);
			reg(1, r1);
			reg(2, r2);
			reg(3, r3);
			step(op);
			assertEquals(String.format("%04X ram=%b", op, inRam),
				String.format("%04X %04X %04X %s", want1, want2, want3, wantFlags),
				String.format("%04X %04X %04X %s", reg(1), reg(2), reg(3), flags()));
		}
	}

	/** An instruction with source R1 and destination R2. */
	private void two(int op, int source, int dest, int wantDest, String wantFlags) {
		check(op | 0x81, source, dest, 0, source, wantDest, 0, wantFlags);
	}

	/** An instruction whose one operand is R1. */
	private void one(int op, int value, int want, String wantFlags) {
		check(op | 1, value, 0, 0, want, 0, 0, wantFlags);
	}

	@Test
	public void addAndSubtract() {
		two(0xa000, 0xf000, 0x2000, 0x1000, "LAC");
		two(0xa000, 0x4000, 0x7000, 0xb000, "LO");
		two(0xa000, 0x8000, 0x8000, 0x0000, "ECO");
		two(0x6000, 0x2000, 0x1000, 0xf000, "L");
		two(0x6000, 0x2000, 0x8000, 0x6000, "LACO");
		two(0x6000, 0x0000, 0x1234, 0x1234, "LAC"); // subtracting 0 sets carry
	}

	@Test
	public void byteOperationsUseAndKeepTheRightHalf() {
		two(0xb000, 0x01ff, 0x10ff, 0x11ff, "LA"); // AB
		two(0x7000, 0x0101, 0x20ff, 0x1fff, "LACP"); // SB
		two(0xd000, 0x8055, 0x1234, 0x8034, "LP"); // MOVB
		two(0x9000, 0x0100, 0x0300, 0x0300, "P"); // CB: parity is the source's
		two(0xf000, 0x0f00, 0xf0aa, 0xffaa, "L"); // SOCB
		two(0x5000, 0x0f00, 0xffaa, 0xf0aa, "L"); // SZCB
	}

	@Test
	public void compareAndLogic() {
		two(0x8000, 0x8000, 0x0001, 0x0001, "L");
		two(0x8000, 0x0001, 0x8000, 0x8000, "A");
		two(0x8000, 0x1234, 0x1234, 0x1234, "E");
		two(0x4000, 0x00ff, 0x12ff, 0x1200, "LA"); // SZC
		two(0xe000, 0x00ff, 0x1200, 0x12ff, "LA"); // SOC
		two(0x2800, 0xffff, 0xffff, 0x0000, "E"); // XOR
		two(0x2000, 0x0011, 0x0013, 0x0013, "E"); // COC
		two(0x2000, 0x0011, 0x0010, 0x0010, "");
		two(0x2400, 0x0011, 0x0100, 0x0100, "E"); // CZC
		two(0x2400, 0x0011, 0x0101, 0x0101, "");
	}

	@Test
	public void multiplyAndDivide() {
		check(0x3881, 0xffff, 0xffff, 0, 0xffff, 0xfffe, 0x0001, "");
		check(0x3c81, 2, 1, 1, 2, 0x8000, 1, "");
		check(0x3c81, 1, 1, 7, 1, 1, 7, "O"); // does not fit: nothing changes
		check(0x3c81, 0, 0, 7, 0, 0, 7, "O"); // by zero
	}

	@Test
	public void theLowHalfAfterR15IsTheNextWordInMemory() {
		for (boolean inRam : new boolean[] { false, true }) {
			start(inRam);
			reg(1, 0x1234);
			reg(15, 0x0100);
			step(0x3bc1); // MPY R1,R15
			assertEquals(0x0012, reg(15));
			assertEquals(0x3400, word(WP + 32));
		}
	}

	@Test
	public void singleOperand() {
		one(0x04c0, 0x1234, 0, ""); // CLR
		one(0x0700, 0x1234, 0xffff, ""); // SETO
		one(0x06c0, 0x1234, 0x3412, ""); // SWPB
		one(0x0540, 0x00ff, 0xff00, "L"); // INV
		one(0x0500, 0x8000, 0x8000, "LO"); // NEG
		one(0x0500, 0, 0, "EC");
		one(0x0580, 0x7fff, 0x8000, "LO"); // INC
		one(0x0580, 0xffff, 0, "EC");
		one(0x05c0, 0x7ffe, 0x8000, "LO"); // INCT
		one(0x0600, 0, 0xffff, "L"); // DEC
		one(0x0600, 0x8000, 0x7fff, "LACO");
		one(0x0640, 1, 0xffff, "L"); // DECT
		one(0x0740, 0xffff, 1, "L"); // ABS: the status is the old value's
		one(0x0740, 0x8000, 0x8000, "LO");
		one(0x0740, 5, 5, "LA");
	}

	@Test
	public void shifts() {
		one(0x0a10, 0x4000, 0x8000, "LO"); // SLA 1
		one(0x0a10, 0xc000, 0x8000, "LC");
		one(0x0a20, 0x4000, 0x0000, "ECO"); // the sign changes on the way
		one(0x0a00, 0x0001, 0x0000, "ECO"); // R0 = 0: sixteen
		one(0x0810, 0x8001, 0xc000, "LC"); // SRA
		one(0x0800, 0x8000, 0xffff, "LC");
		one(0x0910, 0x8001, 0x4000, "LAC"); // SRL
		one(0x0900, 0x8000, 0x0000, "EC");
		one(0x0b10, 0x0001, 0x8000, "LC"); // SRC
		one(0x0b00, 0x1234, 0x1234, "LA");
		start(true);
		reg(0, 0x1234);
		reg(1, 0x00f0);
		step(0x0901); // SRL R1,0 with 4 in R0
		assertEquals(0x000f, reg(1));
	}

	@Test
	public void theSourceIsReadBeforeTheDestinationIncrements() {
		for (boolean inRam : new boolean[] { false, true }) {
			start(inRam);
			reg(1, 0x2000);
			step(0xcc41); // MOV R1,*R1+
			assertEquals(0x2000, word(0x2000));
			assertEquals(0x2002, reg(1));

			start(inRam);
			reg(1, 0x2000);
			word(0x2000, 0x1111);
			word(0x2002, 0x2222);
			step(0xac71); // A *R1+,*R1+
			assertEquals(0x3333, word(0x2002));
			assertEquals(0x2004, reg(1));
		}
	}

	@Test
	public void wordAddressesIgnoreTheLowBit() {
		for (boolean inRam : new boolean[] { false, true }) {
			start(inRam);
			word(0x2000, 0xabcd);
			step(0xc060, 0x2001); // MOV @>2001,R1
			assertEquals(0xabcd, reg(1));
		}
		start(true);
		reg(2, 0x2001);
		word(0x2000, 0xabcd);
		step(0xc052); // MOV *R2,R1
		assertEquals(0xabcd, reg(1));
	}

	@Test
	public void immediatesAndInternalRegisters() {
		check(0x02c1, 9, 0, 0, 0, 0, 0, ""); // STST
		for (boolean inRam : new boolean[] { false, true }) {
			start(inRam);
			step(0x0201, 0x8000); // LI
			assertEquals("L", flags());
			step(0x0221, 0x8000); // AI
			assertEquals(0, reg(1));
			assertEquals("ECO", flags());
			step(0x02c1); // STST
			assertEquals(0x3800, reg(1));
			step(0x02a1); // STWP
			assertEquals(WP, reg(1));
			step(0x0281, 0x7fff); // CI: 8300 against 7FFF
			assertEquals("LCO", flags());
			step(0x0300, 0xfff2); // LIMI
			assertEquals(2, cpu("IM"));
		}
	}

	/** In the exact model: the register-file models leave EQ out of JH and JLE. */
	private boolean jumps(int opcode, String set) {
		start(true);
		for (int i = 0; i < FLAGS.length; i++) {
			setCpu(FLAGS[i], set.indexOf(FLAG_LETTERS.charAt(i)) >= 0 ? 1 : 0);
		}
		step(opcode << 8 | 4);
		return thread.getCounter().getOffset() == CODE + 10;
	}

	@Test
	public void jumpsFollowTheManualsTable() {
		String[] states = { "", "L", "A", "E", "LA", "LE", "C", "O", "P" };
		// one character per state above: does it jump?
		assertEquals("111111111", row(0x10, states)); // JMP
		assertEquals("110000111", row(0x11, states)); // JLT
		assertEquals("101101111", row(0x12, states)); // JLE
		assertEquals("000101000", row(0x13, states)); // JEQ
		assertEquals("010111000", row(0x14, states)); // JHE
		assertEquals("001010000", row(0x15, states)); // JGT
		assertEquals("111010111", row(0x16, states)); // JNE
		assertEquals("111111011", row(0x17, states)); // JNC
		assertEquals("000000100", row(0x18, states)); // JOC
		assertEquals("111111101", row(0x19, states)); // JNO
		assertEquals("101000111", row(0x1a, states)); // JL
		assertEquals("010010000", row(0x1b, states)); // JH
		assertEquals("000000001", row(0x1c, states)); // JOP
	}

	private String row(int opcode, String[] states) {
		StringBuilder sb = new StringBuilder();
		for (String s : states) {
			sb.append(jumps(opcode, s) ? '1' : '0');
		}
		return sb.toString();
	}

	@Test
	public void branchAndLinkAndReturn() {
		for (boolean inRam : new boolean[] { false, true }) {
			start(inRam);
			reg(11, 0xb000);
			step(0x069b); // BL *R11: the target is the old R11
			assertEquals(0xb000, thread.getCounter().getOffset());
			assertEquals(CODE + 2, reg(11));
			word(0xb000, 0x045b); // B *R11
			goTo(0xb000);
			assertEquals(CODE + 2, thread.getCounter().getOffset());

			start(inRam);
			step(0x0445); // B R5: into the workspace itself
			assertEquals(WP + 10, thread.getCounter().getOffset());
		}
	}

	@Test
	public void contextSwitchAndBack() {
		start(true);
		setCpu("EQ", 1);
		setCpu("IM", 2);
		word(0x2100, 0x8320);
		word(0x2102, 0xb000);
		word(0xb000, 0x0380); // RTWP
		step(0x0420, 0x2100); // BLWP @>2100
		assertEquals(0xb000, thread.getCounter().getOffset());
		assertEquals(0x8320, cpu("WP"));
		assertEquals(WP, word(0x833a));
		assertEquals(CODE + 4, word(0x833c));
		assertEquals(0x2002, word(0x833e));
		setCpu("EQ", 0);
		setCpu("IM", 0);
		goTo(0xb000);
		assertEquals(CODE + 4, thread.getCounter().getOffset());
		assertEquals(WP, cpu("WP"));
		assertEquals("E", flags());
		assertEquals(2, cpu("IM"));
	}

	@Test
	public void extendedOperation() {
		start(true);
		reg(1, 0x2000);
		word(0x44, 0x8320);
		word(0x46, 0xb000);
		step(0x2c51); // XOP *R1,1
		assertEquals(0xb000, thread.getCounter().getOffset());
		assertEquals(0x2000, word(0x8336)); // the operand's address, in the new R11
		assertEquals(WP, word(0x833a));
		assertEquals(CODE + 2, word(0x833c));
		assertEquals(0, word(0x833e)); // saved before the XOP bit is set
		assertEquals(1, cpu("XF"));
	}
}
