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
package retromachines.w65816;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;
/**
 * grm-9nxj.61: the proof predicates of {@link W65816NoWrapProof} (pure) and
 * {@link W65816NoWrapAnalyzer} end to end: a proved 16-bit access decodes as one {@code LOAD:2},
 * an unproved one keeps the two byte loads, and ctx_NW=0 stays the default.
 */
public class W65816NoWrapTest extends AbstractProgramTest {

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		MemoryBlock rom = builder.createMemory(".rom", "0x8000", 0x8000);
		builder.createMemory(".wram", "0x7e0000", 0x20000);
		builder.createMemory(".low", "0x0", 0x2000);
		program = builder.getProgram();
		setWritable(rom, false);
		inTx(program, "rom executable", () -> rom.setExecute(true));
		ctx("ctx_EF", 0);
		ctx("ctx_MF", 0);
		ctx("ctx_XF", 0);
		ctx("DBR", 0);
		ctx("DP", 0);
	}

	private void ctx(String name, int v) throws Exception {
		Register r = program.getLanguage().getRegister(name);
		inTx(program, "set " + name, () -> program.getProgramContext()
				.setValue(r, addr(0x8000), addr(0xffff), BigInteger.valueOf(v)));
	}

	// ---- the pure predicates ---------------------------------------------------------------

	@Test
	public void directPageWrapEdgeStaysSplit() {
		assertEquals(W65816NoWrapProof.DP_WRAP_EDGE, W65816NoWrapProof.directPage(0xfff0, 0x0f));
		assertEquals(W65816NoWrapProof.DP_WRAP_EDGE, W65816NoWrapProof.directPage(0xff00, 0xff));
		// DP + nn itself wraps past $FFFF: lo = $0000, the word at $0000-$0001 is exact
		assertNull(W65816NoWrapProof.directPage(0xff80, 0xff));
		assertNull(W65816NoWrapProof.directPage(0x0000, 0x9f));
		assertNull(W65816NoWrapProof.directPage(0x0100, 0xfe));
	}

	@Test
	public void directPageInIoWindowStaysSplit() {
		assertEquals(W65816NoWrapProof.IO_WINDOW, W65816NoWrapProof.directPage(0x2100, 0x3c));
		assertEquals(W65816NoWrapProof.IO_WINDOW, W65816NoWrapProof.directPage(0x4300, 0x00));
		assertNull(W65816NoWrapProof.directPage(0x1f00, 0x00));
		assertNull(W65816NoWrapProof.directPage(0x6000, 0x00));
	}

	@Test
	public void ioWindowAppliesToSystemBanksOnly() {
		// $213C/$213D latch pair in a system bank, mirrored bank, and an unknown bank
		assertEquals(W65816NoWrapProof.IO_WINDOW,
			W65816NoWrapProof.linear(0x213c, false, true, 0x00, false));
		assertEquals(W65816NoWrapProof.IO_WINDOW,
			W65816NoWrapProof.linear(0x213c, false, true, 0x80, false));
		assertEquals(W65816NoWrapProof.IO_WINDOW,
			W65816NoWrapProof.linear(0x213c, false, true, -1, false));
		// the same offsets in ROM/WRAM banks are plain memory
		assertNull(W65816NoWrapProof.linear(0x213c, false, true, 0x7e, false));
		assertNull(W65816NoWrapProof.linear(0x213c, false, true, 0xc0, false));
		// the byte just outside the window on both sides
		assertNull(W65816NoWrapProof.linear(0x1fff - 1, false, true, 0x00, false));
		assertNull(W65816NoWrapProof.linear(0x6000, false, true, 0x00, false));
		assertEquals(W65816NoWrapProof.IO_WINDOW,
			W65816NoWrapProof.linear(0x1fff, false, true, 0x00, false));
	}

	@Test
	public void eightBitIndexWidensTheWindowByOnePage() {
		// base $1f80 + X(8-bit) reaches $2080: touches the window
		assertEquals(W65816NoWrapProof.IO_WINDOW,
			W65816NoWrapProof.linear(0x1f80, true, false, 0x00, false));
		assertNull(W65816NoWrapProof.linear(0x1e00, true, false, 0x00, false));
		// the assume-index diagnostic ignores the index
		assertNull(W65816NoWrapProof.linear(0x1f80, true, false, 0x00, true));
	}

	@Test
	public void index16CarryNeedsTwoNonSystemBanks() {
		assertEquals(W65816NoWrapProof.IO_INDEX16,
			W65816NoWrapProof.linear(0x9000, true, true, 0x00, false));
		assertEquals(W65816NoWrapProof.IO_INDEX16,
			W65816NoWrapProof.linear(0x9000, true, true, -1, false));
		// bank $3F carries into $40 (not system) but is itself system
		assertEquals(W65816NoWrapProof.IO_INDEX16,
			W65816NoWrapProof.linear(0x9000, true, true, 0x3f, false));
		// bank $7F carries into $80 (system)
		assertEquals(W65816NoWrapProof.IO_INDEX16,
			W65816NoWrapProof.linear(0x9000, true, true, 0x7f, false));
		assertNull(W65816NoWrapProof.linear(0x9000, true, true, 0x7e, false));
		assertNull(W65816NoWrapProof.linear(0x9000, true, true, 0xc0, false));
		assertNull(W65816NoWrapProof.linear(0x9000, true, true, 0x40, false));
	}

	@Test
	public void systemBankRule() {
		assertTrue(W65816NoWrapProof.isSystemBank(0x00));
		assertTrue(W65816NoWrapProof.isSystemBank(0x3f));
		assertTrue(W65816NoWrapProof.isSystemBank(0x80));
		assertTrue(W65816NoWrapProof.isSystemBank(0xbf));
		assertEquals(false, W65816NoWrapProof.isSystemBank(0x40));
		assertEquals(false, W65816NoWrapProof.isSystemBank(0x7d));
		assertEquals(false, W65816NoWrapProof.isSystemBank(0x7e));
		assertEquals(false, W65816NoWrapProof.isSystemBank(0xc0));
		assertEquals(false, W65816NoWrapProof.isSystemBank(0xff));
	}

	// ---- the analyzer end to end -----------------------------------------------------------

	/** Disassembles {@code bytes} at $8000 and runs the analyzer over it; returns insn 0. */
	private Instruction run(String bytes) throws Exception {
		builder.setBytes("0x8000", bytes, false);
		builder.disassemble("0x8000", bytes.split(" ").length, false);
		AddressSet set = new AddressSet(addr(0x8000), addr(0x8000 + bytes.split(" ").length));
		inTx(program, "nowrap", () -> new W65816NoWrapAnalyzer().added(program, set,
			TaskMonitor.DUMMY, new MessageLog()));
		return program.getListing().getInstructionAt(addr(0x8000));
	}

	private static int[] loadsAndStores(Instruction ins) {
		int bytes = 0;
		int words = 0;
		for (PcodeOp op : ins.getPcode()) {
			if (op.getOpcode() == PcodeOp.LOAD && op.getOutput() != null) {
				if (op.getOutput().getSize() == 1) {
					bytes++;
				}
				else if (op.getOutput().getSize() == 2) {
					words++;
				}
			}
		}
		return new int[] { bytes, words };
	}

	private boolean marked(Instruction ins) {
		BigInteger v = ins.getValue(program.getLanguage().getRegister("ctx_NW"), false);
		return v != null && v.signum() != 0;
	}

	@Test
	public void absoluteReadBecomesOneWordLoad() throws Exception {
		Instruction ins = run("ad 00 90");   // LDA $9000, M=0
		assertEquals("LDA", ins.getMnemonicString());
		assertEquals(3, ins.getLength());
		assertTrue(marked(ins));
		assertEquals(0, loadsAndStores(ins)[0]);
		assertEquals(1, loadsAndStores(ins)[1]);
	}

	@Test
	public void directPageWrapEdgeKeepsTheTwoByteLoads() throws Exception {
		ctx("DP", 0xfff0);
		Instruction ins = run("a5 0f");   // LDA $0F with DP=$FFF0: lo = $FFFF, hi wraps to $0000
		assertEquals(2, ins.getLength());
		assertEquals(false, marked(ins));
		assertEquals(2, loadsAndStores(ins)[0]);
		assertEquals(0, loadsAndStores(ins)[1]);
	}

	@Test
	public void directPageAwayFromTheEdgeIsMarked() throws Exception {
		ctx("DP", 0x0100);
		Instruction ins = run("a5 9f");   // LDA $9F, DP=$0100: $019F
		assertTrue(marked(ins));
		assertEquals(1, loadsAndStores(ins)[1]);
	}

	@Test
	public void ioRegisterKeepsTheTwoByteLoads() throws Exception {
		Instruction ins = run("ad 3c 21");   // LDA $213C in bank 0
		assertEquals(false, marked(ins));
		assertEquals(2, loadsAndStores(ins)[0]);
	}

	@Test
	public void eightBitAccessIsNotTouched() throws Exception {
		ctx("ctx_MF", 1);
		Instruction ins = run("ad 00 90");   // LDA $9000, M=1
		assertEquals(false, marked(ins));
		assertEquals(1, loadsAndStores(ins)[0]);
	}
}
