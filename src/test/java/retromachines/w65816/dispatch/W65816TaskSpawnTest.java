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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;
import retromachines.w65816.W65816WidthAnalyzer;
/**
 * {@link W65816TaskSpawnAnalyzer} (grm-9nxj.73), after the Knights of the Round task scheduler.
 * ROM at $8000 (M=0, X=0, E=0); the slot records live in RAM at $027F; the spawn routine is at
 * $8100, the dispatcher at $8200 (its RTL at $820D), entries are single RTS bytes at $8300 and
 * $8310. A call site stores bank $00 to DP $02 and the entry to DP $00-$01.
 */
public class W65816TaskSpawnTest extends AbstractProgramTest {

	private static final String SPAWN = "c2 20 a5 00 3a 9d 83 02 a5 02 9d 85 02 6b";
	/** LDY #$027F / SEP #$20 / LDA $0006,Y / PHA / REP #$20 / LDA $0004,Y / PHA / RTL */
	private static final String DISPATCH = "a0 7f 02 e2 20 b9 06 00 48 c2 20 b9 04 00 48 6b";

	@Before
	public void setUp() throws Exception {
		builder = newBuilder("Test", "65816:LE:24:retro");
		MemoryBlock rom = builder.createMemory(".rom", "0x8000", 0x1000);
		program = builder.getProgram();
		setWritable(rom, false);
		inTx(program, "rom executable", () -> rom.setExecute(true));
		setContext("ctx_EF", 0);
		setContext("ctx_MF", 0);
		setContext("ctx_XF", 0);
		for (long t : new long[] { 0x8300, 0x8310 }) {
			builder.setBytes(hex(t), "60", false);
		}
	}

	private void setContext(String field, int value) throws Exception {
		Register register = program.getLanguage().getRegister(field);
		assertNotNull(register);
		inTx(program, "set " + field, () -> program.getProgramContext()
				.setValue(register, addr(0x8000), addr(0x8fff), BigInteger.valueOf(value)));
	}

	private void code(long at, String bytes) throws Exception {
		builder.setBytes(hex(at), bytes, false);
		builder.disassemble(hex(at), bytes.split(" ").length, true);
	}

	private void function(long at) {
		inTx(program, "function", () -> new CreateFunctionCmd(addr(at))
				.applyTo(program, TaskMonitor.DUMMY));
	}

	/** SEP / LDA #bank / STA $02 / REP / LDA #entry / STA $00 / JSL $008100. */
	private static String call(int entry) {
		return String.format("e2 20 a9 00 85 02 c2 20 a9 %02x %02x 85 00 22 00 81 00",
			entry & 0xff, entry >> 8);
	}

	private void analyze() throws Exception {
		W65816TaskSpawnAnalyzer analyzer = new W65816TaskSpawnAnalyzer();
		assertTrue(analyzer.canAnalyze(program));
		inTx(program, "analyze", () -> analyzer.added(program,
			new AddressSet(addr(0x8000), addr(0x8fff)), TaskMonitor.DUMMY, new MessageLog()));
	}

	private List<Address> jumpTargets(long rtl) {
		List<Address> out = new ArrayList<>();
		for (Reference r : program.getReferenceManager().getReferencesFrom(addr(rtl))) {
			if (r.getReferenceType().equals(RefType.COMPUTED_JUMP)) {
				out.add(r.getToAddress());
			}
		}
		return out;
	}

	private void scheduler(String spawn, String dispatch) throws Exception {
		code(0x8100, spawn);
		function(0x8100);
		code(0x8200, dispatch);
		function(0x8200);
	}

	@Test
	public void spawnedEntriesAreSeededFromTheDispatcher() throws Exception {
		scheduler(SPAWN, DISPATCH);
		code(0x8400, call(0x8300) + " " + call(0x8310) + " 60");
		analyze();
		List<Address> targets = jumpTargets(0x820f);
		assertEquals(targets.toString(), 2, targets.size());
		assertTrue(targets.contains(addr(0x8300)));
		assertTrue(targets.contains(addr(0x8310)));
		assertNotNull(program.getListing().getInstructionAt(addr(0x8300)));
		assertNotNull(program.getFunctionManager().getFunctionAt(addr(0x8310)));
	}

	/** One registration is enough: the registrar, dispatcher and base link are the evidence. */
	@Test
	public void singleRegistrationIsApplied() throws Exception {
		scheduler(SPAWN, DISPATCH);
		code(0x8400, call(0x8300) + " 60");
		analyze();
		assertEquals(1, jumpTargets(0x820f).size());
	}

	/** The length of the M-dependent LDA after a JSL to {@code callee}, after the width pass. */
	private int loadLengthAfterCallTo(String callee) throws Exception {
		code(0x8580, callee);
		function(0x8580);
		code(0x8500, "22 80 85 00 a9 01 00 8d fa 13 60");
		function(0x8500);
		W65816WidthAnalyzer analyzer = new W65816WidthAnalyzer();
		inTx(program, "widths", () -> analyzer.added(program,
			new AddressSet(addr(0x8000), addr(0x8fff)), TaskMonitor.DUMMY, new MessageLog()));
		return program.getListing().getInstructionAt(addr(0x8504)).getLength();
	}

	/** Control for the next test: a callee that returns with M=1 re-decodes its continuation. */
	@Test
	public void ordinaryCalleeSetsTheContinuationsWidth() throws Exception {
		assertEquals(2, loadLengthAfterCallTo("e2 20 6b"));
	}

	/** A task yield pops its return address, so its width is not the continuation's. */
	@Test
	public void yieldDoesNotSetTheContinuationsWidth() throws Exception {
		assertEquals(3, loadLengthAfterCallTo("e2 20 68 68 68 6b"));
	}

	/** A registrar that does not DEC the address does not match the RTL's +1. */
	@Test
	public void noDecIsNotARegistrar() throws Exception {
		scheduler("c2 20 a5 00 ea 9d 83 02 a5 02 9d 85 02 6b", DISPATCH);
		code(0x8400, call(0x8300) + " 60");
		analyze();
		assertTrue(jumpTargets(0x820f).isEmpty());
	}

	/** The slot base is neither the field offset nor loaded by the dispatcher: no link. */
	@Test
	public void noBaseLinkDoesNothing() throws Exception {
		scheduler(SPAWN, "a0 00 03 e2 20 b9 06 00 48 c2 20 b9 04 00 48 6b");
		code(0x8400, call(0x8300) + " 60");
		analyze();
		assertTrue(jumpTargets(0x820f).isEmpty());
	}

	/** An indexed store between the immediates and the call may hit the pointer: skip the site. */
	@Test
	public void unknownStoreToThePointerSkipsTheSite() throws Exception {
		scheduler(SPAWN, DISPATCH);
		code(0x8400, "e2 20 a9 00 85 02 c2 20 a9 00 83 85 00 99 00 00 22 00 81 00 60");
		analyze();
		assertTrue(jumpTargets(0x820f).isEmpty());
	}
}
