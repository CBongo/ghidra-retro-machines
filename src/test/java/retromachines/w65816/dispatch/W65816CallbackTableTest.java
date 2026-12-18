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

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;
/**
 * {@link W65816CallbackTableAnalyzer} (grm-9nxj.65): RAM callback tables, after the FF3 menu task
 * scheduler. ROM at $8000 (M=0, X=0, E=0); the tables live in RAM at $3249, $3349 and $3449,
 * outside any block; callbacks are single RTS bytes at $8200, $8210, $8230.
 */
public class W65816CallbackTableTest extends AbstractProgramTest {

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
		for (long t : new long[] { 0x8200, 0x8210, 0x8230, 0x8250 }) {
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

	private void analyze() throws Exception {
		W65816CallbackTableAnalyzer analyzer = new W65816CallbackTableAnalyzer();
		assertTrue(analyzer.canAnalyze(program));
		inTx(program, "analyze", () -> analyzer.added(program,
			new AddressSet(addr(0x8000), addr(0x8fff)), TaskMonitor.DUMMY, new MessageLog()));
	}

	private List<Address> jumpTargets(long jump) {
		List<Address> out = new ArrayList<>();
		for (Reference r : program.getReferenceManager().getReferencesFrom(addr(jump))) {
			if (r.getReferenceType().equals(RefType.COMPUTED_JUMP)) {
				out.add(r.getToAddress());
			}
		}
		return out;
	}

	/** Two-level parameter registration: LDY #cb / JSR $8050 -> TAX / JSR $8040 -> TYA / STA tbl,X. */
	private void registrationsThroughTwoLevels() throws Exception {
		code(0x8040, "98 9d 49 32 60");
		code(0x8050, "aa 20 40 80 60");
		code(0x8060, "a0 00 82 20 50 80 a0 10 82 20 50 80 60");
	}

	/** Same-function dispatcher: LDA $3249,X / STA $2D / JMP ($002D). */
	@Test
	public void sameFunctionDispatcherGetsTheParameterRegisteredCallbacks() throws Exception {
		registrationsThroughTwoLevels();
		code(0x8080, "bd 49 32 85 2d 6c 2d 00");
		analyze();
		List<Address> targets = jumpTargets(0x8085);
		assertEquals(targets.toString(), 2, targets.size());
		assertTrue(targets.contains(addr(0x8200)));
		assertTrue(targets.contains(addr(0x8210)));
		assertNotNull(program.getListing().getInstructionAt(addr(0x8200)));
		assertNotNull(program.getFunctionManager().getFunctionAt(addr(0x8210)));
	}

	/** Stub dispatcher, FF3 style: LDA tbl,X / STA $2B / ... / JSR stub; stub: JMP ($002B). */
	@Test
	public void stubDispatcherAndImmediateRegistration() throws Exception {
		code(0x80e0, "a9 30 82 9d 49 33 60");
		code(0x80f0, "a9 50 82 9d 49 33 60");
		code(0x80a0, "bd 49 33 85 2b da 20 c0 80 fa 60");
		code(0x80c0, "6c 2b 00");
		analyze();
		List<Address> targets = jumpTargets(0x80c0);
		assertEquals(targets.toString(), 2, targets.size());
		assertTrue(targets.contains(addr(0x8230)));
		assertTrue(targets.contains(addr(0x8250)));
		assertNotNull(program.getListing().getInstructionAt(addr(0x8230)));
	}

	/** A table nobody stores to is a ROM jump table, and a stored non-immediate is no callback. */
	@Test
	public void romTableAndNonImmediateStoresAreNotMatched() throws Exception {
		code(0x8100, "bd 00 83 85 2f 6c 2f 00");
		code(0x8120, "bd 49 34 85 31 6c 31 00");
		code(0x8140, "a5 50 9d 49 34 60");
		code(0x8160, "bd 49 35 85 33 6c 33 00");
		code(0x8180, "e2 20 a9 50 9d 49 35 60");
		analyze();
		assertTrue(jumpTargets(0x8105).isEmpty());
		assertTrue(jumpTargets(0x8125).isEmpty());
		// 8-bit immediate into a 16-bit slot: not a 16-bit code address
		assertTrue(jumpTargets(0x8165).isEmpty());
	}

	/** One registered address is as likely a data pointer as a callback: a table needs two. */
	@Test
	public void singleCallbackTableIsNotApplied() throws Exception {
		code(0x81a0, "bd 49 36 85 35 6c 35 00");
		code(0x81c0, "a9 30 82 9d 49 36 60");
		analyze();
		assertTrue(jumpTargets(0x81a5).isEmpty());
	}

	/**
	 * Chrono Trigger's free-list initialiser, LDX #imm / LDA #imm / STA tbl,X: the index is a known
	 * constant, so it is a fixed-address store and not a slot of the table.
	 */
	@Test
	public void constantIndexStoresAreNotRegistrations() throws Exception {
		code(0x81e0, "bd 49 37 85 37 6c 37 00");
		code(0x8300, "a2 00 38 a9 30 82 9d 49 37 60");
		code(0x8320, "a2 10 38 a9 50 82 9d 49 37 60");
		analyze();
		assertTrue(jumpTargets(0x81e5).isEmpty());
	}
}
