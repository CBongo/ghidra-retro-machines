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
import static org.junit.Assert.assertTrue;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;

import org.junit.Before;
import org.junit.Test;

import ghidra.app.plugin.core.analysis.ConstantPropagationAnalyzer;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractProgramTest;
/**
 * grm-9nxj.41.9.1: {@link W65816OperandReferenceAnalyzer} after the real stock constant
 * propagation and {@link W65816DataBankAnalyzer}: every data operand ends with exactly one memory
 * reference, primary, at its base. Code at $8000 (bank 0), data at $9000 and $7e:0000, E=0.
 */
public class W65816OperandReferenceTest extends AbstractProgramTest {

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
		ctx("ctx_MF", 1);
		ctx("ctx_XF", 1);
		ctx("DBR", 0);
		ctx("DP", 0);
	}

	private void ctx(String name, int v) throws Exception {
		Register r = program.getLanguage().getRegister(name);
		inTx(program, "set " + name, () -> program.getProgramContext()
				.setValue(r, addr(0x8000), addr(0xffff), BigInteger.valueOf(v)));
	}

	private void setCtx(String name, long from, long to, int v) throws Exception {
		Register r = program.getLanguage().getRegister(name);
		inTx(program, "set " + name, () -> program.getProgramContext()
				.setValue(r, addr(from), addr(to), BigInteger.valueOf(v)));
	}

	/** Disassembles {@code bytes} at $8000 into one function, then runs the three analyzers. */
	private void run(String bytes) throws Exception {
		builder.setBytes("0x8000", bytes, false);
		int n = bytes.split(" ").length;
		builder.disassemble("0x8000", n, false);
		inTx(program, "function", () -> program.getFunctionManager().createFunction("F", addr(0x8000),
			new AddressSet(addr(0x8000), addr(0x8000 + n - 1)), SourceType.ANALYSIS));
		ConstantPropagationAnalyzer cp = new ConstantPropagationAnalyzer("65816");
		assertTrue(cp.canAnalyze(program));
		inTx(program, "cp", () -> cp.analyzeLocation(program, addr(0x8000), null, TaskMonitor.DUMMY));
		AddressSet all = new AddressSet(addr(0x8000), addr(0x8000 + n - 1));
		inTx(program, "dbr", () -> new W65816DataBankAnalyzer().added(program, all,
			TaskMonitor.DUMMY, new MessageLog()));
		end = addr(0x8000 + n - 1);
	}

	private ghidra.program.model.address.Address end;

	/** Adds the references stock propagation leaves on a known-index access, then cleans up. */
	private void cleanWith(long at, long... computed) throws Exception {
		inTx(program, "stock refs", () -> {
			for (long to : computed) {
				program.getReferenceManager().addMemoryReference(addr(at), addr(to),
					W65816Shapes.memAccessKind(instructionAt(addr(at))), SourceType.ANALYSIS, 0);
			}
		});
		assertTrue("several before: " + dataRefs(at), computed.length == 0 || dataRefs(at).size() > 1);
		W65816OperandReferenceAnalyzer clean = new W65816OperandReferenceAnalyzer();
		assertTrue(clean.canAnalyze(program));
		inTx(program, "clean", () -> clean.added(program, new AddressSet(addr(0x8000), end),
			TaskMonitor.DUMMY, new MessageLog()));
	}

	private List<Reference> dataRefs(long at) {
		List<Reference> out = new ArrayList<>();
		for (Reference r : instructionAt(addr(at)).getReferencesFrom()) {
			if (r.isMemoryReference() && !r.getReferenceType().isFlow()) {
				out.add(r);
			}
		}
		return out;
	}

	private void assertOne(long at, long to, RefType type) {
		List<Reference> refs = dataRefs(at);
		assertEquals("one data reference at " + Long.toHexString(at) + ": " + refs, 1, refs.size());
		assertEquals(addr(to), refs.get(0).getToAddress());
		assertEquals(type, refs.get(0).getReferenceType());
		assertTrue("primary", refs.get(0).isPrimary());
	}

	@Test
	public void knownIndexLoadKeepsOnlyTheBase() throws Exception {
		run("a2 10 bd 00 90 60");   // LDX #$10 ; LDA $9000,X ; RTS
		cleanWith(0x8002, 0x9010, 0x9011);
		assertOne(0x8002, 0x9000, RefType.READ);
	}

	@Test
	public void knownIndexLoopKeepsOnlyTheBase() throws Exception {
		run("a2 04 bd 00 90 ca d0 fa 60");   // LDX #4 ; L: LDA $9000,X ; DEX ; BNE L ; RTS
		cleanWith(0x8002, 0x9004, 0x9003);
		assertOne(0x8002, 0x9000, RefType.READ);
	}

	@Test
	public void sixteenBitAbsoluteHasOneReference() throws Exception {
		setCtx("ctx_MF", 0x8000, 0xffff, 0);
		run("ad 00 90 60");   // LDA $9000 (16-bit)
		cleanWith(0x8000, 0x9001);
		assertOne(0x8000, 0x9000, RefType.READ);
	}

	@Test
	public void sixteenBitIndexedHasOneReference() throws Exception {
		setCtx("ctx_MF", 0x8000, 0xffff, 0);
		run("a2 10 bd 00 90 60");   // LDX #$10 ; LDA $9000,X (16-bit)
		cleanWith(0x8002, 0x9010, 0x9011);
		assertOne(0x8002, 0x9000, RefType.READ);
	}

	@Test
	public void indexedStoreIsOneWrite() throws Exception {
		run("a2 10 9d 00 90 60");   // LDX #$10 ; STA $9000,X
		cleanWith(0x8002, 0x9010, 0x9011);
		assertOne(0x8002, 0x9000, RefType.WRITE);
	}

	@Test
	public void longIndexedKeepsTheBase() throws Exception {
		run("a2 10 bf 00 00 7e 60");   // LDX #$10 ; LDA $7e0000,X
		cleanWith(0x8002, 0x7e0010, 0x7e0011);
		assertOne(0x8002, 0x7e0000, RefType.READ);
	}

	@Test
	public void readModifyWriteIsReadWrite() throws Exception {
		run("a2 10 fe 00 90 60");   // LDX #$10 ; INC $9000,X
		cleanWith(0x8002, 0x9010, 0x9011);
		assertOne(0x8002, 0x9000, RefType.READ_WRITE);
	}

	@Test
	public void userDefinedReferenceIsLeftAlone() throws Exception {
		run("a2 10 bd 00 90 60");
		Instruction lda = instructionAt(addr(0x8002));
		inTx(program, "user", () -> {
			for (Reference r : lda.getReferencesFrom()) {
				program.getReferenceManager().delete(r);
			}
			program.getReferenceManager().addMemoryReference(lda.getMinAddress(), addr(0x9005),
				RefType.READ, SourceType.USER_DEFINED, 0);
			program.getReferenceManager().addMemoryReference(lda.getMinAddress(), addr(0x9010),
				RefType.READ, SourceType.ANALYSIS, 0);
		});
		inTx(program, "clean", () -> W65816OperandReferenceAnalyzer.normalize(lda));
		assertEquals(2, dataRefs(0x8002).size());
	}

	@Test
	public void directPageIndexedIsOneReferenceAtDpPlusOperand() throws Exception {
		setCtx("DP", 0x8000, 0xffff, 0x100);
		run("a2 03 b5 10 60");   // LDX #3 ; LDA $10,X
		cleanWith(0x8002, 0x113, 0x114);
		assertOne(0x8002, 0x110, RefType.READ);
	}
}
