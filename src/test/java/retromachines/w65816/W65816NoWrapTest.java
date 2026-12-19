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

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.task.TaskMonitor;

import retromachines.descriptor.DescriptorHints;
import retromachines.descriptor.IoMap;
import retromachines.support.AbstractProgramTest;
import retromachines.w65816.W65816NoWrapProof.WordTyping;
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

	/** The SNES shape: $2000-$5FFF repeated in every system bank, as the descriptor declares it. */
	private static IoMap snesIo() {
		return ioMap(0x002000, 0x005fff, "00-3F,80-BF");
	}

	/** The IIgs shape: soft switches at $E0:C000-$C0FF, mirrored into banks 00/01/E1. */
	private static IoMap iigsIo() {
		return ioMap(0xe0c000, 0xe0c0ff, "00-01,E0-E1");
	}

	private static IoMap ioMap(long start, long end, String banks) {
		JsonObject r = new JsonObject();
		r.addProperty("kind", "io");
		r.addProperty("start", start);
		r.addProperty("end", end);
		r.addProperty("mirror_banks", banks);
		JsonArray regions = new JsonArray();
		regions.add(r);
		JsonObject map = new JsonObject();
		map.add("regions", regions);
		return IoMap.fromMap(map);
	}

	private static final WordTyping NO_WORDS = a -> false;

	@Test
	public void directPageWrapEdgeStaysSplit() {
		IoMap io = snesIo();
		assertEquals(W65816NoWrapProof.DP_WRAP_EDGE,
			W65816NoWrapProof.directPage(0xfff0, 0x0f, io, NO_WORDS));
		assertEquals(W65816NoWrapProof.DP_WRAP_EDGE,
			W65816NoWrapProof.directPage(0xff00, 0xff, io, NO_WORDS));
		// DP + nn itself wraps past $FFFF: lo = $0000, the word at $0000-$0001 is exact
		assertNull(W65816NoWrapProof.directPage(0xff80, 0xff, io, NO_WORDS));
		assertNull(W65816NoWrapProof.directPage(0x0000, 0x9f, io, NO_WORDS));
		assertNull(W65816NoWrapProof.directPage(0x0100, 0xfe, io, NO_WORDS));
	}

	@Test
	public void directPageInIoStaysSplitUnlessTypedWord() {
		IoMap io = snesIo();
		assertEquals(W65816NoWrapProof.IO_STRADDLE,
			W65816NoWrapProof.directPage(0x2100, 0x3c, io, NO_WORDS));
		assertEquals(W65816NoWrapProof.IO_STRADDLE,
			W65816NoWrapProof.directPage(0x4300, 0x00, io, NO_WORDS));
		assertNull(W65816NoWrapProof.directPage(0x4300, 0x02, io, a -> a == 0x4302));
		assertNull(W65816NoWrapProof.directPage(0x1f00, 0x00, io, NO_WORDS));
		assertNull(W65816NoWrapProof.directPage(0x6000, 0x00, io, NO_WORDS));
	}

	@Test
	public void ioAppliesWhereTheDescriptorSaysSo() {
		IoMap io = snesIo();
		// $213C/$213D untyped pair in a system bank, a mirror bank, and an unknown bank
		assertEquals(W65816NoWrapProof.IO_STRADDLE,
			W65816NoWrapProof.linear(0x213c, false, true, 0x00, false, io, NO_WORDS));
		assertEquals(W65816NoWrapProof.IO_STRADDLE,
			W65816NoWrapProof.linear(0x213c, false, true, 0x80, false, io, NO_WORDS));
		assertEquals(W65816NoWrapProof.IO_UNKNOWN_BANK,
			W65816NoWrapProof.linear(0x213c, false, true, -1, false, io, a -> true));
		// the same offsets in ROM/WRAM banks are plain memory
		assertNull(W65816NoWrapProof.linear(0x213c, false, true, 0x7e, false, io, NO_WORDS));
		assertNull(W65816NoWrapProof.linear(0x213c, false, true, 0xc0, false, io, NO_WORDS));
		// the byte just outside the window on both sides
		assertNull(W65816NoWrapProof.linear(0x1fff - 1, false, true, 0x00, false, io, NO_WORDS));
		assertNull(W65816NoWrapProof.linear(0x6000, false, true, 0x00, false, io, NO_WORDS));
		assertEquals(W65816NoWrapProof.IO_TOUCH,
			W65816NoWrapProof.linear(0x1fff, false, true, 0x00, false, io, a -> true));
	}

	@Test
	public void typedWordIsTheOnlyIoWordForm() {
		IoMap io = snesIo();
		WordTyping typed = a -> a == 0x004302 || a == 0x002116;
		// the typed pair, in its home bank and in a mirror bank (home maps the mirror to bank 0)
		assertNull(W65816NoWrapProof.linear(0x4302, false, true, 0x00, false, io, typed));
		assertNull(W65816NoWrapProof.linear(0x4302, false, true, 0x80, false, io, typed));
		assertNull(W65816NoWrapProof.linear(0x2116, false, true, 0x3f, false, io, typed));
		// a word starting one byte into the typed pair straddles two byte registers
		assertEquals(W65816NoWrapProof.IO_STRADDLE,
			W65816NoWrapProof.linear(0x4303, false, true, 0x00, false, io, typed));
		// an untyped neighbour stays split
		assertEquals(W65816NoWrapProof.IO_STRADDLE,
			W65816NoWrapProof.linear(0x4300, false, true, 0x00, false, io, typed));
		// indexed or unknown-bank access never takes the word form on I/O
		assertEquals(W65816NoWrapProof.IO_INDEXED,
			W65816NoWrapProof.linear(0x4302, true, false, 0x00, false, io, typed));
		assertEquals(W65816NoWrapProof.IO_UNKNOWN_BANK,
			W65816NoWrapProof.linear(0x4302, false, true, -1, false, io, typed));
	}

	@Test
	public void iigsSoftSwitchInUnknownBankStaysSplit() {
		IoMap io = iigsIo();
		// LDA $C030 (the speaker) with DBR unknown: unsound before grm-9nxj.88
		assertEquals(W65816NoWrapProof.IO_UNKNOWN_BANK,
			W65816NoWrapProof.linear(0xc030, false, true, -1, false, io, a -> true));
		assertEquals(W65816NoWrapProof.IO_STRADDLE,
			W65816NoWrapProof.linear(0xc030, false, true, 0xe0, false, io, NO_WORDS));
		assertNull(W65816NoWrapProof.linear(0xc030, false, true, 0x02, false, io, NO_WORDS));
		assertNull(W65816NoWrapProof.linear(0xc100, false, true, -1, false, io, NO_WORDS));
	}

	@Test
	public void eightBitIndexWidensTheReachByOnePage() {
		IoMap io = snesIo();
		// base $1f80 + X(8-bit) reaches $2080: touches the I/O
		assertEquals(W65816NoWrapProof.IO_INDEXED,
			W65816NoWrapProof.linear(0x1f80, true, false, 0x00, false, io, NO_WORDS));
		assertNull(W65816NoWrapProof.linear(0x1e00, true, false, 0x00, false, io, NO_WORDS));
		// the assume-index diagnostic ignores the index
		assertNull(W65816NoWrapProof.linear(0x1f80, true, false, 0x00, true, io, NO_WORDS));
	}

	@Test
	public void index16CarryIsTestedOverTheCarriedSpan() {
		IoMap io = snesIo();
		// the index only adds: $00:1000 + X reaches $00:2000+, and $00:9000 + X carries into
		// bank $01, whose $2000-$5FFF is I/O too
		assertEquals(W65816NoWrapProof.IO_INDEXED,
			W65816NoWrapProof.linear(0x1000, true, true, 0x00, false, io, NO_WORDS));
		assertEquals(W65816NoWrapProof.IO_INDEXED,
			W65816NoWrapProof.linear(0x9000, true, true, 0x00, false, io, NO_WORDS));
		assertEquals(W65816NoWrapProof.IO_UNKNOWN_BANK,
			W65816NoWrapProof.linear(0x9000, true, true, -1, false, io, NO_WORDS));
		// $3F:9000 + X ends in bank $40 (no I/O) and never revisits $3F:2000
		assertNull(W65816NoWrapProof.linear(0x9000, true, true, 0x3f, false, io, NO_WORDS));
		assertEquals(W65816NoWrapProof.IO_INDEXED,
			W65816NoWrapProof.linear(0x9000, true, true, 0x3e, false, io, NO_WORDS));
		// bank $7F carries into $80 (I/O in $80:2000)
		assertEquals(W65816NoWrapProof.IO_INDEXED,
			W65816NoWrapProof.linear(0x9000, true, true, 0x7f, false, io, NO_WORDS));
		// bank $FF carries into bank $00 (24-bit wrap)
		assertEquals(W65816NoWrapProof.IO_INDEXED,
			W65816NoWrapProof.linear(0x9000, true, true, 0xff, false, io, NO_WORDS));
		assertNull(W65816NoWrapProof.linear(0x9000, true, true, 0x7e, false, io, NO_WORDS));
		assertNull(W65816NoWrapProof.linear(0x9000, true, true, 0xc0, false, io, NO_WORDS));
		assertNull(W65816NoWrapProof.linear(0x9000, true, true, 0x40, false, io, NO_WORDS));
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

	/** Gives the program the SNES descriptor's I/O map and memory behind the register windows. */
	private void snesIoProgram() throws Exception {
		builder.createMemory(".ppu", "0x2100", 0x100);
		builder.createMemory(".cpuio", "0x4200", 0x200);
		inTx(program, "descriptor", () -> program.getOptions(Program.PROGRAM_INFO)
				.setString(DescriptorHints.MAP_PATH_PROPERTY, "machines/snes.map"));
	}

	private void typeWordAt(long a) throws Exception {
		inTx(program, "word", () -> program.getListing().createData(addr(a),
			WordDataType.dataType));
	}

	@Test
	public void untypedIoRegisterKeepsTheTwoByteLoads() throws Exception {
		snesIoProgram();
		Instruction ins = run("ad 3c 21");   // LDA $213C in bank 0
		assertEquals(false, marked(ins));
		assertEquals(2, loadsAndStores(ins)[0]);
	}

	@Test
	public void typedWordRegisterIsOneLoadWithOneReference() throws Exception {
		snesIoProgram();
		typeWordAt(0x2116);
		// what constant propagation would have recorded for the operand: one reference
		inTx(program, "ref", () -> program.getReferenceManager().addMemoryReference(addr(0x8000),
			addr(0x2116), RefType.DATA, SourceType.ANALYSIS, 0));
		Instruction ins = run("ad 16 21");   // LDA $2116 (VMADD), M=0
		assertTrue(marked(ins));
		assertEquals(0, loadsAndStores(ins)[0]);
		assertEquals(1, loadsAndStores(ins)[1]);
		int memRefs = 0;
		for (Reference r : ins.getReferencesFrom()) {
			if (r.isMemoryReference() && !r.getReferenceType().isFlow()) {
				memRefs++;
				assertEquals(addr(0x2116), r.getToAddress());
			}
		}
		assertEquals(1, memRefs);
	}

	@Test
	public void wordStraddlingTwoByteRegistersStaysSplit() throws Exception {
		snesIoProgram();
		typeWordAt(0x2116);
		Instruction ins = run("ad 17 21");   // LDA $2117: the high byte of VMADD and the next register
		assertEquals(false, marked(ins));
		assertEquals(2, loadsAndStores(ins)[0]);
	}

	@Test
	public void typedStructComponentTakesTheWordForm() throws Exception {
		snesIoProgram();
		StructureDataType dma = new StructureDataType("DMA", 4);
		dma.replaceAtOffset(0, ByteDataType.dataType, -1, "DMAP", null);
		dma.replaceAtOffset(1, ByteDataType.dataType, -1, "BBAD", null);
		dma.replaceAtOffset(2, WordDataType.dataType, -1, "A1T", null);
		inTx(program, "struct", () -> program.getListing().createData(addr(0x4300), dma));
		Instruction ins = run("ad 02 43");   // LDA $4302 (A1T)
		assertTrue(marked(ins));
		assertEquals(1, loadsAndStores(ins)[1]);
	}

	@Test
	public void loneByteInsideAStructStaysSplit() throws Exception {
		snesIoProgram();
		StructureDataType dma = new StructureDataType("DMA", 4);
		dma.replaceAtOffset(0, ByteDataType.dataType, -1, "DMAP", null);
		dma.replaceAtOffset(2, WordDataType.dataType, -1, "A1T", null);
		inTx(program, "struct", () -> program.getListing().createData(addr(0x4300), dma));
		Instruction ins = run("ad 00 43");   // LDA $4300 (DMAP, a byte): split
		assertEquals(false, marked(ins));
	}

	@Test
	public void loneByteTypedIoStaysSplit() throws Exception {
		snesIoProgram();
		inTx(program, "byte", () -> program.getListing().createData(addr(0x2115),
			ByteDataType.dataType));
		Instruction ins = run("ad 15 21");   // LDA $2115 (VMAIN)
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
