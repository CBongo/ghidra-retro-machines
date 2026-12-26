package retromachines.apple2;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static retromachines.apple2.OmfBuilder.bytes;
import static retromachines.apple2.OmfBuilder.cat;
import static retromachines.apple2.OmfBuilder.le;
import static retromachines.apple2.OmfBuilder.lconst;
import static retromachines.apple2.OmfBuilder.segment;

import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;

import org.junit.Test;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Reference;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;

/** The OMF loader's bytes, references and entry state (bead grm-1.10.14). */
public class AppleOmfLoaderTest extends AbstractBundledLanguageTest {

	/** Segment 1 calls segment 2 (cINTERSEG); segment 2 returns. */
	private static byte[] application() {
		byte[] code = bytes(0x22, 0x00, 0x00, 0x00, 0x60);
		byte[] call = cat(bytes(0xF6, 3, 0), le(1, 2), bytes(2), le(0, 2));
		return cat(segment(2, 1, 0, code.length, 0, cat(lconst(code), call)),
			segment(2, 2, 0, 1, 0, lconst(bytes(0x6B))));
	}

	@Test
	public void claimsOmfOnlyAndTakesThePreferenceFromTheProgramLoader() throws IOException {
		var s16 = new ByteArrayProvider("APP#B30000", application());
		assertTrue(new AppleOmfLoader().findSupportedLoadSpecs(s16).iterator().next()
				.isPreferred());
		assertFalse(new AppleProgramLoader().findSupportedLoadSpecs(s16).stream()
				.anyMatch(LoadSpec::isPreferred));
		assertTrue(new AppleOmfLoader()
				.findSupportedLoadSpecs(new ByteArrayProvider("APP#060000", application()))
				.isEmpty());
		assertTrue(new AppleOmfLoader()
				.findSupportedLoadSpecs(new ByteArrayProvider("APP#B30000", new byte[0x100]))
				.isEmpty());
	}

	@Test
	public void loadsSegmentsRelocationAndNativeEntry() throws Exception {
		ProgramDB program = newBuilder("omf", "65816:LE:24:retro").getProgram();
		var settings = new ImporterSettings(
			new ByteArrayProvider("APP#B30000", application()), "APP", null, null, false, null,
			new ArrayList<>(), new Object(), new MessageLog(), TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> new AppleOmfLoader().load(program, settings));

		var space = program.getAddressFactory().getDefaultAddressSpace();
		Address entry = space.getAddress(0x020000);
		byte[] loaded = new byte[5];
		program.getMemory().getBytes(entry, loaded);
		assertTrue(Arrays.toString(loaded),
			Arrays.equals(bytes(0x22, 0x00, 0x00, 0x03, 0x60), loaded));
		assertEquals("SEG1_TESTSEG", program.getMemory().getBlock(entry).getName());
		Reference[] refs = program.getReferenceManager().getReferencesFrom(entry);
		assertTrue(Arrays.stream(refs)
				.anyMatch(r -> r.getToAddress().equals(space.getAddress(0x030000)) &&
					r.getReferenceType().isCall()));
		assertTrue(program.getSymbolTable().isExternalEntryPoint(entry));
		for (String name : new String[] { "ctx_EF", "ctx_MF", "ctx_XF" }) {
			assertEquals(name, BigInteger.ZERO, program.getProgramContext()
					.getValue(program.getRegister(name), entry, false));
		}
	}

	@Test
	public void toolSetTableBecomesFunctions() throws Exception {
		ProgramDB program = newBuilder("tool", "65816:LE:24:retro").getProgram();
		MessageLog log = new MessageLog();
		var settings = new ImporterSettings(
			new ByteArrayProvider("TOOL099#BA0000", OmfTablesTest.toolSet()), "TOOL099", null, null,
			false, null, new ArrayList<>(), new Object(), log, TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> new AppleOmfLoader().load(program, settings));

		assertFalse(log.toString(), log.toString().contains("Failed"));
		var space = program.getAddressFactory().getDefaultAddressSpace();
		Address startUp = space.getAddress(0x020040);
		assertEquals("StartUp", program.getSymbolTable().getPrimarySymbol(startUp).getName());
		assertTrue(program.getFunctionManager().getFunctionAt(startUp) != null);
		Address field = space.getAddress(0x020008);
		assertEquals(4, program.getListing().getDefinedDataAt(field).getLength());
		Reference[] refs = program.getReferenceManager().getReferencesFrom(field);
		assertEquals(Arrays.toString(refs), 1, refs.length);
		assertEquals(startUp, refs[0].getToAddress());
		// Ghidra's guess that the Toolbox dispatcher never returns stays off.
		assertFalse(program.getOptions(Program.ANALYSIS_PROPERTIES)
				.getBoolean("Non-Returning Functions - Discovered", true));
		// The table's own bytes are not taken for a routine.
		assertFalse(program.getSymbolTable().isExternalEntryPoint(space.getAddress(0x020000)));
	}
}
