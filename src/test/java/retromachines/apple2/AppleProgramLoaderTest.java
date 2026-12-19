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
package retromachines.apple2;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.Test;

import com.google.gson.JsonObject;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.database.ProgramDB;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;
/** Recognition of Apple II program files (bead grm-1.10.4): name suffix, AppleSingle, claims. */
public class AppleProgramLoaderTest extends AbstractBundledLanguageTest {

	private static ByteProvider provider(String name, byte[] bytes) {
		return new ByteArrayProvider(name, bytes);
	}

	private static byte[] be(int bytes, long value) {
		byte[] b = new byte[bytes];
		for (int i = 0; i < bytes; i++) {
			b[bytes - 1 - i] = (byte) (value >> (8 * i));
		}
		return b;
	}

	/** AppleSingle v2 with entries in the given order: {id, payload}. */
	private static byte[] appleSingle(long version, Object[][] entries) throws IOException {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(be(4, 0x00051600));
		out.write(be(4, version));
		out.write(new byte[16]);
		out.write(be(2, entries.length));
		long offset = 26 + 12L * entries.length;
		for (Object[] e : entries) {
			byte[] payload = (byte[]) e[1];
			out.write(be(4, (Integer) e[0]));
			out.write(be(4, offset));
			out.write(be(4, payload.length));
			offset += payload.length;
		}
		for (Object[] e : entries) {
			out.write((byte[]) e[1]);
		}
		return out.toByteArray();
	}

	private static byte[] fileInfo(int type, long aux) throws IOException {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(be(2, 0xC3));
		out.write(be(2, type));
		out.write(be(4, aux));
		return out.toByteArray();
	}

	@Test
	public void nameSuffixGivesTypeAndAddress() {
		AppleProgramFile bin = AppleProgramFile.fromName("HELLO#064000", 10);
		assertEquals(AppleProgramFile.Kind.BIN, bin.kind());
		assertEquals(0x4000, bin.loadAddress());
		assertEquals(0, bin.dataOffset());
		assertEquals(10, bin.dataLength());
		assertFalse(bin.appleSingle());
		// SYS starts at $2000 whatever the aux type says; a lower-case suffix parses too.
		AppleProgramFile sys = AppleProgramFile.fromName("PRODOS#ff1234", 1);
		assertEquals(AppleProgramFile.Kind.SYS, sys.kind());
		assertEquals(0x2000, sys.loadAddress());
		AppleProgramFile bas = AppleProgramFile.fromName("X#FC0801", 1);
		assertEquals(AppleProgramFile.Kind.BAS, bas.kind());
		assertEquals(0x0801, bas.loadAddress());
	}

	@Test
	public void unclaimedNamesYieldNull() {
		assertNull("TXT is not claimed", AppleProgramFile.fromName("A#040000", 1));
		assertNull("no suffix", AppleProgramFile.fromName("game.bin", 1));
		assertNull("suffix must end the name", AppleProgramFile.fromName("A#060800.bin", 1));
		assertNull("four hex digits of aux", AppleProgramFile.fromName("A#06080", 1));
		assertNull("not hex", AppleProgramFile.fromName("A#06080G", 1));
		assertNull(AppleProgramFile.fromName(null, 1));
	}

	@Test
	public void appleSingleGivesTypeAuxAndDataFork() throws Exception {
		byte[] data = { 1, 2, 3, 4 };
		byte[] file = appleSingle(0x00020000, new Object[][] { { 3, "NAME".getBytes(java.nio.charset.StandardCharsets.US_ASCII) },
			{ 11, fileInfo(0x06, 0x4000) }, { 1, data } });
		AppleProgramFile p = AppleProgramFile.parse(provider("anything.as", file));
		assertNotNull(p);
		assertTrue(p.appleSingle());
		assertEquals(AppleProgramFile.Kind.BIN, p.kind());
		assertEquals(0x4000, p.loadAddress());
		assertEquals(4, p.dataLength());
		assertEquals(file.length - 4, p.dataOffset());
		// The data fork may precede the File Info entry in the file.
		byte[] file2 = appleSingle(0x00010000, new Object[][] { { 1, data },
			{ 11, fileInfo(0xFF, 0) } });
		AppleProgramFile sys = AppleProgramFile.parse(provider("x", file2));
		assertEquals(AppleProgramFile.Kind.SYS, sys.kind());
		assertEquals(0x2000, sys.loadAddress());
		assertEquals(26 + 24, sys.dataOffset());
	}

	/** grm-1.10.7: an AppleSingle Real Name is the file's name; without one, the provider's. */
	@Test
	public void appleSingleRealNameIsTheFileName() throws Exception {
		byte[] named = appleSingle(0x00020000, new Object[][] { { 11, fileInfo(0x06, 0x0800) },
			{ 3, AppleBootImage.MEMBER_NAME.getBytes(java.nio.charset.StandardCharsets.US_ASCII) },
			{ 1, new byte[] { 1, 0x60 } } });
		assertEquals(AppleBootImage.MEMBER_NAME,
			AppleProgramFile.nameOf(provider("row_id.bin", named)));
		byte[] unnamed = appleSingle(0x00020000, new Object[][] { { 11, fileInfo(0x06, 0x0800) },
			{ 1, new byte[] { 1, 0x60 } } });
		assertEquals("row_id.bin", AppleProgramFile.nameOf(provider("row_id.bin", unnamed)));
		assertEquals("GAME#064000", AppleProgramFile.nameOf(provider("GAME#064000", new byte[4])));
	}

	@Test
	public void appleSingleWithoutFileInfoOrWithOtherTypeIsNotClaimed() throws Exception {
		byte[] data = { 1 };
		assertNull(AppleProgramFile.parse(provider("a",
			appleSingle(0x00020000, new Object[][] { { 1, data } }))));
		assertNull(AppleProgramFile.parse(provider("a", appleSingle(0x00020000,
			new Object[][] { { 11, fileInfo(0x04, 0) }, { 1, data } }))));
		// Wrong version, and an entry pointing past the end of the file.
		assertNull(AppleProgramFile.parse(provider("a", appleSingle(0x00030000,
			new Object[][] { { 11, fileInfo(0x06, 0x800) }, { 1, data } }))));
		byte[] truncated = appleSingle(0x00020000,
			new Object[][] { { 11, fileInfo(0x06, 0x800) }, { 1, data } });
		assertNull(AppleProgramFile.parse(provider("a", java.util.Arrays.copyOf(truncated, 40))));
	}

	@Test
	public void addressOptionParsing() {
		assertEquals(0x4000, AppleProgramFile.parseAddress("4000"));
		assertEquals(0x4000, AppleProgramFile.parseAddress("$4000"));
		assertEquals(0xABCD, AppleProgramFile.parseAddress(" 0xabcd "));
		assertEquals(-1, AppleProgramFile.parseAddress(""));
		assertEquals(-1, AppleProgramFile.parseAddress("12345"));
		assertEquals(-1, AppleProgramFile.parseAddress("xyz"));
		assertEquals(-1, AppleProgramFile.parseAddress(null));
	}

	private static List<LoadSpec> specs(String name, byte[] bytes) throws IOException {
		return new ArrayList<>(new AppleProgramLoader().findSupportedLoadSpecs(provider(name, bytes)));
	}

	@Test
	public void claimedFileOffersPreferredIIeEnhancedAndIIgsSpecs() throws Exception {
		List<LoadSpec> specs = specs("PROG#060800", new byte[16]);
		assertEquals(3, specs.size());
		LoadSpec gs = specs.stream().filter(
			s -> s.getLanguageCompilerSpec().languageID.getIdAsString().equals("65816:LE:24:retro"))
				.findFirst().orElseThrow();
		assertFalse(gs.isPreferred());
		LoadSpec nmos = specs.stream().filter(
			s -> s.getLanguageCompilerSpec().languageID.getIdAsString().equals("6502:LE:16:nmos"))
				.findFirst().orElseThrow();
		assertTrue("IIe (NMOS) is the preferred spec", nmos.isPreferred());
		LoadSpec cmos = specs.stream().filter(
			s -> s.getLanguageCompilerSpec().languageID.getIdAsString().equals("6502:LE:16:65c02"))
				.findFirst().orElseThrow();
		assertFalse(cmos.isPreferred());
	}

	@Test
	public void rawFileIsNeverPreferredAndRanksBelowBinaryLoader() throws Exception {
		for (String name : new String[] { "game.bin", "x.dsk", "noext", "A#040000" }) {
			List<LoadSpec> specs = specs(name, new byte[16]);
			assertFalse(name + " offered", specs.isEmpty());
			assertTrue(name, specs.stream().noneMatch(LoadSpec::isPreferred));
		}
		assertTrue(new AppleProgramLoader().getTierPriority() > 100);
		// Nothing to offer for an empty file or one larger than the address space.
		assertTrue(specs("e.bin", new byte[0]).isEmpty());
		assertTrue(specs("big.bin", new byte[0x10001]).isEmpty());
	}

	@Test
	public void rawFileValidationNeedsALoadAddress() throws Exception {
		AppleProgramLoader loader = new AppleProgramLoader();
		ByteProvider raw = provider("game.bin", new byte[16]);
		List<Option> options = loader.getDefaultOptions(raw, null, null, true, false);
		String error = loader.validateOptions(raw, null, options, null);
		assertNotNull(error);
		assertTrue(error, error.contains("Load address"));
		for (Option o : options) {
			if (o.getName().equals(AppleProgramLoader.LOAD_ADDRESS_OPTION_NAME)) {
				o.setValue("FFF8");
			}
		}
		assertTrue(loader.validateOptions(raw, null, options, null).contains("past $FFFF"));
		for (Option o : options) {
			if (o.getName().equals(AppleProgramLoader.LOAD_ADDRESS_OPTION_NAME)) {
				o.setValue("4000");
			}
		}
		assertNull(loader.validateOptions(raw, null, options, null));
		// A claimed file needs no address.
		ByteProvider claimed = provider("PROG#060800", new byte[16]);
		assertNull(loader.validateOptions(claimed, null,
			loader.getDefaultOptions(claimed, null, null, true, false), null));
	}

	private static String validateWithAddress(String name, int size, String address)
			throws Exception {
		AppleProgramLoader loader = new AppleProgramLoader();
		ByteProvider p = provider(name, new byte[size]);
		List<Option> options = loader.getDefaultOptions(p, null, null, true, false);
		for (Option o : options) {
			if (o.getName().equals(AppleProgramLoader.LOAD_ADDRESS_OPTION_NAME)) {
				o.setValue(address);
			}
		}
		return loader.validateOptions(p, null, options, null);
	}

	/** grm-1.10.35: on a BIN the option is DOS's BRUN name,A$addr; other kinds refuse it. */
	@Test
	public void loadAddressOverridesABinFileOnly() throws Exception {
		assertNull(validateWithAddress("U_LT4#062800", 0x4800, "4000"));
		assertTrue(validateWithAddress("U_LT4#062800", 0x4800, "C000").contains("past $FFFF"));
		assertTrue(validateWithAddress("U_LT4#062800", 16, "zz").contains("not a hex address"));
		assertTrue(validateWithAddress("PRODOS#FF2000", 16, "4000").contains("BIN file's address only"));
		assertTrue(validateWithAddress("HELLO#FC0801", 16, "4000").contains("BIN file's address only"));
	}

	/** A BIN assembled for $4000: 32 routines of JSR next / NOPs / RTS. */
	private static byte[] codeFor(int base) {
		byte[] d = new byte[1 + 32 * 8];
		d[0] = 0x60;
		for (int r = 0; r < 32; r++) {
			int at = 1 + r * 8;
			int next = base + 1 + ((r + 1) % 32) * 8;
			d[at] = 0x20;
			d[at + 1] = (byte) next;
			d[at + 2] = (byte) (next >> 8);
			Arrays.fill(d, at + 3, at + 7, (byte) 0xEA);
			d[at + 7] = 0x60;
		}
		return d;
	}

	private List<String> loadAddressNotes(String name, byte[] bytes) throws Exception {
		ProgramDB program =
			newBuilder("Test", "6502:LE:16:nmos").getProgram();
		MessageLog log = new MessageLog();
		var settings = new ImporterSettings(provider(name, bytes),
			name, null, null, false, null, new ArrayList<>(), new Object(), log,
			TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> new AppleProgramLoader().load(program, settings));
		List<String> notes = new ArrayList<>();
		program.getBookmarkManager()
				.getBookmarksIterator()
				.forEachRemaining(bm -> {
					if (AppleProgramLoader.LOAD_ADDRESS_FIT_CATEGORY.equals(bm.getCategory())) {
						notes.add(String.format("%04X %s", bm.getAddress().getOffset(),
							bm.getComment()));
					}
				});
		return notes;
	}

	/** grm-1.10.37: a stale BIN header is noted at the entry, naming the better base; never moved. */
	@Test
	public void staleBinHeaderGetsALoadAddressNote() throws Exception {
		List<String> notes = loadAddressNotes("GAME#062800", codeFor(0x4000));
		assertEquals(notes.toString(), 1, notes.size());
		assertTrue(notes.get(0), notes.get(0).startsWith("2800 "));
		assertTrue(notes.get(0), notes.get(0).contains("$4000 (32 of 32"));
		assertTrue(notes.get(0), notes.get(0).contains("-loader-loadAddress 4000"));
		assertTrue(loadAddressNotes("GAME#064000", codeFor(0x4000)).isEmpty());
	}

	/** grm-1.10.7: the boot member starts at $0801; $0800 is the boot ROM's sector count. */
	@Test
	public void bootMemberStartsPastTheCountByte() throws Exception {
		byte[] sector = new byte[256];
		sector[0] = 1;
		sector[1] = (byte) 0xA9; // LDA #$00
		sector[3] = 0x60; // RTS
		ProgramDB program = newBuilder("Test", "6502:LE:16:nmos").getProgram();
		MessageLog log = new MessageLog();
		var settings = new ImporterSettings(provider(AppleBootImage.MEMBER_NAME, sector),
			AppleBootImage.MEMBER_NAME, null, null, false, null, new ArrayList<>(), new Object(),
			log, TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> new AppleProgramLoader().load(program, settings));
		var space = program.getAddressFactory().getDefaultAddressSpace();
		assertEquals("boot_sector_count",
			program.getSymbolTable().getPrimarySymbol(space.getAddress(0x0800)).getName());
		assertEquals("entry",
			program.getSymbolTable().getPrimarySymbol(space.getAddress(0x0801)).getName());
		assertNotNull(program.getFunctionManager().getFunctionAt(space.getAddress(0x0801)));
		assertNull(program.getFunctionManager().getFunctionAt(space.getAddress(0x0800)));
	}
	/** Primary symbol names at each address after a full load of {@code name}. */
	private String symbolAt(String name, byte[] bytes, int addr) throws Exception {
		ProgramDB program = newBuilder("Test", "6502:LE:16:nmos").getProgram();
		MessageLog log = new MessageLog();
		var settings = new ImporterSettings(provider(name, bytes), name, null, null, false, null,
			new ArrayList<>(), new Object(), log, TaskMonitor.DUMMY);
		inTxCommitOnSuccess(program, "load", () -> new AppleProgramLoader().load(program, settings));
		var sym = program.getSymbolTable()
				.getPrimarySymbol(program.getAddressFactory().getDefaultAddressSpace().getAddress(addr));
		return sym == null ? null : sym.getName();
	}

	@Test
	public void systemLabelsStayOffWhereTheProgramOrABootStageIs() throws Exception {
		byte[] stage = new byte[0x2000];
		stage[0x0806] = 0x60; // RTS at the entry
		// A boot stage: no system is loaded yet, so neither DOS 3.3 ($B7B5, $03D0) nor ProDOS
		// ($BF00) labels; the Monitor's page-3 vectors stay.
		assertNull(symbolAt("BOOT1_A806#06A000", stage, 0xB7B5));
		assertNull(symbolAt("BOOT1_A806#06A000", stage, 0x03D0));
		assertNull(symbolAt("BOOT1_A806#06A000", stage, 0xBF00));
		assertEquals("SOFTEV", symbolAt("BOOT1_A806#06A000", stage, 0x03F2));
		// An ordinary BIN over $A000-$BFFF replaces DOS and the ProDOS global page.
		assertNull(symbolAt("GAME#06A000", stage, 0xB7B5));
		assertNull(symbolAt("GAME#06A000", stage, 0xBF00));
		// A BIN below $9600 runs under DOS: its labels stay.
		byte[] low = new byte[0x100];
		low[0] = 0x60;
		assertEquals("RWTS_ENTRY", symbolAt("LOW#060800", low, 0xB7B5));
		assertEquals("MLI", symbolAt("LOW#060800", low, 0xBF00));
	}

	@Test
	public void residentVetoNeedsARangeAndAnOverlap() {
		var set = new JsonObject();
		assertNull(AppleProgramLoader.residentVeto(set, true, 0x800, 0x100));
		var r = new JsonObject();
		r.addProperty("start", 0x9600);
		r.addProperty("end", 0xBFFF);
		set.add("resident", r);
		assertNull(AppleProgramLoader.residentVeto(set, false, 0x0800, 0x8E00));
		assertNotNull(AppleProgramLoader.residentVeto(set, false, 0x0800, 0x8E01));
		assertNotNull(AppleProgramLoader.residentVeto(set, true, 0x0800, 0x100));
		assertNull(AppleProgramLoader.residentVeto(set, false, 0xA000, 0));
	}
}
