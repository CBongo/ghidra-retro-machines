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
import java.util.List;

import org.junit.Test;

import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.LoadSpec;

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
}
