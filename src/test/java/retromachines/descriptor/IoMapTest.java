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
package retromachines.descriptor;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import gdtbuilder.BankRanges;
import gdtbuilder.MapCompiler;

/**
 * Bank-range notation, the {@code mirror_banks}/{@code materialize} validation in
 * {@link MapCompiler}, and {@link IoMap} on the real SNES and Apple IIgs descriptors
 * (bead grm-9nxj.87).
 */
public class IoMapTest {

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	// ---- bank-range parsing ----

	@Test
	public void parsesRangesAndSingles() {
		boolean[] b = BankRanges.parse("00-3F, 80-BF,7e");
		assertEquals(64 + 64 + 1, BankRanges.list(b).size());
		assertTrue(b[0x00] && b[0x3F] && b[0x80] && b[0xBF] && b[0x7E]);
		assertFalse(b[0x40] && b[0x7F] && b[0xC0]);
		assertTrue(BankRanges.parse("F").length == 256 && BankRanges.parse("F")[0x0F]);
	}

	@Test
	public void rejectsBadBankLists() {
		for (String bad : new String[] { "", "  ", "00-", "-3F", "00,,3F", "3F-00", "GG", "100",
			"00-1FF", "0x10", "00..3F" }) {
			assertThrows(bad, IllegalArgumentException.class, () -> BankRanges.parse(bad));
		}
	}

	// ---- MapCompiler validation ----

	private String compileRegions(String regions) throws Exception {
		Path yaml = tmp.newFile().toPath();
		Files.writeString(yaml, """
			schema: 2
			system: { id: t, name: T, cpu: { language: '65816:LE:24:retro' } }
			memory:
			  regions:
			""" + regions + """
			  windows: []
			""");
		Path map = tmp.getRoot().toPath().resolve("out" + yaml.getFileName() + ".map");
		MapCompiler.main(new String[] { yaml.toString(), map.toString() });
		return Files.readString(map);
	}

	private void assertRejected(String regions, String message) {
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
			() -> compileRegions(regions));
		assertTrue(e.getMessage(), e.getMessage().contains(message));
	}

	@Test
	public void validationErrors() {
		String ok = "    - { name: R, start: 0x2100, end: 0x21ff, kind: io, ";
		assertRejected(ok + "mirror_banks: 5 }\n", "quoted string");
		assertRejected(ok + "mirror_banks: '3F-00' }\n", "backwards");
		assertRejected(ok + "mirror_banks: 'ZZ' }\n", "hexadecimal");
		assertRejected(ok + "mirror_banks: '' }\n", "empty");
		assertRejected("    - { name: R, start: 0x2100, end: 0x12100, kind: io, mirror_banks: '00' }\n",
			"spans banks");
		assertRejected("    - { name: R, start: 0x2100, end: 0x21ff, kind: ram, materialize: false }\n",
			"only valid on kind: io");
		assertRejected(ok + "materialize: 'no' }\n", "true or false");
		assertRejected(ok + "multiplier: 0x21ff }\n", "both of its registers");
		assertRejected("    - { name: R, start: 0x2100, end: 0x21ff, kind: ram, multiplier: 0x2100 }\n",
			"needs kind: io");
		assertRejected(ok + "materialize: false, type: X }\n", "'type'");
		assertRejected(ok + "materialize: false }\n" +
			"    - { name: S, start: 0x2180, end: 0x2190, kind: io }\n", "overlaps region");
		assertRejected(ok + "mirror_banks: '00-01' }\n" +
			"    - { name: M, start: 0x12100, end: 0x121ff, kind: ram }\n", "over materialized ram");
	}

	@Test
	public void aMultiplier() throws Exception {
		String region = "    - { name: R, start: 0x5200, end: 0x520a, kind: io";
		assertEquals(0x5205, IoMap.fromMap(JsonParser.parseString(
			compileRegions(region + ", multiplier: 0x5205 }\n")).getAsJsonObject()).multiplier());
		assertEquals(-1, IoMap.fromMap(JsonParser.parseString(
			compileRegions(region + " }\n")).getAsJsonObject()).multiplier());
	}

	@Test
	public void emitsTheKeys() throws Exception {
		JsonObject map = JsonParser.parseString(compileRegions(
			"    - { name: A, start: 0x2100, end: 0x21ff, kind: io, mirror_banks: '00-3F,80-BF' }\n" +
				"    - { name: G, start: 0x2200, end: 0x23ff, kind: io, materialize: false }\n" +
				"    - { name: P, start: 0x2400, end: 0x24ff, kind: io, materialize: true }\n"))
			.getAsJsonObject();
		JsonArray r = map.getAsJsonArray("regions");
		assertEquals("00-3F,80-BF", r.get(0).getAsJsonObject().get("mirror_banks").getAsString());
		assertFalse(r.get(1).getAsJsonObject().get("materialize").getAsBoolean());
		assertFalse("materialize: true is the default and is not emitted",
			r.get(2).getAsJsonObject().has("materialize"));
		assertFalse(DescriptorMemory.isMaterialized(r.get(1).getAsJsonObject()));
		assertTrue(DescriptorMemory.isMaterialized(r.get(0).getAsJsonObject()));
	}

	// ---- IoMap on the real descriptors ----

	private IoMap compiled(String yaml) throws Exception {
		Path out = tmp.getRoot().toPath().resolve(Path.of(yaml).getFileName() + ".map");
		MapCompiler.main(new String[] { yaml, out.toString() });
		return IoMap.fromMap(JsonParser.parseString(Files.readString(out)).getAsJsonObject());
	}

	@Test
	public void snesMatchesTheOldHardcodedWindow() throws Exception {
		for (String yaml : List.of("machines/snes.yaml", "machines/snes-sa1.yaml")) {
			IoMap io = compiled(yaml);
			assertTrue(io.hasDescriptorFacts());
			assertFalse(yaml, io.mayTouchIo(0x001FFF, 0x001FFF));
			assertTrue(yaml, io.mayTouchIo(0x002000, 0x002000));
			assertTrue(yaml, io.mayTouchIo(0x005FFF, 0x005FFF));
			assertFalse(yaml, io.mayTouchIo(0x006000, 0x006000));
			assertFalse("bank $40 is not a system bank", io.mayTouchIo(0x402100, 0x402100));
			assertTrue("bank $80 mirrors bank $00", io.mayTouchIo(0x802100, 0x802100));
			assertTrue(io.mayTouchIo(0x3F4300, 0x3F4300));
			assertFalse(io.mayTouchIo(0x7E2100, 0x7E2100));
			assertFalse(io.mayTouchIo(0xC02100, 0xC02100));
			assertTrue("a range straddling the edge", io.mayTouchIo(0x001FFF, 0x002000));
			// Exhaustive against the old rule: banks x offsets at the edges and the middle.
			for (int bank = 0; bank < 256; bank++) {
				boolean system = (bank & 0x7F) <= 0x3F;
				for (int off : new int[] { 0, 0x1FFF, 0x2000, 0x2200, 0x3FFF, 0x4000, 0x5FFF,
					0x6000, 0xFFFF }) {
					boolean old = system && off >= 0x2000 && off <= 0x5FFF;
					assertEquals(yaml + String.format(" %02X:%04X", bank, off), old,
						io.mayTouchIo((long) bank << 16 | off, (long) bank << 16 | off));
				}
			}
			// Unknown bank: the offset range alone.
			assertFalse(io.mayTouchIoAnyBank(0x0000, 0x1FFF));
			assertTrue(io.mayTouchIoAnyBank(0x1FFF, 0x2000));
			assertTrue(io.mayTouchIoAnyBank(0x5FFF, 0x6000));
			assertFalse(io.mayTouchIoAnyBank(0x6000, 0xFFFF));
		}
	}

	@Test
	public void snesHomeMapsMirrorsToBankZero() throws Exception {
		IoMap io = compiled("machines/snes.yaml");
		assertEquals(0x002118L, io.home(0x802118));
		assertEquals(0x002118L, io.home(0x3F2118));
		assertEquals(0x002118L, io.home(0x002118));
		assertEquals(0x7E2118L, io.home(0x7E2118));
		assertEquals(0x406000L, io.home(0x406000));
	}

	@Test
	public void appleIigsIoIsPerBankAndAnyBankSeesC000() throws Exception {
		IoMap io = compiled("machines/apple2gs.yaml");
		assertTrue(io.mayTouchIo(0xE0C000, 0xE0C000));
		assertTrue(io.mayTouchIo(0x00C0E0, 0x00C0E0));
		assertFalse("no SNES window on a IIgs", io.mayTouchIo(0x002100, 0x002100));
		assertFalse(io.mayTouchIo(0x02C000, 0x02C000));   // fast RAM bank
		assertTrue(io.mayTouchIoAnyBank(0xC000, 0xC000));
		assertFalse(io.mayTouchIoAnyBank(0x2000, 0x5FFF));
		assertEquals(0xE0C000L, io.home(0xE0C000));
	}

	@Test
	public void descriptorWithoutIoFactsReportsNone() {
		JsonObject map = new JsonObject();
		map.add("regions", new JsonArray());
		assertFalse(IoMap.fromMap(map).hasDescriptorFacts());
	}
}
