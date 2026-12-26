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
package retromachines.data;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.docking.settings.SettingsImpl;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.GenericAddressSpace;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.AbstractStringDataType;
import ghidra.program.model.data.DataTypeEncodeException;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.mem.ByteMemBufferImpl;
import ghidra.program.model.mem.MemBuffer;

/** PETSCII strings show control codes and no-glyph bytes by petcat name (bead grm-g3wi). */
public class PetsciiStringDataInstanceTest extends AbstractGenericTest {

	private static final AbstractStringDataType[] FIXED =
		{ PetsciiStringDataType.dataType, PetsciiShiftedStringDataType.dataType };

	private static MemBuffer memory(int... values) {
		byte[] bytes = new byte[values.length];
		for (int i = 0; i < values.length; i++) {
			bytes[i] = (byte) values[i];
		}
		Address address =
			new GenericAddressSpace("ram", 16, AddressSpace.TYPE_RAM, 0).getAddress(0x1000);
		return new ByteMemBufferImpl(address, bytes, false);
	}

	private static StringDataInstance instance(AbstractStringDataType type, int... values) {
		return type.getStringDataInstance(memory(values), SettingsImpl.NO_SETTINGS, values.length);
	}

	private static String text(StringDataInstance instance) {
		return instance.getStringValue();
	}

	@Test
	public void controlCodesShowByName() {
		for (AbstractStringDataType type : FIXED) {
			StringDataInstance s = instance(type, 0x93, 0x05, 0x02, 0x0a, 0x00, 0x20, 0x8f);
			String expected = "{clr}{wht}{CTRL-B}{$0a}{$00} {$8f}";
			assertEquals(expected, text(s));
			assertEquals("\"" + expected + "\"", s.getStringRepresentation());
		}
	}

	@Test
	public void bytesWithNoGlyphShowAsHex() {
		StringDataInstance s = instance(PetsciiStringDataType.dataType, 0x41, 0xcc, 0x42);
		assertEquals("A{$cc}B", text(s));
		assertEquals("\"A{$cc}B\"", s.getStringRepresentation());
	}

	@Test
	public void ordinaryTextAndReturnAreUnchanged() {
		StringDataInstance s = instance(PetsciiStringDataType.dataType, 0x48, 0x22, 0x49, 0x0d);
		assertEquals("H\"I\r", text(s));
		assertEquals("\"H\\\"I\\r\"", s.getStringRepresentation());
		assertEquals("hi",
			text(instance(PetsciiShiftedStringDataType.dataType, 0x48, 0x49)));
		assertEquals("\"\"",
			instance(PetsciiStringDataType.dataType, 0, 0).getStringRepresentation());
	}

	@Test
	public void terminatedStringStopsAtNull() {
		StringDataInstance s =
			instance(TerminatedPetsciiStringDataType.dataType, 0x93, 0x41, 0x00);
		assertEquals("{clr}A", text(s));
		assertEquals("\"{clr}A\"", s.getStringRepresentation());
	}

	@Test
	public void offcutInstanceShowsNames() {
		StringDataInstance s =
			instance(PetsciiStringDataType.dataType, 0x41, 0x93, 0x42).getByteOffcut(1);
		assertEquals("{clr}B", text(s));
		assertEquals("\"{clr}B\"", s.getStringRepresentation());
		assertEquals("B", text(s.getByteOffcut(1)));
	}

	@Test
	public void everyByteRoundTrips() throws Exception {
		for (AbstractStringDataType type : FIXED) {
			for (int b = 0; b < 256; b++) {
				StringDataInstance s = instance(type, 0x41, b, 0x42);
				byte[] fromValue =
					type.encodeValue(text(s), memory(0, 0, 0), SettingsImpl.NO_SETTINGS, 3);
				byte[] fromRepr = type.encodeRepresentation(s.getStringRepresentation(),
					memory(0, 0, 0), SettingsImpl.NO_SETTINGS, 3);
				assertArrayEquals("byte " + b, fromValue, fromRepr);
				// A byte that shares its glyph with a lower one encodes as that one.
				assertEquals("byte " + b, text(s),
					text(instance(type, fromValue[0], fromValue[1], fromValue[2])));
				if (text(s).contains("{")) {
					assertEquals("byte " + b, (byte) b, fromValue[1]);
				}
			}
		}
	}

	@Test
	public void anyByteCanBeTypedAsHex() throws Exception {
		assertArrayEquals(new byte[] { (byte) 0xc1, (byte) 0x93, 0, 0 },
			TerminatedPetsciiStringDataType.dataType.encodeValue("{$c1}{clr}{$00}", memory(0),
				SettingsImpl.NO_SETTINGS, -1));
	}

	@Test
	public void malformedNamesAreRejected() {
		for (String bad : new String[] { "{nope}", "{clr", "{$1}", "{$xyz}", "{}", "A{CLR}", "}" }) {
			assertThrows(bad, DataTypeEncodeException.class,
				() -> PetsciiStringDataType.dataType.encodeValue(bad, memory(0, 0, 0, 0, 0, 0, 0, 0),
					SettingsImpl.NO_SETTINGS, 8));
			assertThrows(bad, DataTypeEncodeException.class,
				() -> PetsciiStringDataType.dataType.encodeRepresentation("\"" + bad + "\"",
					memory(0, 0, 0, 0, 0, 0, 0, 0), SettingsImpl.NO_SETTINGS, 8));
		}
	}
}
