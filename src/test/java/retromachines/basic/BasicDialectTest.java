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
package retromachines.basic;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.util.List;

import org.junit.Test;

import com.google.gson.JsonParser;

/** Tier 1 test of {@link BasicDialect#parse}: {@code formats.prg.basic} (grm-1.10.30). */
public class BasicDialectTest {

	private static BasicDialect parse(String json) {
		return BasicDialect.parse(JsonParser.parseString(json).getAsJsonObject());
	}

	private static void assertRejected(String json) {
		assertThrows(IllegalArgumentException.class, () -> parse(json));
	}

	@Test
	public void omittedKeysMeanTheCbmConventions() {
		assertEquals(BasicDialect.CBM_V2, parse("{token_enum: BASIC_V2_TOKEN}"));
	}

	@Test
	public void cbmKeysParse() {
		BasicDialect d = parse("{token_enum: T, petscii_variant: shifted_lowercase, " +
			"entry_keyword: SYS, prefix_enums: [{prefix: 206, enum: CE}]}");
		assertEquals(BasicTextEncoding.PETSCII_SHIFTED, d.encoding());
		assertEquals(List.of(new BasicDescriptorTokenLookup.PrefixDefinition(0xCE, "CE")),
			d.prefixEnums());
		assertFalse(d.signedEntry());
	}

	@Test
	public void applesoftShapeParses() {
		BasicDialect d = parse("{token_enum: T, text_encoding: ascii, entry_keyword: CALL, " +
			"entry_argument: signed}");
		assertEquals(BasicTextEncoding.ASCII, d.encoding());
		assertEquals("CALL", d.entryKeyword());
		assertTrue(d.signedEntry());
		assertFalse(d.entryInImageOnly());
	}

	@Test
	public void entryScopeImageParses() {
		assertTrue(parse("{token_enum: T, entry_scope: image}").entryInImageOnly());
		assertFalse(parse("{token_enum: T, entry_scope: any}").entryInImageOnly());
		assertRejected("{token_enum: T, entry_scope: rom}");
	}

	@Test
	public void badDeclarationsAreRejected() {
		assertRejected("{}");
		assertRejected("{token_enum: ' '}");
		assertRejected("{token_enum: T, text_encoding: ebcdic}");
		assertRejected("{token_enum: T, text_encoding: ascii, petscii_variant: unshifted_graphics}");
		assertRejected("{token_enum: T, petscii_variant: other}");
		assertRejected("{token_enum: T, entry_keyword: ''}");
		assertRejected("{token_enum: T, entry_argument: hex}");
		assertRejected("{token_enum: T, prefix_enums: [{prefix: 256, enum: A}]}");
		assertRejected(
			"{token_enum: T, prefix_enums: [{prefix: 206, enum: A}, {prefix: 206, enum: B}]}");
	}
}
