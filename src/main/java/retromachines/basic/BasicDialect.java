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

import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

/**
 * What distinguishes one Microsoft 6502 BASIC from another, as a descriptor's
 * {@code formats.prg.basic} object declares it (bead grm-1.10.30). The line format itself is
 * common to the family and lives in {@link MsBasicWalker}.
 * <p>
 * Where a program starts is deliberately not part of the profile: the load address is the
 * start, whatever the dialect's usual TXTTAB (see {@link MsBasicWalker#isBasicStart}).
 *
 * @param tokenEnum the GDT enum naming the one-byte tokens
 * @param prefixEnums the two-byte-token pages, empty for most dialects
 * @param encoding how non-token bytes read as text
 * @param entryKeyword the keyword that calls machine code: {@code SYS} or {@code CALL}
 * @param signedEntry whether that keyword's argument may be negative, as in Applesoft
 *            {@code CALL -936} for $FC58
 * @param entryInImageOnly whether only an entry keyword argument inside the program's own image
 *            is acted on (Applesoft: {@code CALL -936} names a ROM routine, so it is noted and
 *            skipped, and a later {@code CALL} into the image is still found)
 */
record BasicDialect(String tokenEnum, List<BasicDescriptorTokenLookup.PrefixDefinition> prefixEnums,
		BasicTextEncoding encoding, String entryKeyword, boolean signedEntry,
		boolean entryInImageOnly) {

	private static final String CONTEXT = "formats.prg.basic";

	/** CBM BASIC V2, which is also what every omitted optional key defaults to. */
	static final BasicDialect CBM_V2 = new BasicDialect("BASIC_V2_TOKEN", List.of(),
		BasicTextEncoding.PETSCII_UNSHIFTED, "SYS", false, false);

	BasicDialect {
		prefixEnums = List.copyOf(prefixEnums);
	}

	/**
	 * Parses a {@code formats.prg.basic} object. Only {@code token_enum} is required; the other
	 * keys default to the CBM conventions.
	 *
	 * @param basic the descriptor object
	 * @return the dialect
	 * @throws IllegalArgumentException if a key is missing, unknown or contradictory
	 */
	static BasicDialect parse(JsonObject basic) {
		List<BasicDescriptorTokenLookup.PrefixDefinition> prefixes = new ArrayList<>();
		if (basic.has("prefix_enums")) {
			for (JsonElement element : basic.getAsJsonArray("prefix_enums")) {
				JsonObject prefix = element.getAsJsonObject();
				int value = prefix.get("prefix").getAsInt();
				if (value < 0 || value > 0xff) {
					throw new IllegalArgumentException(
						CONTEXT + " prefix is outside a byte: " + value);
				}
				String enumName = requiredString(prefix, "enum", CONTEXT + ".prefix_enums");
				if (prefixes.stream().anyMatch(p -> p.prefix() == value)) {
					throw new IllegalArgumentException(CONTEXT + " declares prefix 0x" +
						Integer.toHexString(value) + " twice");
				}
				prefixes.add(new BasicDescriptorTokenLookup.PrefixDefinition(value, enumName));
			}
		}
		String entryKeyword = basic.has("entry_keyword")
				? requiredString(basic, "entry_keyword", CONTEXT) : CBM_V2.entryKeyword();
		return new BasicDialect(requiredString(basic, "token_enum", CONTEXT), prefixes,
			parseEncoding(basic), entryKeyword, parseSignedEntry(basic), parseEntryScope(basic));
	}

	private static BasicTextEncoding parseEncoding(JsonObject basic) {
		String encoding = optionalString(basic, "text_encoding", "petscii");
		switch (encoding) {
			case "ascii":
				if (basic.has("petscii_variant")) {
					throw new IllegalArgumentException(
						CONTEXT + " declares petscii_variant with text_encoding 'ascii'");
				}
				return BasicTextEncoding.ASCII;
			case "petscii":
				break;
			default:
				throw new IllegalArgumentException(
					CONTEXT + " has unknown text_encoding '" + encoding + "'");
		}
		String variant = optionalString(basic, "petscii_variant", "unshifted_graphics");
		return switch (variant) {
			case "unshifted_graphics" -> BasicTextEncoding.PETSCII_UNSHIFTED;
			case "shifted_lowercase" -> BasicTextEncoding.PETSCII_SHIFTED;
			default -> throw new IllegalArgumentException(
				CONTEXT + " has unknown petscii_variant '" + variant + "'");
		};
	}

	private static boolean parseSignedEntry(JsonObject basic) {
		String argument = optionalString(basic, "entry_argument", "unsigned");
		return switch (argument) {
			case "unsigned" -> false;
			case "signed" -> true;
			default -> throw new IllegalArgumentException(
				CONTEXT + " has unknown entry_argument '" + argument + "'");
		};
	}

	private static boolean parseEntryScope(JsonObject basic) {
		String scope = optionalString(basic, "entry_scope", "any");
		return switch (scope) {
			case "any" -> false;
			case "image" -> true;
			default -> throw new IllegalArgumentException(
				CONTEXT + " has unknown entry_scope '" + scope + "'");
		};
	}

	private static String optionalString(JsonObject object, String key, String defaultValue) {
		return object.has(key) ? object.get(key).getAsString() : defaultValue;
	}

	private static String requiredString(JsonObject object, String key, String context) {
		if (!object.has(key) || object.get(key).getAsString().isBlank()) {
			throw new IllegalArgumentException(context + " is missing '" + key + "'");
		}
		return object.get(key).getAsString();
	}
}
