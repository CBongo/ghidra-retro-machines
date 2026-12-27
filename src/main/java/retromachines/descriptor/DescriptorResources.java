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

import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import generic.jar.ResourceFile;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.Application;
import ghidra.program.model.data.FileDataTypeManager;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.lang.LanguageNotFoundException;
import ghidra.program.util.DefaultLanguageService;

/**
 * Descriptor/archive resource loading, split out of the former {@code DescriptorSupport} (QR-12
 * increment 5): bundled compiled descriptors and data-type archives, and the language-id
 * resolution that goes with them.
 */
public final class DescriptorResources {

	private DescriptorResources() {
	}

	// ------------------------------------------------------------------
	// Descriptor / archive loading
	// ------------------------------------------------------------------

	/** Loads a bundled compiled descriptor, e.g. {@code machines/c64.map}. */
	public static JsonObject loadMap(String mapPath) throws IOException {
		ResourceFile mapFile = Application.findDataFileInAnyModule(mapPath);
		if (mapFile == null) {
			throw new IOException("Could not find bundled data file " + mapPath);
		}
		try (InputStreamReader reader =
				new InputStreamReader(mapFile.getInputStream(), StandardCharsets.UTF_8)) {
			return JsonParser.parseReader(reader).getAsJsonObject();
		}
	}

	/**
	 * Resolves the processor language a descriptor should load with: the compiled map's
	 * {@code system.language} when that language is actually available to Ghidra (bundled
	 * or installed), otherwise {@code safetyFallbackId}. This is how a loader "stops
	 * passing a fallback language" once the descriptor's real language is bundled (bead
	 * grm-bk6): the descriptor names {@code 6510:LE:16:default}, the extension ships it,
	 * and this returns it; the hard-coded 6502 fallback only fires in a broken install
	 * where even the descriptor's language is missing.
	 */
	public static String resolveLanguageId(JsonObject map, String safetyFallbackId) {
		JsonObject system = map.getAsJsonObject("system");
		String declared =
			system != null && system.has("language") ? system.get("language").getAsString() : null;
		if (declared != null && languageAvailable(declared)) {
			return declared;
		}
		return safetyFallbackId;
	}

	/** Variant field of the language IDs that decode the undocumented NMOS opcodes. */
	private static final String UNDOC_VARIANT = "undoc";

	/**
	 * The undocumented-opcode sibling of {@code languageId} -- e.g.
	 * {@code 6510:LE:16:default} to {@code 6510:LE:16:undoc} (bead grm-azg) -- or
	 * {@code null} when this build ships no such variant. A Ghidra language ID is
	 * {@code processor:endian:size:variant}, so the sibling differs only in the last field.
	 * <p>
	 * Loaders use this to OFFER the variant as an additional, non-preferred
	 * {@link ghidra.app.util.opinion.LoadSpec}, so returning {@code null} for anything
	 * unrecognized or unavailable is the point: a missing variant must quietly mean "don't
	 * offer it", never an exception on an import path.
	 */
	static String undocVariantOf(String languageId) {
		if (languageId == null) {
			return null;
		}
		int lastColon = languageId.lastIndexOf(':');
		if (lastColon < 0) {
			return null;
		}
		// The 2A03 has its own undocumented sibling (no decimal mode, grm-yvmw), not the
		// decimal-capable generic one.
		String variant = languageId.substring(lastColon + 1);
		String sibling = languageId.substring(0, lastColon + 1) +
			(variant.equals("2a03") ? "2a03undoc" : UNDOC_VARIANT);
		if (sibling.equals(languageId) || !languageAvailable(sibling)) {
			return null;
		}
		return sibling;
	}

	/**
	 * Appends the {@link LoadSpec}s a descriptor-driven loader offers: first the PREFERRED spec
	 * for the descriptor's declared language (via {@link #resolveLanguageId}; {@code
	 * safetyFallbackId} only if that language is unavailable, or the descriptor is unreadable
	 * here, in which case {@code load()} reports the real error), then, when {@code offerUndoc}
	 * and this build ships one, the undocumented-opcode variant (bead grm-azg) as a second,
	 * NON-preferred spec. The variant is offered so it appears in the import dialog's language
	 * list rather than being something the user must know exists, but is never the default:
	 * decoding all 256 opcode bytes makes speculative disassembly run through data tables
	 * (graphics and music on NES, tables on C64) instead of stopping, which costs more than it
	 * gains on code that does not use them.
	 */
	public static void addLoadSpecs(Loader loader, String mapPath, String safetyFallbackId,
			String compilerSpecId, boolean offerUndoc, List<LoadSpec> out) {
		String languageId = safetyFallbackId;
		try {
			languageId = resolveLanguageId(loadMap(mapPath), safetyFallbackId);
		}
		catch (IOException e) {
			// descriptor unreadable here -> keep the safety fallback; load() will report it
		}
		out.add(new LoadSpec(loader, 0, new LanguageCompilerSpecPair(languageId, compilerSpecId),
			true));
		if (!offerUndoc) {
			return;
		}
		String undocId = undocVariantOf(languageId);
		if (undocId != null) {
			out.add(new LoadSpec(loader, 0, new LanguageCompilerSpecPair(undocId, compilerSpecId),
				false));
		}
	}

	private static boolean languageAvailable(String id) {
		try {
			DefaultLanguageService.getLanguageService()
					.getLanguageDescription(new LanguageID(id));
			return true;
		}
		catch (LanguageNotFoundException e) {
			return false;
		}
	}

	private static final int OPEN_TRIES = 4;

	/**
	 * Opens a bundled data-type archive, e.g. {@code machines/c64.gdt}. Ghidra unpacks it through a
	 * cache that all of a user's Ghidra processes share under one lock, and gives up when it cannot
	 * get the lock in time. With several headless imports at once that happens, and the program then
	 * silently had no types (bead grm-1.10.52), so try again.
	 */
	public static FileDataTypeManager openGdt(String gdtPath) throws IOException {
		ResourceFile gdtFile = Application.findDataFileInAnyModule(gdtPath);
		if (gdtFile == null) {
			throw new IOException("Could not find bundled data file " + gdtPath);
		}
		for (int i = 1;; i++) {
			try {
				return FileDataTypeManager.openFileArchive(gdtFile, false);
			}
			catch (IOException e) {
				String why = e.getMessage();
				if (i == OPEN_TRIES || why == null || !why.contains("cache timeout")) {
					throw e;
				}
			}
		}
	}
}
