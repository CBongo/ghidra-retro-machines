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
package gdtbuilder;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

/**
 * Reads a machine descriptor YAML (see docs/SCHEMA.md and machines/c64.yaml) and emits a
 * runtime "map" file — a JSON document describing memory regions, banked windows, banking
 * state machine, ROM image slots, and inline symbol sets — for the shipped extension's
 * loader to consume directly.
 * <p>
 * Builds descriptor <b>schema 2</b> (docs/SCHEMA.md): the bank state is a named tuple of
 * fields ({@code banking.state}), bank-switch mechanisms are a list of strategy instances
 * ({@code banking.mechanisms}), banked content may live in physical backing spaces
 * ({@code physical:}) that windows map into via a tiny validated expression language
 * ({@code maps: PRG[bank * 0x4000]}), and window sets may be mode-dependent
 * ({@code memory.layouts}). Enumerated occupants + truth-table states (C64 style) remain
 * first-class alongside the computed forms.
 * <p>
 * JSON is used (rather than re-shipping the YAML) because Ghidra already bundles gson
 * ({@code Ghidra/Framework/Generic/lib/gson-2.13.2.jar}), so the runtime loader can parse
 * a compiled {@code .map}/{@code .gmap} with zero new dependencies. This class itself never
 * touches Ghidra runtime classes (no {@code Application.initializeApplication}) — unlike
 * {@code GdtBuilder}, which must bootstrap Ghidra to construct {@code DataType}s,
 * MapCompiler only needs snakeyaml (to read the descriptor, via {@link YamlSupport}) and
 * gson (to write the map).
 * <p>
 * <b>This class ships with the extension (bead {@code grm-hb6.3}, reversing an earlier
 * "build-only, never shipped" decision — see build.gradle's YAML-pipeline comment for the
 * full rationale).</b> It lives in {@code src/main/java} rather than the build-only
 * {@code gdtBuilder} source set specifically so it does: the curated {@code machines/*.yaml}
 * and {@code machines/games/*.yaml} descriptors are still compiled at BUILD time into
 * {@code data/*.map}/{@code data/games/*.gmap} exactly as before (see the
 * {@code buildXxxMap}/{@code buildXxxGame} tasks in build.gradle, which now run this class
 * from {@code sourceSets.main.output} instead of the retired {@code gdtBuilder} copy) —
 * shipping the compiler does not change that. What it newly enables is a RUNTIME caller
 * (the user-directory overlay path, bead {@code grm-hb6.2}) compiling a user-supplied
 * descriptor on read, through the exact same validator the build uses, so the build and
 * the runtime can never drift apart on what a valid descriptor means. See
 * {@link #compileCollecting} for the error-collecting entry point that path needs.
 * <p>
 * See docs/MAP_FORMAT.md for the frozen JSON schema this tool produces.
 * <p>
 * Usage: {@code MapCompiler <descriptor.yaml> <output.map>}
 */
public class MapCompiler {
	/** Creates a descriptor compiler. */
	public MapCompiler() {
	}

	/**
	 * Expression keywords usable in {@code maps:} alongside state-field names. Kept in lockstep
	 * with the runtime evaluator ({@code DescriptorExpressions.ExprParser}): a keyword the compiler
	 * accepts but the runtime cannot resolve produces a descriptor that compiles clean yet fails
	 * to place its window at load time.
	 */
	private static final Set<String> EXPR_KEYWORDS =
		Set.of("last", "second_last");

	/**
	 * The one identifier a {@code banking.initial_state} field expression may name (bead
	 * {@code grm-y0ml}): the image size in bytes, so a seed can be written image-relative
	 * ({@code bank_5117: "(image_size >> 13) - 1"} = "the last 8 KiB bank of this cartridge").
	 * <p>
	 * Deliberately disjoint from {@link #EXPR_KEYWORDS}. {@code last} is a BYTE OFFSET
	 * ({@code imageSize - windowSize}) and a state field holds a BANK NUMBER, so accepting it
	 * here would compile a value four orders of magnitude too large for a 7-bit field; and a
	 * bank register can feed several windows at different granularities (MMC5's {@code $5117}
	 * feeds four windows at three), so there is no "the window size" to divide by anyway. The
	 * descriptor does the granularity shift itself, in the open. Conversely {@code image_size}
	 * is not offered inside {@code maps:}, where {@code last} already covers the job.
	 */
	private static final Set<String> INITIAL_STATE_KEYWORDS = Set.of("image_size");

	/**
	 * The one identifier a {@code banking.live_bank_sets} {@code request.decode} expression may
	 * name (bead grm-5tl.20.5): {@code value}, the request cell's contents. Disjoint from both
	 * other vocabularies and legal ONLY through {@link #validateValueExpression} -- never in a
	 * {@code maps:} or {@code initial_state} expression. Kept in lockstep with
	 * {@code DescriptorExpressions.evalValueExpr}.
	 */
	private static final Set<String> VALUE_EXPR_KEYWORDS = Set.of("value");

	/**
	 * Build-time check of a {@code live_bank_sets} {@code decode} expression: the shared syntax
	 * check with {@code value} (and integer literals) as the only identifier. Throws
	 * {@link IllegalArgumentException} naming {@code context}.
	 */
	public static void validateValueExpression(String expr, String context) {
		validateExprTokens(expr, VALUE_EXPR_KEYWORDS, context,
			"not 'value'; a decode expression may reference only value and integer literals");
	}

	/**
	 * The KEYWORD half of the {@code banking.bank_wrap} vocabulary (bead {@code grm-p25h}); the
	 * other half is a plain integer mask, which needs no vocabulary. See {@link #parseBankWrap}.
	 * <p>
	 * {@code image} means "this board's bank registers are wider than the cartridge decodes, and
	 * the hardware truncates the high bits" -- the ordinary MMC5 init idiom, where a game writes
	 * bank 126 to a 32-bank cartridge and the missing PRG address lines silently select bank 30.
	 * Declaring it lets the analyzer DERIVE the mask from the window's REALIZED bank set before
	 * looking an overlay up; absent, nothing is canonicalized and the board behaves exactly as
	 * it did before this key existed.
	 * <p>
	 * A {@link Set} rather than a string constant, so a second derivation policy (a board that
	 * ignores the write entirely, or decodes a non-low subset of bits) can join it without
	 * reshaping the key -- the same reason the key is not spelled as a boolean.
	 */
	private static final Set<String> BANK_WRAP_POLICIES = Set.of("image");

	/**
	 * Compiles a descriptor file and writes the resulting JSON map file.
	 *
	 * @param args the descriptor YAML path followed by the output map path
	 * @throws Exception if the descriptor cannot be read or the map cannot be written
	 */
	public static void main(String[] args) throws Exception {
		if (args.length != 2) {
			System.err.println("Usage: MapCompiler <descriptor.yaml> <output.map>");
			System.exit(1);
		}
		File descriptorFile = new File(args[0]).getCanonicalFile();
		File outputMap = new File(args[1]).getCanonicalFile();

		Map<String, Object> mapDoc = compile(descriptorFile);

		outputMap.getParentFile().mkdirs();
		Gson gson = new GsonBuilder().setPrettyPrinting().create();
		try (Writer w = new FileWriter(outputMap, StandardCharsets.UTF_8)) {
			gson.toJson(mapDoc, w);
		}

		System.err.println(
			"Wrote map to " + outputMap.getAbsolutePath() + " (" + outputMap.length() + " bytes)");
	}

	/**
	 * Compiles one descriptor YAML to its in-memory map document. This is the sole build
	 * logic — {@link #main} calls it and writes the result to a file; {@link #compileCollecting}
	 * wraps it for a caller that must not abort on a malformed file. Every throw site below
	 * (schema-version check, {@code requireXxx}/{@code validateXxx} helpers reached
	 * transitively, {@link YamlSupport#loadComposed}) is UNCHANGED by that wrapping — this
	 * method is exactly as strict as {@code main} always was.
	 */
	static Map<String, Object> compile(File descriptorFile) throws IOException {
		Map<String, Object> descriptor = YamlSupport.loadComposed(descriptorFile);

		int schemaVersion = requireAddr(descriptor, "schema", "descriptor");
		if (schemaVersion != 2) {
			throw new IllegalArgumentException("unsupported 'schema: " + schemaVersion +
				"' — this MapCompiler builds descriptor schema 2 (see docs/SCHEMA.md)");
		}

		// Cross-section context: windows/layouts/banking validate against each other
		// (maps: expressions reference physical spaces and state fields; states rows
		// reference windows and state fields).
		List<Map<String, Object>> physical = getPhysical(descriptor);
		validateUniqueNames(physical, "name", "physical[] name");
		Set<String> physicalNames = new LinkedHashSet<>();
		if (physical != null) {
			for (Map<String, Object> space : physical) {
				physicalNames.add(requireString(space, "name", "physical[]"));
			}
		}
		LinkedHashMap<String, Integer> stateFields = parseStateFields(descriptor);
		long maxAddr = addressSpaceMax(descriptor);

		Map<String, Object> mapDoc = new LinkedHashMap<>();
		mapDoc.put("system", buildSystem(descriptor));
		if (physical != null) {
			mapDoc.put("physical", buildPhysical(physical));
		}
		// Windows and layouts are built before regions purely so that a region's
		// copied_from source name can be resolved against the window occupants (a boot copy's
		// source is normally a banked ROM occupant such as the C64's KERNAL, not a region).
		// mapDoc's key order is unchanged -- the puts below still run regions-then-windows.
		List<Map<String, Object>> windows =
			buildWindows(descriptor, physicalNames, stateFields, maxAddr);
		List<Map<String, Object>> layouts =
			buildLayouts(descriptor, physicalNames, stateFields.keySet(), maxAddr);
		List<Map<String, Object>> regions = buildRegions(descriptor, maxAddr);
		validateUniqueNames(regions, "name", "memory.regions[] name");
		validateCopiedFromSources(regions, windows, layouts);
		mapDoc.put("regions", regions);
		mapDoc.put("windows", windows);
		if (usesLoadAddressPlacement(descriptor)) {
			validateRamCoverage(regions, windows);
		}
		if (layouts != null) {
			mapDoc.put("layouts", layouts);
		}
		Map<String, Object> banking = buildBanking(descriptor, stateFields,
			enumeratedWindowNames(windows), selectWindowNames(windows));
		if (banking != null) {
			mapDoc.put("banking", banking);
		}
		mapDoc.put("rom_images", buildRomImages(descriptor, regions, windows));
		List<Map<String, Object>> symbols =
			buildSymbols(descriptor, descriptorFile.getParentFile());
		validateUniqueNames(symbols, "set", "symbols[] set");
		mapDoc.put("symbols", symbols);
		List<Map<String, Object>> inlineCalls = buildInlineCalls(descriptor, descriptorFile.getParentFile());
		if (!inlineCalls.isEmpty()) {
			mapDoc.put("inline_calls", inlineCalls);
		}
		List<Map<String, Object>> registerCalls =
			buildRegisterCalls(descriptor, descriptorFile.getParentFile());
		if (!registerCalls.isEmpty()) {
			mapDoc.put("register_calls", registerCalls);
		}
		Map<String, Object> formats = buildFormats(descriptor);
		if (formats != null) {
			mapDoc.put("formats", formats);
		}
		Map<String, Object> autostart = buildAutostart(descriptor);
		if (autostart != null) {
			mapDoc.put("autostart", autostart);
		}
		Map<String, Object> kernalLoad = buildKernalLoad(descriptor);
		if (kernalLoad != null) {
			mapDoc.put("kernal_load", kernalLoad);
		}

		return mapDoc;
	}

	/**
	 * The result of {@link #compileCollecting}: either the compiled map document (in which
	 * case {@code errors} is empty), or a non-empty list of error messages attributing the
	 * failure to {@code descriptorFile} (in which case {@code mapDoc} is {@code null}).
	 * <p>
	 * Granularity is per FILE, not per hint (docs/per-game-descriptors-design.md section
	 * 5.4): a YAML parse failure has no per-hint granularity to offer, and a file that fails
	 * structural validation cannot be trusted to have parsed the hints it did produce
	 * correctly. There is never more than one error in the list today -- {@link #compile}
	 * throws on its first violation, exactly as {@code main} always has -- but the shape is
	 * a list so a future caller that wants to report more than "the first thing that broke"
	 * is not blocked by this record's shape.
	 */
	record CompileResult(Map<String, Object> mapDoc, List<String> errors) {

		boolean ok() {
			return mapDoc != null;
		}
	}

	/**
	 * Error-collecting entry point for a runtime caller that must not let one malformed
	 * descriptor abort a larger pass (docs/per-game-descriptors-design.md section 5.4, the
	 * same failure discipline {@code DescriptorCopyHintAnalyzer.java} states: "an NPE out of
	 * {@code added()} aborts the entire analysis pass for the program, where a malformed
	 * directive should cost only that directive"). The intended caller is the user-directory
	 * overlay scan (bead {@code grm-hb6.2}, not yet built): one bad file in that directory
	 * must not cost every other file in it.
	 * <p>
	 * This WRAPS {@link #compile} rather than rewriting its throw sites -- build-time
	 * strictness ({@link #main}, which still calls {@link #compile} directly and lets any
	 * exception propagate and fail the build) is completely unaffected; only a caller that
	 * opts into this method gets collection instead of a thrown exception. "One validator,
	 * two dispositions."
	 * <p>
	 * Compiles on every call -- no caching (docs/per-game-descriptors-design.md section 4.4;
	 * "this repo has already rejected a cache-backed mode ... a correct cache would need
	 * explicit invalidation rules").
	 */
	static CompileResult compileCollecting(File descriptorFile) {
		try {
			return new CompileResult(compile(descriptorFile), List.of());
		}
		catch (IOException | RuntimeException e) {
			String message = e.getMessage() != null ? e.getMessage() : e.toString();
			return new CompileResult(null,
				List.of(descriptorFile + ": " + message));
		}
	}

	// ---- address geometry (grm-sf6 §2b) ----

	/**
	 * Upper address bound for the overflow checks in {@link #validateRange}, derived from
	 * {@code system.cpu.language} rather than assumed 16-bit. Sleigh language IDs follow the
	 * {@code processor:endian:size:variant} convention (e.g. {@code "6502:LE:16:default"}
	 * -- see every {@code machines/*.yaml}); the third field is the address space width in
	 * bits, the same number Ghidra itself uses to size the language's default address space,
	 * so parsing it here keeps the overflow check honest for any future wider-address board
	 * (a 24-bit or 32-bit descriptor) without a second place to update it.
	 * <p>
	 * When the language string is missing or does not parse (a shape this compiler has never
	 * seen), this falls back to a conservative 16-bit bound ($FFFF) rather than skipping the
	 * check: every descriptor shipped today is 16-bit, so the fallback never actually fires in
	 * this repo, and the alternative -- silently not checking -- would leave the one address
	 * space this project ships completely unguarded.
	 * <p>
	 * The width is range-checked before it is shifted with: Java masks a {@code long} shift
	 * distance to its low 6 bits, so a nominally 64-bit language ID would compute
	 * {@code (1L << 64) - 1 == 0} and reject every address in the descriptor. 63 is the widest
	 * bound this {@code long}-typed check can express, and no Sleigh language this compiler
	 * targets is anywhere near it.
	 */
	@SuppressWarnings("unchecked")
	private static long addressSpaceMax(Map<String, Object> descriptor) {
		try {
			Map<String, Object> system = (Map<String, Object>) descriptor.get("system");
			Map<String, Object> cpu = (Map<String, Object>) system.get("cpu");
			String[] parts = ((String) cpu.get("language")).split(":");
			int bits = Integer.parseInt(parts[2]);
			if (bits < 1 || bits > 63) {
				return 0xFFFFL;
			}
			return (1L << bits) - 1;
		}
		catch (RuntimeException e) {
			return 0xFFFFL;
		}
	}

	/**
	 * Applies the address-range geometry the runtime relies on but MapCompiler never enforced
	 * (grm-sf6 §2b) at compile time. A well-formed {@code [start, end]} range is
	 * inclusive-inclusive, so {@code start == end} is a legal 1-byte range -- only
	 * {@code end < start} is rejected, not equality. {@code memory.regions[]},
	 * {@code memory.windows[]} (including layout windows), and occupant
	 * {@code subregions[]} all share this exact shape, so this one helper covers all of
	 * them; {@code copied_from[]} hints keep their own bespoke checks in
	 * {@link #buildCopiedFrom} (a hint additionally must sit inside its destination region).
	 */
	private static void validateRange(int start, int end, long maxAddr, String context) {
		if (start < 0) {
			throw new IllegalArgumentException(
				context + " has a negative start (" + start + ")");
		}
		if (end < start) {
			throw new IllegalArgumentException(
				context + " has end $" + hex(end) + " before start $" + hex(start));
		}
		if (Integer.toUnsignedLong(end) > maxAddr) {
			throw new IllegalArgumentException(context + " end $" + hex(end) +
				" exceeds the descriptor's address space (max $" + hex((int) maxAddr) + ")");
		}
	}

	private static String hex(int v) {
		return String.format("%04X", v);
	}

	// ---- system ----

	@SuppressWarnings("unchecked")
	private static Map<String, Object> buildSystem(Map<String, Object> descriptor) {
		Map<String, Object> system = (Map<String, Object>) descriptor.get("system");
		if (system == null) {
			throw new IllegalArgumentException("descriptor is missing top-level 'system:' section");
		}
		Map<String, Object> cpu = (Map<String, Object>) system.get("cpu");
		if (cpu == null) {
			throw new IllegalArgumentException("descriptor 'system:' is missing 'cpu:' section");
		}
		Map<String, Object> out = new LinkedHashMap<>();
		out.put("id", requireString(system, "id", "system"));
		out.put("name", requireString(system, "name", "system"));
		out.put("language", requireString(cpu, "language", "system.cpu"));
		// board registry keys (e.g. which iNES mapper numbers this board descriptor
		// serves) — how a container loader picks a descriptor without hardcoding it
		Map<String, Object> board = (Map<String, Object>) system.get("board");
		if (board != null) {
			Map<String, Object> b = new LinkedHashMap<>();
			List<Object> mappers = (List<Object>) board.get("ines_mappers");
			if (mappers != null) {
				List<Object> normalized = new ArrayList<>();
				for (Object mapper : mappers) {
					normalized.add(toInt(mapper));
				}
				b.put("ines_mappers", normalized);
			}
			if (!b.isEmpty()) {
				out.put("board", b);
			}
		}
		// Text/string-search policy (bead grm-1.4 Phase E): system-wide default text
		// encoding, e.g. { encoding: petscii, variant: unshifted_graphics, string_search:
		// { min_length: 4 } }. Passed through verbatim (numeric scalars normalized to
		// ints, same as params/formats elsewhere) -- PetsciiStringAnalyzer interprets the
		// keys, MapCompiler only shuttles them.
		Map<String, Object> text = (Map<String, Object>) system.get("text");
		if (text != null) {
			out.put("text", normalizeValues(text));
		}
		// Whether the machine's software places code at run time (bead grm-9nxj.82):
		// RuntimeCodeFlowAnalyzer turns a flow into memory the image does not fill from an
		// Error into a note when this is 'expected'; 'suspect' (the default) keeps the Error.
		Object runtimeCode = system.get("runtime_code");
		if (runtimeCode != null) {
			if (!"expected".equals(runtimeCode) && !"suspect".equals(runtimeCode)) {
				throw new IllegalArgumentException("system.runtime_code must be 'expected' or " +
					"'suspect', not '" + runtimeCode + "'");
			}
			out.put("runtime_code", runtimeCode);
		}
		return out;
	}

	// ---- physical spaces ----

	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> getPhysical(Map<String, Object> descriptor) {
		return (List<Map<String, Object>>) descriptor.get("physical");
	}

	private static List<Map<String, Object>> buildPhysical(List<Map<String, Object>> physical) {
		List<Map<String, Object>> out = new ArrayList<>();
		for (Map<String, Object> space : physical) {
			Map<String, Object> p = new LinkedHashMap<>();
			p.put("name", requireString(space, "name", "physical[]"));
			copyIfPresent(space, p, "image");
			copyAddrIfPresent(space, p, "size");
			copyIfPresent(space, p, "comment");
			out.add(p);
		}
		return out;
	}

	// ---- regions ----

	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> buildRegions(Map<String, Object> descriptor,
			long maxAddr) {
		Map<String, Object> memory = (Map<String, Object>) descriptor.get("memory");
		if (memory == null) {
			throw new IllegalArgumentException("descriptor is missing top-level 'memory:' section");
		}
		List<Map<String, Object>> regions = (List<Map<String, Object>>) memory.get("regions");
		if (regions == null) {
			throw new IllegalArgumentException("descriptor 'memory:' is missing 'regions:' list");
		}
		List<Map<String, Object>> out = new ArrayList<>();
		for (Map<String, Object> region : regions) {
			Map<String, Object> r = new LinkedHashMap<>();
			String name = requireString(region, "name", "memory.regions[]");
			r.put("name", name);
			int start = requireAddr(region, "start", "memory.regions[]");
			int end = requireAddr(region, "end", "memory.regions[]");
			validateRange(start, end, maxAddr, "memory.regions[] '" + name + "'");
			r.put("start", start);
			r.put("end", end);
			r.put("kind", requireString(region, "kind", "memory.regions[]"));
			List<Map<String, Object>> copiedFrom = buildCopiedFrom(region, name, start, end);
			if (copiedFrom != null) {
				r.put("copied_from", copiedFrom);
			}
			copyIfPresent(region, r, "type");
			copyIfPresent(region, r, "image");
			copyIfPresent(region, r, "comment");
			copyIfPresent(region, r, "readable");
			copyIfPresent(region, r, "writable");
			copyIfPresent(region, r, "executable");
			// No load_target here: the single-fixed-image-carve mechanism it named was
			// retired by the PRG rework (grm-hap item 2). PRG placement is planned from
			// kind/prg_placeable across every candidate region (planPrgSlices), so a
			// descriptor-declared "the one region PRGs land in" has no reader left and
			// carrying it through the compiler only advertised a policy nothing honoured.
			copyIfPresent(region, r, "prg_placeable");
			buildMirrorAndMaterialize(region, r, name, start, end);
			if (region.containsKey("multiplier")) {
				int at = requireAddr(region, "multiplier", "memory.regions[] '" + name + "'");
				if (!"io".equals(r.get("kind")) || at < start || at >= end) {
					throw new IllegalArgumentException("memory.regions[] '" + name +
						"': 'multiplier' needs kind: io, and both of its registers in the region");
				}
				r.put("multiplier", at);
			}

			// Typed sub-structure on a PLAIN REGION, not only inside a window occupant
			// (grm-9nxj.9). Until the SNES there was no machine that needed it: every
			// descriptor here banks, so every io block with chip registers to carve up hung
			// off an occupant. A machine whose address space is wide enough to need no
			// windows at all (docs/SCHEMA.md, "When windows do not apply") has nowhere to put
			// one, and before this the key was silently DROPPED -- the descriptor compiled
			// clean and the structure just was not there. Same shape and same builder as the
			// occupant case; a region's own start/end bound it.
			List<Map<String, Object>> subregions =
				(List<Map<String, Object>>) region.get("subregions");
			if (subregions != null) {
				List<Map<String, Object>> subOut = new ArrayList<>();
				for (Map<String, Object> sub : subregions) {
					subOut.add(buildSubregion(sub, start, end, maxAddr,
						"memory.regions[] '" + name + "'"));
				}
				r.put("subregions", subOut);
			}
			out.add(r);
		}
		validateMirrorsAndMaterialize(out);
		return out;
	}

	/**
	 * Validates and copies a region's {@code mirror_banks:} and {@code materialize:} keys
	 * (bead grm-9nxj.87; docs/SCHEMA.md "Mirror banks and non-materialized I/O"). Per-region
	 * checks only; the cross-region ones are {@link #validateMirrorsAndMaterialize}.
	 */
	private static void buildMirrorAndMaterialize(Map<String, Object> region,
			Map<String, Object> out, String name, int start, int end) {
		String ctx = "memory.regions[] '" + name + "'";
		if (region.containsKey("mirror_banks")) {
			Object v = region.get("mirror_banks");
			if (!(v instanceof String)) {
				throw new IllegalArgumentException(
					ctx + ": 'mirror_banks' must be a quoted string such as \"00-3F,80-BF\"");
			}
			try {
				BankRanges.parse((String) v);
			}
			catch (IllegalArgumentException e) {
				throw new IllegalArgumentException(ctx + ": mirror_banks: " + e.getMessage());
			}
			if ((start >> 16) != (end >> 16)) {
				throw new IllegalArgumentException(ctx +
					": mirror_banks needs a region inside one bank (it repeats the 16-bit " +
					"offsets), but this one spans banks $" + String.format("%02X", start >> 16) +
					"-$" + String.format("%02X", end >> 16));
			}
			out.put("mirror_banks", ((String) v).trim());
		}
		if (region.containsKey("materialize")) {
			Object v = region.get("materialize");
			if (!(v instanceof Boolean)) {
				throw new IllegalArgumentException(ctx + ": 'materialize' must be true or false");
			}
			if (!((Boolean) v)) {
				// Only io: a loader has no bytes to place for it, and nothing else depends on it
				// being a block. A non-materialized ram/rom would be unbacked storage that PRG
				// placement, rom_images targets and RAM coverage all assume a block for.
				if (!"io".equals(out.get("kind"))) {
					throw new IllegalArgumentException(ctx +
						": 'materialize: false' is only valid on kind: io (ram and rom regions " +
						"are targets of PRG placement and rom_images and must be blocks)");
				}
				for (String k : new String[] { "image", "type", "subregions", "copied_from",
					"prg_placeable" }) {
					if (region.containsKey(k)) {
						throw new IllegalArgumentException(ctx +
							": a 'materialize: false' region has no block, so '" + k +
							"' cannot apply to it");
					}
				}
				out.put("materialize", false);
			}
		}
	}

	/**
	 * Cross-region checks for {@code materialize:} and {@code mirror_banks:}: a non-materialized
	 * region is a pure fact, so it must not overlap any other region (it would double-state the
	 * range); and a mirror's other-bank copies must not land on a materialized non-io region
	 * (the mirror would contradict a real block there).
	 */
	private static void validateMirrorsAndMaterialize(List<Map<String, Object>> regions) {
		for (Map<String, Object> a : regions) {
			boolean ghost = Boolean.FALSE.equals(a.get("materialize"));
			boolean mirrored = a.containsKey("mirror_banks");
			if (!ghost && !mirrored) {
				continue;
			}
			int aStart = (Integer) a.get("start");
			int aEnd = (Integer) a.get("end");
			for (Map<String, Object> b : regions) {
				if (a.get("name").equals(b.get("name"))) {   // names are unique
					continue;
				}
				int bStart = (Integer) b.get("start");
				int bEnd = (Integer) b.get("end");
				if (ghost && aStart <= bEnd && bStart <= aEnd) {
					throw new IllegalArgumentException("non-materialized region '" + a.get("name") +
						"' overlaps region '" + b.get("name") + "' at $" +
						String.format("%06X", Math.max(aStart, bStart)));
				}
				if (mirrored && !"io".equals(b.get("kind")) &&
					!Boolean.FALSE.equals(b.get("materialize"))) {
					boolean[] banks = BankRanges.parse((String) a.get("mirror_banks"));
					int home = aStart >> 16;
					int lo = aStart & 0xFFFF;
					int hi = aEnd & 0xFFFF;
					for (int bank = 0; bank < 256; bank++) {
						if (!banks[bank] || bank == home) {
							continue;
						}
						int mLo = bank << 16 | lo;
						int mHi = bank << 16 | hi;
						if (mLo <= bEnd && bStart <= mHi) {
							throw new IllegalArgumentException("mirror_banks of region '" +
								a.get("name") + "' puts a copy at $" + String.format("%06X", mLo) +
								"-$" + String.format("%06X", mHi) + " over materialized " +
								b.get("kind") + " region '" + b.get("name") + "'");
						}
					}
				}
			}
		}
	}

	// ---- boot-copy hints (copied_from, grm-1.7.1.2) ----

	/**
	 * Builds a destination region's {@code copied_from[]} boot-copy hints -- "this sub-range of
	 * me is a verbatim copy of bytes that live over there" (docs/SCHEMA.md, grm-1.7.1.2). The
	 * canonical case is the C64 KERNAL copying CHRGET from ROM {@code $E3A2} into zero page
	 * {@code $0073} at init, which is invisible statically because the destination is
	 * uninitialized RAM.
	 * <p>
	 * Every address key goes through {@link #requireAddr}/{@link #copyAddrIfPresent} rather than
	 * plain {@link #copyIfPresent}: snakeyaml hands {@code 0x0073} back as a {@code String} when
	 * it is quoted or otherwise not scalar-parsed, and gson would then emit a JSON string where
	 * {@code DescriptorCopyHintAnalyzer} calls {@code getAsLong()}.
	 * <p>
	 * The range checks are here rather than at load time deliberately: a hint whose range escapes
	 * its own region, or whose {@code end} precedes its {@code start}, is a descriptor typo, and
	 * an unreadable-source hint is silently ignored at runtime by design
	 * (docs/smc-inplace-vs-overlay.md §6) -- so a typo that never materializes anything would
	 * otherwise look exactly like the legitimate "user supplied no ROM" case. The {@code source}
	 * name is validated separately, by {@link #validateCopiedFromSources}, because it may name a
	 * region or occupant declared later in the file.
	 *
	 * @return the normalized hint list, or null when the region declares none
	 */
	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> buildCopiedFrom(Map<String, Object> region,
			String regionName, int regionStart, int regionEnd) {
		List<Map<String, Object>> hints =
			(List<Map<String, Object>>) region.get("copied_from");
		if (hints == null) {
			return null;
		}
		String regionContext = "memory.regions[] '" + regionName + "' copied_from[]";
		List<Map<String, Object>> out = new ArrayList<>();
		for (Map<String, Object> hint : hints) {
			String name = requireString(hint, "name", regionContext);
			String context = regionContext + " '" + name + "'";
			Map<String, Object> c = new LinkedHashMap<>();
			c.put("name", name);
			int start = requireAddr(hint, "start", context);
			int end = requireAddr(hint, "end", context);
			c.put("start", start);
			c.put("end", end);
			c.put("source", requireString(hint, "source", context));
			c.put("source_addr", requireAddr(hint, "source_addr", context));
			copyAddrIfPresent(hint, c, "entry");
			copyIfPresent(hint, c, "disassemble");
			copyIfPresent(hint, c, "create_function");
			copyIfPresent(hint, c, "comment");

			if (end < start) {
				throw new IllegalArgumentException(context + " has end $" +
					String.format("%04X", end) + " before start $" + String.format("%04X", start));
			}
			if (start < regionStart || end > regionEnd) {
				throw new IllegalArgumentException(context + " range $" +
					String.format("%04X", start) + "-$" + String.format("%04X", end) +
					" is not inside region '" + regionName + "' ($" +
					String.format("%04X", regionStart) + "-$" +
					String.format("%04X", regionEnd) + ")");
			}
			if (c.containsKey("entry")) {
				int entry = ((Number) c.get("entry")).intValue();
				if (entry < start || entry > end) {
					throw new IllegalArgumentException(context + " entry $" +
						String.format("%04X", entry) + " is not inside the copied range $" +
						String.format("%04X", start) + "-$" + String.format("%04X", end));
				}
			}
			if (hint.get("self_modified") != null) {
				List<Integer> changing = new ArrayList<>();
				for (Object o : (List<Object>) hint.get("self_modified")) {
					int at = toInt(o);
					if (at < start || at > end) {
						throw new IllegalArgumentException(context + " self_modified $" +
							String.format("%04X", at) + " is not inside the copied range $" +
							String.format("%04X", start) + "-$" + String.format("%04X", end));
					}
					changing.add(at);
				}
				c.put("self_modified", changing);
			}
			out.add(c);
		}
		validateUniqueNames(out, "name", regionContext + " name");
		return out;
	}

	/**
	 * Checks every {@code copied_from[].source} against the same name space {@code on_write}
	 * resolves in: a declared {@code memory.regions[]} name or a window occupant name (including
	 * occupants that only appear inside a {@code memory.layouts[]} window set). On the C64 the
	 * canonical source, {@code KERNAL}, is a window OCCUPANT (machines/c64.yaml:124) rather than
	 * a region, so both halves of the set are load-bearing.
	 * <p>
	 * This fails the build rather than warning. {@code buildRegions} is otherwise a
	 * {@link #copyIfPresent} whitelist, so a misspelled key vanishes silently -- a failure mode
	 * this repo has already been bitten by -- and a hint naming a block that does not exist can
	 * never materialize anything at load time either.
	 */
	@SuppressWarnings("unchecked")
	private static void validateCopiedFromSources(List<Map<String, Object>> regions,
			List<Map<String, Object>> windows, List<Map<String, Object>> layouts) {
		Set<String> targets = new LinkedHashSet<>();
		for (Map<String, Object> region : regions) {
			targets.add((String) region.get("name"));
		}
		List<Map<String, Object>> allWindows = new ArrayList<>(windows);
		if (layouts != null) {
			for (Map<String, Object> layout : layouts) {
				allWindows.addAll((List<Map<String, Object>>) layout.get("windows"));
			}
		}
		for (Map<String, Object> window : allWindows) {
			List<Map<String, Object>> occupants =
				(List<Map<String, Object>>) window.get("occupants");
			if (occupants == null) {
				continue; // computed (maps:) window -- no enumerated occupant to name
			}
			for (Map<String, Object> occupant : occupants) {
				targets.add((String) occupant.get("name"));
			}
		}
		for (Map<String, Object> region : regions) {
			List<Map<String, Object>> hints =
				(List<Map<String, Object>>) region.get("copied_from");
			if (hints == null) {
				continue;
			}
			for (Map<String, Object> hint : hints) {
				String source = (String) hint.get("source");
				if (!targets.contains(source)) {
					throw new IllegalArgumentException("memory.regions[] '" +
						region.get("name") + "' copied_from[] '" + hint.get("name") +
						"' names source '" + source +
						"', which is neither a declared region nor a window occupant");
				}
			}
		}
	}

	// ---- PRG/RAM placement coverage (grm-z15.4) ----

	/**
	 * True only for descriptors consumed by {@code AbstractCbmPrgLoader} (its
	 * {@code planPrgSlices} is the only code path this coverage check protects): those
	 * declare {@code formats.prg.placement: load_address}, the 2-byte CBM load-address
	 * header convention. Boards loaded by other means (e.g. NES iNES-mapper descriptors,
	 * which have no {@code formats.prg} at all) legitimately have non-contiguous RAM --
	 * e.g. NES's console RAM at $0000-$07FF and cartridge PRG RAM at $6000-$7FFF are
	 * separated by PPU/APU register space with no PRG byte ever placed there.
	 */
	@SuppressWarnings("unchecked")
	private static boolean usesLoadAddressPlacement(Map<String, Object> descriptor) {
		Object formats = descriptor.get("formats");
		if (!(formats instanceof Map)) {
			return false;
		}
		Object prg = ((Map<String, Object>) formats).get("prg");
		if (!(prg instanceof Map)) {
			return false;
		}
		return "load_address".equals(((Map<String, Object>) prg).get("placement"));
	}

	/** One named [start, end] range contributing to the RAM placement union: a
	 * {@code kind: ram} or {@code prg_placeable: true} region, or a window collapsed to its
	 * own [start, end] because at least one of its occupants is {@code kind: ram}. */
	private record PlacementRange(String name, int start, int end) {}

	/**
	 * Validates that {@link AbstractCbmPrgLoader#planPrgSlices}'s placement-target union
	 * (every {@code kind: ram} or {@code prg_placeable: true} region, plus every window that
	 * has a {@code kind: ram} occupant, collapsed to the window's own range since its ram
	 * occupants are mutually-exclusive banks sharing that range) is internally contiguous:
	 * no two placement ranges overlap, and no gap separates the lowest range from the
	 * highest. The union need not start at $0000 or reach $FFFF -- only the span between its
	 * own lowest and highest member must have no hole, matching what planPrgSlices actually
	 * requires (a spanning PRG import fails the moment a byte maps to zero or two targets).
	 */
	@SuppressWarnings("unchecked")
	private static void validateRamCoverage(List<Map<String, Object>> regions,
			List<Map<String, Object>> windows) {
		List<PlacementRange> ranges = new ArrayList<>();
		for (Map<String, Object> region : regions) {
			boolean placeable = "ram".equals(region.get("kind")) ||
				Boolean.TRUE.equals(region.get("prg_placeable"));
			if (placeable) {
				ranges.add(new PlacementRange((String) region.get("name"),
					(Integer) region.get("start"), (Integer) region.get("end")));
			}
		}
		for (Map<String, Object> window : windows) {
			List<Map<String, Object>> occupants =
				(List<Map<String, Object>>) window.get("occupants");
			if (occupants == null) {
				continue; // computed (maps:) window -- no enumerated occupant to be ram
			}
			boolean hasRamOccupant =
				occupants.stream().anyMatch(o -> "ram".equals(o.get("kind")));
			if (hasRamOccupant) {
				ranges.add(new PlacementRange((String) window.get("name"),
					(Integer) window.get("start"), (Integer) window.get("end")));
			}
		}
		if (ranges.isEmpty()) {
			return;
		}
		ranges.sort(Comparator.comparingInt(PlacementRange::start));
		// Sorted-by-start + consecutive-pair comparison suffices to catch every overlap,
		// even a non-adjacent one: if ranges[i] and ranges[k] (k > i+1) overlapped, then
		// ranges[i+1].start (which lies between them) would also fall inside ranges[i]'s
		// span, so the i/i+1 pair would already flag it. Once no consecutive pair overlaps,
		// ends are strictly increasing in start order too, so a plain gap check between
		// consecutive pairs is exact.
		for (int i = 0; i + 1 < ranges.size(); i++) {
			PlacementRange a = ranges.get(i);
			PlacementRange b = ranges.get(i + 1);
			if (a.start() <= b.end() && b.start() <= a.end()) {
				throw new IllegalArgumentException(
					"descriptor RAM placement targets '" + a.name() + "' and '" + b.name() +
						"' overlap at $" + String.format("%04X", Math.max(a.start(), b.start())));
			}
			if (b.start() > a.end() + 1) {
				throw new IllegalArgumentException(
					"descriptor RAM placement coverage has a gap between '" + a.name() +
						"' and '" + b.name() + "' at $" + String.format("%04X", a.end() + 1) +
						"-$" + String.format("%04X", b.start() - 1));
			}
		}
	}

	// ---- windows (enumerated occupants OR computed maps:) ----

	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> buildWindows(Map<String, Object> descriptor,
			Set<String> physicalNames, LinkedHashMap<String, Integer> stateFields, long maxAddr) {
		Map<String, Object> memory = (Map<String, Object>) descriptor.get("memory");
		if (memory == null) {
			throw new IllegalArgumentException("descriptor is missing top-level 'memory:' section");
		}
		List<Map<String, Object>> windows = (List<Map<String, Object>>) memory.get("windows");
		if (windows == null) {
			throw new IllegalArgumentException("descriptor 'memory:' is missing 'windows:' list");
		}
		return buildWindowList(windows, physicalNames, stateFields.keySet(), stateFields,
			"memory.windows", maxAddr);
	}

	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> buildWindowList(List<Map<String, Object>> windows,
			Set<String> physicalNames, Set<String> stateFields,
			LinkedHashMap<String, Integer> selectFields, String context, long maxAddr) {
		List<Map<String, Object>> out = new ArrayList<>();
		for (Map<String, Object> window : windows) {
			Map<String, Object> w = new LinkedHashMap<>();
			String name = requireString(window, "name", context + "[]");
			String windowContext = context + " '" + name + "'";
			w.put("name", name);
			int start = requireAddr(window, "start", windowContext);
			// end: explicit, or derived from size (schema v2 allows either)
			int end;
			if (window.containsKey("end")) {
				end = requireAddr(window, "end", windowContext);
			}
			else if (window.containsKey("size")) {
				end = start + toInt(window.get("size")) - 1;
			}
			else {
				throw new IllegalArgumentException(
					windowContext + " needs either 'end:' or 'size:'");
			}
			validateRange(start, end, maxAddr, windowContext);
			w.put("start", start);
			w.put("end", end);

			List<Map<String, Object>> occupants =
				(List<Map<String, Object>>) window.get("occupants");
			Object maps = window.get("maps");
			Object select = window.get("select");
			if (select != null && occupants == null) {
				throw new IllegalArgumentException(windowContext + " has 'select:' but no " +
					"'occupants:'; select rows pick among enumerated occupants, so a computed " +
					"('maps:') window cannot carry them");
			}
			if (select != null && selectFields == null) {
				throw new IllegalArgumentException(windowContext + " has 'select:', which is " +
					"not supported in memory.layouts[] windows");
			}
			if ((occupants == null) == (maps == null)) {
				throw new IllegalArgumentException(windowContext +
					" must have exactly one of 'occupants:' (enumerated) or 'maps:' (computed)");
			}
			if (occupants != null) {
				List<Map<String, Object>> occupantsOut = new ArrayList<>();
				for (Map<String, Object> occupant : occupants) {
					occupantsOut.add(buildOccupant(occupant, start, end, maxAddr));
				}
				w.put("occupants", occupantsOut);
				if (select != null) {
					Set<String> occupantNames = new LinkedHashSet<>();
					for (Map<String, Object> o : occupantsOut) {
						occupantNames.add((String) o.get("name"));
					}
					w.put("select",
						buildSelect(select, occupantNames, selectFields, windowContext));
				}
			}
			else {
				w.put("maps",
					parseMapsExpr(maps.toString(), physicalNames, stateFields, windowContext));
				// computed windows have no occupant to hang on_write on; window-level
				// on_write (typically 'mechanism' — stores into mapped ROM are
				// bank-switch events, not memory writes)
				copyIfPresent(window, w, "on_write");
			}
			out.add(w);
		}
		return out;
	}

	/** Names of windows carrying enumerated {@code occupants:} and no {@code select:} rows (the
	 * ones a {@code banking.states} truth table must assign). */
	private static Set<String> enumeratedWindowNames(List<Map<String, Object>> windows) {
		Set<String> names = new LinkedHashSet<>();
		for (Map<String, Object> w : windows) {
			if (w.containsKey("occupants") && !w.containsKey("select")) {
				names.add((String) w.get("name"));
			}
		}
		return names;
	}

	/** Names of enumerated windows that carry {@code select:} rows (bead grm-1.10.23). */
	private static Set<String> selectWindowNames(List<Map<String, Object>> windows) {
		Set<String> names = new LinkedHashSet<>();
		for (Map<String, Object> w : windows) {
			if (w.containsKey("select")) {
				names.add((String) w.get("name"));
			}
		}
		return names;
	}

	/** Most state bits one window's select rows may mention (exhaustiveness is enumerated). */
	private static final int MAX_SELECT_BITS = 16;

	/**
	 * Compiles a window's {@code select:} rows (bead grm-1.10.23, docs/apple2-memory-map.md
	 * section 3): each {@code when:} becomes a packed {@code mask}/{@code match} pair over the
	 * {@code banking.state} bit layout, so evaluation is {@code (state & mask) == match}, first
	 * row wins. Rejects unknown fields, values too wide, unknown occupants and non-exhaustive
	 * rows (every combination of the mentioned fields must match some row).
	 */
	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> buildSelect(Object select, Set<String> occupantNames,
			LinkedHashMap<String, Integer> stateFields, String windowContext) {
		String context = windowContext + " select";
		if (!(select instanceof List) || ((List<Object>) select).isEmpty()) {
			throw new IllegalArgumentException(context + " must be a non-empty list of rows");
		}
		Map<String, Integer> shiftOf = new LinkedHashMap<>();
		int shift = 0;
		for (Map.Entry<String, Integer> f : stateFields.entrySet()) {
			shiftOf.put(f.getKey(), shift);
			shift += f.getValue();
		}
		List<Map<String, Object>> out = new ArrayList<>();
		List<int[]> masks = new ArrayList<>(); // {mask, match}
		Set<String> mentioned = new LinkedHashSet<>();
		int index = 0;
		for (Object rowObj : (List<Object>) select) {
			String rowContext = context + "[" + index++ + "]";
			if (!(rowObj instanceof Map)) {
				throw new IllegalArgumentException(rowContext + " must be a map");
			}
			Map<String, Object> row = (Map<String, Object>) rowObj;
			for (String key : row.keySet()) {
				if (!key.equals("when") && !key.equals("read") && !key.equals("write")) {
					throw new IllegalArgumentException(
						rowContext + " has unknown key '" + key + "' (expected when/read/write)");
				}
			}
			int mask = 0;
			int match = 0;
			Object when = row.get("when");
			if (when != null) {
				if (!(when instanceof Map)) {
					throw new IllegalArgumentException(rowContext + " 'when:' must be a map");
				}
				for (Map.Entry<String, Object> e : ((Map<String, Object>) when).entrySet()) {
					String field = e.getKey();
					Integer bits = stateFields.get(field);
					if (bits == null) {
						throw new IllegalArgumentException(rowContext + " 'when:' names '" +
							field + "', which is not a banking.state field");
					}
					int value = toInt(e.getValue());
					if (value < 0 || value >= (1L << bits)) {
						throw new IllegalArgumentException(rowContext + " 'when:' value " +
							value + " does not fit state field '" + field + "' (" + bits +
							" bits)");
					}
					int sh = shiftOf.get(field);
					mask |= (int) ((1L << bits) - 1) << sh;
					match |= value << sh;
					mentioned.add(field);
				}
			}
			String read = requireString(row, "read", rowContext);
			if (!occupantNames.contains(read)) {
				throw new IllegalArgumentException(rowContext + " read '" + read +
					"' is not an occupant of " + windowContext + " " + occupantNames);
			}
			Map<String, Object> r = new LinkedHashMap<>();
			r.put("mask", mask);
			r.put("match", match);
			r.put("read", read);
			if (row.containsKey("write")) {
				String write = requireString(row, "write", rowContext);
				if (!write.equals("none") && !occupantNames.contains(write)) {
					throw new IllegalArgumentException(rowContext + " write '" + write +
						"' is neither 'none' nor an occupant of " + windowContext + " " +
						occupantNames);
				}
				r.put("write", write);
			}
			out.add(r);
			masks.add(new int[] { mask, match });
		}
		int totalBits = 0;
		for (String f : mentioned) {
			totalBits += stateFields.get(f);
		}
		if (totalBits > MAX_SELECT_BITS) {
			throw new IllegalArgumentException(context + " mentions " + totalBits +
				" state bits (" + mentioned + "); at most " + MAX_SELECT_BITS +
				" are allowed so exhaustiveness can be checked");
		}
		for (long combo = 0; combo < (1L << totalBits); combo++) {
			int state = 0;
			int consumed = 0;
			for (String f : mentioned) {
				int bits = stateFields.get(f);
				int value = (int) ((combo >> consumed) & ((1L << bits) - 1));
				state |= value << shiftOf.get(f);
				consumed += bits;
			}
			boolean covered = false;
			for (int[] mm : masks) {
				if ((state & mm[0]) == mm[1]) {
					covered = true;
					break;
				}
			}
			if (!covered) {
				StringBuilder sb = new StringBuilder();
				for (String f : mentioned) {
					int bits = stateFields.get(f);
					sb.append(sb.length() == 0 ? "" : ", ").append(f).append('=')
						.append((state >> shiftOf.get(f)) & ((1L << bits) - 1));
				}
				throw new IllegalArgumentException(context + " is not exhaustive: no row matches " +
					(sb.length() == 0 ? "(any state)" : sb.toString()));
			}
		}
		return out;
	}

	@SuppressWarnings("unchecked")
	private static Map<String, Object> buildOccupant(Map<String, Object> occupant,
			int windowStart, int windowEnd, long maxAddr) {
		Map<String, Object> o = new LinkedHashMap<>();
		String name = requireString(occupant, "name", "window occupant");
		o.put("name", name);
		o.put("kind", requireString(occupant, "kind", "window occupant"));
		copyIfPresent(occupant, o, "image");
		copyIfPresent(occupant, o, "on_write");
		copyIfPresent(occupant, o, "readable");
		copyIfPresent(occupant, o, "writable");
		copyIfPresent(occupant, o, "executable");

		List<Map<String, Object>> subregions =
			(List<Map<String, Object>>) occupant.get("subregions");
		if (subregions != null) {
			String occupantContext = "window occupant '" + name + "'";
			List<Map<String, Object>> subOut = new ArrayList<>();
			for (Map<String, Object> sub : subregions) {
				subOut.add(buildSubregion(sub, windowStart, windowEnd, maxAddr, occupantContext));
			}
			o.put("subregions", subOut);
		}
		return o;
	}

	/**
	 * Builds one occupant {@code subregions[]} entry (chip-register carve-up inside an
	 * {@code io} occupant, e.g. C64's VIC/SID/CIA decode). A subregion has no {@code end:} of
	 * its own the way a region/window does -- it resolves the same way
	 * {@code DescriptorMemory.createIoSubregions} does at load time: {@code repeat_to:} wins
	 * over {@code end:}, which wins over {@code size:}, and declaring none of the three is a
	 * hard error there too. Moving that check here (grm-sf6 §2b) just moves the failure from
	 * load time to compile time; the resolution order must keep matching the runtime's or a
	 * descriptor that validates clean here could still fail to load.
	 */
	private static Map<String, Object> buildSubregion(Map<String, Object> sub,
			int windowStart, int windowEnd, long maxAddr, String occupantContext) {
		Map<String, Object> s = new LinkedHashMap<>();
		String name = requireString(sub, "name", occupantContext + " subregion");
		String context = occupantContext + " subregion '" + name + "'";
		s.put("name", name);
		int start = requireAddr(sub, "start", context);
		s.put("start", start);
		copyAddrIfPresent(sub, s, "end");
		copyAddrIfPresent(sub, s, "size");
		copyAddrIfPresent(sub, s, "repeat_to");
		copyIfPresent(sub, s, "kind");
		copyIfPresent(sub, s, "type");
		copyIfPresent(sub, s, "comment");
		copyIfPresent(sub, s, "readable");
		copyIfPresent(sub, s, "writable");
		copyIfPresent(sub, s, "executable");

		int end;
		if (sub.containsKey("repeat_to")) {
			end = requireAddr(sub, "repeat_to", context);
		}
		else if (sub.containsKey("end")) {
			end = requireAddr(sub, "end", context);
		}
		else if (sub.containsKey("size")) {
			end = start + toInt(sub.get("size")) - 1;
		}
		else {
			throw new IllegalArgumentException(context + " needs 'end:', 'size:', or 'repeat_to:'");
		}
		validateRange(start, end, maxAddr, context);
		if (start < windowStart || end > windowEnd) {
			throw new IllegalArgumentException(context + " range $" + hex(start) + "-$" +
				hex(end) + " is not inside its window ($" + hex(windowStart) + "-$" +
				hex(windowEnd) + ")");
		}
		return s;
	}

	// ---- mode-dependent layouts ----

	/**
	 * Builds {@code memory.layouts[]} (mode-dependent window sets), enforcing at compile time
	 * the four rules {@code WindowPlanner.planWindows} imposes at load time but does not
	 * fail on -- a violation there silently discards {@code memory.layouts[]} in its entirety
	 * (logged, not thrown), so a descriptor that violates one still "compiles" and ships doing
	 * less than it declares. Mirrored here so the failure happens where the descriptor is
	 * authored, not where it is loaded (grm-p7i):
	 * <ol>
	 * <li>every layout's {@code when:} must name exactly one field;
	 * <li>that field must be the <em>same</em> field across every layout in the descriptor
	 * (the "mode field") -- {@code planWindows} has no way to guess which of several mixed
	 * fields was intended;
	 * <li>no two layouts may declare the same {@code when:} value -- a duplicate is
	 * unreachable state, since the runtime keys its per-mode window set off that value; and
	 * <li>the {@code when:} value must be an integral number, since the runtime reads it with
	 * {@code JsonElement.getAsInt()}, which truncates a fractional value silently rather than
	 * failing -- so a typo like {@code when: { CR: 0.5 }} would otherwise compile clean and
	 * misbehave at load time instead.
	 * </ol>
	 * The mode field must also already be a declared {@code banking.state} field (checked
	 * inline below); {@code BoardBankAnalyzer}/{@code WindowPlanner} resolve {@code when:}
	 * keys directly against the state tuple, so a field that doesn't exist there can never
	 * match at runtime either.
	 */
	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> buildLayouts(Map<String, Object> descriptor,
			Set<String> physicalNames, Set<String> stateFields, long maxAddr) {
		Map<String, Object> memory = (Map<String, Object>) descriptor.get("memory");
		List<Map<String, Object>> layouts =
			memory == null ? null : (List<Map<String, Object>>) memory.get("layouts");
		if (layouts == null) {
			return null;
		}
		List<Map<String, Object>> out = new ArrayList<>();
		String modeField = null;
		Set<Integer> seenValues = new LinkedHashSet<>();
		for (Map<String, Object> layout : layouts) {
			Map<String, Object> l = new LinkedHashMap<>();
			Map<String, Object> when = (Map<String, Object>) layout.get("when");
			if (when == null || when.isEmpty()) {
				throw new IllegalArgumentException("memory.layouts[] entry is missing 'when:'");
			}
			if (when.size() != 1) {
				throw new IllegalArgumentException("memory.layouts[].when must name exactly " +
					"one field; this entry names " + when.keySet() +
					" (the runtime discards memory.layouts[] entirely rather than guess which " +
					"field is the mode)");
			}
			Map.Entry<String, Object> cond = when.entrySet().iterator().next();
			String field = cond.getKey();
			if (!stateFields.contains(field)) {
				throw new IllegalArgumentException("memory.layouts[].when references '" +
					field + "', which is not a banking.state field");
			}
			if (modeField == null) {
				modeField = field;
			}
			else if (!modeField.equals(field)) {
				throw new IllegalArgumentException("memory.layouts[] mixes mode fields ('" +
					modeField + "' vs '" + field + "'); every layout must key 'when:' off the " +
					"same banking.state field (the runtime discards memory.layouts[] entirely " +
					"when they don't)");
			}
			int value = requireIntegralWhenValue(cond.getValue(),
				"memory.layouts[].when '" + field + "'");
			if (!seenValues.add(value)) {
				throw new IllegalArgumentException("memory.layouts[] has a duplicate when: " +
					field + "=" + value);
			}
			Map<String, Object> whenOut = new LinkedHashMap<>();
			whenOut.put(field, value);
			l.put("when", whenOut);
			List<Map<String, Object>> windows =
				(List<Map<String, Object>>) layout.get("windows");
			if (windows == null) {
				throw new IllegalArgumentException("memory.layouts[] entry is missing 'windows:'");
			}
			l.put("windows", buildWindowList(windows, physicalNames, stateFields, null,
				"memory.layouts[].windows", maxAddr));
			out.add(l);
		}
		return out;
	}

	/**
	 * Validates and converts a {@code memory.layouts[].when} value to an {@code int}.
	 * {@code WindowPlanner.planWindows} reads this with {@code JsonElement.getAsInt()},
	 * which silently truncates a fractional {@link Double} (e.g. YAML {@code 0.5}) rather than
	 * failing -- so this compile-time check must reject non-integral values explicitly rather
	 * than reuse {@link #toInt}, which would truncate the same way.
	 */
	private static int requireIntegralWhenValue(Object value, String context) {
		if (value instanceof Number n) {
			double d = n.doubleValue();
			if (Double.isNaN(d) || Double.isInfinite(d) || d != Math.floor(d)) {
				throw new IllegalArgumentException(
					context + " value " + value + " is not an integer");
			}
			return n.intValue();
		}
		return toInt(value);
	}

	// ---- maps: expression mini-language ----

	private static final Pattern MAPS_SHAPE =
		Pattern.compile("^\\s*([A-Za-z_]\\w*)\\s*\\[(.+)]\\s*$");
	private static final Pattern EXPR_TOKEN =
		Pattern.compile("\\G\\s*(0[xX][0-9a-fA-F]+|\\d+|[A-Za-z_]\\w*|>>|[-+*()])");

	/**
	 * Validates a computed-window expression like {@code PRG[bank * 0x4000]} and returns
	 * its structured form {@code {space, expr}}. The grammar is deliberately tiny
	 * (vision doc §5.3): integers, declared state-field names, the keywords
	 * {@code last}/{@code second_last}, {@code + - * >>}, and parentheses. {@code >>}
	 * (bead {@code grm-hsv.2}) is a logical right-shift binding at the same precedence
	 * as {@code *} -- see {@code DescriptorExpressions.evalExpr}'s javadoc for the full
	 * rationale and precedence rule, which this validator must accept the same shapes
	 * for. The expression is validated here but kept as a string in the .map; runtime
	 * evaluation is the bank engine's job (M2+).
	 */
	private static Map<String, Object> parseMapsExpr(String maps, Set<String> physicalNames,
			Set<String> stateFields, String context) {
		Matcher shape = MAPS_SHAPE.matcher(maps);
		if (!shape.matches()) {
			throw new IllegalArgumentException(
				context + " maps: '" + maps + "' is not of the form SPACE[expr]");
		}
		String space = shape.group(1);
		String expr = shape.group(2).trim();
		if (!physicalNames.contains(space)) {
			throw new IllegalArgumentException(context + " maps: references physical space '" +
				space + "', which is not declared in 'physical:'");
		}

		Set<String> allowed = new LinkedHashSet<>(stateFields);
		allowed.addAll(EXPR_KEYWORDS);
		validateExprTokens(expr, allowed, context + " maps:",
			"neither a banking.state field nor one of " + EXPR_KEYWORDS);

		Map<String, Object> out = new LinkedHashMap<>();
		out.put("space", space);
		out.put("expr", expr);
		return out;
	}

	/**
	 * Shared syntax + identifier check for the expression mini-language, used by both
	 * {@code maps:} (state fields and {@link #EXPR_KEYWORDS} allowed) and
	 * {@code banking.initial_state} ({@link #INITIAL_STATE_KEYWORDS} only, bead
	 * {@code grm-y0ml}). One validator, so the two sites cannot drift on operator or
	 * parenthesis handling -- only on which identifiers they admit, which is the whole
	 * difference between them.
	 *
	 * @param allowed    identifiers accepted besides numeric literals
	 * @param context    message prefix, e.g. {@code "window 'W8000' maps:"}
	 * @param identBlame what an unaccepted identifier is not, for the error message
	 */
	private static void validateExprTokens(String expr, Set<String> allowed, String context,
			String identBlame) {
		Matcher tok = EXPR_TOKEN.matcher(expr);
		int pos = 0;
		int depth = 0;
		boolean expectOperand = true;
		while (pos < expr.length()) {
			if (!tok.find(pos)) {
				throw new IllegalArgumentException(context + " unrecognized token at '" +
					expr.substring(pos).trim() + "' in expression '" + expr + "'");
			}
			String t = tok.group(1);
			pos = tok.end();
			if ("(".equals(t)) {
				expectSyntax(expectOperand, context, expr);
				depth++;
			}
			else if (")".equals(t)) {
				expectSyntax(!expectOperand && depth > 0, context, expr);
				depth--;
			}
			else if (">>".equals(t) || (t.length() == 1 && "+-*".contains(t))) {
				expectSyntax(!expectOperand, context, expr);
				expectOperand = true;
			}
			else {
				expectSyntax(expectOperand, context, expr);
				boolean isNumber = Character.isDigit(t.charAt(0));
				if (!isNumber && !allowed.contains(t)) {
					throw new IllegalArgumentException(context + " identifier '" + t + "' is " +
						identBlame);
				}
				expectOperand = false;
			}
		}
		expectSyntax(!expectOperand && depth == 0, context, expr);
	}

	private static void expectSyntax(boolean ok, String context, String expr) {
		if (!ok) {
			throw new IllegalArgumentException(
				context + " malformed expression '" + expr + "'");
		}
	}

	// ---- banking ----

	/**
	 * Parses {@code banking.state} — the ordered named tuple of bank-state fields
	 * (schema v2; replaces v1's flat {@code state_bits}). The first field occupies the
	 * least-significant bits of the packed state value, each subsequent field the bits
	 * above it. Returns an ordered name→width map (empty when the descriptor has no
	 * banking section).
	 */
	@SuppressWarnings("unchecked")
	private static LinkedHashMap<String, Integer> parseStateFields(
			Map<String, Object> descriptor) {
		LinkedHashMap<String, Integer> fields = new LinkedHashMap<>();
		Map<String, Object> banking = (Map<String, Object>) descriptor.get("banking");
		if (banking == null) {
			return fields;
		}
		List<Map<String, Object>> state = (List<Map<String, Object>>) banking.get("state");
		if (state == null) {
			throw new IllegalArgumentException("banking is missing 'state:' field-tuple list");
		}
		for (Map<String, Object> field : state) {
			String name = requireString(field, "name", "banking.state[]");
			int bits = requireAddr(field, "bits", "banking.state '" + name + "'");
			if (bits < 1 || bits > 31) {
				throw new IllegalArgumentException(
					"banking.state '" + name + "' has invalid bits: " + bits);
			}
			if (INITIAL_STATE_KEYWORDS.contains(name) || EXPR_KEYWORDS.contains(name)) {
				// A field so named would be indistinguishable from the keyword inside an
				// expression -- and the runtime's DescriptorExpressions.referencedFields()
				// filters these names out, so such a field would silently vanish from the
				// set of fields a maps: expression is seen to depend on.
				throw new IllegalArgumentException("banking.state field '" + name +
					"' collides with a reserved expression keyword (" + EXPR_KEYWORDS + " / " +
					INITIAL_STATE_KEYWORDS + ")");
			}
			if (fields.put(name, bits) != null) {
				throw new IllegalArgumentException("banking.state field '" + name + "' declared twice");
			}
		}
		int total = fields.values().stream().mapToInt(Integer::intValue).sum();
		if (total > 31) {
			// packState shifts each field by the cumulative width into a 32-bit int, and the
			// runtime derives the whole-state mask as (1 << total) - 1 (BoardBankAnalyzer). Both
			// only hold for total <= 31: at 32+ a field's shift wraps mod-32 (silently corrupting
			// packed values) and (1 << 32) - 1 evaluates to 0 (an empty mask).
			throw new IllegalArgumentException("banking.state total width " + total +
				" bits exceeds 31; the packed bank state is a 32-bit int");
		}
		return fields;
	}

	/** Enforces uniqueness only: entries missing (or with a blank) {@code key} are skipped,
	 *  since name-presence is validated elsewhere by the build* paths (e.g.
	 *  {@link #requireString}). Mirrors {@link GdtBuilder#validateUniqueTypeNames}. */
	private static void validateUniqueNames(List<Map<String, Object>> entries,
			String key, String context) {
		if (entries == null) {
			return;
		}
		Set<String> seen = new HashSet<>();
		for (Map<String, Object> e : entries) {
			Object v = e.get(key);
			if (!(v instanceof String s) || s.trim().isEmpty()) {
				continue; // presence checked elsewhere
			}
			if (!seen.add(s)) {
				throw new IllegalArgumentException(context + " '" + s + "' is declared twice");
			}
		}
	}

	/**
	 * The {@code banking.mechanisms[].strategy} vocabulary (vision doc §5.2, docs/SCHEMA.md).
	 * {@link BoardBankAnalyzer} resolves a mechanism's {@code strategy} name by matching it
	 * against {@code strategyName()} over every {@code BankSwitchStrategy} implementation
	 * ClassSearcher discovers at analysis time, and simply logs-and-skips an unmatched name --
	 * so a typo like {@code registerwrite} or {@code serial_shift} compiles clean and ships
	 * doing nothing. This compiler cannot reuse that resolution: it is a separate, non-Ghidra
	 * build with no ClassSearcher available (see this class's own javadoc), so the vocabulary
	 * is hard-coded here instead. Whoever adds, removes, or renames a {@code BankSwitchStrategy}
	 * must update whichever of these two sets it affects -- there is no automated link between
	 * them beyond {@code MapCompilerTest.strategyVocabularyMatchesImplementations}, which
	 * instantiates every implementation below and asserts its {@code strategyName()} is
	 * accounted for.
	 * <p>
	 * {@link #IMPLEMENTED_STRATEGIES} names correspond 1:1, by {@code strategyName()}, to a
	 * concrete class in {@code src/main/java/retromachines}: {@code register-write} ->
	 * {@code RegisterWriteBankSwitchStrategy}, {@code memory-latch} ->
	 * {@code MemoryLatchBankSwitchStrategy}, {@code select-data} ->
	 * {@code SelectDataBankSwitchStrategy}, {@code serial-shift} ->
	 * {@code SerialShiftBankSwitchStrategy}, {@code soft-switch} ->
	 * {@code SoftSwitchBankSwitchStrategy}, {@code address-latch} ->
	 * {@code AddressLatchBankSwitchStrategy}. {@link #DEFERRED_STRATEGIES} are deliberate
	 * schema-valid placeholders (docs/SCHEMA.md, docs/MAP_FORMAT.md) with no analyzer support
	 * yet -- accepted here (not rejected), but flagged with a build-time note, since a
	 * descriptor is entitled to declare a mechanism ahead of its implementation without that
	 * looking like a typo.
	 */
	// Package-private (not private): MapCompilerTest (same package, different source set)
	// asserts every shipped BankSwitchStrategy.strategyName() is accounted for here, to
	// notice drift between this set and src/main/java/retromachines.
	static final Set<String> IMPLEMENTED_STRATEGIES =
		Set.of("register-write", "memory-latch", "select-data", "serial-shift", "soft-switch",
			"address-latch");

	/** See {@link #IMPLEMENTED_STRATEGIES}. */
	static final Set<String> DEFERRED_STRATEGIES = Set.of("io-port", "mode-register");

	private static void validateStrategyName(String strategy) {
		if (DEFERRED_STRATEGIES.contains(strategy)) {
			System.err.println("NOTE: banking.mechanisms[] strategy '" + strategy +
				"' has no BankSwitchStrategy implementation yet; this mechanism will be " +
				"skipped at analysis time (see docs/SCHEMA.md's strategy vocabulary).");
			return;
		}
		if (!IMPLEMENTED_STRATEGIES.contains(strategy)) {
			throw new IllegalArgumentException("banking.mechanisms[] strategy '" + strategy +
				"' is not a recognized strategy name; expected one of " +
				IMPLEMENTED_STRATEGIES + " (implemented) or " + DEFERRED_STRATEGIES +
				" (declared but deferred, see docs/SCHEMA.md)");
		}
	}

	@SuppressWarnings("unchecked")
	private static Map<String, Object> buildBanking(Map<String, Object> descriptor,
			LinkedHashMap<String, Integer> stateFields, Set<String> enumeratedWindows,
			Set<String> selectWindows) {
		Map<String, Object> banking = (Map<String, Object>) descriptor.get("banking");
		if (banking == null) {
			if (!selectWindows.isEmpty()) {
				throw new IllegalArgumentException("windows with 'select:' (" + selectWindows +
					") require a 'banking:' section (state fields and initial_state)");
			}
			// banking is optional in schema v2 (e.g. NROM has none) — but enumerated
			// windows are meaningless without a states table to pick occupants
			if (!enumeratedWindows.isEmpty()) {
				throw new IllegalArgumentException("windows with 'occupants:' (" +
					enumeratedWindows + ") require a 'banking:' section with a states table");
			}
			return null;
		}
		Map<String, Object> out = new LinkedHashMap<>();
		putInitialState(out, banking.get("initial_state"), stateFields);
		if (banking.containsKey("context_register")) {
			Object contextRegister = banking.get("context_register");
			if (!(contextRegister instanceof String) ||
				((String) contextRegister).trim().isEmpty()) {
				throw new IllegalArgumentException(
					"banking 'context_register:' must be a non-empty string when present");
			}
			out.put("context_register", contextRegister);
		}
		if (banking.containsKey("bank_wrap")) {
			out.put("bank_wrap", parseBankWrap(banking.get("bank_wrap"), stateFields));
		}
		if (banking.containsKey("assume_initial_layout_mode")) {
			// grm-ic5: the board's power-on layout mode may be TAKEN AS KNOWN when nothing better
			// (image scan, per-game hint) states one, licensing suppression of the other modes.
			Object assume = banking.get("assume_initial_layout_mode");
			if (!(assume instanceof Boolean)) {
				throw new IllegalArgumentException(
					"banking 'assume_initial_layout_mode:' must be true or false");
			}
			if ((Boolean) assume) {
				out.put("assume_initial_layout_mode", true);
			}
		}

		// state tuple (already validated by parseStateFields)
		List<Map<String, Object>> stateOut = new ArrayList<>();
		for (Map.Entry<String, Integer> field : stateFields.entrySet()) {
			Map<String, Object> f = new LinkedHashMap<>();
			f.put("name", field.getKey());
			f.put("bits", field.getValue());
			stateOut.add(f);
		}
		out.put("state", stateOut);

		// mechanisms: list of strategy instances
		List<Map<String, Object>> mechanisms =
			(List<Map<String, Object>>) banking.get("mechanisms");
		if (mechanisms == null || mechanisms.isEmpty()) {
			// A descriptor whose every enumerated window carries select: rows may declare the
			// state and the windows without a mechanism that moves the state (Apple II soft
			// switches, grm-1.10.3, before the grm-1.10.8 strategy existed; the shipped Apple
			// descriptors now declare soft-switch mechanisms). Anything else still needs one.
			if (selectWindows.isEmpty() || !selectWindows.containsAll(enumeratedWindows)) {
				throw new IllegalArgumentException("banking is missing 'mechanisms:' list");
			}
			mechanisms = new ArrayList<>();
		}
		List<Map<String, Object>> mechanismsOut = new ArrayList<>();
		for (Map<String, Object> mechanism : mechanisms) {
			Map<String, Object> m = new LinkedHashMap<>();
			String strategy = requireString(mechanism, "strategy", "banking.mechanisms[]");
			validateStrategyName(strategy);
			m.put("strategy", strategy);
			Map<String, Object> params = (Map<String, Object>) mechanism.get("params");
			if (params == null) {
				throw new IllegalArgumentException(
					"banking.mechanisms[] '" + strategy + "' is missing 'params:'");
			}
			// params are strategy-specific: passed through opaquely (numbers normalized),
			// interpreted by the matching strategy class at analysis time
			m.put("params", normalizeValues(params));
			List<Object> sets = (List<Object>) mechanism.get("sets");
			if (sets == null || sets.isEmpty()) {
				throw new IllegalArgumentException("banking.mechanisms[] '" + strategy +
					"' is missing 'sets:' (the state fields it feeds)");
			}
			for (Object field : sets) {
				if (!stateFields.containsKey(field.toString())) {
					throw new IllegalArgumentException("banking.mechanisms[] '" + strategy +
						"' sets '" + field + "', which is not a banking.state field");
				}
			}
			m.put("sets", new ArrayList<>(sets));
			mechanismsOut.add(m);
		}
		out.put("mechanisms", mechanismsOut);

		// states: enumerated truth table, rows keyed by state-field values + window names.
		// The packed row value is computed from the field values (field order = bit order).
		List<Map<String, Object>> states = (List<Map<String, Object>>) banking.get("states");
		if (states == null) {
			if (!enumeratedWindows.isEmpty()) {
				throw new IllegalArgumentException("windows with 'occupants:' (" +
					enumeratedWindows + ") require a 'banking.states:' truth table");
			}
			return out;
		}
		List<Map<String, Object>> statesOut = new ArrayList<>();
		for (Map<String, Object> state : states) {
			Map<String, Object> fieldValues = new LinkedHashMap<>();
			Map<String, Object> s = new LinkedHashMap<>();
			s.put("value", null); // placeholder: keep "value" first, fill after the split
			for (Map.Entry<String, Object> entry : state.entrySet()) {
				String key = entry.getKey();
				if (stateFields.containsKey(key)) {
					fieldValues.put(key, entry.getValue());
				}
				else if (selectWindows.contains(key)) {
					throw new IllegalArgumentException("banking.states row names window '" +
						key + "', which carries its own 'select:' rows and must not be " +
						"assigned by the global table");
				}
				else if (enumeratedWindows.contains(key)) {
					// window-name -> occupant-name mapping; pass through as-is (strings)
					s.put(key, entry.getValue());
				}
				else {
					throw new IllegalArgumentException("banking.states row key '" + key +
						"' is neither a banking.state field nor an enumerated window");
				}
			}
			s.put("value", packState(fieldValues, stateFields, "banking.states row"));
			for (String window : enumeratedWindows) {
				if (!s.containsKey(window)) {
					throw new IllegalArgumentException("banking.states row (value " +
						s.get("value") + ") does not assign window '" + window + "'");
				}
			}
			statesOut.add(s);
		}
		out.put("states", statesOut);
		return out;
	}

	/**
	 * Validates and normalizes {@code banking.bank_wrap} (bead {@code grm-p25h}), which takes
	 * either of two forms.
	 * <p>
	 * {@code image} DERIVES the truncation mask at analysis time from the banks the loader
	 * actually realized, and is guarded there (it declines on a realized set that is not
	 * {@code {0 .. n-1}} with {@code n} a power of two). Nothing to check here beyond the
	 * keyword.
	 * <p>
	 * An INTEGER is an explicit mask -- a stated hardware fact about how many PRG address lines
	 * the cartridge wires -- and the runtime applies it unconditionally, with no guard, because
	 * a guard would defeat the only reason the form exists. That is exactly why the checks below
	 * belong here instead: a mask the runtime will never second-guess must be well formed at
	 * build time.
	 * <ul>
	 * <li>{@code mask + 1} must be a power of two: a mask is a contiguous run of LOW bits
	 * ({@code 0x1F} yes, {@code 0x12} no). A non-contiguous value is a typo, not a wiring.</li>
	 * <li>The mask must fit some declared {@code banking.state} field. A mask wider than every
	 * field on the board cannot truncate anything and is silently a no-op otherwise.</li>
	 * </ul>
	 */
	private static Object parseBankWrap(Object value, LinkedHashMap<String, Integer> stateFields) {
		String text = value == null ? null : value.toString().trim();
		if (text != null && BANK_WRAP_POLICIES.contains(text)) {
			return text;
		}
		long mask;
		try {
			mask = toInt(value);
		}
		catch (RuntimeException e) {
			throw new IllegalArgumentException("banking 'bank_wrap:' must be one of " +
				BANK_WRAP_POLICIES + " or an integer mask; got: " + value);
		}
		if (mask < 0 || ((mask + 1) & mask) != 0) {
			throw new IllegalArgumentException("banking 'bank_wrap:' mask 0x" +
				Long.toHexString(mask) + " is not a contiguous run of low bits (mask + 1 must be " +
				"a power of two, e.g. 0x1f); a bank mask selects the address lines the cartridge " +
				"actually wires, which are always the low ones");
		}
		int widest = 0;
		String widestField = null;
		for (Map.Entry<String, Integer> field : stateFields.entrySet()) {
			if (field.getValue() > widest) {
				widest = field.getValue();
				widestField = field.getKey();
			}
		}
		long widestMax = widest >= 32 ? 0xFFFFFFFFL : (1L << widest) - 1;
		if (mask > widestMax) {
			throw new IllegalArgumentException("banking 'bank_wrap:' mask 0x" +
				Long.toHexString(mask) + " does not fit any banking.state field (the widest is '" +
				widestField + "' at " + widest + " bits, holding 0.." + widestMax +
				"), so it could never truncate a bank number");
		}
		return (int) mask;
	}

	/**
	 * Writes {@code banking.initial_state} -- and, only when the descriptor needs it,
	 * {@code banking.initial_state_expr} (bead {@code grm-y0ml}).
	 * <p>
	 * <b>The representation, and why it is shaped this way.</b> A field value may be an
	 * IMAGE-RELATIVE EXPRESSION over {@link #INITIAL_STATE_KEYWORDS} rather than a literal
	 * ({@code bank_5117: "(image_size >> 13) - 1"}), and the image size is a LOAD-time fact
	 * this build-time compiler does not have. So the expression stays symbolic in the
	 * {@code .map}: {@code initial_state} keeps its exact existing meaning -- a packed int --
	 * with each expression field contributing <b>0</b>, and a sibling
	 * {@code initial_state_expr} object carries {@code fieldName -> expression}. The loader
	 * evaluates it against the real image and overwrites those fields' bits
	 * ({@code BoardStateFields.resolveInitialState}).
	 * <p>
	 * Two properties fall out of that choice, both deliberate. A descriptor whose
	 * {@code initial_state} is literals-only -- every descriptor shipped before this existed --
	 * emits <b>exactly</b> what it emitted before, with no new key, so its {@code .map} is
	 * byte-identical. And an old-format {@code .map}, or a new one read by a build that does
	 * not know the new key, still parses and still yields a usable state: the literal fields
	 * plus 0 for the expression fields, which is precisely the "seed 0" approximation MMC5
	 * shipped as a documented deviation before this feature.
	 * <p>
	 * Compile time validates what it can: the expression must tokenize, must reference only
	 * {@code image_size} (a state-field name or {@code last} is an ERROR here, not a silent
	 * pass), must name a declared field, and must produce an in-width value for at least one
	 * plausible image size -- see {@link #probeInitialExprRange}.
	 */
	@SuppressWarnings("unchecked")
	private static void putInitialState(Map<String, Object> out, Object value,
			LinkedHashMap<String, Integer> stateFields) {
		String context = "banking.initial_state";
		if (!(value instanceof Map)) {
			// packed-int form: no per-field values at all, so no expression is possible
			out.put("initial_state", packState(value, stateFields, context));
			return;
		}
		Map<String, Object> literals = new LinkedHashMap<>();
		Map<String, Object> exprs = new LinkedHashMap<>();
		for (Map.Entry<String, Object> entry : ((Map<String, Object>) value).entrySet()) {
			String field = entry.getKey();
			Object v = entry.getValue();
			if (isIntLiteral(v)) {
				literals.put(field, v);
				continue;
			}
			String expr = v.toString().trim();
			validateExprTokens(expr, INITIAL_STATE_KEYWORDS, context + " '" + field + "':",
				"not " + INITIAL_STATE_KEYWORDS + "; an initial-state expression may " +
					"reference only image_size and integer literals (note 'last' is a BYTE " +
					"OFFSET, not a bank number, and is a maps:-only keyword)");
			Integer bits = stateFields.get(field);
			if (bits != null) { // unknown field names are packState's error to report, below
				probeInitialExprRange(field, expr, bits);
			}
			exprs.put(field, expr);
			// The literal stand-in every consumer that does not know initial_state_expr sees.
			literals.put(field, 0);
		}
		// packState still enforces "assigns every declared field" and "no unknown field"
		// across both kinds, since literals[] carries one entry per authored key.
		out.put("initial_state", packState(literals, stateFields, context));
		if (!exprs.isEmpty()) {
			out.put("initial_state_expr", exprs);
		}
	}

	/** True when {@code v} is a plain integer value (a Number, or a decimal/0x string). */
	private static boolean isIntLiteral(Object v) {
		if (v instanceof Number) {
			return true;
		}
		try {
			toInt(v);
			return true;
		}
		catch (NumberFormatException e) {
			return false;
		}
	}

	/**
	 * Rejects an initial-state expression that cannot produce a usable value for ANY plausible
	 * image size -- the strongest range check available without an image, which is a load-time
	 * fact (the loader re-checks the resolved value against the field width, and that check is
	 * the authoritative one). Catches the mistake this feature invites: writing the byte offset
	 * (e.g. {@code image_size - 0x2000}) where a bank number belongs, which overflows a 7-bit
	 * field at every cartridge size.
	 * <p>
	 * The probe sweeps powers of two from 16 KiB (the smallest NES PRG image, and a
	 * deliberately conservative floor -- a smaller one would let {@code image_size - 0x2000}
	 * squeak past by evaluating to 0 at exactly 8 KiB) to 16 MiB, and passes as soon as ONE
	 * size yields an in-width value. It cannot be stricter than that without knowing the
	 * image: an expression that is right for a 512 KiB cart and overflows at 16 MiB is not a
	 * descriptor bug, and that case is the loader's to report against the real image.
	 */
	private static void probeInitialExprRange(String field, String expr, int bits) {
		long max = (1L << bits) - 1;
		for (int log2 = 14; log2 <= 24; log2++) {
			long v = evalInitialExpr(expr, 1L << log2);
			if (v >= 0 && v <= max) {
				return;
			}
		}
		throw new IllegalArgumentException("banking.initial_state '" + field + ": " + expr +
			"' cannot fit the field's " + bits + " bits at any image size from 16 KiB to 16 MiB" +
			" (at 16 KiB it is " + evalInitialExpr(expr, 1L << 14) + ", at 1 MiB " +
			evalInitialExpr(expr, 1L << 20) + ", and the field holds 0.." + max +
			"); note a bank NUMBER is wanted here, not a byte offset");
	}

	/**
	 * Evaluates an initial-state expression -- {@code image_size}, integer literals,
	 * {@code + - * >>}, parentheses -- for {@link #probeInitialExprRange}.
	 * <p>
	 * This is a second implementation of the grammar {@code DescriptorExpressions} evaluates at
	 * runtime, because this compiler is a separate, Ghidra-free source set that cannot see the
	 * extension's classes (see this class's javadoc). The duplication is kept honest by
	 * {@code MapCompilerTest}, whose test source set has BOTH on its classpath and asserts the
	 * two agree over a battery of expressions -- rather than by a comment asking the next
	 * person to remember.
	 *
	 * @param expr the arithmetic expression to evaluate
	 * @param imageSize the image size in bytes used by {@code image_size}
	 * @return the evaluated expression value
	 * @throws IllegalArgumentException if the expression is malformed
	 */
	public static long evalInitialExpr(String expr, long imageSize) {
		int[] pos = { 0 };
		long v = evalSum(expr, pos, imageSize);
		skipSpace(expr, pos);
		if (pos[0] != expr.length()) {
			throw new IllegalArgumentException(
				"trailing garbage in expression '" + expr + "' at offset " + pos[0]);
		}
		return v;
	}

	private static long evalSum(String expr, int[] pos, long imageSize) {
		long v = evalProduct(expr, pos, imageSize);
		while (true) {
			skipSpace(expr, pos);
			if (eat(expr, pos, "+")) {
				v += evalProduct(expr, pos, imageSize);
			}
			else if (eat(expr, pos, "-")) {
				v -= evalProduct(expr, pos, imageSize);
			}
			else {
				return v;
			}
		}
	}

	/** {@code *} and {@code >>} chain left-to-right at one precedence -- see
	 *  {@code DescriptorExpressions.evalConstantExpr}'s javadoc for why. */
	private static long evalProduct(String expr, int[] pos, long imageSize) {
		long v = evalFactor(expr, pos, imageSize);
		while (true) {
			skipSpace(expr, pos);
			if (eat(expr, pos, "*")) {
				v *= evalFactor(expr, pos, imageSize);
			}
			else if (eat(expr, pos, ">>")) {
				v >>>= evalFactor(expr, pos, imageSize);
			}
			else {
				return v;
			}
		}
	}

	private static long evalFactor(String expr, int[] pos, long imageSize) {
		skipSpace(expr, pos);
		if (eat(expr, pos, "(")) {
			long v = evalSum(expr, pos, imageSize);
			skipSpace(expr, pos);
			if (!eat(expr, pos, ")")) {
				throw new IllegalArgumentException("unbalanced parentheses in '" + expr + "'");
			}
			return v;
		}
		int start = pos[0];
		if (start < expr.length() && Character.isDigit(expr.charAt(start))) {
			int radix = 10;
			if (expr.regionMatches(true, start, "0x", 0, 2)) {
				radix = 16;
				pos[0] += 2;
			}
			int digits = pos[0];
			while (pos[0] < expr.length() &&
				Character.digit(expr.charAt(pos[0]), radix) >= 0) {
				pos[0]++;
			}
			return Long.parseLong(expr.substring(digits, pos[0]), radix);
		}
		while (pos[0] < expr.length() && (Character.isLetterOrDigit(expr.charAt(pos[0])) ||
			expr.charAt(pos[0]) == '_')) {
			pos[0]++;
		}
		String ident = expr.substring(start, pos[0]);
		if (!INITIAL_STATE_KEYWORDS.contains(ident)) {
			throw new IllegalArgumentException("expression '" + expr + "' references '" + ident +
				"'; only " + INITIAL_STATE_KEYWORDS + " and integer literals are allowed");
		}
		return imageSize;
	}

	private static void skipSpace(String expr, int[] pos) {
		while (pos[0] < expr.length() && Character.isWhitespace(expr.charAt(pos[0]))) {
			pos[0]++;
		}
	}

	private static boolean eat(String expr, int[] pos, String token) {
		if (expr.startsWith(token, pos[0])) {
			pos[0] += token.length();
			return true;
		}
		return false;
	}

	/**
	 * Packs a bank-state expression into the flat integer the runtime consumes. Accepts
	 * either an already-packed integer or a per-field map ({@code {LORAM: 1, HIRAM: 1,
	 * CHAREN: 1}}); the map form must assign every declared field, and each value must
	 * fit the field's declared width.
	 */
	@SuppressWarnings("unchecked")
	private static int packState(Object value, LinkedHashMap<String, Integer> stateFields,
			String context) {
		if (value == null) {
			throw new IllegalArgumentException(context + " is missing");
		}
		if (!(value instanceof Map)) {
			return toInt(value);
		}
		Map<String, Object> fieldValues = (Map<String, Object>) value;
		int packed = 0;
		int shift = 0;
		for (Map.Entry<String, Integer> field : stateFields.entrySet()) {
			Object v = fieldValues.get(field.getKey());
			if (v == null) {
				throw new IllegalArgumentException(
					context + " does not assign state field '" + field.getKey() + "'");
			}
			int fieldValue = toInt(v);
			int bits = field.getValue();
			// 1L (not 1): at bits==31, 1<<31 is Integer.MIN_VALUE (negative), so an int
			// comparison would reject every non-negative value, including 0.
			if (fieldValue < 0 || fieldValue >= (1L << bits)) {
				throw new IllegalArgumentException(context + " value " + fieldValue +
					" does not fit state field '" + field.getKey() + "' (" + bits + " bits)");
			}
			packed |= fieldValue << shift;
			shift += bits;
		}
		for (String key : fieldValues.keySet()) {
			if (!stateFields.containsKey(key)) {
				throw new IllegalArgumentException(
					context + " assigns unknown state field '" + key + "'");
			}
		}
		return packed;
	}

	/**
	 * Deep-copies a strategy-specific params tree, normalizing every {@link Number} to a
	 * plain int (snakeyaml already parses {@code 0x}-style scalars numerically) and every
	 * map key to a string (YAML allows integer keys, e.g. select-data target tables).
	 * Strings and booleans pass through untouched.
	 */
	@SuppressWarnings("unchecked")
	private static Object normalizeValues(Object value) {
		if (value instanceof Map) {
			Map<String, Object> out = new LinkedHashMap<>();
			for (Map.Entry<Object, Object> entry : ((Map<Object, Object>) value).entrySet()) {
				out.put(String.valueOf(entry.getKey()), normalizeValues(entry.getValue()));
			}
			return out;
		}
		if (value instanceof List) {
			List<Object> out = new ArrayList<>();
			for (Object item : (List<Object>) value) {
				out.add(normalizeValues(item));
			}
			return out;
		}
		if (value instanceof Number) {
			return ((Number) value).intValue();
		}
		return value;
	}

	// ---- rom_images ----

	@SuppressWarnings("unchecked")
	private static Map<String, Object> buildRomImages(Map<String, Object> descriptor,
			List<Map<String, Object>> regions, List<Map<String, Object>> windows) {
		Map<String, Object> romImages = (Map<String, Object>) descriptor.get("rom_images");
		Map<String, Object> out = new LinkedHashMap<>();
		if (romImages == null) {
			return out;
		}
		for (Map.Entry<String, Object> entry : romImages.entrySet()) {
			Map<String, Object> img = (Map<String, Object>) entry.getValue();
			Map<String, Object> i = new LinkedHashMap<>();
			String context = "rom_images." + entry.getKey();
			int size = requireAddr(img, "size", context);
			i.put("size", size);
			boolean hasOccupant = img.containsKey("occupant");
			boolean hasTargets = img.containsKey("targets");
			if (hasOccupant && hasTargets) {
				throw new IllegalArgumentException(context +
					" has both 'occupant:' and 'targets:'; give exactly one");
			}
			if (hasTargets) {
				i.put("targets", buildRomTargets(img.get("targets"), size, entry.getKey(), context,
					regions, windows));
				buildRomAccepts(img, i, size, context);
				out.put(entry.getKey(), i);
				continue;
			}
			String targetName = requireString(img, "occupant", context);
			i.put("occupant", targetName);
			Map<String, Object> region = findRegion(regions, targetName);
			if (region != null) {
				if (!"rom".equals(region.get("kind"))) {
					throw new IllegalArgumentException(context + " targets region '" + targetName +
						"', whose kind is not 'rom'");
				}
				int regionSize = ((Number) region.get("end")).intValue() -
					((Number) region.get("start")).intValue() + 1;
				if (size != regionSize) {
					throw new IllegalArgumentException(context + " size " + size +
						" does not match target region '" + targetName + "' size " + regionSize);
				}
				Object regionImage = region.get("image");
				if (regionImage != null && !entry.getKey().equals(regionImage.toString())) {
					throw new IllegalArgumentException("memory region '" + targetName +
						"' must declare image: " + entry.getKey() + " to match " + context);
				}
			}
			buildRomAccepts(img, i, size, context);
			out.put(entry.getKey(), i);
		}
		for (Map<String, Object> region : regions) {
			Object image = region.get("image");
			if (image == null) {
				continue;
			}
			Object slotObj = out.get(image.toString());
			if (!(slotObj instanceof Map) || !slotTargetsName((Map<?, ?>) slotObj,
					(String) region.get("name"))) {
				throw new IllegalArgumentException("memory region '" + region.get("name") +
					"' references image slot '" + image +
					"', but that slot does not target this region");
			}
		}
		return out;
	}

	/**
	 * Validates and compiles an optional {@code accepts: [{size, offset}]} list on a ROM slot
	 * (bead grm-1.10.3): "a file of {@code size} bytes holds this slot's image at
	 * {@code offset}", in addition to the slot's own size at offset 0. Emitted only when
	 * present, so existing compiled maps stay byte-identical.
	 */
	@SuppressWarnings("unchecked")
	private static void buildRomAccepts(Map<String, Object> img, Map<String, Object> compiled,
			int slotSize, String context) {
		if (!img.containsKey("accepts")) {
			return;
		}
		Object raw = img.get("accepts");
		if (!(raw instanceof List) || ((List<?>) raw).isEmpty()) {
			throw new IllegalArgumentException(context + " 'accepts:' must be a non-empty list");
		}
		List<Map<String, Object>> out = new ArrayList<>();
		Set<Integer> seen = new LinkedHashSet<>();
		for (Object item : (List<Object>) raw) {
			if (!(item instanceof Map)) {
				throw new IllegalArgumentException(context + " accepts[] entries must be mappings");
			}
			Map<String, Object> a = (Map<String, Object>) item;
			int fileSize = requireAddr(a, "size", context + " accepts[]");
			int offset = requireAddr(a, "offset", context + " accepts[] size " + fileSize);
			String ac = context + " accepts size " + fileSize;
			if (fileSize == slotSize) {
				throw new IllegalArgumentException(ac + " equals the slot size, which is " +
					"already accepted at offset 0");
			}
			if (!seen.add(fileSize)) {
				throw new IllegalArgumentException(context + " accepts size " + fileSize +
					" more than once");
			}
			if (offset < 0 || (long) offset + slotSize > fileSize) {
				throw new IllegalArgumentException(ac + " cannot hold the " + slotSize +
					"-byte slot at offset " + offset);
			}
			Map<String, Object> o = new LinkedHashMap<>();
			o.put("size", fileSize);
			o.put("offset", offset);
			out.add(o);
		}
		compiled.put("accepts", out);
	}

	/** True when a compiled slot names {@code name} as its occupant or as one of its targets. */
	private static boolean slotTargetsName(Map<?, ?> slot, String name) {
		if (name.equals(slot.get("occupant"))) {
			return true;
		}
		Object targets = slot.get("targets");
		if (targets instanceof List) {
			for (Object t : (List<?>) targets) {
				if (t instanceof Map && name.equals(((Map<?, ?>) t).get("occupant"))) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Validates and compiles a {@code rom_images.<slot>.targets:} list (bead grm-1.10.25): one
	 * ROM file feeding several blocks, each from the slice {@code [offset, offset + size)} of
	 * the file. Targets may overlap and need not cover the file. A target is a fixed
	 * {@code kind: rom} region or an enumerated window occupant; its size is the region's, or the
	 * window's, and must fit in the slot at its offset. Unlike the single {@code occupant:}
	 * form, an unknown name is an error.
	 */
	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> buildRomTargets(Object raw, int slotSize,
			String slotName, String context, List<Map<String, Object>> regions,
			List<Map<String, Object>> windows) {
		if (!(raw instanceof List) || ((List<?>) raw).isEmpty()) {
			throw new IllegalArgumentException(context + " 'targets:' must be a non-empty list");
		}
		List<Map<String, Object>> out = new ArrayList<>();
		Set<String> seen = new LinkedHashSet<>();
		for (Object item : (List<Object>) raw) {
			if (!(item instanceof Map)) {
				throw new IllegalArgumentException(context + " targets[] entries must be mappings");
			}
			Map<String, Object> t = (Map<String, Object>) item;
			String name = requireString(t, "occupant", context + " targets[]");
			String tc = context + " target '" + name + "'";
			int offset = requireAddr(t, "offset", tc);
			if (!seen.add(name)) {
				throw new IllegalArgumentException(
					context + " names target '" + name + "' more than once");
			}
			List<Integer> sizes = new ArrayList<>();
			Map<String, Object> region = findRegion(regions, name);
			if (region != null) {
				if (!"rom".equals(region.get("kind"))) {
					throw new IllegalArgumentException(
						tc + " is a region whose kind is not 'rom'");
				}
				Object regionImage = region.get("image");
				if (regionImage != null && !slotName.equals(regionImage.toString())) {
					throw new IllegalArgumentException("memory region '" + name +
						"' must declare image: " + slotName + " to match " + context);
				}
				sizes.add(((Number) region.get("end")).intValue() -
					((Number) region.get("start")).intValue() + 1);
			}
			else {
				for (Map<String, Object> w : windows) {
					Object occupants = w.get("occupants");
					if (!(occupants instanceof List)) {
						continue;
					}
					for (Object o : (List<Object>) occupants) {
						Map<String, Object> occ = (Map<String, Object>) o;
						if (!name.equals(occ.get("name"))) {
							continue;
						}
						Object occImage = occ.get("image");
						if (occImage != null && !slotName.equals(occImage.toString())) {
							throw new IllegalArgumentException("window occupant '" + name +
								"' must declare image: " + slotName + " to match " + context);
						}
						sizes.add(((Number) w.get("end")).intValue() -
							((Number) w.get("start")).intValue() + 1);
					}
				}
				if (sizes.isEmpty()) {
					throw new IllegalArgumentException(tc +
						" is neither a memory region nor a window occupant");
				}
			}
			if (offset < 0) {
				throw new IllegalArgumentException(tc + " has negative offset " + offset);
			}
			for (int targetSize : sizes) {
				if ((long) offset + targetSize > slotSize) {
					throw new IllegalArgumentException(tc + " (" + targetSize + " bytes at offset " +
						offset + ") extends past the end of the " + slotSize + "-byte slot");
				}
			}
			Map<String, Object> o = new LinkedHashMap<>();
			o.put("occupant", name);
			o.put("offset", offset);
			out.add(o);
		}
		return out;
	}

	private static Map<String, Object> findRegion(List<Map<String, Object>> regions, String name) {
		for (Map<String, Object> region : regions) {
			if (name.equals(region.get("name"))) {
				return region;
			}
		}
		return null;
	}

	// ---- autostart (grm-w0j7) ----

	/**
	 * Optional {@code autostart:} section: where a loaded PRG's own bytes can name the next
	 * code the machine will run (see CbmAutostart). {@code vectors} are RAM vectors with the
	 * word the OS leaves there ({@code default}); {@code stack} is the page whose return
	 * addresses a PRG may overwrite; {@code hardware} are the 6502 hardware vectors. Each
	 * part is optional, so a machine gets exactly the detection it declares.
	 */
	@SuppressWarnings("unchecked")
	private static Map<String, Object> buildAutostart(Map<String, Object> descriptor) {
		Object raw = descriptor.get("autostart");
		if (raw == null) {
			return null;
		}
		if (!(raw instanceof Map)) {
			throw new IllegalArgumentException("descriptor 'autostart:' must be a mapping");
		}
		Map<String, Object> in = (Map<String, Object>) raw;
		Map<String, Object> out = new LinkedHashMap<>();
		for (String listKey : new String[] {"vectors", "hardware"}) {
			Object list = in.get(listKey);
			if (list == null) {
				continue;
			}
			if (!(list instanceof List)) {
				throw new IllegalArgumentException("autostart." + listKey + " must be a list");
			}
			List<Map<String, Object>> rows = new ArrayList<>();
			Set<String> names = new LinkedHashSet<>();
			Set<Integer> addrs = new LinkedHashSet<>();
			String context = "autostart." + listKey + "[]";
			for (Object item : (List<Object>) list) {
				if (!(item instanceof Map)) {
					throw new IllegalArgumentException(context + " entries must be mappings");
				}
				Map<String, Object> row = (Map<String, Object>) item;
				Map<String, Object> o = new LinkedHashMap<>();
				String name = requireString(row, "name", context);
				int addr = requireAddr(row, "addr", context);
				if (addr < 0 || addr > 0xFFFE) {
					throw new IllegalArgumentException(context + " '" + name + "' addr 0x" +
						Integer.toHexString(addr) + " is not a 16-bit word address");
				}
				if (!names.add(name) || !addrs.add(addr)) {
					throw new IllegalArgumentException(context + " '" + name +
						"' duplicates another entry's name or addr");
				}
				o.put("name", name);
				o.put("addr", addr);
				if (listKey.equals("vectors")) {
					int dflt = requireAddr(row, "default", context);
					if (dflt < 0 || dflt > 0xFFFF) {
						throw new IllegalArgumentException(context + " '" + name +
							"' default is not a 16-bit word");
					}
					o.put("default", dflt);
				}
				rows.add(o);
			}
			out.put(listKey, rows);
		}
		Object stack = in.get("stack");
		if (stack != null) {
			if (!(stack instanceof Map)) {
				throw new IllegalArgumentException("autostart.stack must be a mapping");
			}
			Map<String, Object> st = (Map<String, Object>) stack;
			int start = requireAddr(st, "start", "autostart.stack");
			int end = requireAddr(st, "end", "autostart.stack");
			if (start < 0 || end <= start || end > 0xFFFF) {
				throw new IllegalArgumentException("autostart.stack range 0x" +
					Integer.toHexString(start) + "-0x" + Integer.toHexString(end) + " is invalid");
			}
			Map<String, Object> o = new LinkedHashMap<>();
			o.put("start", start);
			o.put("end", end);
			out.put("stack", o);
		}
		return out;
	}

	// ---- kernal_load (grm-t3n.5) ----

	private static int requireByte(Map<String, Object> map, String key, String context) {
		int v = requireAddr(map, key, context);
		if (v < 0 || v > 0xFF) {
			throw new IllegalArgumentException(context + " '" + key + "' 0x" +
				Integer.toHexString(v) + " is not a zero-page address/byte");
		}
		return v;
	}

	/**
	 * Optional {@code kernal_load:} section: the zero-page cells the stock KERNAL serial LOAD
	 * store loop reads, so a loader can simulate it (see CbmKernalLoad). {@code pointer} is the
	 * low byte of the store pointer (high byte follows), {@code verify} the verify-flag cell,
	 * {@code port} the CPU-port DDR and data cells, {@code io} the window whose writes the loop
	 * loses while the port maps I/O there, {@code initial} the cells' starting values. A machine
	 * that omits the section keeps contiguous placement.
	 */
	@SuppressWarnings("unchecked")
	private static Map<String, Object> buildKernalLoad(Map<String, Object> descriptor) {
		Object raw = descriptor.get("kernal_load");
		if (raw == null) {
			return null;
		}
		if (!(raw instanceof Map)) {
			throw new IllegalArgumentException("descriptor 'kernal_load:' must be a mapping");
		}
		Map<String, Object> in = (Map<String, Object>) raw;
		Map<String, Object> out = new LinkedHashMap<>();
		int pointer = requireAddr(in, "pointer", "kernal_load");
		if (pointer < 0 || pointer > 0xFE) {
			throw new IllegalArgumentException("kernal_load.pointer 0x" +
				Integer.toHexString(pointer) + " must be a zero-page address <= 0xFE");
		}
		out.put("pointer", pointer);
		if (in.get("verify") != null) {
			out.put("verify", requireByte(in, "verify", "kernal_load"));
		}
		Object port = in.get("port");
		if (port != null) {
			if (!(port instanceof Map)) {
				throw new IllegalArgumentException("kernal_load.port must be a mapping");
			}
			Map<String, Object> pm = (Map<String, Object>) port;
			Map<String, Object> o = new LinkedHashMap<>();
			o.put("ddr", requireByte(pm, "ddr", "kernal_load.port"));
			o.put("data", requireByte(pm, "data", "kernal_load.port"));
			out.put("port", o);
		}
		Object io = in.get("io");
		if (io != null) {
			if (!(io instanceof Map)) {
				throw new IllegalArgumentException("kernal_load.io must be a mapping");
			}
			if (port == null) {
				throw new IllegalArgumentException("kernal_load.io needs kernal_load.port");
			}
			Map<String, Object> im = (Map<String, Object>) io;
			Map<String, Object> o = new LinkedHashMap<>();
			int start = requireAddr(im, "start", "kernal_load.io");
			int end = requireAddr(im, "end", "kernal_load.io");
			if (start < 0 || end < start || end > 0xFFFF) {
				throw new IllegalArgumentException("kernal_load.io range is invalid");
			}
			o.put("start", start);
			o.put("end", end);
			o.put("mask", requireByte(im, "mask", "kernal_load.io"));
			o.put("any", requireByte(im, "any", "kernal_load.io"));
			o.put("drop_before_port_write",
				Boolean.TRUE.equals(im.get("drop_before_port_write")));
			out.put("io", o);
		}
		Object initial = in.get("initial");
		if (initial != null) {
			if (!(initial instanceof List)) {
				throw new IllegalArgumentException("kernal_load.initial must be a list");
			}
			List<Map<String, Object>> rows = new ArrayList<>();
			Set<Integer> seen = new LinkedHashSet<>();
			for (Object item : (List<Object>) initial) {
				if (!(item instanceof Map)) {
					throw new IllegalArgumentException("kernal_load.initial[] entries must be mappings");
				}
				Map<String, Object> row = (Map<String, Object>) item;
				Map<String, Object> o = new LinkedHashMap<>();
				int addr = requireByte(row, "addr", "kernal_load.initial[]");
				if (!seen.add(addr)) {
					throw new IllegalArgumentException("kernal_load.initial[] repeats addr 0x" +
						Integer.toHexString(addr));
				}
				o.put("addr", addr);
				o.put("value", requireByte(row, "value", "kernal_load.initial[]"));
				rows.add(o);
			}
			out.put("initial", rows);
		}
		return out;
	}

	// ---- formats ----

	/**
	 * Formats are loader policy data, not compiler behavior. Preserve the documented tree
	 * while normalizing YAML numeric scalars and mapping keys exactly as strategy params are.
	 */
	@SuppressWarnings("unchecked")
	private static Map<String, Object> buildFormats(Map<String, Object> descriptor) {
		Object formats = descriptor.get("formats");
		if (formats == null) {
			return null;
		}
		if (!(formats instanceof Map)) {
			throw new IllegalArgumentException("descriptor 'formats:' must be a mapping");
		}
		return (Map<String, Object>) normalizeValues(formats);
	}

	// ---- symbols ----

	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> buildSymbols(Map<String, Object> descriptor,
			File descriptorDir) throws IOException {
		List<Map<String, Object>> symbols = (List<Map<String, Object>>) descriptor.get("symbols");
		List<Map<String, Object>> out = new ArrayList<>();
		if (symbols == null) {
			return out;
		}
		for (Map<String, Object> set : symbols) {
			Map<String, Object> s = new LinkedHashMap<>();
			String setName = requireString(set, "set", "symbols[]");
			s.put("set", setName);
			s.put("default", parseDefault(set));
			copyIfPresent(set, s, "region");
			// The memory the set's owner (an operating system) occupies when it is resident; a
			// loader may skip the set when the program's own bytes cover it (grm-1.10.41).
			@SuppressWarnings("unchecked")
			Map<String, Object> resident = (Map<String, Object>) set.get("resident");
			if (resident != null) {
				String ctx = "symbols set '" + setName + "' resident";
				int start = requireAddr(resident, "start", ctx);
				int end = requireAddr(resident, "end", ctx);
				if (end < start) {
					throw new IllegalArgumentException(ctx + ": end below start");
				}
				Map<String, Object> r = new LinkedHashMap<>();
				r.put("start", start);
				r.put("end", end);
				s.put("resident", r);
			}

			// Entries come from an inline: list (hand-curated seed) and/or a source: file
			// (bulk symbols generated from mist64/c64ref -- see machines/generated). Inline
			// entries take precedence: an address present inline is not overwritten by the
			// generated source, so the seed acts as authoritative overrides.
			List<Map<String, Object>> entriesOut = new ArrayList<>();
			Set<Integer> seenAddrs = new LinkedHashSet<>();

			List<Map<String, Object>> inline = (List<Map<String, Object>>) set.get("inline");
			if (inline != null) {
				for (Map<String, Object> entry : inline) {
					Map<String, Object> e = symbolEntry(entry, seenAddrs);
					if (e != null) {
						entriesOut.add(e);
					}
				}
			}

			String source = (String) set.get("source");
			if (source != null) {
				File sourceFile = new File(descriptorDir, source);
				if (sourceFile.isFile()) {
					Map<String, Object> sourceDoc = YamlSupport.load(sourceFile);
					List<Map<String, Object>> srcEntries =
						(List<Map<String, Object>>) sourceDoc.get("entries");
					if (srcEntries == null) {
						throw new IllegalArgumentException("symbol set '" + setName +
							"' source file has no top-level 'entries:' list: " + sourceFile);
					}
					for (Map<String, Object> entry : srcEntries) {
						Map<String, Object> e = symbolEntry(entry, seenAddrs);
						if (e != null) {
							entriesOut.add(e);
						}
					}
				}
				else {
					// Referenced but not yet generated -- keep the build working (inline entries
					// still apply) and surface the gap loudly rather than silently producing none.
					System.err.println("WARNING: symbol set '" + setName +
						"' references source file that does not exist (using inline entries only): " +
						sourceFile);
				}
			}

			s.put("entries", entriesOut);
			out.add(s);
		}
		return out;
	}

	/** Normalize one symbol entry ({@code addr}/{@code name}/{@code kind}/{@code comment}),
	 *  or {@code null} if its address was already emitted for this set (dedup; the first
	 *  occurrence -- inline before source -- wins). */
	private static Map<String, Object> symbolEntry(Map<String, Object> entry,
			Set<Integer> seenAddrs) {
		int addr = requireAddr(entry, "addr", "symbols entry");
		if (!seenAddrs.add(addr)) {
			return null;
		}
		Map<String, Object> e = new LinkedHashMap<>();
		e.put("addr", addr);
		e.put("name", requireString(entry, "name", "symbols entry"));
		e.put("kind", requireString(entry, "kind", "symbols entry"));
		copyIfPresent(entry, e, "comment");
		return e;
	}

	static boolean parseDefault(Map<String, Object> set) {
		Object def = set.get("default");
		if (def == null) {
			throw new IllegalArgumentException(
				"symbols set '" + set.get("set") + "' is missing 'default:'");
		}
		if (def instanceof Boolean) {
			return (Boolean) def;
		}
		String s = def.toString().trim().toLowerCase(Locale.ROOT);
		if ("on".equals(s) || "true".equals(s)) {
			return true;
		}
		if ("off".equals(s) || "false".equals(s)) {
			return false;
		}
		throw new IllegalArgumentException(
			"symbols set '" + set.get("set") + "' has unrecognized default: " + def);
	}

	// ---- inline_calls (bead grm-1.10.9) ----

	/**
	 * The inline-argument argument types and their byte sizes, as
	 * {@code InlineCallArgsAnalyzer}'s type table has them. {@code pointer32} is a 24-bit address
	 * in four bytes (Apple IIgs {@code JSL $E100A8}, grm-1.10.48).
	 */
	static final Map<String, Integer> INLINE_ARG_TYPES;
	static {
		Map<String, Integer> t = new LinkedHashMap<>();
		t.put("byte", 1);
		t.put("word", 2);
		t.put("pointer", 2);
		t.put("pointer32", 4);
		INLINE_ARG_TYPES = Collections.unmodifiableMap(t);
	}

	/** Types whose value an {@code enum:} may name (a pointer is an address, not a value). */
	private static final Set<String> INLINE_ENUM_ARG_TYPES = Set.of("byte", "word");

	/**
	 * Compiles the top-level {@code inline_calls:} list: calls whose target is {@code addr} are
	 * followed by inline argument bytes (ProDOS MLI: {@code JSR $BF00 / .byte command / .word
	 * params}). Each entry becomes {@code {addr, name, size, args:[{name, type, size, enum?,
	 * names?}]}}; an {@code enum:} is resolved here against {@code types:} into {@code names}
	 * (value to member name) so the analyzer needs no type archive.
	 */
	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> buildInlineCalls(Map<String, Object> descriptor,
			File descriptorDir) {
		Object raw = descriptor.get("inline_calls");
		List<Map<String, Object>> out = new ArrayList<>();
		if (raw == null) {
			return out;
		}
		if (!(raw instanceof List)) {
			throw new IllegalArgumentException("descriptor 'inline_calls:' must be a list");
		}
		Set<Integer> seen = new LinkedHashSet<>();
		for (Object o : (List<Object>) raw) {
			if (!(o instanceof Map)) {
				throw new IllegalArgumentException("inline_calls[] entry must be a mapping");
			}
			Map<String, Object> entry = (Map<String, Object>) o;
			int addr = requireAddr(entry, "addr", "inline_calls[]");
			if (addr < 0 || addr > 0xFFFFFF) {
				throw new IllegalArgumentException(
					"inline_calls[] addr out of range: " + entry.get("addr"));
			}
			if (!seen.add(addr)) {
				throw new IllegalArgumentException(
					"inline_calls[] duplicate addr 0x" + Integer.toHexString(addr));
			}
			String name = requireString(entry, "name", "inline_calls[] 0x" +
				Integer.toHexString(addr));
			String ctx = "inline_calls[] '" + name + "'";
			Object argsRaw = entry.get("args");
			if (!(argsRaw instanceof List) || ((List<Object>) argsRaw).isEmpty()) {
				throw new IllegalArgumentException(ctx + " needs a non-empty 'args:' list");
			}
			List<Map<String, Object>> args = new ArrayList<>();
			int size = 0;
			Map<String, Object> commandNames = null; // the first enum arg's value-to-name table
			for (Object ao : (List<Object>) argsRaw) {
				if (!(ao instanceof Map)) {
					throw new IllegalArgumentException(ctx + " args[] entry must be a mapping");
				}
				Map<String, Object> arg = (Map<String, Object>) ao;
				String argName = requireString(arg, "name", ctx + " args[]");
				String type = requireString(arg, "type", ctx + " arg '" + argName + "'");
				Integer argSize = INLINE_ARG_TYPES.get(type);
				if (argSize == null) {
					throw new IllegalArgumentException(ctx + " arg '" + argName +
						"' has unknown type '" + type + "' (expected one of " +
						INLINE_ARG_TYPES.keySet() + ")");
				}
				Map<String, Object> a = new LinkedHashMap<>();
				a.put("name", argName);
				a.put("type", type);
				a.put("size", argSize);
				if (arg.get("enum") != null) {
					String enumName = arg.get("enum").toString();
					if (!INLINE_ENUM_ARG_TYPES.contains(type)) {
						throw new IllegalArgumentException(ctx + " arg '" + argName +
							"': 'enum:' needs type byte or word, not '" + type + "'");
					}
					a.put("enum", enumName);
					a.put("names", inlineEnumNames(descriptor, descriptorDir, enumName, argSize,
						ctx + " arg '" + argName + "'"));
					if (commandNames == null) {
						commandNames = (Map<String, Object>) a.get("names");
					}
				}
				if (arg.get("target_types") != null) {
					a.put("target_types", inlineTargetTypes(descriptor, arg.get("target_types"),
						type, commandNames, ctx + " arg '" + argName + "'"));
				}
				args.add(a);
				size += argSize;
			}
			Map<String, Object> e = new LinkedHashMap<>();
			e.put("addr", addr);
			e.put("name", name);
			e.put("size", size);
			e.put("args", args);
			if (entry.containsKey("pops")) {
				e.put("pops", requirePops(entry, descriptor, ctx));
			}
			out.add(e);
		}
		return out;
	}

	/**
	 * Compiles the top-level {@code register_calls:} list (bead grm-1.10.48): calls to {@code addr}
	 * whose number is loaded just before, in {@code X} or on the {@code stack}. Each entry becomes
	 * {@code {addr, name, argument, enum, names}}, the 2-byte {@code enum:} resolved as for
	 * {@code inline_calls:}.
	 */
	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> buildRegisterCalls(Map<String, Object> descriptor,
			File descriptorDir) {
		Object raw = descriptor.get("register_calls");
		List<Map<String, Object>> out = new ArrayList<>();
		if (raw == null) {
			return out;
		}
		if (!(raw instanceof List)) {
			throw new IllegalArgumentException("descriptor 'register_calls:' must be a list");
		}
		Set<Integer> seen = new LinkedHashSet<>();
		for (Object o : (List<Object>) raw) {
			if (!(o instanceof Map)) {
				throw new IllegalArgumentException("register_calls[] entry must be a mapping");
			}
			Map<String, Object> entry = (Map<String, Object>) o;
			int addr = requireAddr(entry, "addr", "register_calls[]");
			if (addr < 0 || addr > 0xFFFFFF) {
				throw new IllegalArgumentException(
					"register_calls[] addr out of range: " + entry.get("addr"));
			}
			if (!seen.add(addr)) {
				throw new IllegalArgumentException(
					"register_calls[] duplicate addr 0x" + Integer.toHexString(addr));
			}
			String name = requireString(entry, "name",
				"register_calls[] 0x" + Integer.toHexString(addr));
			String ctx = "register_calls[] '" + name + "'";
			String argument = requireString(entry, "argument", ctx);
			if (!argument.equals("x") && !argument.equals("stack")) {
				throw new IllegalArgumentException(
					ctx + ": 'argument:' must be x or stack, not '" + argument + "'");
			}
			String enumName = requireString(entry, "enum", ctx);
			Map<String, Object> e = new LinkedHashMap<>();
			e.put("addr", addr);
			e.put("name", name);
			e.put("argument", argument);
			e.put("enum", enumName);
			Map<String, Object> names = inlineEnumNames(descriptor, descriptorDir, enumName, 2, ctx);
			e.put("names", names);
			Map<String, Object> pops = new LinkedHashMap<>();
			Map<String, Object> results = new LinkedHashMap<>();
			Map<String, Object> resultTypes = new LinkedHashMap<>();
			Map<String, Object> args = new LinkedHashMap<>();
			if (entry.containsKey("pops") || entry.containsKey("stack_args")) {
				int n = requirePops(entry, descriptor, ctx);
				names.keySet().forEach(k -> pops.put(k, n));
				if (entry.containsKey("stack_args")) {
					List<Map<String, Object>> list = callArguments(entry, descriptor, ctx);
					names.keySet().forEach(k -> args.put(k, list));
				}
			}
			else {
				for (Map<String, Object> v : enumValues(descriptor, descriptorDir, enumName, ctx)) {
					if (v.containsKey("pops") || v.containsKey("stack_args")) {
						String value = Integer.toString(requireAddr(v, "value", ctx));
						pops.putIfAbsent(value, requirePops(v, descriptor, ctx));
						if (v.containsKey("stack_args")) {
							args.putIfAbsent(value, callArguments(v, descriptor, ctx));
						}
						if (v.containsKey("results")) {
							results.putIfAbsent(value, requireResults(v, ctx));
							if (v.containsKey("result_type")) {
								resultTypes.putIfAbsent(value,
									callType(v.get("result_type"), descriptor, ctx));
							}
						}
					}
				}
			}
			if (!pops.isEmpty()) {
				e.put("pops", pops);
			}
			if (!args.isEmpty()) {
				e.put("stack_args", args);
			}
			if (!results.isEmpty()) {
				e.put("results", results);
			}
			if (!resultTypes.isEmpty()) {
				e.put("result_types", resultTypes);
			}
			if (entry.containsKey("no_return")) {
				e.put("no_return", numbersOf(entry.get("no_return"), names, ctx));
			}
			out.add(e);
		}
		return out;
	}

	/** The numbers of the calls that {@code no_return:} lists by their names in the enum. */
	private static List<Integer> numbersOf(Object raw, Map<String, Object> names, String ctx) {
		if (!(raw instanceof List<?> list) || list.isEmpty()) {
			throw new IllegalArgumentException(ctx + ": 'no_return:' must be a non-empty list");
		}
		List<Integer> out = new ArrayList<>();
		for (Object name : list) {
			int before = out.size();
			names.forEach((number, n) -> {
				if (n.equals(String.valueOf(name))) {
					out.add(Integer.valueOf(number));
				}
			});
			if (out.size() == before) {
				throw new IllegalArgumentException(
					ctx + ": 'no_return:' name '" + name + "' is not in the enum");
			}
		}
		return out;
	}

	/**
	 * The {@code pops:} of a call or enum value, or the sum of its {@code stack_args:}: the argument bytes
	 * the call takes off the stack.
	 */
	private static int requirePops(Map<String, Object> map, Map<String, Object> descriptor,
			String ctx) {
		int n = 0;
		if (map.containsKey("stack_args")) {
			if (map.containsKey("pops")) {
				throw new IllegalArgumentException(ctx + ": give 'pops:' or 'stack_args:', not both");
			}
			for (Map<String, Object> a : callArguments(map, descriptor, ctx)) {
				n += (Integer) a.get("size");
			}
		}
		else {
			n = requireAddr(map, "pops", ctx);
		}
		if (n < 0 || n > 0xFF) {
			throw new IllegalArgumentException(ctx + ": 'pops:' out of range: " + n);
		}
		return n;
	}

	/**
	 * The {@code stack_args:} of a call or enum value, in the order pushed: a map from name to size in bytes
	 * (1 to 8), or {@code pointer} or {@code handle} (4 bytes each), or a type (grm-1.10.52):
	 * {@code Name *}, with up to three stars (4 bytes), or {@code Name/size} for a value.
	 */
	private static List<Map<String, Object>> callArguments(Map<String, Object> map,
			Map<String, Object> descriptor, String ctx) {
		if (!(map.get("stack_args") instanceof Map<?, ?> args) || args.isEmpty()) {
			throw new IllegalArgumentException(ctx + ": 'stack_args:' must map names to sizes");
		}
		List<Map<String, Object>> out = new ArrayList<>();
		for (Map.Entry<?, ?> a : args.entrySet()) {
			Map<String, Object> e = new LinkedHashMap<>();
			e.put("name", String.valueOf(a.getKey()));
			Matcher m = CALL_VALUE_TYPE.matcher(String.valueOf(a.getValue()));
			if (m.matches()) {
				e.put("size", Integer.valueOf(m.group(2)));
				e.put("type", callType(m.group(1), descriptor, ctx));
				out.add(e);
				continue;
			}
			if (String.valueOf(a.getValue()).endsWith("*")) {
				e.put("size", 4);
				e.put("type", callType(a.getValue(), descriptor, ctx));
				out.add(e);
				continue;
			}
			boolean typed = "pointer".equals(a.getValue()) || "handle".equals(a.getValue());
			if (!typed && !(a.getValue() instanceof Integer n && n >= 1 && n <= 8)) {
				throw new IllegalArgumentException(ctx + ": argument '" + a.getKey() +
					"' must be 1 to 8 bytes, pointer, handle or a type: " + a.getValue());
			}
			e.put("size", typed ? Integer.valueOf(4) : a.getValue());
			if (typed) {
				e.put("kind", a.getValue());
			}
			out.add(e);
		}
		return out;
	}

	private static final Pattern CALL_VALUE_TYPE = Pattern.compile("(\\w+)/([1-8])");
	private static final Pattern CALL_TYPE = Pattern.compile("(\\w+)\\s*(\\*{0,3})");
	/** Ghidra's own types a call may name. */
	private static final Set<String> CALL_BUILTINS =
		Set.of("undefined", "byte", "char", "word", "dword", "PascalString255");

	/** {@code value} as {@code Name} and up to three {@code *}, the name one of {@code types:}. */
	private static String callType(Object value, Map<String, Object> descriptor, String ctx) {
		Matcher m = CALL_TYPE.matcher(String.valueOf(value));
		if (!m.matches()) {
			throw new IllegalArgumentException(ctx + ": cannot read type '" + value + "'");
		}
		String name = m.group(1);
		boolean known = CALL_BUILTINS.contains(name);
		if (!known && descriptor.get("types") instanceof List<?> types) {
			known = types.stream().anyMatch(t -> t instanceof Map<?, ?> d && name.equals(d.get("name")));
		}
		if (!known) {
			throw new IllegalArgumentException(ctx + ": '" + name + "' names no entry of types:");
		}
		return m.group(2).isEmpty() ? name : name + " " + m.group(2);
	}

	/** The {@code results:} of an enum value: the bytes of the result the call leaves on the stack. */
	private static int requireResults(Map<String, Object> map, String ctx) {
		int n = requireAddr(map, "results", ctx);
		if (n < 2 || n > 10 || n % 2 != 0) {
			throw new IllegalArgumentException(ctx + ": 'results:' must be 2, 4, 6, 8 or 10: " + n);
		}
		return n;
	}

	/**
	 * Compiles a pointer argument's {@code target_types:} (bead grm-1.10.31): a map from a member
	 * name of the call's first enum argument to the {@code kind: struct} {@code types:} entry laid
	 * over the block the pointer addresses. Returned keyed by the member's value, like
	 * {@code names}, so the analyzer needs no enum.
	 */
	@SuppressWarnings("unchecked")
	private static Map<String, Object> inlineTargetTypes(Map<String, Object> descriptor,
			Object raw, String argType, Map<String, Object> commandNames, String ctx) {
		if (!argType.startsWith("pointer")) {
			throw new IllegalArgumentException(ctx + ": 'target_types:' needs type pointer");
		}
		if (commandNames == null) {
			throw new IllegalArgumentException(
				ctx + ": 'target_types:' needs an earlier enum-typed argument to select by");
		}
		if (!(raw instanceof Map)) {
			throw new IllegalArgumentException(ctx + ": 'target_types:' must be a mapping");
		}
		Set<String> structs = new LinkedHashSet<>();
		List<Map<String, Object>> types = (List<Map<String, Object>>) descriptor.get("types");
		if (types != null) {
			for (Map<String, Object> t : types) {
				if ("struct".equals(t.get("kind"))) {
					structs.add(String.valueOf(t.get("name")));
				}
			}
		}
		Map<String, Object> out = new LinkedHashMap<>();
		for (Map.Entry<Object, Object> e : ((Map<Object, Object>) raw).entrySet()) {
			String member = String.valueOf(e.getKey());
			String value = null;
			for (Map.Entry<String, Object> n : commandNames.entrySet()) {
				if (member.equals(n.getValue())) {
					value = n.getKey();
					break;
				}
			}
			if (value == null) {
				throw new IllegalArgumentException(ctx + ": target_types key '" + member +
					"' is not a member of the call's enum");
			}
			String struct = String.valueOf(e.getValue());
			if (!structs.contains(struct)) {
				throw new IllegalArgumentException(ctx + ": target_types '" + member + "' names '" +
					struct + "', which is not a kind: struct entry of types:");
			}
			out.put(value, struct);
		}
		return out;
	}

	/**
	 * The value entries of an enum built from {@code source:} + {@code lists:} (bead grm-1.10.39):
	 * the named lists of the source file's top-level {@code lists:} map, concatenated in order, as
	 * {@code GdtBuilder} resolves them. The path is relative to the descriptor's directory.
	 */
	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> enumSourceValues(Map<String, Object> type,
			File descriptorDir, String enumName, String ctx) {
		File sourceFile = new File(descriptorDir, String.valueOf(type.get("source")));
		if (!sourceFile.isFile()) {
			throw new IllegalArgumentException(ctx + ": enum '" + enumName +
				"' references source file that does not exist: " + sourceFile);
		}
		Map<String, Object> doc;
		try {
			doc = YamlSupport.load(sourceFile);
		}
		catch (IOException e) {
			throw new IllegalArgumentException(ctx + ": cannot read " + sourceFile, e);
		}
		Object lists = doc.get("lists");
		if (!(lists instanceof Map)) {
			throw new IllegalArgumentException(ctx + ": source file has no top-level 'lists:' map: " +
				sourceFile);
		}
		Object names = type.get("lists");
		if (!(names instanceof List) || ((List<Object>) names).isEmpty()) {
			throw new IllegalArgumentException(
				ctx + ": enum '" + enumName + "' has source: but no lists: [...]");
		}
		List<Map<String, Object>> combined = new ArrayList<>();
		for (Object n : (List<Object>) names) {
			Object list = ((Map<Object, Object>) lists).get(n);
			if (!(list instanceof List)) {
				throw new IllegalArgumentException(ctx + ": enum '" + enumName +
					"' references unknown list '" + n + "' in " + sourceFile);
			}
			combined.addAll((List<Map<String, Object>>) list);
		}
		return combined;
	}

	/** Value-to-name table of the {@code kind: enum} entry named {@code enumName}. */
	private static Map<String, Object> inlineEnumNames(Map<String, Object> descriptor,
			File descriptorDir, String enumName, int argSize, String ctx) {
		Map<String, Object> names = new LinkedHashMap<>();
		long limit = 1L << (8 * argSize);
		for (Map<String, Object> v : enumValues(descriptor, descriptorDir, enumName, ctx)) {
			int value = requireAddr(v, "value", "enum '" + enumName + "' value");
			if (value < 0 || value >= limit) {
				throw new IllegalArgumentException(ctx + ": enum '" + enumName +
					"' value " + value + " does not fit " + argSize + " byte(s)");
			}
			names.putIfAbsent(Integer.toString(value),
				requireString(v, "name", "enum '" + enumName + "' value"));
		}
		return names;
	}

	/** The values of the {@code kind: enum} entry: inline {@code values:} or {@code source:} + {@code lists:}. */
	@SuppressWarnings("unchecked")
	private static List<Map<String, Object>> enumValues(Map<String, Object> descriptor,
			File descriptorDir, String enumName, String ctx) {
		List<Map<String, Object>> types = (List<Map<String, Object>>) descriptor.get("types");
		if (types != null) {
			for (Map<String, Object> t : types) {
				if (!enumName.equals(t.get("name"))) {
					continue;
				}
				if (!"enum".equals(t.get("kind"))) {
					throw new IllegalArgumentException(
						ctx + ": enum '" + enumName + "' names a types: entry that is not kind: enum");
				}
				Object values = t.get("values");
				if (values == null && t.get("source") != null) {
					values = enumSourceValues(t, descriptorDir, enumName, ctx);
				}
				if (!(values instanceof List)) {
					throw new IllegalArgumentException(ctx + ": enum '" + enumName +
						"' must list 'values:' (or 'source:' + 'lists:') to be named in a call comment");
				}
				return (List<Map<String, Object>>) values;
			}
		}
		throw new IllegalArgumentException(
			ctx + ": enum '" + enumName + "' names no entry of types:");
	}

	// ---- helpers ----

	private static void copyIfPresent(Map<String, Object> src, Map<String, Object> dst, String key) {
		if (src.containsKey(key) && src.get(key) != null) {
			dst.put(key, src.get(key));
		}
	}

	/** Like copyIfPresent, but converts YAML hex/numeric values to plain ints. */
	private static void copyAddrIfPresent(Map<String, Object> src, Map<String, Object> dst,
			String key) {
		if (src.containsKey(key) && src.get(key) != null) {
			dst.put(key, toInt(src.get(key)));
		}
	}

	// Package-private (not private): GameCompiler, MapCompiler's sibling for the per-game
	// descriptor tier (docs/per-game-descriptors-design.md; bead grm-hb6.12), reuses this
	// handful of small parsing helpers rather than duplicating them -- a game descriptor's
	// schema is small enough, and different enough from a board's (no 'system:', no windows,
	// no banking.mechanisms), that it is its own compiler class, not a mode of this one.
	static String requireString(Map<String, Object> map, String key, String context) {
		Object v = map.get(key);
		if (v == null) {
			throw new IllegalArgumentException(context + " is missing required '" + key + ":'");
		}
		return v.toString();
	}

	static int requireAddr(Map<String, Object> map, String key, String context) {
		Object v = map.get(key);
		if (v == null) {
			throw new IllegalArgumentException(context + " is missing required '" + key + ":'");
		}
		return toInt(v);
	}

	/** snakeyaml parses "0xA000"-style scalars as Integer/Long already; this just normalizes. */
	static int toInt(Object o) {
		if (o instanceof Number) {
			return ((Number) o).intValue();
		}
		String s = o.toString().trim();
		if (s.toLowerCase(Locale.ROOT).startsWith("0x")) {
			return Integer.parseInt(s.substring(2), 16);
		}
		return Integer.parseInt(s);
	}
}
