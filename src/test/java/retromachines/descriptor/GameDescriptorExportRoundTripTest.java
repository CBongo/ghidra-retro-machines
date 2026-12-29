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
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import gdtbuilder.GameCompiler;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.task.TaskMonitor;

import retromachines.support.AbstractBundledLanguageTest;
import retromachines.support.AnalyzerCommentRecord;
import retromachines.banking.BankCommentProvenance;
import retromachines.banking.BankingHintKind;
import retromachines.banking.LiveBankSets;
import retromachines.banking.ShadowCommits;
import retromachines.dispatch.SwitchSiteHints;
/**
 * The bead-required round trip for {@link GameDescriptorExporter} (grm-hb6.5, design section
 * 7): annotate a program, export, validate the output through BOTH {@link GameCompiler}
 * dispositions (overlay and curated build) and the registry's own parse, re-consume it into a
 * fresh program, and assert the same annotations at the same addresses. The source type
 * returns as {@code IMPORTED}, never {@code USER_DEFINED} -- design section 3c.3's rule for
 * descriptor-applied annotations.
 */
public class GameDescriptorExportRoundTripTest extends AbstractBundledLanguageTest {

	private static final String PRG =
		"f4130ba655229d9999fa3b2c59984165810c9b9b125c43b1ff899872e7fedff4";
	private static final String FILE =
		"4377a7f5e6eb50bdd2ac6f249bf1a7085500aca8eb41f38545c3a2731c51a579";

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private ProgramBuilder newBuilder() throws Exception {
		ProgramBuilder b = newBuilder("Test", "6502:LE:16:default");
		uninitializedRam(b, "RAM", "0x1000", 0x100);
		uninitializedRamOverlay(b, "PRG_LO_B1", "0x8000", 0x100);
		return b;
	}

	private static GameDescriptorExporter.Request request(Map<String, Integer> initialState) {
		return new GameDescriptorExporter.Request("roundtrip", "Round Trip (U)", "nes_mmc1",
			"exported by a test", PRG, FILE, initialState);
	}

	private static void edit(ProgramDB p, Runnable r) {
		inTx(p, "edit", () -> {
			r.run();
		});
	}

	private static void label(ProgramDB p, Address a, String name, SourceType src) {
		edit(p, () -> {
			try {
				p.getSymbolTable().createLabel(a, name, src);
			}
			catch (Exception e) {
				throw new RuntimeException(e);
			}
		});
	}

	private static void comment(ProgramDB p, Address a, CommentType t, String text) {
		edit(p, () -> p.getListing().setComment(a, t, text));
	}

	private static Symbol primary(ProgramDB p, Address a) {
		return p.getSymbolTable().getPrimarySymbol(a);
	}

	/** Annotates a program the way a person plus the analyzers would have. */
	private ProgramBuilder annotated() throws Exception {
		ProgramBuilder b = newBuilder();
		ProgramDB p = b.getProgram();
		label(p, b.addr("0x1000"), "user_main", SourceType.USER_DEFINED);
		// user text plus an analyzer segment: only the user text may be exported
		comment(p, b.addr("0x1000"), CommentType.EOL, "my note; bank -> 3");
		// the analyzer's record of its own segment (grm-hb6.18): a program analyzed after comment
		// provenance exists has the record maps, and only RECORDED text is stripped
		edit(p, () -> {
			AnalyzerCommentRecord.openAll(p);
			try {
				p.getUsrPropertyManager().createStringPropertyMap(
					BankCommentProvenance.PROPERTY_MAP).add(b.addr("0x1000"), "bank -> 3");
			}
			catch (Exception e) {
				throw new RuntimeException(e);
			}
		});
		label(p, b.addr("0x1010"), "user_data", SourceType.USER_DEFINED);
		label(p, b.addr("0x1020"), "analyzer_guess", SourceType.ANALYSIS);
		edit(p, () -> AnalyzerCommentRecord.set(p, b.addr("0x1020"), CommentType.EOL, "analyzer prose"));
		label(p, b.addr("0x1030"), "imported_name", SourceType.IMPORTED);
		comment(p, b.addr("0x1010"), CommentType.PLATE, "plate has no carrier");
		Address banked = b.getProgram().getMemory().getBlock("PRG_LO_B1").getStart()
				.add(0x10);
		label(p, banked, "banked_routine", SourceType.USER_DEFINED);
		comment(p, banked, CommentType.EOL, "lives in bank 1");
		return b;
	}

	@Test
	public void exportIsValidAsOverlayAndCuratedAndReconsumesIdentically() throws Exception {
		ProgramBuilder src = annotated();
		GameDescriptorExporter.Result result = GameDescriptorExporter.export(src.getProgram(),
			request(Map.of("prg_mode", 0)));
		String yaml = result.yaml();

		assertEquals(3, result.labels());
		assertEquals(3, result.comments());   // 2 on symbols + the plate in comments:
		assertFalse("analyzer-created labels must not be exported", yaml.contains("analyzer_guess"));
		assertFalse("IMPORTED labels must not be exported", yaml.contains("imported_name"));
		assertFalse("analyzer comment segments must be stripped", yaml.contains("bank ->"));
		assertFalse(yaml.contains("include"));
		assertTrue(yaml, yaml.contains("0x1000"));
		assertTrue(result.skipped().toString(), result.skipped().isEmpty());

		File dir = tmp.getRoot();
		File overlay = new File(dir, "roundtrip.yaml");
		Files.writeString(overlay.toPath(), yaml);

		// Disposition 1: the runtime overlay validator.
		GameCompiler.CompileResult overlayResult = GameCompiler.compileOverlay(overlay);
		assertTrue(overlayResult.errors().toString(), overlayResult.ok());

		// Disposition 2: the curated build, byte for byte the same document.
		File gmap = new File(dir, "roundtrip.gmap");
		GameCompiler.main(new String[] { overlay.getPath(), gmap.getPath() });
		JsonObject curated = JsonParser.parseString(Files.readString(gmap.toPath()))
				.getAsJsonObject();
		JsonObject viaOverlay = new Gson().toJsonTree(overlayResult.gameDoc()).getAsJsonObject();
		assertEquals(curated, viaOverlay);

		// The registry's own scan accepts it and keys it on the identity we wrote.
		MessageLog log = new MessageLog();
		List<GameDescriptorRegistry.GameDescriptor> found =
			GameDescriptorRegistry.scanOverlay(List.of(overlay), log);
		assertEquals(log.toString(), 1, found.size());
		assertEquals(PRG, found.get(0).prgSha256());
		assertEquals("nes_mmc1", found.get(0).board());
		assertEquals(0, curated.getAsJsonObject("banking").getAsJsonObject("initial_state")
				.get("prg_mode").getAsInt());

		// Re-consume into a fresh program of the same shape.
		ProgramBuilder fresh = newBuilder();
		ProgramDB p = fresh.getProgram();
		for (int round = 0; round < 2; round++) {   // second round: idempotence
			edit(p, () -> new DescriptorAnnotationAnalyzer().applyGameSymbols(p, curated,
				TaskMonitor.DUMMY, log));
		}

		Symbol main = primary(p, fresh.addr("0x1000"));
		assertEquals("user_main", main.getName());
		assertEquals(SourceType.IMPORTED, main.getSource());
		assertEquals("my note", p.getListing().getComment(CommentType.EOL, fresh.addr("0x1000")));
		assertEquals("user_data", primary(p, fresh.addr("0x1010")).getName());
		assertNull(p.getListing().getComment(CommentType.EOL, fresh.addr("0x1010")));
		assertNull("analyzer guesses must not travel", primary(p, fresh.addr("0x1020")));
		assertNull(primary(p, fresh.addr("0x1030")));
		Address banked = p.getMemory().getBlock("PRG_LO_B1").getStart().add(0x10);
		assertEquals("banked_routine", primary(p, banked).getName());
		assertEquals("lives in bank 1", p.getListing().getComment(CommentType.EOL, banked));
		assertEquals("plate has no carrier", p.getListing().getComment(CommentType.PLATE, fresh.addr("0x1010")));
		assertEquals(1, p.getSymbolTable().getSymbols(banked).length);
		assertNotNull(log);
	}

	/**
	 * grm-hb6.19: the {@code banking.bank_identifying_offsets} hint the loader recorded survives
	 * export -> compile (both dispositions) -> the loader's own re-publication, provenance and
	 * all. An overlay shadows the curated file wholesale, so dropping it would silently withdraw
	 * the membership premise from the next import.
	 */
	@Test
	public void bankIdentifyingOffsetsSurviveTheRoundTrip() throws Exception {
		String provenance = "owner ruling: the live bank at reads of $BFFF is an odd one";
		JsonObject descriptor = JsonParser.parseString("""
				{ "schema": 2, "banking": { "bank_identifying_offsets": [
				  { "address": 49151, "shift": 1, "low": 1, "provenance": "%s" } ] } }
				""".formatted(provenance)).getAsJsonObject();
		String published = DescriptorHints.formatMembershipHints(descriptor, "curated.gmap");
		ProgramBuilder b = newBuilder();
		ProgramDB src = b.getProgram();
		edit(src, () -> src.getOptions(ghidra.program.model.listing.Program.PROGRAM_INFO)
				.setString(DescriptorHints.BANK_IDENTIFYING_HINTS_PROPERTY, published));

		GameDescriptorExporter.Result result =
			GameDescriptorExporter.export(src, request(Map.of("prg_mode", 0)));
		assertTrue(result.yaml(), result.yaml().contains("address: 0xBFFF"));
		assertTrue(result.skipped().toString(), result.skipped().isEmpty());

		File overlay = new File(tmp.getRoot(), "hinted.yaml");
		Files.writeString(overlay.toPath(), result.yaml());
		GameCompiler.CompileResult overlayResult = GameCompiler.compileOverlay(overlay);
		assertTrue(overlayResult.errors().toString(), overlayResult.ok());
		File gmap = new File(tmp.getRoot(), "hinted.gmap");
		GameCompiler.main(new String[] { overlay.getPath(), gmap.getPath() });
		JsonObject curated = JsonParser.parseString(Files.readString(gmap.toPath()))
				.getAsJsonObject();
		assertEquals(curated, new Gson().toJsonTree(overlayResult.gameDoc()).getAsJsonObject());

		// The fresh import publishes exactly what the original one did, initial_state kept too.
		assertEquals(published, DescriptorHints.formatMembershipHints(curated, "curated.gmap"));
		assertEquals(0, curated.getAsJsonObject("banking").getAsJsonObject("initial_state")
				.get("prg_mode").getAsInt());
	}

	/**
	 * grm-hb6.4: the {@code banking.switch_sites} hints the loader recorded survive export ->
	 * compile (both dispositions) -> the loader's own re-publication, block, entry, comment and
	 * provenance included.
	 */
	@Test
	public void switchSitesSurviveTheRoundTrip() throws Exception {
		JsonObject descriptor = JsonParser.parseString("""
				{ "schema": 2, "banking": { "switch_sites": [
				  { "addr": 49994, "block": "PRG_LO_B1", "entry": true,
				    "comment": "latch behind JMP ($0300)", "provenance": "hand, 2026-10-18" },
				  { "addr": 59348, "provenance": "scan" } ] } }
				""").getAsJsonObject();
		String published = DescriptorHints.formatSwitchSites(descriptor, "curated.gmap");
		ProgramBuilder b = newBuilder();
		ProgramDB src = b.getProgram();
		edit(src, () -> src.getOptions(ghidra.program.model.listing.Program.PROGRAM_INFO)
				.setString(DescriptorHints.SWITCH_SITES_PROPERTY, published));

		GameDescriptorExporter.Result result =
			GameDescriptorExporter.export(src, request(Map.of("prg_mode", 0)));
		assertTrue(result.yaml(), result.yaml().contains("addr: 0xC34A"));
		assertTrue(result.yaml(), result.yaml().contains("block: PRG_LO_B1"));
		assertTrue(result.skipped().toString(), result.skipped().isEmpty());

		File overlay = new File(tmp.getRoot(), "sites.yaml");
		Files.writeString(overlay.toPath(), result.yaml());
		GameCompiler.CompileResult overlayResult = GameCompiler.compileOverlay(overlay);
		assertTrue(overlayResult.errors().toString(), overlayResult.ok());
		File gmap = new File(tmp.getRoot(), "sites.gmap");
		GameCompiler.main(new String[] { overlay.getPath(), gmap.getPath() });
		JsonObject curated = JsonParser.parseString(Files.readString(gmap.toPath()))
				.getAsJsonObject();
		assertEquals(curated, new Gson().toJsonTree(overlayResult.gameDoc()).getAsJsonObject());

		assertEquals(published, DescriptorHints.formatSwitchSites(curated, "curated.gmap"));
	}

	/**
	 * grm-hb6.26: the {@code banking.shadow_commits} hints the loader recorded survive export ->
	 * compile (both dispositions) -> the loader's own re-publication, field and provenance included.
	 */
	@Test
	public void shadowCommitsSurviveTheRoundTrip() throws Exception {
		JsonObject descriptor = JsonParser.parseString("""
				{ "schema": 2, "banking": { "shadow_commits": [
				  { "helper": 65470, "cell": 242, "field": "prg_bank",
				    "provenance": "hand, 2026-10-19" } ] } }
				""").getAsJsonObject();
		String published = DescriptorHints.formatShadowCommits(descriptor, "curated.gmap");
		ProgramBuilder b = newBuilder();
		ProgramDB src = b.getProgram();
		edit(src, () -> src.getOptions(ghidra.program.model.listing.Program.PROGRAM_INFO)
				.setString(DescriptorHints.SHADOW_COMMITS_PROPERTY, published));

		GameDescriptorExporter.Result result =
			GameDescriptorExporter.export(src, request(Map.of("prg_mode", 0)));
		assertTrue(result.yaml(), result.yaml().contains("helper: 0xFFBE"));
		assertTrue(result.yaml(), result.yaml().contains("cell: 0x00F2"));
		assertTrue(result.skipped().toString(), result.skipped().isEmpty());

		File overlay = new File(tmp.getRoot(), "shadow.yaml");
		Files.writeString(overlay.toPath(), result.yaml());
		GameCompiler.CompileResult overlayResult = GameCompiler.compileOverlay(overlay);
		assertTrue(overlayResult.errors().toString(), overlayResult.ok());
		File gmap = new File(tmp.getRoot(), "shadow.gmap");
		GameCompiler.main(new String[] { overlay.getPath(), gmap.getPath() });
		JsonObject curated = JsonParser.parseString(Files.readString(gmap.toPath()))
				.getAsJsonObject();
		assertEquals(curated, new Gson().toJsonTree(overlayResult.gameDoc()).getAsJsonObject());

		assertEquals(published, DescriptorHints.formatShadowCommits(curated, "curated.gmap"));
	}

	/**
	 * grm-hb6.34: the top-level {@code cell_values} and {@code pointer_tables} hints survive
	 * export -> compile (both dispositions) -> the loader's own re-publication, provenance included.
	 */
	@Test
	public void cellValuesAndPointerTablesSurviveTheRoundTrip() throws Exception {
		JsonObject descriptor = JsonParser.parseString("""
				{ "schema": 2,
				  "cell_values": [ { "cell": 159, "values": [0, 1, 129], "provenance": "census" } ],
				  "pointer_tables": [
				    { "start": 32784, "block": "PRG_LO_B1", "count": 4, "stride": 5, "width": 2,
				      "kind": "code", "provenance": "hand RE" },
				    { "start": 4096, "count": 1, "stride": 2, "width": 2, "kind": "code",
				      "provenance": "p" } ],
				  "interpreters": [
				    { "table": 34755, "block": "PRG_LO_B1", "name": "music", "opcodes": [
				      { "opcode": 4, "name": "repeat", "length": 4,
				        "operands": [ { "offset": 1, "name": "count" } ] } ],
				      "provenance": "hand RE" } ] }
				""").getAsJsonObject();
		String cells = DescriptorHints.formatCellValues(descriptor, "curated.gmap");
		String tables = DescriptorHints.formatPointerTables(descriptor, "curated.gmap");
		String interpreters = DescriptorHints.formatInterpreters(descriptor, "curated.gmap");
		ProgramBuilder b = newBuilder();
		ProgramDB src = b.getProgram();
		edit(src, () -> {
			var info = src.getOptions(ghidra.program.model.listing.Program.PROGRAM_INFO);
			info.setString(DescriptorHints.CELL_VALUES_PROPERTY, cells);
			info.setString(DescriptorHints.POINTER_TABLES_PROPERTY, tables);
			info.setString(DescriptorHints.INTERPRETERS_PROPERTY, interpreters);
		});

		GameDescriptorExporter.Result result =
			GameDescriptorExporter.export(src, request(Map.of("prg_mode", 0)));
		assertTrue(result.yaml(), result.yaml().contains("cell: 0x009F"));
		assertTrue(result.yaml(), result.yaml().contains("start: 0x8010"));
		assertTrue(result.skipped().toString(), result.skipped().isEmpty());

		File overlay = new File(tmp.getRoot(), "toplevel.yaml");
		Files.writeString(overlay.toPath(), result.yaml());
		GameCompiler.CompileResult overlayResult = GameCompiler.compileOverlay(overlay);
		assertTrue(overlayResult.errors().toString(), overlayResult.ok());
		File gmap = new File(tmp.getRoot(), "toplevel.gmap");
		GameCompiler.main(new String[] { overlay.getPath(), gmap.getPath() });
		JsonObject curated = JsonParser.parseString(Files.readString(gmap.toPath()))
				.getAsJsonObject();
		assertEquals(curated, new Gson().toJsonTree(overlayResult.gameDoc()).getAsJsonObject());

		assertEquals(cells, DescriptorHints.formatCellValues(curated, "curated.gmap"));
		assertEquals(tables, DescriptorHints.formatPointerTables(curated, "curated.gmap"));
		assertEquals(interpreters, DescriptorHints.formatInterpreters(curated, "curated.gmap"));
	}

	/** A property recorded before grm-hb6.34 has no provenance: reported, never exported invalid. */
	@Test
	public void topLevelHintWithoutProvenanceIsReportedNotExported() throws Exception {
		ProgramBuilder b = newBuilder();
		ProgramDB src = b.getProgram();
		edit(src, () -> src.getOptions(ghidra.program.model.listing.Program.PROGRAM_INFO)
				.setString(DescriptorHints.CELL_VALUES_PROPERTY,
					"{\"source\":\"old.gmap\",\"cells\":[{\"cell\":159,\"values\":[1]}]}"));
		GameDescriptorExporter.Result result =
			GameDescriptorExporter.export(src, request(Map.of("prg_mode", 0)));
		assertFalse(result.yaml(), result.yaml().contains("cell_values"));
		assertEquals(result.skipped().toString(), 1, result.skipped().size());
		assertTrue(result.skipped().get(0).contains("re-import"));
	}

	/** No recorded hint, no exported key -- the exporter never derives one. */
	@Test
	public void noRecordedHintExportsNoIdentifyingOffsets() throws Exception {
		String yaml = GameDescriptorExporter.export(annotated().getProgram(), request(null))
				.yaml();
		assertFalse(yaml, yaml.contains("bank_identifying_offsets"));
		assertFalse(yaml, yaml.contains("banking"));
	}

	/** A malformed property is reported as skipped and carries nothing, never a partial list. */
	@Test
	public void malformedHintPropertyIsSkippedNotGuessed() throws Exception {
		ProgramBuilder b = newBuilder();
		ProgramDB src = b.getProgram();
		edit(src, () -> src.getOptions(ghidra.program.model.listing.Program.PROGRAM_INFO)
				.setString(DescriptorHints.BANK_IDENTIFYING_HINTS_PROPERTY,
					"{\"source\":\"x\",\"offsets\":[{\"address\":49151}]}"));
		GameDescriptorExporter.Result result = GameDescriptorExporter.export(src, request(null));
		assertFalse(result.yaml(), result.yaml().contains("bank_identifying_offsets"));
		assertEquals(1, result.skipped().size());
		assertTrue(result.skipped().get(0),
			result.skipped().get(0).contains(DescriptorHints.BANK_IDENTIFYING_HINTS_PROPERTY));
	}

	@Test
	public void unresolvableBlockIsIgnoredAndLogged() throws Exception {
		ProgramBuilder src = annotated();
		String yaml = GameDescriptorExporter.export(src.getProgram(), request(null)).yaml();
		File f = new File(tmp.getRoot(), "x.yaml");
		Files.writeString(f.toPath(), yaml);
		JsonObject doc = new Gson().toJsonTree(GameCompiler.compileOverlay(f).gameDoc())
				.getAsJsonObject();

		ProgramBuilder noOverlay = newBuilder("Test", "6502:LE:16:default");
		uninitializedRam(noOverlay, "RAM", "0x1000", 0x100);
		ProgramDB p = noOverlay.getProgram();
		MessageLog log = new MessageLog();
		edit(p, () -> new DescriptorAnnotationAnalyzer().applyGameSymbols(p, doc,
			TaskMonitor.DUMMY, log));

		assertEquals("user_main", primary(p, noOverlay.addr("0x1000")).getName());
		assertTrue(log.toString(), log.toString().contains("PRG_LO_B1"));
	}

	@Test
	public void programWithoutIdentityRefusesToExport() throws Exception {
		ProgramBuilder b = newBuilder();
		try {
			GameDescriptorExporter.export(b.getProgram(), new GameDescriptorExporter.Request(
				"x", "x", "nes_mmc1", "p", null, null, null));
			throw new AssertionError("expected IllegalStateException");
		}
		catch (IllegalStateException expected) {
			assertTrue(expected.getMessage().contains("identity"));
		}
	}

	@Test
	public void noAnnotationsStillExportsValidIdentityOnlyDescriptor() throws Exception {
		ProgramBuilder b = newBuilder();
		String yaml = GameDescriptorExporter.export(b.getProgram(), request(null)).yaml();
		File f = new File(tmp.getRoot(), "empty.yaml");
		Files.writeString(f.toPath(), yaml);
		assertTrue(GameCompiler.compileOverlay(f).ok());
	}

	/**
	 * grm-rx1i.10: the {@link BankingHintKind} table covers every list-shaped hint end to end.
	 * One sample entry per kind (every optional key present) is published, exported, recompiled
	 * and republished: nothing may be dropped, reordered or reworded at any layer, and each kind's
	 * parse reader must accept what its publisher wrote.
	 */
	@Test
	public void everyBankingHintKindSurvivesTheRoundTrip() throws Exception {
		JsonObject descriptor = JsonParser.parseString("""
				{ "schema": 2, "banking": {
				  "bank_identifying_offsets": [ { "address": 49151, "shift": 0, "low": 1,
				    "bias": 3, "modulus_bits": 1, "provenance": "p-ident" } ],
				  "switch_sites": [ { "addr": 32768, "block": "BANK0", "entry": true,
				    "comment": "c", "bank": 2, "provenance": "p-site" } ],
				  "save_cells": [ { "address": 16, "provenance": "p-cell" } ],
				  "bank_stacks": [ { "pointer": 17, "slots": 512, "provenance": "p-stack" } ],
				  "shadow_commits": [ { "helper": 49152, "cell": 18, "field": "r6",
				    "provenance": "p-commit" } ],
				  "paired_fields": [ { "high": "r6", "low": "r7", "offset": 1,
				    "provenance": "p-pair" } ],
				  "live_bank_sets": [ { "field": "r6", "valueset": [0, 1, 5],
				    "request": { "cell": 36, "decode": "value - 1", "idle": [0] },
				    "applied": 35, "provenance": "p-live" } ],
				  "shadow_bits": [ { "cell": 37, "mask": 254, "value": 14,
				    "provenance": "p-bits" } ] } }
				""").getAsJsonObject();
		ProgramBuilder b = newBuilder();
		ProgramDB src = b.getProgram();
		edit(src, () -> {
			for (BankingHintKind kind : BankingHintKind.values()) {
				String published = kind.format(descriptor, "curated.gmap");
				assertNotNull(kind.name(), published);
				assertTrue(kind.name(), published.startsWith("{\"source\":\"curated.gmap\",\"" +
					kind.arrayKey + "\":["));
				src.getOptions(ghidra.program.model.listing.Program.PROGRAM_INFO)
						.setString(kind.property, published);
			}
		});
		List<String> problems = new ArrayList<>();
		assertEquals(1, DescriptorHints.parseMembershipHints(src, problems).size());
		assertEquals(1, DescriptorHints.parseSaveCells(src, problems).size());
		assertEquals(1, DescriptorHints.parseBankStacks(src, problems).size());
		assertEquals(1, DescriptorHints.parsePairedFields(src, problems).size());
		assertEquals(1, SwitchSiteHints.parse(src, problems).size());
		assertEquals("curated.gmap", ShadowCommits.source(src));
		List<LiveBankSets.Hint> live = LiveBankSets.parse(src, problems);
		assertEquals(1, live.size());
		assertEquals(List.of(0, 1, 5), live.get(0).valueset());
		assertEquals("value - 1", live.get(0).request().decode());
		assertEquals(Long.valueOf(35), live.get(0).applied());
		assertTrue(problems.toString(), problems.isEmpty());

		GameDescriptorExporter.Result result =
			GameDescriptorExporter.export(src, request(Map.of("prg_mode", 0)));
		assertTrue(result.skipped().toString(), result.skipped().isEmpty());
		assertTrue(result.yaml(), result.yaml().contains("cell: 0x0024"));
		assertTrue(result.yaml(), result.yaml().contains("applied: 0x0023"));
		assertTrue(result.yaml(), result.yaml().contains("valueset:"));
		int last = -1;
		for (BankingHintKind kind : BankingHintKind.values()) {
			int at = result.yaml().indexOf("\n  " + kind.yamlKey + ":");
			assertTrue(kind.name() + " missing from export:\n" + result.yaml(), at > last);
			last = at;
		}

		File overlay = new File(tmp.getRoot(), "allkinds.yaml");
		Files.writeString(overlay.toPath(), result.yaml());
		GameCompiler.CompileResult compiled = GameCompiler.compileOverlay(overlay);
		assertTrue(compiled.errors().toString(), compiled.ok());
		JsonObject recompiled =
			new Gson().toJsonTree(compiled.gameDoc()).getAsJsonObject();
		for (BankingHintKind kind : BankingHintKind.values()) {
			assertEquals(kind.name(), kind.format(descriptor, "curated.gmap"),
				kind.format(recompiled, "curated.gmap"));
		}
	}
}
