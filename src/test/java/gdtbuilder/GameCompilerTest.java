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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/**
 * {@link GameCompiler}: the curated per-game descriptor build step (bead {@code grm-hb6.12}).
 * Same TemporaryFolder + gson-round-trip pattern as {@link MapCompilerTest}.
 */
public class GameCompilerTest {

	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private static final String PRG_SHA =
		"f4130ba655229d9999fa3b2c59984165810c9b9b125c43b1ff899872e7fedff4";
	private static final String FILE_SHA =
		"4377a7f5e6eb50bdd2ac6f249bf1a7085500aca8eb41f38545c3a2731c51a579";

	private JsonObject compile(String name, String yaml) throws Exception {
		Path dir = tmp.getRoot().toPath();
		Path yamlPath = dir.resolve(name + ".yaml");
		Path gmapPath = dir.resolve(name + ".gmap");
		Files.writeString(yamlPath, yaml);
		GameCompiler.main(new String[] { yamlPath.toString(), gmapPath.toString() });
		return JsonParser.parseString(Files.readString(gmapPath)).getAsJsonObject();
	}

	private String validYaml() {
		return """
			schema: 2
			game:
			  id: smb3
			  title: "Super Mario Bros 3 (PRG 1) (U)"
			  board: nes_mmc3
			  identity:
			    prg_sha256: "%s"
			    file_sha256: "%s"
			  provenance: "test fixture"
			banking:
			  initial_state: { prg_mode: 1 }
			""".formatted(PRG_SHA, FILE_SHA);
	}

	@Test
	public void compilesIdentityAndHint() throws Exception {
		JsonObject doc = compile("smb3", validYaml());
		assertEquals(2, doc.get("schema").getAsInt());

		JsonObject game = doc.getAsJsonObject("game");
		assertEquals("smb3", game.get("id").getAsString());
		assertEquals("Super Mario Bros 3 (PRG 1) (U)", game.get("title").getAsString());
		assertEquals("nes_mmc3", game.get("board").getAsString());
		assertEquals("test fixture", game.get("provenance").getAsString());

		JsonObject identity = game.getAsJsonObject("identity");
		assertEquals(PRG_SHA, identity.get("prg_sha256").getAsString());
		assertEquals(FILE_SHA, identity.get("file_sha256").getAsString());

		JsonObject initialState =
			doc.getAsJsonObject("banking").getAsJsonObject("initial_state");
		assertEquals(1, initialState.get("prg_mode").getAsInt());
	}

	@Test
	public void compilesFixedAfterInit() throws Exception {
		String yaml = validYaml().replace("initial_state: { prg_mode: 1 }",
			"fixed_after_init: [prg_mode, mirroring]");
		JsonObject doc = compile("fixed", yaml);
		var list = doc.getAsJsonObject("banking").getAsJsonArray("fixed_after_init");
		assertEquals(2, list.size());
		assertEquals("prg_mode", list.get(0).getAsString());
		assertEquals("mirroring", list.get(1).getAsString());
	}

	private String snesYaml(String w65816Block) {
		return validYaml().replace("board: nes_mmc3", "board: snes_hirom")
				.replace("banking:\n  initial_state: { prg_mode: 1 }\n", "") + w65816Block;
	}

	@Test
	public void compilesW65816DpPageAligned() throws Exception {
		JsonObject doc = compile("snesdp", snesYaml("w65816:\n  dp_page_aligned: true\n"));
		assertTrue(doc.getAsJsonObject("w65816").get("dp_page_aligned").getAsBoolean());
	}

	@Test
	public void w65816DpPageAlignedFalseEmitsNothing() throws Exception {
		JsonObject doc = compile("snesdpf", snesYaml("w65816:\n  dp_page_aligned: false\n"));
		assertFalse(doc.has("w65816"));
	}

	@Test
	public void w65816RejectsWrongTypeUnknownKeyAndNonSnesBoard() throws Exception {
		expectError("dpstr", snesYaml("w65816:\n  dp_page_aligned: \"yes\"\n"), "true or false");
		expectError("dpunk", snesYaml("w65816:\n  dp_foo: true\n"), "unknown key");
		expectError("dpnes", validYaml() + "w65816:\n  dp_page_aligned: true\n",
			"not a SNES board");
	}

	private static final String CELLS_OK = """
		cell_values:
		  - cell: 0x00009f
		    values: [3, 1, 0x81, 0, 1]
		    provenance: "writer census"
		""";

	@Test
	public void compilesCellValues() throws Exception {
		JsonObject doc = compile("cells", validYaml() + CELLS_OK);
		var cells = doc.getAsJsonArray("cell_values");
		assertEquals(1, cells.size());
		JsonObject c = cells.get(0).getAsJsonObject();
		assertEquals(0x9f, c.get("cell").getAsInt());
		var values = c.getAsJsonArray("values");
		assertEquals(4, values.size()); // sorted, de-duplicated
		assertEquals(0, values.get(0).getAsInt());
		assertEquals(1, values.get(1).getAsInt());
		assertEquals(3, values.get(2).getAsInt());
		assertEquals(0x81, values.get(3).getAsInt());
		assertEquals("writer census", c.get("provenance").getAsString());
	}

	private static String cell(String body) {
		return "cell_values:\n  - " + body + "\n";
	}

	@Test
	public void cellValuesRejections() throws Exception {
		String v = validYaml();
		String p = "\n    provenance: p";
		expectError("cvempty", v + "cell_values: []\n", "non-empty list");
		expectError("cvmap", v + "cell_values: { cell: 1 }\n", "non-empty list");
		expectError("cvunk", v + CELLS_OK + "    extra: 1\n", "unknown key");
		expectError("cvnocell", v + cell("values: [1]" + p), "missing required 'cell:'");
		expectError("cvstrcell", v + cell("cell: abc\n    values: [1]" + p), "integer");
		expectError("cvnegcell", v + cell("cell: -1\n    values: [1]" + p), "outside");
		expectError("cvnovals", v + cell("cell: 1" + p), "non-empty list");
		expectError("cvemptyvals", v + cell("cell: 1\n    values: []" + p), "non-empty list");
		expectError("cvbig", v + cell("cell: 1\n    values: [256]" + p), "outside 0..255");
		expectError("cvneg", v + cell("cell: 1\n    values: [-1]" + p), "outside 0..255");
		expectError("cvstr", v + cell("cell: 1\n    values: [\"a\"]" + p), "integers");
		expectError("cvnoprov", v + cell("cell: 1\n    values: [1]"), "provenance");
		expectError("cvdup", v + cell("cell: 1\n    values: [1]" + p) +
			"  - cell: 1\n    values: [2]" + p + "\n", "listed twice");
	}

	private static final String PTRS_OK = """
		pointer_tables:
		  - start: 0xA180
		    block: W8000_B4
		    count: 10
		    stride: 5
		    width: 2
		    kind: code
		    provenance: "owner RE"
		""";

	@Test
	public void compilesPointerTables() throws Exception {
		JsonObject doc = compile("ptrs", validYaml() + PTRS_OK);
		JsonObject e = doc.getAsJsonArray("pointer_tables").get(0).getAsJsonObject();
		assertEquals(0xA180, e.get("start").getAsInt());
		assertEquals("W8000_B4", e.get("block").getAsString());
		assertEquals(10, e.get("count").getAsInt());
		assertEquals(5, e.get("stride").getAsInt());
		assertEquals("code", e.get("kind").getAsString());
		JsonObject d = compile("ptrs2", validYaml() + "pointer_tables:\n  - { start: 0x9000, count: 3, " +
			"width: 2, kind: code, provenance: p }\n").getAsJsonArray("pointer_tables").get(0)
			.getAsJsonObject();
		assertEquals(2, d.get("stride").getAsInt());
		assertTrue(!d.has("block"));
	}

	@Test
	public void pointerTablesRejections() throws Exception {
		String v = validYaml();
		String ok = "start: 1, count: 2, width: 2, kind: code, provenance: p";
		expectError("pempty", v + "pointer_tables: []\n", "non-empty list");
		expectError("punk", v + "pointer_tables:\n  - { " + ok + ", extra: 1 }\n", "unknown key");
		expectError("pnostart", v + "pointer_tables:\n  - { count: 2, width: 2, kind: code, provenance: p }\n",
			"missing required 'start:'");
		expectError("pcount0", v + "pointer_tables:\n  - { start: 1, count: 0, width: 2, kind: code, provenance: p }\n",
			"'count:'");
		expectError("pwidth3", v + "pointer_tables:\n  - { start: 1, count: 2, width: 3, kind: code, provenance: p }\n",
			"grm-hb6.28");
		expectError("pkinddata", v + "pointer_tables:\n  - { start: 1, count: 2, width: 2, kind: data, provenance: p }\n",
			"grm-hb6.28");
		expectError("pstride1", v + "pointer_tables:\n  - { " + ok + ", stride: 1 }\n", "at least the width");
		expectError("pblock", v + "pointer_tables:\n  - { " + ok + ", block: W8000_B05 }\n", "overlay suffix");
		expectError("pnoprov", v + "pointer_tables:\n  - { start: 1, count: 2, width: 2, kind: code }\n",
			"provenance");
		expectError("pdup", v + "pointer_tables:\n  - { " + ok + " }\n  - { " + ok + " }\n", "listed twice");
	}

	/** grm-m36q.1: names and lengths for the opcodes of a bytecode interpreter. */
	@Test
	public void compilesInterpreters() throws Exception {
		JsonObject e = compile("interp", validYaml() + "interpreters:\n  - { table: 0x87C3, " +
			"block: W8000_B12, name: music, provenance: p, opcodes: [{ opcode: 4, name: repeat, " +
			"length: 4, operands: [{ offset: 2, name: target }] }, " +
			"{ opcode: 0x20, last: 0x2F, name: tie }], other: note, " +
			"streams: [{ table: 0x8A50, count: 24, name: song, " +
			"fields: [{ offset: 1, name: sq1 }] }], home: [prg_bank] }\n")
						.getAsJsonArray("interpreters")
						.get(0)
						.getAsJsonObject();
		assertEquals(0x87C3, e.get("table").getAsInt());
		assertEquals("music", e.get("name").getAsString());
		assertEquals("[\"prg_bank\"]", e.get("home").toString());
		JsonObject o = e.getAsJsonArray("opcodes").get(0).getAsJsonObject();
		assertEquals(4, o.get("length").getAsInt());
		JsonObject s = e.getAsJsonArray("streams").get(0).getAsJsonObject();
		assertEquals(24, s.get("count").getAsInt());
		assertEquals(0x2f, e.getAsJsonArray("opcodes")
				.get(1)
				.getAsJsonObject()
				.get("last")
				.getAsInt());
		assertEquals("target",
			o.getAsJsonArray("operands").get(0).getAsJsonObject().get("name").getAsString());
	}

	@Test
	public void interpretersRejections() throws Exception {
		String v = validYaml() + "interpreters:\n  - { table: 1, provenance: p, opcodes: ";
		expectError("iempty", validYaml() + "interpreters: []\n", "non-empty list");
		expectError("inoprov", validYaml() + "interpreters:\n  - { table: 1 }\n", "'provenance:'");
		String h = validYaml() + "interpreters:\n  - { table: 1, provenance: p, home: ";
		expectError("ihome", h + "[] }\n", "'home:'");
		expectError("ihome2", h + "[a, a] }\n", "listed twice");
		expectError("inotable", validYaml() + "interpreters:\n  - { provenance: p }\n", "'table:'");
		expectError("iunk", v + "[{ opcode: 1, kind: x }] }\n", "unknown key");
		expectError("iopcode", v + "[{ opcode: 256, name: x }] }\n", "outside 0..255");
		expectError("inothing", v + "[{ opcode: 1 }] }\n", "states nothing");
		expectError("idup", v + "[{ opcode: 1, name: x }, { opcode: 1, name: y }] }\n",
			"listed twice");
		expectError("ilength", v + "[{ opcode: 1, length: 0 }] }\n", "'length:'");
		expectError("irange", v + "[{ opcode: 1, last: 3, name: x }, { opcode: 2, name: y }] }\n",
			"listed twice");
		String s = validYaml() + "interpreters:\n  - { table: 1, provenance: p, streams: ";
		expectError("istart", s + "[{ name: x }] }\n", "either 'start:' or 'table:'");
		expectError("icount", s + "[{ table: 1, name: x }] }\n", "'count:'");
		expectError("ifields", s + "[{ start: 1, name: x, count: 2 }] }\n", "belong to 'table:'");
		expectError("ioperand",
			v + "[{ opcode: 1, length: 2, operands: [{ offset: 2, name: x }] }] }\n", "'offset:'");
	}

	/** grm-m36q.5: the state of a voice. */
	@Test
	public void theVoiceOfAnInterpreterIsCarried() throws Exception {
		String v = validYaml() + "interpreters:\n  - { table: 1, provenance: p, voice: ";
		JsonObject voice = compile("voice", v + "{ start: 0x500, size: 0x1F, count: 4, fields: " +
			"[{ offset: 7, name: pitch, size: 2 }, { offset: 9, name: tempo }] } }\n")
						.getAsJsonArray("interpreters")
						.get(0)
						.getAsJsonObject()
						.getAsJsonObject("voice");
		assertEquals(0x500, voice.get("start").getAsInt());
		assertEquals(0x1f, voice.get("size").getAsInt());
		assertEquals(4, voice.get("count").getAsInt());
		JsonObject field = voice.getAsJsonArray("fields").get(0).getAsJsonObject();
		assertEquals(7, field.get("offset").getAsInt());
		assertEquals("pitch", field.get("name").getAsString());
		assertEquals(2, field.get("size").getAsInt());
		expectError("vempty", v + "{} }\n", "non-empty mapping");
		expectError("vkey", v + "{ length: 3 } }\n", "unknown key");
		expectError("vsize", v + "{ fields: [{ offset: 1, name: a, size: 3 }] } }\n", "'size:'");
		expectError("vover", v + "{ fields: [{ offset: 1, name: a, size: 2 }, " +
			"{ offset: 2, name: b }] } }\n", "overlaps another");
		expectError("vname", v + "{ fields: [{ offset: 1, name: a }, { offset: 2, name: a }] } }\n",
			"used twice");
	}

	@Test
	public void emptyFixedAfterInitIsRejected() throws Exception {
		expectError("fixedempty", validYaml().replace("initial_state: { prg_mode: 1 }",
			"fixed_after_init: []"), "names no fields");
	}

	@Test
	public void nonListFixedAfterInitIsRejected() throws Exception {
		expectError("fixedmap", validYaml().replace("initial_state: { prg_mode: 1 }",
			"fixed_after_init: { prg_mode: 1 }"), "list of field names");
	}

	@Test
	public void nonStringFixedAfterInitEntryIsRejected() throws Exception {
		expectError("fixedint", validYaml().replace("initial_state: { prg_mode: 1 }",
			"fixed_after_init: [3]"), "field-name strings");
	}

	@Test
	public void hashesAreLowercased() throws Exception {
		String yaml = validYaml().replace(PRG_SHA, PRG_SHA.toUpperCase(Locale.ROOT))
			.replace(FILE_SHA, FILE_SHA.toUpperCase(Locale.ROOT));
		JsonObject doc = compile("upper", yaml);
		JsonObject identity = doc.getAsJsonObject("game").getAsJsonObject("identity");
		assertEquals(PRG_SHA, identity.get("prg_sha256").getAsString());
		assertEquals(FILE_SHA, identity.get("file_sha256").getAsString());
	}

	@Test
	public void noBankingSectionIsFine() throws Exception {
		String yaml = """
			schema: 2
			game:
			  id: nohints
			  title: "No Hints"
			  board: nes_nrom
			  identity:
			    prg_sha256: "%s"
			    file_sha256: "%s"
			  provenance: "test fixture"
			""".formatted(PRG_SHA, FILE_SHA);
		JsonObject doc = compile("nohints", yaml);
		assertFalse("banking: must be omitted, not emitted empty, when the descriptor has none",
			doc.has("banking"));
	}

	@Test
	public void missingSchemaIsRejected() throws Exception {
		Path dir = tmp.getRoot().toPath();
		Path yamlPath = dir.resolve("bad.yaml");
		Files.writeString(yamlPath, "game: { id: x }\n");
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
			() -> GameCompiler.main(
				new String[] { yamlPath.toString(), dir.resolve("bad.gmap").toString() }));
		assertTrue(e.getMessage(), e.getMessage().contains("schema"));
	}

	@Test
	public void wrongSchemaVersionIsRejected() throws Exception {
		String yaml = validYaml().replace("schema: 2", "schema: 1");
		expectError("wrongschema", yaml, "schema");
	}

	@Test
	public void missingGameSectionIsRejected() throws Exception {
		expectError("nogame", "schema: 2\n", "game:");
	}

	@Test
	public void missingIdentityIsRejected() throws Exception {
		String yaml = """
			schema: 2
			game:
			  id: x
			  title: X
			  board: nes_nrom
			  provenance: test
			""";
		expectError("noidentity", yaml, "identity");
	}

	@Test
	public void malformedShaIsRejected() throws Exception {
		String yaml = validYaml().replace(PRG_SHA, "not-a-hash");
		expectError("badsha", yaml, "64 hex digits");
	}

	@Test
	public void packedIntegerInitialStateIsRejected() throws Exception {
		// The game tier must not know the board's bit layout -- only a field-name map is
		// accepted, never a pre-packed integer (docs/per-game-descriptors-design.md;
		// bead grm-hb6.12).
		String yaml = validYaml().replace("{ prg_mode: 1 }", "3");
		expectError("packedint", yaml, "field-name map");
	}

	@Test
	public void emptyInitialStateIsRejected() throws Exception {
		String yaml = validYaml().replace("{ prg_mode: 1 }", "{}");
		expectError("emptyhint", yaml, "names no fields");
	}

	private static final String SYMBOLS = """
		symbols:
		  - set: mine
		    default: true
		    provenance: "me"
		    inline:
		      - { addr: 0x1000, name: a, kind: label, comment: "hi" }
		      - { addr: 0x1000, name: dup, kind: label }
		      - { addr: 0x1000, name: b, kind: entry, block: W8000_M3_B1 }
		""";

	@Test
	public void compilesSymbolSetsWithBlockQualifierAndDedup() throws Exception {
		JsonObject doc = compile("syms", validYaml() + SYMBOLS);
		JsonObject set = doc.getAsJsonArray("symbols").get(0).getAsJsonObject();
		assertEquals("mine", set.get("set").getAsString());
		assertEquals("me", set.get("provenance").getAsString());
		assertEquals(2, set.getAsJsonArray("entries").size());   // same addr in another block is kept
		JsonObject first = set.getAsJsonArray("entries").get(0).getAsJsonObject();
		assertEquals("a", first.get("name").getAsString());
		assertEquals("hi", first.get("comment").getAsString());
		assertEquals("W8000_M3_B1",
			set.getAsJsonArray("entries").get(1).getAsJsonObject().get("block").getAsString());
	}

	@Test
	public void symbolSetNeedsProvenanceAndRejectsSource() throws Exception {
		expectError("noprov", validYaml() + SYMBOLS.replace("    provenance: \"me\"\n", ""),
			"provenance");
		expectError("src", validYaml() + SYMBOLS.replace("    inline:", "    source: x.yaml\n    inline:"),
			"source:");
		expectError("kind", validYaml() + SYMBOLS.replace("kind: entry", "kind: vector"),
			"unsupported kind");
	}

	// ---- banking.bank_identifying_offsets (bead grm-mej.7) ----

	private static final String IDENTIFYING = """
		  bank_identifying_offsets:
		    - address: 0xBFFF
		      shift: 1
		      low: 1
		      provenance: "fed1 commits 2*A+1; checks $BFFF at $FEFB"
		""";

	@Test
	public void compilesBankIdentifyingOffsets() throws Exception {
		JsonObject doc = compile("ident", validYaml() + IDENTIFYING);
		JsonObject banking = doc.getAsJsonObject("banking");
		assertEquals(1, banking.getAsJsonObject("initial_state").get("prg_mode").getAsInt());
		JsonObject entry =
			banking.getAsJsonArray("bank_identifying_offsets").get(0).getAsJsonObject();
		assertEquals(0xBFFF, entry.get("address").getAsInt());
		assertEquals(1, entry.get("shift").getAsInt());
		assertEquals(1, entry.get("low").getAsInt());
		assertEquals("fed1 commits 2*A+1; checks $BFFF at $FEFB",
			entry.get("provenance").getAsString());
	}

	@Test
	public void bankIdentifyingOffsetsAloneIsABankingSection() throws Exception {
		String yaml = validYaml().replace("  initial_state: { prg_mode: 1 }\n", "") + IDENTIFYING;
		JsonObject banking = compile("identonly", yaml).getAsJsonObject("banking");
		assertFalse(banking.has("initial_state"));
		assertEquals(1, banking.getAsJsonArray("bank_identifying_offsets").size());
	}

	@Test
	public void malformedBankIdentifyingOffsetsAreRejected() throws Exception {
		expectError("shift3", validYaml() + IDENTIFYING.replace("shift: 1", "shift: 3"),
			"shift must be");
		expectError("lowwide", validYaml() + IDENTIFYING.replace("low: 1", "low: 2"),
			"low must be");
		expectError("noprov", validYaml() + IDENTIFYING.replace(
			"      provenance: \"fed1 commits 2*A+1; checks $BFFF at $FEFB\"\n", ""),
			"provenance");
		expectError("extra", validYaml() + IDENTIFYING.replace("low: 1", "low: 1\n      bank: 3"),
			"unknown key 'bank'");
		expectError("notlist", validYaml() + "  bank_identifying_offsets: 0xBFFF\n",
			"non-empty list");
	}

	// ---- biased bank_identifying_offsets and banking.save_cells (bead grm-mej.9) ----

	private static final String BIASED = """
		  bank_identifying_offsets:
		    - address: 0xA000
		      shift: 0
		      low: 0
		      bias: 32
		      modulus_bits: 1
		      provenance: "byte 0 of even bank N is $20+N"
		""";

	private static final String SAVE_CELLS = """
		  save_cells:
		    - address: 0xF0
		      provenance: "dedicated save cell of FUN_919e/FUN_91d1"
		""";

	@Test
	public void compilesBiasedIdentifyingOffsetAndSaveCells() throws Exception {
		JsonObject banking =
			compile("biased", validYaml() + BIASED + SAVE_CELLS).getAsJsonObject("banking");
		JsonObject entry =
			banking.getAsJsonArray("bank_identifying_offsets").get(0).getAsJsonObject();
		assertEquals(32, entry.get("bias").getAsInt());
		assertEquals(1, entry.get("modulus_bits").getAsInt());
		JsonObject cell = banking.getAsJsonArray("save_cells").get(0).getAsJsonObject();
		assertEquals(0xF0, cell.get("address").getAsInt());
		assertEquals("dedicated save cell of FUN_919e/FUN_91d1",
			cell.get("provenance").getAsString());
	}

	@Test
	public void classicIdentifyingOffsetEmitsNoBiasKeys() throws Exception {
		JsonObject entry = compile("classic", validYaml() + IDENTIFYING)
			.getAsJsonObject("banking").getAsJsonArray("bank_identifying_offsets").get(0)
			.getAsJsonObject();
		assertFalse(entry.has("bias"));
		assertFalse(entry.has("modulus_bits"));
	}

	@Test
	public void saveCellsAloneIsABankingSection() throws Exception {
		String yaml = validYaml().replace("  initial_state: { prg_mode: 1 }\n", "") + SAVE_CELLS;
		JsonObject banking = compile("cellsonly", yaml).getAsJsonObject("banking");
		assertEquals(1, banking.getAsJsonArray("save_cells").size());
	}

	@Test
	public void malformedBiasedOffsetsAndSaveCellsAreRejected() throws Exception {
		expectError("biashuge", validYaml() + BIASED.replace("bias: 32", "bias: 300"),
			"bias must be");
		expectError("biasshift", validYaml() + BIASED.replace("shift: 0", "shift: 1"),
			"must have shift 0");
		expectError("modlow", validYaml() + BIASED.replace("modulus_bits: 1", "modulus_bits: 0")
			.replace("low: 0", "low: 1"),
			"low must be");
		expectError("modbig", validYaml() + BIASED.replace("modulus_bits: 1", "modulus_bits: 3"),
			"modulus_bits must be");
		expectError("cellsnotlist", validYaml() + "  save_cells: 0xF0\n", "non-empty list");
		expectError("cellsempty", validYaml() + "  save_cells: []\n", "non-empty list");
		expectError("cellsnoprov", validYaml() + SAVE_CELLS.replace(
			"      provenance: \"dedicated save cell of FUN_919e/FUN_91d1\"\n", ""), "provenance");
		expectError("cellswide", validYaml() + SAVE_CELLS.replace("0xF0", "0x10000"), "16-bit");
		expectError("cellsextra",
			validYaml() + SAVE_CELLS.replace("address: 0xF0", "address: 0xF0\n      size: 2"),
			"unknown key 'size'");
		expectError("cellsdup", validYaml() + SAVE_CELLS +
			"    - address: 0xF0\n      provenance: \"again\"\n", "listed twice");
	}

	// ---- banking.switch_sites (bead grm-hb6.4) ----

	private static final String SWITCH_SITES = """
		  switch_sites:
		    - addr: 0xC34A
		      block: PRG_LO_B1
		      entry: true
		      comment: "UxROM latch; reached only via JMP ($0300)"
		      provenance: "BankReachProbe candidate scan, confirmed by hand"
		""";

	@Test
	public void compilesSwitchSites() throws Exception {
		JsonObject banking =
			compile("sites", validYaml() + SWITCH_SITES).getAsJsonObject("banking");
		JsonObject site = banking.getAsJsonArray("switch_sites").get(0).getAsJsonObject();
		assertEquals(0xC34A, site.get("addr").getAsInt());
		assertEquals("PRG_LO_B1", site.get("block").getAsString());
		assertTrue(site.get("entry").getAsBoolean());
		assertEquals("UxROM latch; reached only via JMP ($0300)", site.get("comment").getAsString());
		assertEquals("BankReachProbe candidate scan, confirmed by hand",
			site.get("provenance").getAsString());
	}

	@Test
	public void minimalSwitchSiteCarriesNoOptionalKeys() throws Exception {
		JsonObject site = compile("sitemin", validYaml() +
			"  switch_sites:\n    - addr: 0xC34A\n      provenance: \"hand\"\n")
			.getAsJsonObject("banking").getAsJsonArray("switch_sites").get(0).getAsJsonObject();
		assertFalse(site.has("block"));
		assertFalse(site.has("entry"));
		assertFalse(site.has("comment"));
	}

	@Test
	public void malformedSwitchSitesAreRejected() throws Exception {
		expectError("sitesnotlist", validYaml() + "  switch_sites: 0xC34A\n", "non-empty list");
		expectError("sitesempty", validYaml() + "  switch_sites: []\n", "non-empty list");
		expectError("sitenoaddr", validYaml() + SWITCH_SITES.replace("addr: 0xC34A\n      ", ""),
			"addr");
		expectError("sitewide", validYaml() + SWITCH_SITES.replace("0xC34A", "0x10000"),
			"16-bit");
		expectError("sitenoprov", validYaml() + SWITCH_SITES.replace(
			"      provenance: \"BankReachProbe candidate scan, confirmed by hand\"\n", ""),
			"provenance");
		expectError("siteunknown",
			validYaml() + SWITCH_SITES.replace("entry: true", "entry: true\n      size: 2"),
			"unknown key 'size'");
		expectError("sitebadentry", validYaml() + SWITCH_SITES.replace("entry: true", "entry: 1"),
			"'entry' must be");
		expectError("sitedup", validYaml() + SWITCH_SITES +
			"    - addr: 0xC34A\n      block: PRG_LO_B1\n      provenance: \"again\"\n",
			"listed twice");
	}

	@Test
	public void sameAddressInDifferentBlocksIsNotADuplicate() throws Exception {
		JsonObject banking = compile("sitetwoblocks", validYaml() + SWITCH_SITES +
			"    - addr: 0xC34A\n      block: PRG_LO_B2\n      provenance: \"other bank\"\n")
			.getAsJsonObject("banking");
		assertEquals(2, banking.getAsJsonArray("switch_sites").size());
	}

	@Test
	public void switchSiteBankValueHintIsAcceptedAndEmitted() throws Exception {
		JsonObject site = compile("sitebank",
			validYaml() + SWITCH_SITES.replace("entry: true", "bank: 0x0A"))
			.getAsJsonObject("banking").getAsJsonArray("switch_sites").get(0).getAsJsonObject();
		assertEquals(10, site.get("bank").getAsInt());
		JsonObject plain = compile("sitenobank", validYaml() + SWITCH_SITES)
			.getAsJsonObject("banking").getAsJsonArray("switch_sites").get(0).getAsJsonObject();
		assertFalse("absent unless stated", plain.has("bank"));
	}

	@Test
	public void switchSiteBankValueHintMustBeANonNegativeInteger() throws Exception {
		expectError("sitebankneg",
			validYaml() + SWITCH_SITES.replace("entry: true", "bank: -1"), "'bank' must be");
		expectError("sitebankstr",
			validYaml() + SWITCH_SITES.replace("entry: true", "bank: three"), "'bank' must be");
		expectError("sitebankbool",
			validYaml() + SWITCH_SITES.replace("entry: true", "bank: true"), "'bank' must be");
		expectError("sitebankfrac",
			validYaml() + SWITCH_SITES.replace("entry: true", "bank: 1.5"), "'bank' must be");
	}

	// ---- banking.bank_stacks and banking.paired_fields (bead grm-mej.10) ----

	private static final String BANK_STACKS = """
		  bank_stacks:
		    - pointer: 0xF2
		      slots: 0xF3
		      provenance: "RAM bank stack"
		""";

	private static final String PAIRED_FIELDS = """
		  paired_fields:
		    - high: r6
		      low: r7
		      offset: 1
		      provenance: "R6 == R7 + 1"
		""";

	@Test
	public void compilesBankStacksAndPairedFields() throws Exception {
		JsonObject banking = compile("stacks", validYaml() + BANK_STACKS + PAIRED_FIELDS)
			.getAsJsonObject("banking");
		JsonObject stack = banking.getAsJsonArray("bank_stacks").get(0).getAsJsonObject();
		assertEquals(0xF2, stack.get("pointer").getAsInt());
		assertEquals(0xF3, stack.get("slots").getAsInt());
		assertEquals("RAM bank stack", stack.get("provenance").getAsString());
		JsonObject pair = banking.getAsJsonArray("paired_fields").get(0).getAsJsonObject();
		assertEquals("r6", pair.get("high").getAsString());
		assertEquals("r7", pair.get("low").getAsString());
		assertEquals(1, pair.get("offset").getAsInt());
	}

	@Test
	public void absentBankStacksAndPairedFieldsEmitNothing() throws Exception {
		JsonObject banking = compile("nostacks", validYaml()).getAsJsonObject("banking");
		assertFalse(banking.has("bank_stacks"));
		assertFalse(banking.has("paired_fields"));
	}

	@Test
	public void malformedBankStacksAndPairedFieldsAreRejected() throws Exception {
		expectError("stacknotlist", validYaml() + "  bank_stacks: 0xF2\n", "non-empty list");
		expectError("stackempty", validYaml() + "  bank_stacks: []\n", "non-empty list");
		expectError("stacknoprov", validYaml() + BANK_STACKS.replace(
			"      provenance: \"RAM bank stack\"\n", ""), "provenance");
		expectError("stacknoslots", validYaml() + BANK_STACKS.replace("      slots: 0xF3\n", ""),
			"slots");
		expectError("stackwide", validYaml() + BANK_STACKS.replace("0xF3", "0x10000"), "16-bit");
		expectError("stackextra", validYaml() + BANK_STACKS.replace("slots: 0xF3",
			"slots: 0xF3\n      depth: 4"), "unknown key 'depth'");
		expectError("stackdup", validYaml() + BANK_STACKS +
			"    - pointer: 0xF2\n      slots: 0x100\n      provenance: \"again\"\n",
			"listed twice");
		expectError("pairnotlist", validYaml() + "  paired_fields: r6\n", "non-empty list");
		expectError("pairnoprov", validYaml() + PAIRED_FIELDS.replace(
			"      provenance: \"R6 == R7 + 1\"\n", ""), "provenance");
		expectError("pairsame", validYaml() + PAIRED_FIELDS.replace("low: r7", "low: r6"),
			"same field");
		expectError("pairoffset0", validYaml() + PAIRED_FIELDS.replace("offset: 1", "offset: 0"),
			"offset must be");
		expectError("pairextra", validYaml() + PAIRED_FIELDS.replace("offset: 1",
			"offset: 1\n      width: 2"), "unknown key 'width'");
	}

	// ---- banking.shadow_commits (bead grm-hb6.26) ----

	private static final String SHADOW_COMMITS = """
		  shadow_commits:
		    - helper: 0xFFBE
		      cell: 0xF2
		      field: prg_bank
		      provenance: "PRG shadow committed by FUN_ffbe"
		""";

	@Test
	public void compilesShadowCommits() throws Exception {
		JsonObject banking =
			compile("shadow", validYaml() + SHADOW_COMMITS).getAsJsonObject("banking");
		JsonObject e = banking.getAsJsonArray("shadow_commits").get(0).getAsJsonObject();
		assertEquals(0xFFBE, e.get("helper").getAsInt());
		assertEquals(0xF2, e.get("cell").getAsInt());
		assertEquals("prg_bank", e.get("field").getAsString());
		assertEquals("PRG shadow committed by FUN_ffbe", e.get("provenance").getAsString());
	}

	@Test
	public void oneHelperMayCommitSeveralFieldsButNotTheSameFieldTwice() throws Exception {
		String second = """
			    - helper: 0xFFBE
			      cell: 0xF3
			      field: chr_bank
			      provenance: "CHR shadow committed by FUN_ffbe"
			""";
		JsonObject banking = compile("shtwo", validYaml() + SHADOW_COMMITS + second)
			.getAsJsonObject("banking");
		assertEquals(2, banking.getAsJsonArray("shadow_commits").size());
		expectError("shdup", validYaml() + SHADOW_COMMITS + SHADOW_COMMITS.replace(
			"  shadow_commits:\n", ""), "listed twice");
	}

	@Test
	public void absentShadowCommitsEmitNothing() throws Exception {
		assertFalse(compile("noshadow", validYaml()).getAsJsonObject("banking")
			.has("shadow_commits"));
	}

	@Test
	public void malformedShadowCommitsAreRejected() throws Exception {
		expectError("shnotlist", validYaml() + "  shadow_commits: 0xF2\n", "non-empty list");
		expectError("shempty", validYaml() + "  shadow_commits: []\n", "non-empty list");
		expectError("shnoprov", validYaml() + SHADOW_COMMITS.replace(
			"      provenance: \"PRG shadow committed by FUN_ffbe\"\n", ""), "provenance");
		expectError("shnofield", validYaml() + SHADOW_COMMITS.replace(
			"      field: prg_bank\n", ""), "field");
		expectError("shblankfield", validYaml() + SHADOW_COMMITS.replace("field: prg_bank",
			"field: \"  \""), "non-blank");
		expectError("shnumfield", validYaml() + SHADOW_COMMITS.replace("field: prg_bank",
			"field: 5"), "non-blank");
		expectError("shnohelper", validYaml() + SHADOW_COMMITS.replace(
			"    - helper: 0xFFBE\n      cell: 0xF2\n", "    - cell: 0xF2\n"), "helper");
		expectError("shwidehelper", validYaml() + SHADOW_COMMITS.replace("0xFFBE", "0x10000"),
			"16-bit");
		expectError("shwidecell", validYaml() + SHADOW_COMMITS.replace("0xF2", "0x10000"),
			"16-bit");
		expectError("shextra", validYaml() + SHADOW_COMMITS.replace("cell: 0xF2",
			"cell: 0xF2\n      mask: 3"), "unknown key 'mask'");
		expectError("shdup", validYaml() + SHADOW_COMMITS +
			"    - helper: 0xFFBE\n      cell: 0xF3\n      field: prg_bank\n" +
			"      provenance: \"again\"\n", "listed twice");
	}

	// ---- banking.shadow_bits (bead grm-hsv.14) ----

	private static final String SHADOW_BITS = """
		  shadow_bits:
		    - cell: 0x25
		      mask: 0xFE
		      value: 0x0E
		      provenance: "MMC1 Control shadow"
		""";

	@Test
	public void compilesShadowBits() throws Exception {
		JsonObject banking =
			compile("sbits", validYaml() + SHADOW_BITS).getAsJsonObject("banking");
		JsonObject e = banking.getAsJsonArray("shadow_bits").get(0).getAsJsonObject();
		assertEquals(0x25, e.get("cell").getAsInt());
		assertEquals(0xFE, e.get("mask").getAsInt());
		assertEquals(0x0E, e.get("value").getAsInt());
		assertEquals("MMC1 Control shadow", e.get("provenance").getAsString());
	}

	@Test
	public void malformedShadowBitsAreRejected() throws Exception {
		expectError("sbempty", validYaml() + "  shadow_bits: []\n", "non-empty list");
		expectError("sbnoprov", validYaml() + SHADOW_BITS.replace(
			"      provenance: \"MMC1 Control shadow\"\n", ""), "provenance");
		expectError("sbnomask", validYaml() + SHADOW_BITS.replace("      mask: 0xFE\n", ""),
			"mask");
		expectError("sbzeromask", validYaml() + SHADOW_BITS.replace("mask: 0xFE", "mask: 0"),
			"nonzero byte");
		expectError("sbwidemask", validYaml() + SHADOW_BITS.replace("mask: 0xFE", "mask: 0x100"),
			"nonzero byte");
		expectError("sboutside", validYaml() + SHADOW_BITS.replace("value: 0x0E", "value: 0x0F"),
			"outside mask");
		expectError("sbwidecell", validYaml() + SHADOW_BITS.replace("cell: 0x25", "cell: 0x10000"),
			"16-bit");
		expectError("sbextra", validYaml() + SHADOW_BITS.replace("cell: 0x25",
			"cell: 0x25\n      field: prg_mode"), "unknown key 'field'");
		expectError("sbdup", validYaml() + SHADOW_BITS + SHADOW_BITS.replace(
			"  shadow_bits:\n", ""), "listed twice");
	}

	// ---- banking.live_bank_sets (bead grm-5tl.20.5) ----

	private static final String LIVE_BANK_SETS = """
		  live_bank_sets:
		    - field: prg_bank
		      valueset: [0, 1, 2, 3, 4, 5]
		      request:
		        cell: 0x24
		        decode: "value - 1"
		        idle: [0]
		      applied: 0x23
		      provenance: "hand RE"
		""";

	@Test
	public void compilesLiveBankSets() throws Exception {
		JsonObject banking =
			compile("lbs", validYaml() + LIVE_BANK_SETS).getAsJsonObject("banking");
		JsonObject e = banking.getAsJsonArray("live_bank_sets").get(0).getAsJsonObject();
		assertEquals("prg_bank", e.get("field").getAsString());
		assertEquals(6, e.getAsJsonArray("valueset").size());
		JsonObject r = e.getAsJsonObject("request");
		assertEquals(0x24, r.get("cell").getAsInt());
		assertEquals("value - 1", r.get("decode").getAsString());
		assertEquals(0, r.getAsJsonArray("idle").get(0).getAsInt());
		assertEquals(0x23, e.get("applied").getAsInt());
		assertEquals("hand RE", e.get("provenance").getAsString());
	}

	@Test
	public void liveBankSetsRequestAndAppliedAreOptional() throws Exception {
		JsonObject e = compile("lbsmin", validYaml() + """
			  live_bank_sets:
			    - { field: prg_bank, valueset: [3, 1], provenance: "p" }
			""").getAsJsonObject("banking").getAsJsonArray("live_bank_sets").get(0)
			.getAsJsonObject();
		assertFalse(e.has("request"));
		assertFalse(e.has("applied"));
		assertEquals(3, e.getAsJsonArray("valueset").get(0).getAsInt());
	}

	@Test
	public void malformedLiveBankSetsAreRejected() throws Exception {
		String prov = "      provenance: \"hand RE\"\n";
		expectError("lbsnotlist", validYaml() + "  live_bank_sets: 5\n", "non-empty list");
		expectError("lbsempty", validYaml() + "  live_bank_sets: []\n", "non-empty list");
		expectError("lbsnoprov", validYaml() + LIVE_BANK_SETS.replace(prov, ""), "provenance");
		expectError("lbsblank", validYaml() + LIVE_BANK_SETS.replace("field: prg_bank",
			"field: \" \""), "non-blank");
		expectError("lbsnofield", validYaml() + LIVE_BANK_SETS.replace("field: prg_bank\n      ",
			""), "'field:'");
		expectError("lbsnovs", validYaml() + LIVE_BANK_SETS.replace(
			"valueset: [0, 1, 2, 3, 4, 5]", "valueset: []"), "non-empty list of integers");
		expectError("lbsneg", validYaml() + LIVE_BANK_SETS.replace("[0, 1, 2, 3, 4, 5]",
			"[0, -1]"), "negative");
		expectError("lbsdupval", validYaml() + LIVE_BANK_SETS.replace("[0, 1, 2, 3, 4, 5]",
			"[2, 2]"), "twice");
		expectError("lbsstrval", validYaml() + LIVE_BANK_SETS.replace("[0, 1, 2, 3, 4, 5]",
			"[a]"), "integers");
		expectError("lbswidecell", validYaml() + LIVE_BANK_SETS.replace("0x24", "0x10000"),
			"16-bit");
		expectError("lbswideapplied", validYaml() + LIVE_BANK_SETS.replace("0x23", "0x10000"),
			"16-bit");
		expectError("lbsnodecode", validYaml() + LIVE_BANK_SETS.replace(
			"        decode: \"value - 1\"\n", ""), "decode");
		expectError("lbsnocell", validYaml() + LIVE_BANK_SETS.replace("        cell: 0x24\n", ""),
			"'cell:'");
		expectError("lbsreqkey", validYaml() + LIVE_BANK_SETS.replace("idle: [0]",
			"idle: [0]\n        mask: 3"), "unknown key 'mask'");
		expectError("lbskey", validYaml() + LIVE_BANK_SETS.replace("applied: 0x23",
			"applied: 0x23\n      scope: 1"), "unknown key 'scope'");
		expectError("lbsidle", validYaml() + LIVE_BANK_SETS.replace("idle: [0]", "idle: 0"),
			"idle must be a list");
		expectError("lbsdupfield", validYaml() + LIVE_BANK_SETS + LIVE_BANK_SETS.replace(
			"  live_bank_sets:\n", ""), "listed twice");
	}

	/** {@code value} is the ONLY free term of a decode, and the grammar adds no operator. */
	@Test
	public void decodeAllowsOnlyValueAndTheExistingOperators() throws Exception {
		for (String ok : new String[] { "value", "value - 1", "(value * 2) + 1", "value >> 1",
			"0x10 + value" }) {
			compile("lbsok", validYaml() + LIVE_BANK_SETS.replace("value - 1", ok));
		}
		for (String bad : new String[] { "prg_bank", "last", "image_size", "value & 3", "value /",
			"(value", "value value" }) {
			expectError("lbsbad", validYaml() + LIVE_BANK_SETS.replace("value - 1", bad),
				"decode:");
		}
	}

	private void expectError(String name, String yaml, String messagePart) throws Exception {
		Path dir = tmp.getRoot().toPath();
		Path yamlPath = dir.resolve(name + ".yaml");
		Files.writeString(yamlPath, yaml);
		String[] args = { yamlPath.toString(), dir.resolve(name + ".gmap").toString() };
		IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
			() -> GameCompiler.main(args));
		assertTrue("expected error containing '" + messagePart + "', got: " + e.getMessage(),
			e.getMessage().contains(messagePart));
	}

	// ---- block: name grammar (bead grm-hb6.18) ----

	@Test
	public void blockNameGrammarAcceptsLoaderShapedAndOtherNames() {
		for (String ok : new String[] { "PRG_LO_B2", "W8000_M0_B5", "RAM", "WA000_B12", "W8000_M3_B1",
			"W8000_B0", "B2", "SRAM_BANK" }) {
			assertEquals(ok, GameCompiler.checkBlockName(ok, "ctx"));
		}
	}

	@Test
	public void blockNameGrammarRejectsBadNames() {
		for (String bad : new String[] { "", "   ", "W8000 B1", "W8000_B1\n", "W8000\t_B1",
			"W8000_B3x", "W8000_M0B5", "W8000_B05", "W8000_M01_B2", "W8000_B00" }) {
			IllegalArgumentException e = assertThrows("'" + bad + "'",
				IllegalArgumentException.class, () -> GameCompiler.checkBlockName(bad, "ctx"));
			assertTrue(e.getMessage(), e.getMessage().startsWith("ctx"));
		}
	}

	@Test
	public void everyBlockSiteIsGrammarChecked() throws Exception {
		expectError("symsetblock", validYaml() + SYMBOLS.replace("    default: true\n",
			"    default: true\n    block: W8000_B05\n"), "overlay suffix");
		expectError("symentryblock", validYaml() + SYMBOLS.replace("W8000_M3_B1", "W8000_M0B5"),
			"overlay suffix");
		expectError("symblank", validYaml() + SYMBOLS.replace("W8000_M3_B1", "\"\""), "blank");
		expectError("sitesblock", validYaml() + SWITCH_SITES.replace("PRG_LO_B1", "PRG_LO_B1x"),
			"overlay suffix");
		expectError("sitesblockspace", validYaml() + SWITCH_SITES.replace("PRG_LO_B1", "\"PRG LO\""),
			"whitespace");
	}

	// ---- comments: carrier (bead grm-hb6.18) ----

	private static final String COMMENTS = """
		comments:
		  - set: notes
		    default: on
		    provenance: "me"
		    inline:
		      - { addr: 0x1000, plate: "top", eol: "side" }
		      - { addr: 0x1004, block: W8000_M0_B5, pre: "p", post: "q", repeatable: "r" }
		""";

	@Test
	public void compilesCommentSets() throws Exception {
		JsonObject doc = compile("cmts", validYaml() + COMMENTS);
		JsonObject set = doc.getAsJsonArray("comments").get(0).getAsJsonObject();
		assertEquals("notes", set.get("set").getAsString());
		assertTrue(set.get("default").getAsBoolean());
		assertEquals("me", set.get("provenance").getAsString());
		JsonObject e0 = set.getAsJsonArray("entries").get(0).getAsJsonObject();
		assertEquals(0x1000, e0.get("addr").getAsInt());
		assertEquals("top", e0.get("plate").getAsString());
		assertEquals("side", e0.get("eol").getAsString());
		JsonObject e1 = set.getAsJsonArray("entries").get(1).getAsJsonObject();
		assertEquals("W8000_M0_B5", e1.get("block").getAsString());
		assertEquals("r", e1.get("repeatable").getAsString());
	}

	@Test
	public void commentSetsMayShareANameWithASymbolsSet() throws Exception {
		compile("cmtshare", validYaml() + SYMBOLS + COMMENTS.replace("notes", "mine"));
	}

	@Test
	public void rejectsBadCommentSets() throws Exception {
		expectError("cmtnone", validYaml() + COMMENTS.replace("{ addr: 0x1000, plate: \"top\", eol: \"side\" }",
			"{ addr: 0x1000 }"), "carries no comment");
		expectError("cmtunk", validYaml() + COMMENTS.replace("plate: \"top\"", "banner: \"top\""),
			"unknown key 'banner'");
		expectError("cmtdup", validYaml() + COMMENTS.replace("0x1004, block: W8000_M0_B5,",
			"0x1000,"), "listed twice");
		expectError("cmtnoprov", validYaml() + COMMENTS.replace("    provenance: \"me\"\n", ""),
			"provenance");
		expectError("cmtnodef", validYaml() + COMMENTS.replace("    default: on\n", ""), "default");
		expectError("cmtbaddef", validYaml() + COMMENTS.replace("default: on", "default: maybe"),
			"unrecognized default");
		expectError("cmtblock", validYaml() + COMMENTS.replace("W8000_M0_B5", "W8000_B05"),
			"overlay suffix");
		expectError("cmtblank", validYaml() + COMMENTS.replace("\"top\"", "\"  \""), "blank");
		expectError("cmtdupset", validYaml() + COMMENTS +
			COMMENTS.replace("comments:\n", ""), "duplicate comments set");
		expectError("cmtnoinline", validYaml() + """
			comments:
			  - { set: x, default: on, provenance: "p" }
			""", "inline");
	}
}
