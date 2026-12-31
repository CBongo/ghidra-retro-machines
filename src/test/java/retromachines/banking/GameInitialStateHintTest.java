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
package retromachines.banking;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import ghidra.app.util.importer.MessageLog;

/**
 * Load-time folding of a curated game descriptor's {@code banking.initial_state} hint (bead
 * {@code grm-hb6.12}) into an already-resolved packed power-on state:
 * {@link BoardStateFields#applyGameInitialStateHint}. Same tier and same Gson-in/numbers-out
 * style as {@link InitialStateResolutionTest}, which covers the board-only half of this same
 * seam ({@code banking.initial_state_expr}, bead {@code grm-y0ml}) that this hint is folded in
 * AFTER.
 */
public class GameInitialStateHintTest {

	/** nes_mmc3's shape, reduced to the one field the smb3 hint names plus a neighbor, so a
	 *  packing bug that clobbers an adjacent field is visible. LSB-first: select(3), prg_mode(1)
	 *  at bit 3, r6(2) at bit 4. */
	private static final String MMC3_SHAPE = """
			{
			  "banking": {
			    "initial_state": 9,
			    "state": [
			      { "name": "select",   "bits": 3 },
			      { "name": "prg_mode", "bits": 1 },
			      { "name": "r6",       "bits": 2 }
			    ]
			  }
			}
			""";

	/** MMC5's shape: the same register at 16 and at 8 KiB, and a bank number wider than the image. */
	private static final String MMC5_SHAPE = """
			{
			  "layouts": [
			    { "when": { "mode": 2 }, "windows": [
			      { "name": "W", "start": 32768, "end": 49151, "size": 16384,
			        "maps": { "expr": "(bank >> 1) * 0x4000" } } ] },
			    { "when": { "mode": 3 }, "windows": [
			      { "name": "W", "start": 32768, "end": 40959, "size": 8192,
			        "maps": { "expr": "bank * 0x2000" } } ] }
			  ],
			  "banking": {
			    WRAP
			    "initial_state": 3,
			    "state": [ { "name": "mode", "bits": 2 }, { "name": "bank", "bits": 7 } ]
			  }
			}
			""";

	private static final long IMAGE_SIZE = 0x40000;

	private static JsonObject json(String text) {
		return JsonParser.parseString(text).getAsJsonObject();
	}

	private static JsonObject gameDoc(String bankingInitialState) {
		return json("{ \"banking\": { \"initial_state\": " + bankingInitialState + " } }");
	}

	@Test
	public void hintFieldPacksIntoTheRightBits() {
		MessageLog log = new MessageLog();
		// select=1 (bits 0-2), r6=2 (bits 4-5) -> literal 9 = 0b01001 has select=1, prg_mode=1,
		// r6=0. Hint sets prg_mode to 0: expect select and r6 untouched, prg_mode bit cleared.
		Long result = BoardStateFields.applyGameInitialStateHint(json(MMC3_SHAPE), 9L,
			gameDoc("{ \"prg_mode\": 0 }"), "games/test.gmap", IMAGE_SIZE, log);
		assertEquals(Long.valueOf(1), result); // 0b00001: select=1, prg_mode=0, r6=0
	}

	@Test
	public void hintBeatsTheCompiledLiteral() {
		MessageLog log = new MessageLog();
		// literal prg_mode is 1 (bit 3 of 9); hint sets it to... itself would be a no-op test,
		// so flip it and confirm the packed result actually changed.
		Long result = BoardStateFields.applyGameInitialStateHint(json(MMC3_SHAPE), 9L,
			gameDoc("{ \"prg_mode\": 0 }"), "games/test.gmap", IMAGE_SIZE, log);
		assertEquals("hint must change the packed value away from the compiled literal",
			Long.valueOf(1), result);
	}

	@Test
	public void hintAppliesAfterAndOverInitialStateExpr() {
		MessageLog log = new MessageLog();
		// Simulates the caller sequence in NesRomLoader.load: resolveInitialState runs first
		// (here stood in for by a hand-resolved value, since this method only sees its output),
		// then the game hint is folded in on top and must win.
		String boardWithExpr = MMC3_SHAPE.replace("\"initial_state\": 9,",
			"\"initial_state\": 9, \"initial_state_expr\": { \"r6\": \"image_size\" },");
		long afterExpr = 9L | (3L << 4); // pretend the expr resolved r6 to 3
		Long result = BoardStateFields.applyGameInitialStateHint(json(boardWithExpr), afterExpr,
			gameDoc("{ \"r6\": 1 }"), "games/test.gmap", IMAGE_SIZE, log);
		assertEquals(Long.valueOf(9L | (1L << 4)), result);
		assertTrue("overriding an initial_state_expr field must be logged",
			log.toString().contains("overrides"));
		assertTrue(log.toString(), log.toString().contains("r6"));
	}

	/** Applies {@code bank: 126} on a board with {@code wrap}; returns the bank that results. */
	private static long bankAfterHint(String wrap, long imageSize, MessageLog log) {
		Long result = BoardStateFields.applyGameInitialStateHint(
			json(MMC5_SHAPE.replace("WRAP", wrap)), 3L, gameDoc("{ \"bank\": 126 }"),
			"games/test.gmap", imageSize, log);
		assertEquals("the mode keeps its value", 3L, result & 3);
		return result >> 2;
	}

	/** Bead grm-wygk: rtk2 writes bank 126 on a cartridge of 32 banks. */
	@Test
	public void bankBeyondTheImageWrapsAsTheBoardSays() {
		MessageLog log = new MessageLog();
		assertEquals(30, bankAfterHint("\"bank_wrap\": \"image\",", IMAGE_SIZE, log));
		assertTrue(log.toString(), log.toString().contains("wraps to bank 30"));
		assertEquals(14, bankAfterHint("\"bank_wrap\": 15,", IMAGE_SIZE, new MessageLog()));
		assertEquals("the image has the bank", 126,
			bankAfterHint("\"bank_wrap\": \"image\",", 0x100000, new MessageLog()));
	}

	@Test
	public void bankBeyondTheImageIsRefusedWithoutAWrap() {
		MessageLog log = new MessageLog();
		assertEquals(0, bankAfterHint("", IMAGE_SIZE, log));
		assertTrue(log.toString(), log.toString().contains("names no bank"));
		assertEquals("no power of two", 0,
			bankAfterHint("\"bank_wrap\": \"image\",", 0x60000, new MessageLog()));
	}

	@Test
	public void noHintLeavesTheResolvedValueUntouched() {
		MessageLog log = new MessageLog();
		JsonObject gameDoc = json("{ \"game\": { \"id\": \"x\" } }"); // no banking at all
		assertEquals(Long.valueOf(9), BoardStateFields.applyGameInitialStateHint(
			json(MMC3_SHAPE), 9L, gameDoc, "games/test.gmap", IMAGE_SIZE, log));
		assertEquals("", log.toString().trim());
	}

	// --- refusal paths (CLAUDE.md: log and refuse that one field, never throw/guess) ---

	@Test
	public void unknownFieldNameIsRefusedAndLogged() {
		MessageLog log = new MessageLog();
		Long result = BoardStateFields.applyGameInitialStateHint(json(MMC3_SHAPE), 9L,
			gameDoc("{ \"nope\": 1 }"), "games/test.gmap", IMAGE_SIZE, log);
		assertEquals("unknown field must leave the packed value untouched", Long.valueOf(9),
			result);
		assertTrue(log.toString(), log.toString().contains("nope"));
		assertTrue(log.toString(), log.toString().contains("not a banking.state field"));
	}

	@Test
	public void outOfRangeValueIsRefusedAndLogged() {
		MessageLog log = new MessageLog();
		// prg_mode is 1 bit wide; 2 does not fit.
		Long result = BoardStateFields.applyGameInitialStateHint(json(MMC3_SHAPE), 9L,
			gameDoc("{ \"prg_mode\": 2 }"), "games/test.gmap", IMAGE_SIZE, log);
		assertEquals("out-of-range value must leave the field at its previously resolved value",
			Long.valueOf(9), result);
		assertTrue(log.toString(), log.toString().contains("does not fit"));
		assertTrue(log.toString(), log.toString().contains("prg_mode"));
	}

	@Test
	public void hintOnABoardWithNoResolvedInitialStateIsRefusedWhole() {
		MessageLog log = new MessageLog();
		// resolveInitialState returns null when the board descriptor has no banking.initial_state
		// at all (e.g. NROM) -- nothing to fold a field value into.
		Long result = BoardStateFields.applyGameInitialStateHint(json("{}"), null,
			gameDoc("{ \"prg_mode\": 1 }"), "games/test.gmap", IMAGE_SIZE, log);
		assertNull(result);
		assertTrue(log.toString(), log.toString().contains("no banking.initial_state"));
	}

	@Test
	public void malformedHintValueIsRefusedAndLogged() {
		MessageLog log = new MessageLog();
		JsonObject gameDoc =
			json("{ \"banking\": { \"initial_state\": { \"prg_mode\": \"not-a-number\" } } }");
		Long result = BoardStateFields.applyGameInitialStateHint(json(MMC3_SHAPE), 9L, gameDoc,
			"games/test.gmap", IMAGE_SIZE, log);
		assertEquals(Long.valueOf(9), result);
		assertTrue(log.toString(), log.toString().contains("prg_mode"));
	}

	// ------------------------------------------------------------------
	// grm-ic5.1: a hint naming the LAYOUT mode field is a known mode (liveMode)
	// ------------------------------------------------------------------

	/** nes_mmc1's shape, reduced: prg_mode(2) at bit 2 selects one of four layouts, each with a
	 *  one-window set. Literal 12 = prg_mode 3, the control register's reset value. */
	private static final String MMC1_SHAPE = """
			{
			  "banking": {
			    "initial_state": 12,
			    "state": [
			      { "name": "mirroring", "bits": 2 },
			      { "name": "prg_mode",  "bits": 2 },
			      { "name": "prg_bank",  "bits": 4 }
			    ]
			  },
			  "windows": [],
			  "layouts": [
			    { "when": { "prg_mode": 0 }, "windows": [ { "name": "W8000", "start": 32768,
			      "end": 65535, "maps": { "expr": "0" } } ] },
			    { "when": { "prg_mode": 1 }, "windows": [ { "name": "W8000", "start": 32768,
			      "end": 65535, "maps": { "expr": "1" } } ] },
			    { "when": { "prg_mode": 2 }, "windows": [ { "name": "W8000", "start": 32768,
			      "end": 49151, "maps": { "expr": "2" } } ] },
			    { "when": { "prg_mode": 3 }, "windows": [ { "name": "W8000", "start": 32768,
			      "end": 49151, "maps": { "expr": "3" } } ] }
			  ]
			}
			""";

	@Test
	public void hintedLayoutModeIsReturned() {
		assertEquals(Integer.valueOf(0), BoardStateFields.gameHintedLayoutMode(json(MMC1_SHAPE),
			12L, gameDoc("{ \"prg_mode\": 0 }")));
	}

	@Test
	public void hintNotNamingTheLayoutFieldStatesNoMode() {
		// megaman2's shape: a prg_bank hint moves the home bank but says nothing about the mode.
		assertNull(BoardStateFields.gameHintedLayoutMode(json(MMC1_SHAPE), 12L,
			gameDoc("{ \"prg_bank\": 14 }")));
	}

	@Test
	public void refusedHintValuesStateNoMode() {
		// Every case applyGameInitialStateHint refuses must also be refused here, or a hint that
		// did not move the home layout could still license suppression.
		assertNull(BoardStateFields.gameHintedLayoutMode(json(MMC1_SHAPE), 12L,
			gameDoc("{ \"prg_mode\": 4 }")));
		assertNull(BoardStateFields.gameHintedLayoutMode(json(MMC1_SHAPE), 12L,
			gameDoc("{ \"prg_mode\": \"zero\" }")));
		assertNull(BoardStateFields.gameHintedLayoutMode(json(MMC1_SHAPE), null,
			gameDoc("{ \"prg_mode\": 0 }")));
	}

	@Test
	public void boardWithoutLayoutsStatesNoMode() {
		// MMC3_SHAPE has a prg_mode state field but no layouts: nothing to suppress.
		assertNull(BoardStateFields.gameHintedLayoutMode(json(MMC3_SHAPE), 9L,
			gameDoc("{ \"prg_mode\": 0 }")));
	}

	@Test
	public void hintedModeSuppressesTheOtherLayoutsInstances() {
		JsonObject map = json(MMC1_SHAPE);
		Integer mode = BoardStateFields.gameHintedLayoutMode(map, 12L,
			gameDoc("{ \"prg_mode\": 0 }"));
		WindowPlanner.LayoutPlan plan =
			WindowPlanner.planWindows(map, new MessageLog(), "test.map", mode);
		// grm-ic5 increment 2: the one surviving instance is collapsed to a mode-invariant
		// window (unqualified overlay names), and the mode field is still reported.
		assertEquals(0, plan.varying().size());
		assertEquals(1, plan.invariant().size());
		assertEquals("W8000", plan.invariant().get(0).name());
		assertEquals("0", plan.invariant().get(0).expr()); // the mode-0 layout's own instance
		assertEquals(65535, plan.invariant().get(0).end());
		assertNull(plan.invariant().get(0).modeValue());
		assertEquals("prg_mode", plan.modeField());
		WindowPlanner.LayoutPlan unknown =
			WindowPlanner.planWindows(map, new MessageLog(), "test.map", null);
		assertEquals(4, unknown.varying().size());
		assertEquals(0, unknown.invariant().size());
	}

	@Test
	public void assumedModeNeedsTheBoardOptIn() {
		// MMC1_SHAPE does not opt in: its power-on mode is never assumed known.
		assertNull(BoardStateFields.assumedLayoutMode(json(MMC1_SHAPE), 12L));
		JsonObject optedIn = json(MMC1_SHAPE);
		optedIn.getAsJsonObject("banking").addProperty("assume_initial_layout_mode", true);
		// Literal 12 = prg_mode 3 (bits 2-3); a hint-moved state (0 = prg_mode 0) is honoured.
		assertEquals(Integer.valueOf(3), BoardStateFields.assumedLayoutMode(optedIn, 12L));
		assertEquals(Integer.valueOf(0), BoardStateFields.assumedLayoutMode(optedIn, 0L));
		assertNull(BoardStateFields.assumedLayoutMode(optedIn, null));
		// A board with no layouts has no layout field to assume, opt-in or not.
		JsonObject noLayouts = json(MMC3_SHAPE);
		noLayouts.getAsJsonObject("banking").addProperty("assume_initial_layout_mode", true);
		assertNull(BoardStateFields.assumedLayoutMode(noLayouts, 9L));
	}

	@Test
	public void layoutModeVariesIsReadFromTheGameDescriptor() {
		assertTrue(BoardStateFields.gameLayoutModeVaries(
			json("{ \"banking\": { \"layout_mode_varies\": true } }")));
		assertTrue(!BoardStateFields.gameLayoutModeVaries(
			json("{ \"banking\": { \"layout_mode_varies\": false } }")));
		assertTrue(!BoardStateFields.gameLayoutModeVaries(gameDoc("{ \"prg_mode\": 0 }")));
		assertTrue(!BoardStateFields.gameLayoutModeVaries(json("{}")));
	}

	@Test
	public void modeOutsideTheLayoutsCollapsesNothing() {
		// A liveMode no layout's when: names is a descriptor/image mismatch, not a licence to
		// delete or rename anything: every mode's instances stay varying.
		WindowPlanner.LayoutPlan plan =
			WindowPlanner.planWindows(json(MMC1_SHAPE), new MessageLog(), "test.map", 9);
		assertEquals(4, plan.varying().size());
		assertEquals(0, plan.invariant().size());
	}
}
