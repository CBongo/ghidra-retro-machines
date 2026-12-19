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

import java.util.Map;
import java.util.Set;

import org.junit.Test;

import com.google.gson.JsonParser;

import ghidra.app.util.importer.MessageLog;
import retromachines.banking.BoardDescriptorModel.BoardModel;

/**
 * The {@code bank ->} comment body on a select-row board (bead grm-1.10.38): raw packed number,
 * the fields THIS switch deposited, only the windows that differ from reset with read and write
 * split, then via and the uncertainty tail. Pure: no program is needed to render a body.
 */
public class SelectRowBankCommentTest {

	/** R (bit 0) and W (bit 1) pick main/aux for two RAM windows; LC (R) is ROM or RAM, write-split. */
	private static final String BOARD = """
			{
			  "banking": {
			    "initial_state": 0,
			    "mechanisms": [ { "strategy": "soft-switch" } ],
			    "state": [ { "name": "R", "bits": 1 }, { "name": "W", "bits": 1 } ]
			  },
			  "windows": [
			    { "name": "W1", "start": 512, "end": 1023,
			      "occupants": [ { "name": "W1_MAIN", "kind": "ram" }, { "name": "W1_AUX", "kind": "ram" } ],
			      "select": [
			        { "mask": 3, "match": 0, "read": "W1_MAIN", "write": "W1_MAIN" },
			        { "mask": 3, "match": 1, "read": "W1_AUX", "write": "W1_MAIN" },
			        { "mask": 3, "match": 2, "read": "W1_MAIN", "write": "W1_AUX" },
			        { "mask": 3, "match": 3, "read": "W1_AUX", "write": "W1_AUX" } ] },
			    { "name": "W2", "start": 1024, "end": 2047,
			      "occupants": [ { "name": "W2_MAIN", "kind": "ram" }, { "name": "W2_AUX", "kind": "ram" } ],
			      "select": [
			        { "mask": 3, "match": 0, "read": "W2_MAIN", "write": "W2_MAIN" },
			        { "mask": 3, "match": 1, "read": "W2_AUX", "write": "W2_MAIN" },
			        { "mask": 3, "match": 2, "read": "W2_MAIN", "write": "W2_AUX" },
			        { "mask": 3, "match": 3, "read": "W2_AUX", "write": "W2_AUX" } ] },
			    { "name": "LC", "start": 53248, "end": 57343,
			      "occupants": [ { "name": "ROM_D", "kind": "rom" }, { "name": "LC_A", "kind": "ram" } ],
			      "select": [
			        { "mask": 1, "match": 0, "read": "ROM_D", "write": "LC_A" },
			        { "mask": 1, "match": 1, "read": "LC_A", "write": "LC_A" } ] }
			  ]
			}
			""";

	private static BoardModel board() {
		return BoardModel.parse(JsonParser.parseString(BOARD).getAsJsonObject(), new MessageLog(),
			"SelectRowBankCommentTest", "test.json");
	}

	private static String body(BankState state, String via, int deposit, BankState inState) {
		return BankAnnotationAdapter.bankCommentBody(state, board(), Map.<String, Set<Integer>> of(),
			via, deposit, inState);
	}

	/** The reset state, fully known: what a site is entered with when nothing was switched yet. */
	private static final BankState RESET = new BankState(3, 0);

	@Test
	public void writeSplitGroupsAdjacentWindowsWithTheSameSplit() {
		// W=1 only: both RAM windows read MAIN and write AUX; LC is untouched
		assertEquals("2 W=1 (W1..W2: read MAIN, write AUX)",
			body(new BankState(3, 2), "", 2, RESET));
	}

	@Test
	public void resetStateListsNoWindowsAndAssumedBitsTailSurvives() {
		assertEquals("0? R=0 [assumed from initial: W]", body(new BankState(1, 0), "", 1, RESET));
	}

	@Test
	public void viaSitsBeforeTheTailAndMovedWindowsAreNamedPerSplit() {
		// R=1 W=0: read AUX, write MAIN on both RAM windows; LC reads RAM (write unchanged)
		assertEquals("1? R=1 (W1..W2: read AUX, write MAIN; LC: A) via FUN_x " +
			"[assumed from initial: W]", body(new BankState(1, 1), " via FUN_x", 1, RESET));
	}

	@Test
	public void reselectingTheCurrentStateListsNoWindowAndOmitsTheParentheses() {
		BankState current = new BankState(3, 2);
		assertEquals("2 W=1", body(current, "", 2, current));
	}

	@Test
	public void windowsWhoseBeforeOccupantIsUnknownCountAsChanged() {
		// nothing known on entry: every window's before-occupant is unknown, so all are listed
		assertEquals("2 W=1 (W1..W2: read MAIN, write AUX; LC: read ROM_D, write A)",
			body(new BankState(3, 2), "", 2, new BankState(0, 0)));
	}
}
