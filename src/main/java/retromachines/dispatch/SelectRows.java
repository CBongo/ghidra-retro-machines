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
package retromachines.dispatch;

import java.util.ArrayList;
import java.util.List;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import retromachines.banking.BoardDescriptorModel;
/**
 * Per-window {@code select:} rows of a compiled {@code .map} (bead grm-1.10.23, design in
 * {@code docs/apple2-memory-map.md} sections 3 and 4). An enumerated window carrying rows is
 * resolved against the board state by the FIRST row whose {@code (state & mask) == match}; the
 * window is then absent from the global {@code banking.states} table.
 * <p>
 * This is the one evaluator: {@link BoardDescriptorModel}'s state-to-occupant lookup, the
 * analyzer's write-target resolution and the loader's home-occupant choice all call
 * {@link #resolve}.
 */
public final class SelectRows {

	/**
	 * One compiled row. {@code write} is null when the row did not name one (the read occupant's
	 * own {@code on_write}, else the read occupant, applies); the string {@code none} means
	 * writes vanish, exactly as {@code on_write: none}.
	 */
	public record Row(int mask, int match, String read, String write) {
		boolean matches(int state) {
			return (state & mask) == match;
		}
	}

	private SelectRows() {}

	/** The first row matching {@code state}, or null when none does (or {@code rows} is empty). */
	public static Row resolve(List<Row> rows, int state) {
		for (Row row : rows) {
			if (row.matches(state)) {
				return row;
			}
		}
		return null;
	}

	/** The union of the state bits any row looks at: the bits that decide this window. */
	public static int unionMask(List<Row> rows) {
		int mask = 0;
		for (Row row : rows) {
			mask |= row.mask();
		}
		return mask;
	}

	/** Parses a window's compiled {@code select} array (absent -> empty list). */
	public static List<Row> parse(JsonObject window) {
		if (!window.has("select")) {
			return List.of();
		}
		List<Row> rows = new ArrayList<>();
		for (JsonElement e : window.getAsJsonArray("select")) {
			JsonObject r = e.getAsJsonObject();
			rows.add(new Row(r.get("mask").getAsInt(), r.get("match").getAsInt(),
				r.get("read").getAsString(),
				r.has("write") ? r.get("write").getAsString() : null));
		}
		return List.copyOf(rows);
	}
}
