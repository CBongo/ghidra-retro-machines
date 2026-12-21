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
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.Test;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

/** grm-9nxj.41.6: the {@code cell_values} hint's property format and parser (pure JUnit). */
public class DescriptorCellValuesTest {

	private static JsonObject doc() {
		return JsonParser.parseString("""
			{"schema": 2, "cell_values": [
			  {"cell": 159, "values": [0, 1, 2, 3, 129, 131], "provenance": "census"},
			  {"cell": 16, "values": [7], "provenance": "p"}]}
			""").getAsJsonObject();
	}

	@Test
	public void roundTrips() {
		String spec = DescriptorHints.formatCellValues(doc(), "games/x.gmap");
		JsonObject root = JsonParser.parseString(spec).getAsJsonObject();
		assertEquals("games/x.gmap", root.get("source").getAsString());
		JsonArray cells = root.getAsJsonArray("cells");
		assertEquals(2, cells.size());
		assertTrue("provenance rides along for the exporter (grm-hb6.34)",
			cells.get(0).getAsJsonObject().has("provenance"));

		List<String> problems = new ArrayList<>();
		Map<Long, Set<Integer>> parsed = DescriptorHints.parseCellValues(spec, problems);
		assertTrue(problems.isEmpty());
		assertEquals(Set.of(0, 1, 2, 3, 0x81, 0x83), parsed.get(0x9fL));
		assertEquals(Set.of(7), parsed.get(0x10L));
		assertEquals(2, parsed.size());
	}

	@Test
	public void absentHintFormatsToNullAndParsesToEmpty() {
		assertNull(DescriptorHints.formatCellValues(new JsonObject(), "s"));
		assertNull(DescriptorHints.formatCellValues(null, "s"));
		List<String> problems = new ArrayList<>();
		assertTrue(DescriptorHints.parseCellValues((String) null, problems).isEmpty());
		assertTrue(DescriptorHints.parseCellValues("  ", problems).isEmpty());
		assertTrue(problems.isEmpty());
	}

	@Test
	public void malformedPropertyIsReportedAndApplied_asNothing() {
		for (String bad : new String[] { "not json",
			"{\"cells\": [{\"cell\": 1, \"values\": [256]}]}",
			"{\"cells\": [{\"cell\": 1, \"values\": []}]}",
			"{\"cells\": [{\"cell\": 1}]}" }) {
			List<String> problems = new ArrayList<>();
			assertTrue(bad, DescriptorHints.parseCellValues(bad, problems).isEmpty());
			assertEquals(bad, 1, problems.size());
		}
	}
}
