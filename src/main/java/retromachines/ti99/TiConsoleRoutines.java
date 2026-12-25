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
package retromachines.ti99;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import retromachines.descriptor.DescriptorResources;

/**
 * What the console's routines do, by the number that GPL's {@code CALL} and {@code XML}, and the linking routines of
 * machine code, pick them with (bead grm-1.12.14). The names are the ones of the machine descriptors.
 */
final class TiConsoleRoutines {
	private static final String ROM_MAP = "machines/ti994a.map";
	private static final String ROM_SET = "ti-console-rom";
	private static final String GROM_MAP = "machines/ti994a-grom.map";
	private static final String GROM_SET = "ti-console-grom";
	/** How the comment of a ROM routine with a number begins. */
	private static final Pattern NUMBER = Pattern.compile("XML >([0-9A-F]{2}): (.*)");

	private final Map<Integer, String> xml = new HashMap<>();
	private final Map<Integer, String> grom = new HashMap<>();

	/**
	 * Reads the names.
	 *
	 * @throws IOException when a descriptor cannot be read
	 */
	TiConsoleRoutines() throws IOException {
		for (JsonObject e : entries(ROM_MAP, ROM_SET)) {
			Matcher m = NUMBER.matcher(comment(e));
			if (m.matches()) {
				xml.put(Integer.parseInt(m.group(1), 16), name(e) + ", " + m.group(2));
			}
		}
		for (JsonObject e : entries(GROM_MAP, GROM_SET)) {
			grom.put(e.get("addr").getAsInt(), name(e) + ", " + comment(e));
		}
	}

	/** The routine that {@code XML} runs for this number, or null. */
	String xml(int number) {
		return xml.get(number);
	}

	/** The GPL routine at this address, or null. */
	String grom(int address) {
		return grom.get(address);
	}

	private static List<JsonObject> entries(String map, String set) throws IOException {
		List<JsonObject> found = new ArrayList<>();
		for (JsonElement s : DescriptorResources.loadMap(map).getAsJsonArray("symbols")) {
			if (s.getAsJsonObject().get("set").getAsString().equals(set)) {
				s.getAsJsonObject().getAsJsonArray("entries").forEach(e -> found.add(e.getAsJsonObject()));
			}
		}
		return found;
	}

	private static String name(JsonObject e) {
		return e.get("name").getAsString();
	}

	private static String comment(JsonObject e) {
		return e.has("comment") ? e.get("comment").getAsString() : "";
	}

	static String hex(int value) {
		return String.format(Locale.ROOT, ">%04X", value);
	}
}
