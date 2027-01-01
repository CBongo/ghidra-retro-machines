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
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Opcodes in a row that do the same with a different number (bead grm-m36q.25): "acc = 0" to
 * "acc = 0xf" is one instruction whose operand is in the opcode byte.
 *
 * @param text what they do, with {@code N} for the number
 * @param values the numbers, in words
 * @param size how many opcodes they are
 */
record OpcodeFamily(String text, String values, int size) {

	private static final int MIN_SIZE = 3;
	/** A number, or a variable in the frame. Parameters and local variables are two families. */
	private static final Pattern VALUE =
		Pattern.compile("(?<![\\w$])(?:0x[0-9a-f]+|[0-9]+|local_[0-9a-f]+|param[0-9]+)\\b");

	/**
	 * Finds the family at the start of a list.
	 *
	 * @param texts what each opcode does, in order
	 * @return the longest family that starts with the first one, or null
	 */
	static OpcodeFamily of(List<String> texts) {
		OpcodeFamily best = null;
		if (texts.size() < MIN_SIZE) {
			return null;
		}
		Matcher m = VALUE.matcher(texts.get(0));
		while (m.find()) {
			String before = texts.get(0).substring(0, m.start());
			String after = texts.get(0).substring(m.end());
			List<String> values = new ArrayList<>();
			for (String t : texts) {
				int end = t.length() - after.length();
				String v = end < before.length() || !t.startsWith(before) || !t.endsWith(after)
						? "" : t.substring(before.length(), end);
				if (!VALUE.matcher(v).matches() || !kind(v).equals(kind(m.group())) ||
					values.contains(v)) {
					break;
				}
				values.add(v);
			}
			if (values.size() >= MIN_SIZE && (best == null || values.size() > best.size)) {
				best = new OpcodeFamily(before + "N" + after, inWords(values), values.size());
			}
		}
		return best;
	}

	private static String kind(String value) {
		return value.startsWith("local_") ? "local"
				: value.startsWith("param") ? "param" : "number";
	}

	private static String code(String value) {
		return "`" + value + "`";
	}

	/** The number in a value. */
	private static int number(String value) {
		return value.startsWith("local_") ? Integer.parseInt(value.substring(6), 16)
				: value.startsWith("param") ? Integer.parseInt(value.substring(5))
						: Integer.decode(value);
	}

	private static String inWords(List<String> values) {
		String last = values.get(values.size() - 1);
		int step = number(values.get(1)) - number(values.get(0));
		for (int n = 1; n < values.size(); n++) {
			if (number(values.get(n)) - number(values.get(n - 1)) != step) {
				return values.stream().map(OpcodeFamily::code).collect(Collectors.joining(", "));
			}
		}
		return code(values.get(0)) + " to " + code(last) +
			(Math.abs(step) == 1 ? "" : ", every " + Math.abs(step));
	}
}
