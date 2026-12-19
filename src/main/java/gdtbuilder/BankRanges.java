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

import java.util.ArrayList;
import java.util.List;

/**
 * Parser for the compact bank-range notation of a region's {@code mirror_banks:} (bead
 * grm-9nxj.87), e.g. {@code "00-3F,80-BF"}: comma-separated items, each one hex bank
 * {@code NN} or an inclusive hex range {@code NN-MM} with {@code NN <= MM}, every bank in
 * {@code 00-FF}. Banks are one or two hex digits; whitespace around items is ignored. Lives
 * in {@code gdtbuilder} so the build-time validator and the run-time reader share one parser.
 */
public final class BankRanges {

	private BankRanges() {
	}

	/**
	 * Parses {@code spec} into a 256-entry membership table.
	 *
	 * @throws IllegalArgumentException when the string is empty, an item is malformed or not
	 *             hexadecimal, a bank is outside {@code 00-FF}, or a range runs backwards
	 */
	public static boolean[] parse(String spec) {
		if (spec == null || spec.isBlank()) {
			throw new IllegalArgumentException("bank range list is empty");
		}
		boolean[] banks = new boolean[256];
		for (String item : spec.split(",", -1)) {
			String t = item.trim();
			if (t.isEmpty()) {
				throw new IllegalArgumentException("empty item in bank range list '" + spec + "'");
			}
			int dash = t.indexOf('-');
			int lo = bank(dash < 0 ? t : t.substring(0, dash), spec);
			int hi = dash < 0 ? lo : bank(t.substring(dash + 1), spec);
			if (lo > hi) {
				throw new IllegalArgumentException(
					"bank range '" + t + "' runs backwards in '" + spec + "'");
			}
			for (int b = lo; b <= hi; b++) {
				banks[b] = true;
			}
		}
		return banks;
	}

	/** The listed banks in ascending order. */
	public static List<Integer> list(boolean[] banks) {
		List<Integer> out = new ArrayList<>();
		for (int b = 0; b < banks.length; b++) {
			if (banks[b]) {
				out.add(b);
			}
		}
		return out;
	}

	private static int bank(String text, String spec) {
		String t = text.trim();
		if (t.isEmpty() || t.length() > 2) {
			throw new IllegalArgumentException(
				"bank '" + t + "' in '" + spec + "' is not one or two hex digits (00-FF)");
		}
		for (int i = 0; i < t.length(); i++) {
			if (Character.digit(t.charAt(i), 16) < 0) {
				throw new IllegalArgumentException(
					"bank '" + t + "' in '" + spec + "' is not hexadecimal");
			}
		}
		return Integer.parseInt(t, 16);
	}
}
