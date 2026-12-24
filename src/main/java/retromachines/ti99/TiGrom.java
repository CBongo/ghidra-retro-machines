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

import java.util.ArrayList;
import java.util.List;

/**
 * The headers of a cartridge's GROM image, which starts at >6000 (bead grm-1.12.7). Each 8K step can
 * have one, in the form of a ROM header; its lists give GPL addresses.
 */
final class TiGrom {

	static final int BASE = TiCartridge.BASE;
	/** GROMs 3 to 7. */
	static final int MAX_LENGTH = 0x10000 - BASE;
	private static final int HEADER = 0xAA;
	private static final int MAX_LIST = 32;
	/** From offset 4. The fifth list, interrupts, is read from card ROM only. */
	private static final String[] LISTS = { "power-up", "program", "DSR", "subprogram" };

	private TiGrom() {
	}

	static boolean isHeader(byte[] grom, int chip) {
		return (grom[chip] & 0xFF) == HEADER;
	}

	static boolean hasHeader(byte[] grom) {
		for (int chip = 0; chip < grom.length; chip += TiCartridge.PAGE) {
			if (isHeader(grom, chip)) {
				return true;
			}
		}
		return false;
	}

	/** The entries of every header. A list ends where an address on it is outside the image, or a name is no text. */
	static List<TiCartridge.Entry> entries(byte[] grom) {
		List<TiCartridge.Entry> out = new ArrayList<>();
		for (int chip = 0; chip + 12 <= grom.length; chip += TiCartridge.PAGE) {
			if (!isHeader(grom, chip)) {
				continue;
			}
			int lowest = Integer.MAX_VALUE;
			for (int i = 0; i < LISTS.length; i++) {
				if (BASE + chip + 4 + 2 * i >= lowest) {
					break; // a short header, with its first list right after it (Popeye)
				}
				int at = word(grom, chip + 4 + 2 * i);
				if (at >= BASE + chip + 6) {
					lowest = Math.min(lowest, at);
				}
				for (int n = 0; n < MAX_LIST && at >= BASE && at - BASE + 4 <= grom.length; n++) {
					int o = at - BASE;
					int start = word(grom, o + 2);
					if (start < BASE || start - BASE >= grom.length) {
						break;
					}
					String name = i == 0 ? "" : name(grom, o + 4, i >= 2);
					if (name == null) {
						break;
					}
					out.add(new TiCartridge.Entry(0, at, start, LISTS[i], name));
					at = word(grom, o);
				}
			}
		}
		return List.copyOf(out);
	}

	/**
	 * The name whose length is at {@code at}, or null when it is not text.
	 *
	 * @param hidden whether the first character can be >80, which nobody can type: a cartridge's own
	 *            subprograms have such names (SMU Electrical Engineering Library)
	 */
	private static String name(byte[] grom, int at, boolean hidden) {
		int length = at < grom.length ? grom[at] & 0xFF : 0;
		if (length == 0 || at + 1 + length > grom.length) {
			return null;
		}
		boolean skip = hidden && length > 1 && (grom[at + 1] & 0xFF) == 0x80;
		for (int i = at + (skip ? 2 : 1); i <= at + length; i++) {
			if (grom[i] < ' ' || grom[i] > '~') {
				return null;
			}
		}
		return TiCartridge.printable(grom, at + 1, length);
	}

	private static int word(byte[] b, int at) {
		return (b[at] & 0xFF) << 8 | (b[at + 1] & 0xFF);
	}

	/**
	 * The CPU address of the word through which {@code XML >nn} finds its machine code: the high digit
	 * picks a table from a list in the console ROM, >0CFA, and the low digit an entry of it.
	 */
	static int xmlCell(int number) {
		return XML_TABLES[number >> 4 & 15] + 2 * (number & 15);
	}

	private static final int[] XML_TABLES = { 0x0D1A, 0x12A0, 0x2000, 0x3FC0, 0x3FE0, 0x4010, 0x4030, 0x6010,
		0x6030, 0x7000, 0x8000, 0xA000, 0xB000, 0xC000, 0xD000, 0x8300 };

	static String describe(List<TiCartridge.Entry> entries) {
		return entries.isEmpty() ? "no entry points found"
				: String.join("; ", entries.stream().map(TiCartridge.Entry::describe).toList());
	}
}
