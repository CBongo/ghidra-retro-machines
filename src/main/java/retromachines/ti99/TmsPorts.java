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

import java.util.function.IntFunction;

/**
 * What the constant bytes that a routine sends to the TI-99/4A's ports mean (bead grm-1.12.13). Pure
 * logic. The video, GROM and sound ports take one value in two writes, so this remembers the first.
 */
final class TmsPorts {

	static final int UNKNOWN = TmsConstants.UNKNOWN;
	/** The console calls the address in this cell at every video interrupt, unless it is 0. */
	static final int INTERRUPT_HOOK = 0x83C4;
	private static final int NONE = -2;
	private static final String[] VIDEO_REGISTERS = { "mode, external video", "mode, screen on, interrupt, sprite size",
		"screen table", "color table", "pattern table", "sprite attribute table",
		"sprite pattern table", "text and backdrop color" };
	private static final int[] VIDEO_UNITS = { 0, 0, 0x400, 0x40, 0x800, 0x80, 0x800, 0 };

	/** Half-done writes: {@link #NONE}, {@link #UNKNOWN}, or the byte. Unsure whether one is half done: -3. */
	private static final int UNSURE = -3;
	private int video = NONE;
	private int grom = NONE;
	/** The last tone latch byte sent, if known. */
	private int tone = UNKNOWN;

	TmsPorts() {
	}

	TmsPorts(TmsPorts other) {
		become(other);
	}

	/** Takes over everything from {@code other}. */
	void become(TmsPorts other) {
		video = other.video;
		grom = other.grom;
		tone = other.tone;
	}

	/** After a call. Routines are taken to finish the address that they start. */
	void afterCall() {
		video = NONE;
		grom = NONE;
		tone = UNKNOWN;
	}

	boolean join(TmsPorts other) {
		int v = half(video, other.video);
		int g = half(grom, other.grom);
		int t = tone == other.tone ? tone : UNKNOWN;
		boolean changed = v != video || g != grom || t != tone;
		video = v;
		grom = g;
		tone = t;
		return changed;
	}

	private static int half(int a, int b) {
		if (a == b) {
			return a;
		}
		return a == NONE || b == NONE || a == UNSURE || b == UNSURE ? UNSURE : UNKNOWN;
	}

	/** A read of a port: the video and GROM chips then expect the first byte of an address again. */
	void read(int address) {
		int port = address & 0xFC00;
		if (port == 0x8800) {
			video = NONE;
		}
		else if (port == 0x9800) {
			grom = NONE;
		}
	}

	/** A store; returns what it means when that is known, else null. */
	String write(TmsConstants.Store s) {
		int value = s.high();
		boolean address = (s.address() & 2) != 0;
		switch (s.address() & 0xFC00) {
			case 0x8C00:
				if (!address) {
					video = NONE;
					return null;
				}
				if (video == UNSURE) {
					return null;
				}
				if (video == NONE) {
					video = value;
					return null;
				}
				int low = video;
				video = NONE;
				return low < 0 || value < 0 ? null : video(value, low);
			case 0x9C00:
				if (!address || s.size() != 1) {
					grom = address ? UNSURE : NONE;
					return null;
				}
				if (grom == UNSURE) {
					return null;
				}
				if (grom == NONE) {
					grom = value;
					return null;
				}
				int high = grom;
				grom = NONE;
				return high < 0 || value < 0 ? null : String.format("GROM address >%02X%02X", high, value);
			case 0x8400:
				return sound(s.size() == 1 ? value : UNKNOWN);
			case 0x9400:
				return s.size() != 1 || value < 0 ? null : speech(value);
			default:
				if (s.address() == 0x83CC && s.word() > 0) {
					return String.format("sound list at >%04X of video RAM or GROM", s.word());
				}
				if (s.address() == INTERRUPT_HOOK && s.word() >= 0) {
					return s.word() == 0 ? "interrupt hook off"
							: String.format("interrupt hook, routine at >%04X", s.word());
				}
				return null;
		}
	}

	private static String video(int second, int first) {
		if ((second & 0x80) == 0) {
			return String.format("video RAM address >%04X, %s", (second & 0x3F) << 8 | first,
				(second & 0x40) != 0 ? "write" : "read");
		}
		int r = second & 7;
		int unit = VIDEO_UNITS[r];
		return String.format("video register %d = >%02X, %s", r, first,
			VIDEO_REGISTERS[r]) + (unit == 0 ? "" : String.format(" at >%04X", first * unit & 0x3FFF));
	}

	private String sound(int value) {
		if (value < 0) {
			tone = UNKNOWN;
			return null;
		}
		if ((value & 0x80) == 0) {
			int first = tone;
			if (first < 0) {
				return null;
			}
			int period = ((value & 0x3F) << 4) | (first & 15);
			return String.format("sound: tone %d period %d", (first >> 5 & 3) + 1, period) +
				(period == 0 ? "" : String.format(", %d Hz", Math.round(111860.78 / period)));
		}
		int voice = value >> 5 & 3;
		String name = voice == 3 ? "noise" : "tone " + (voice + 1);
		if ((value & 0x10) != 0) {
			tone = UNKNOWN;
			int level = value & 15;
			return "sound: " + name + (level == 15 ? " off" : " volume -" + 2 * level + " dB");
		}
		if (voice != 3) {
			tone = value;
			return "sound: " + name + ", low 4 bits of the period";
		}
		tone = UNKNOWN;
		return "sound: " + ((value & 4) != 0 ? "white" : "periodic") + " noise, rate " +
			((value & 3) == 3 ? "of tone 3" : String.valueOf(value & 3));
	}

	private static String speech(int value) {
		return switch (value >> 4 & 7) {
			case 1 -> "speech: read a byte";
			case 3 -> "speech: read and branch";
			case 4 -> "speech: load address, 4 bits: " + (value & 15);
			case 5 -> "speech: speak";
			case 6 -> "speech: speak external";
			case 7 -> "speech: reset";
			default -> null;
		};
	}

	/**
	 * The bits that a CRU instruction uses.
	 *
	 * @param r12 the register's value, or {@link #UNKNOWN}
	 * @param names the name of a bit number, or null
	 */
	static String cru(TmsCode c, int r12, IntFunction<String> names) {
		int op = c.op();
		int base = r12 >> 1;
		int count = 1;
		if (op >= 0x1D00 && op < 0x2000) { // SBO, SBZ, TB
			base += (byte) op;
		}
		else if (op >= 0x3000 && op < 0x3800) {
			count = op >> 6 & 15;
			count = count == 0 ? 16 : count;
		}
		else {
			return null;
		}
		if (r12 < 0) {
			return null;
		}
		base &= 0xFFF;
		int last = base + count - 1 & 0xFFF;
		String text = count == 1 ? "CRU bit " + bit(base) : "CRU bits " + bit(base) + " to " + bit(last);
		String first = names.apply(base);
		String end = count == 1 ? null : names.apply(last);
		if (first == null && end == null) {
			return text;
		}
		return text + ", " + (first == null ? "" : first) +
			(count == 1 ? "" : " to " + (end == null ? bit(last) : end));
	}

	/** The console's bits by number; the cards' as the base that R12 has and the bit within the card. */
	private static String bit(int bit) {
		return bit < 0x800 ? String.valueOf(bit)
				: String.format("%d of card >%04X", bit & 0x7F, (bit & 0xF80) << 1);
	}
}
